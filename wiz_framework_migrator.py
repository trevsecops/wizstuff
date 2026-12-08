#!/usr/bin/env python3
"""
Wiz Framework Migrator
======================

Moves a *custom* compliance framework (Security Framework) from one Wiz tenant to another:
the framework record, its categories and sub-categories, and every Policy mapping
(Graph Controls, Cloud Configuration Rules, Host Configuration Rules).

Why this is not a plain copy
----------------------------
Framework, category and sub-category ids are generated per tenant, and Wiz documents Cloud
Configuration Rule and Host Configuration Rule ids as tenant-specific. So every mapped Policy is
re-resolved on the target by a stable key (id -> shortId / externalId -> exact name) and anything
that does not resolve cleanly is reported instead of guessed.

Sub-commands
------------
  list      Frameworks visible to a tenant (custom only unless --all).
  export    SOURCE tenant -> portable bundle (JSON). Read-only.
  plan      bundle + TARGET tenant -> plan.json + Markdown summary. Read-only.
  apply     Execute the plan on the TARGET (create or update), then verify. --dry-run supported.
  verify    Re-read the TARGET and compare it with the bundle. Read-only.
  migrate   export -> plan -> apply -> verify in one run (both credential sets present).
  rules-plan   bundle + TARGET -> which mapped CUSTOM Policies are missing there and the exact create input
               for each (read-only).
  rules-apply  Create those custom Policies on the TARGET (Cloud Configuration Rules, Host Configuration
               Rules, Graph Controls). Then run apply / migrate with --allow-update to map them.

The bundle is the hand-off artefact: export on a runner that only holds source credentials, review
and commit the bundle and the plan, apply on a runner that only holds target credentials.

Credentials (never on the command line)
---------------------------------------
Either environment variables, or a credentials file next to this script named `wiz-credentials.env`
(KEY=VALUE lines, see wiz-credentials.env.example; another path via --credentials-file or
WIZ_CREDENTIALS_FILE). A variable already set in the environment wins over the file. The file holds
plaintext secrets: keep it out of Git (the shipped .gitignore does) and readable only by you.

  WIZ_SRC_CLIENT_ID / WIZ_SRC_CLIENT_SECRET     source service account
  WIZ_DST_CLIENT_ID / WIZ_DST_CLIENT_SECRET     target service account
  WIZ_SRC_API_URL / WIZ_DST_API_URL (optional)  https://api.<dc>.app.wiz.io/graphql - derived from the
                                                token's `dc` claim when not set
  WIZ_SRC_AUTH_URL / WIZ_DST_AUTH_URL (optional) default https://auth.app.wiz.io/oauth/token
  WIZ_SRC_AUDIENCE / WIZ_DST_AUDIENCE (optional) wiz-api (default) | beyond-api (legacy tenants)
  WIZ_REQUEST_PAUSE (optional)                  seconds between read requests (default 0.15; the tenant-wide
                                                service-account pool is 10 queries/s and 3 mutations/s)

Service-account type: Custom Integration (GraphQL API).
Scopes, source : read:security_frameworks read:controls read:cloud_configuration_rule
                 (legacy name read:cloud_configuration) read:host_configuration read:projects
Scopes, target : the same reads + create:security_frameworks update:security_frameworks.
                 Only when `plan` reports mapping mode "policy" for a Policy type, add the update
                 scope for that type (update:controls / update:cloud_configuration_rule /
                 update:host_configuration).
Scopes, rules-apply (target): create:cloud_configuration_rule create:host_configuration create:controls,
                 only for the Policy types that rules-plan says it will create; read:cloud_accounts when any
                 custom rule is scoped to cloud accounts (they are matched on the target by cloud account id).

Exit codes: 0 = done and verified; 2 = finished with unresolved Policies / differences;
1 = fatal (auth, API, guard rail).

Dependencies: requests
"""

import argparse
import base64
import hashlib
import json
import logging
import os
import random
import re
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    import requests
except ImportError:  # pragma: no cover
    sys.stderr.write("ERROR: the 'requests' package is required (pip install requests)\n")
    sys.exit(1)

VERSION = "1.2.6"
BUNDLE_VERSION = 1
USER_AGENT = "wiz-framework-migrator/%s" % VERSION
DEFAULT_AUTH_URL = "https://auth.app.wiz.io/oauth/token"
FIELD_ERR_RE = re.compile(r'Cannot query field "([^"]+)" on type "([^"]+)"')
MAX_CATEGORIES = 200          # published custom-framework limits
MAX_SUBCATEGORIES = 200
MAX_ENABLED_FRAMEWORKS = 100

log = logging.getLogger("wiz-fw-migrator")

# Policy kinds: the field name is the same on SecurityFramework, on the sub-category input and as root query.
KINDS = {
    "controls": {
        "label": "Graph Control", "single": "control", "mutation": "updateControl",
        "optional": ["type", "enabled", "severity", "builtin"], "key": None,
    },
    "cloudConfigurationRules": {
        "label": "Cloud Configuration Rule", "single": "cloudConfigurationRule",
        "mutation": "updateCloudConfigurationRule",
        "optional": ["shortId", "enabled", "severity", "builtin", "functionAsControl"], "key": "shortId",
    },
    "hostConfigurationRules": {
        "label": "Host Configuration Rule", "single": "hostConfigurationRule",
        "mutation": "updateHostConfigurationRule",
        "optional": ["externalId", "shortName", "enabled", "severity", "builtin"], "key": "externalId",
    },
}
# Fallback attribute lists, used only when introspection is unavailable (then pruned on validation errors).
FALLBACK_FW = ["description", "enabled", "builtin", "policyTypes"]
FALLBACK_CAT = ["description"]
FALLBACK_SUB = ["description"]
NON_ATTR = ("id", "subCategories", "policies", "parent", "controlsViaRules")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def utcnow_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def norm(text):
    return " ".join(str(text or "").split()).casefold()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_of(obj):
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def jwt_claims(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload.encode()).decode())
    except Exception:  # noqa: BLE001
        return {}


def derive_api_url(token, auth_url):
    dc = jwt_claims(token).get("dc")
    if not dc:
        return None
    host = urlparse(auth_url).netloc
    env = "app.wiz.us" if host.endswith("wiz.us") else "gov.wiz.io" if host.endswith("gov.wiz.io") else "app.wiz.io"
    return "https://api.%s.%s/graphql" % (dc, env)


def write_json(path, obj):
    tmp = path + ".part"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, path)


def read_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def remove_field(query, name):
    """Remove every occurrence of selection field `name` (with its arguments and sub-selection) from a query."""
    out, i, pat = [], 0, re.compile(r"(?<![\w$.:])%s(?![\w:])" % re.escape(name))
    while True:
        m = pat.search(query, i)
        if not m:
            out.append(query[i:])
            break
        out.append(query[i:m.start()])
        j = m.end()
        k = j
        while k < len(query) and query[k].isspace():
            k += 1
        for opener, closer in (("(", ")"), ("{", "}")):
            if k < len(query) and query[k] == opener:
                depth = 0
                while k < len(query):
                    if query[k] == opener:
                        depth += 1
                    elif query[k] == closer:
                        depth -= 1
                        if depth == 0:
                            k += 1
                            break
                    k += 1
                j = k
                while k < len(query) and query[k].isspace():
                    k += 1
        i = j
    return "".join(out)


# --------------------------------------------------------------------------- #
# API client (same behaviour as the other scripts in the Wiz bundle)
# --------------------------------------------------------------------------- #

class WizAPIError(Exception):
    pass


class WizPermissionError(WizAPIError):
    pass


class GraphQLFieldError(WizAPIError):
    def __init__(self, message, bad_fields):
        super().__init__(message)
        self.bad_fields = bad_fields


class WizClient:
    def __init__(self, label, auth_url, api_url, client_id, client_secret, audience="wiz-api",
                 timeout=110, max_retries=5, pause=0.15, mutation_pause=0.5):
        self.label = label
        self.auth_url = auth_url
        self.api_url = api_url
        self.client_id = client_id
        self.client_secret = client_secret
        self.audience = audience
        self.timeout = timeout
        self.max_retries = max_retries
        self.pause = pause
        self.mutation_pause = mutation_pause   # tenant-wide pool: 3 mutations/s across ALL service accounts
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self._token = None
        self._token_exp = 0.0
        self.requests_made = 0
        self.mutations_made = 0
        self.pruned = []

    def _fetch_token(self):
        resp = self.session.post(
            self.auth_url,
            data={"grant_type": "client_credentials", "client_id": self.client_id,
                  "client_secret": self.client_secret, "audience": self.audience},
            headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=self.timeout)
        if resp.status_code != 200:
            body = resp.text[:400]
            hint = " (legacy tenants use audience beyond-api)" if "audience" in body.lower() else ""
            raise WizAPIError("[%s] token request failed: HTTP %s from %s%s\n%s"
                              % (self.label, resp.status_code, self.auth_url, hint, body))
        data = resp.json()
        self._token = data["access_token"]
        self._token_exp = time.time() + max(60, int(data.get("expires_in", 86400)) - 300)
        if not self.api_url:
            self.api_url = derive_api_url(self._token, self.auth_url)
            if not self.api_url:
                raise WizAPIError("[%s] API URL not set and the token carries no `dc` claim" % self.label)
            log.info("[%s] API URL derived from token: %s", self.label, self.api_url)

    @property
    def token(self):
        if not self._token or time.time() >= self._token_exp:
            self._fetch_token()
        return self._token

    def identity(self):
        claims = jwt_claims(self.token)
        return {"tenantId": claims.get("tid"), "dc": claims.get("dc"), "serviceAccount": claims.get("name"),
                "apiUrl": self.api_url}

    def graphql(self, query, variables=None, mutation=False):
        attempt, refreshed = 0, False
        while True:
            attempt += 1
            token = self.token          # first: fetching the token is also what derives self.api_url
            try:
                resp = self.session.post(
                    self.api_url, json={"query": query, "variables": variables or {}},
                    headers={"Authorization": "Bearer %s" % token, "Content-Type": "application/json"},
                    timeout=self.timeout)
                self.requests_made += 1
            except requests.RequestException as exc:
                # A mutation whose response was lost may have been applied: never blind-retry it.
                if mutation:
                    raise WizAPIError("[%s] network error during a mutation (%s) - state unknown, re-run `plan`"
                                      % (self.label, exc.__class__.__name__))
                if attempt <= self.max_retries:
                    delay = min(30, 0.5 * (2 ** attempt)) + random.uniform(0, 0.5)
                    log.warning("[%s] network error (%s); retry %d/%d in %.1fs", self.label,
                                exc.__class__.__name__, attempt, self.max_retries, delay)
                    time.sleep(delay)
                    continue
                raise WizAPIError("[%s] network error after %d retries: %s" % (self.label, self.max_retries, exc))

            if resp.status_code == 401 and not refreshed:
                self._token = None
                refreshed = True
                continue
            if resp.status_code == 401:
                raise WizPermissionError("[%s] HTTP 401 with a fresh token - the API URL data center is probably "
                                         "wrong (%s)" % (self.label, self.api_url))
            if resp.status_code == 429:
                ra = resp.headers.get("Retry-After")
                delay = (min(120, max(1, int(ra))) if ra and ra.isdigit()
                         else min(60, 2 ** attempt) + random.uniform(0, 1))
                if attempt <= self.max_retries + 3:
                    log.warning("[%s] HTTP 429; sleeping %.1fs", self.label, delay)
                    time.sleep(delay)
                    continue
                raise WizAPIError("[%s] rate limited: gave up after %d attempts" % (self.label, attempt))
            if resp.status_code >= 500:
                if not mutation and attempt <= self.max_retries:
                    delay = min(30, 0.5 * (2 ** attempt)) + random.uniform(0, 0.5)
                    log.warning("[%s] HTTP %s; retry %d/%d in %.1fs", self.label, resp.status_code, attempt,
                                self.max_retries, delay)
                    time.sleep(delay)
                    continue
                raise WizAPIError("[%s] HTTP %s: %s" % (self.label, resp.status_code, resp.text[:300]))
            if resp.status_code not in (200, 400):
                raise WizAPIError("[%s] HTTP %s: %s" % (self.label, resp.status_code, resp.text[:500]))
            try:
                payload = resp.json()
            except ValueError:
                raise WizAPIError("[%s] non-JSON response (HTTP %s): %s" % (self.label, resp.status_code, resp.text[:300]))

            errors = payload.get("errors") or []
            if errors:
                messages = "; ".join(str(e.get("message", "")) for e in errors)[:2000]
                codes = {(e.get("extensions") or {}).get("code") for e in errors}
                if "RATE_LIMIT_EXCEEDED" in codes and attempt <= self.max_retries + 3:
                    delay = min(60, 2 ** attempt) + random.uniform(0, 1)
                    log.warning("[%s] RATE_LIMIT_EXCEEDED; sleeping %.1fs", self.label, delay)
                    time.sleep(delay)
                    continue
                if "UNAUTHENTICATED" in codes and not refreshed:
                    self._token = None
                    refreshed = True
                    continue
                bad = FIELD_ERR_RE.findall(messages)
                if bad:
                    raise GraphQLFieldError(messages, bad)
                if codes & {"FORBIDDEN", "FORBIDDEN_IP", "UNAUTHORIZED"} or "access denied" in messages.lower():
                    raise WizPermissionError("[%s] %s" % (self.label, messages))
                if not mutation and payload.get("data") and all(v is not None for v in payload["data"].values()):
                    log.warning("[%s] partial GraphQL errors (continuing): %s", self.label, messages)
                    return payload["data"]
                raise WizAPIError("[%s] GraphQL error: %s" % (self.label, messages))
            if mutation:
                self.mutations_made += 1
                time.sleep(self.mutation_pause)
            elif self.pause:
                time.sleep(self.pause)
            return payload.get("data") or {}

    def query_pruning(self, query, variables=None, max_rounds=8):
        """Run a read query; on 'Cannot query field' remove the named fields and retry (logged in .pruned)."""
        for _ in range(max_rounds):
            try:
                return self.graphql(query, variables)
            except GraphQLFieldError as exc:
                for field, tname in exc.bad_fields:
                    log.warning("[%s] schema: %s.%s not available - pruned", self.label, tname, field)
                    self.pruned.append("%s.%s" % (tname, field))
                    query = remove_field(query, field)
        raise WizAPIError("[%s] query still invalid after %d pruning rounds" % (self.label, max_rounds))


# --------------------------------------------------------------------------- #
# Live schema (introspection) - never assume a field exists
# --------------------------------------------------------------------------- #

TYPE_REF = "kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } }"
# The type name is inlined (%%s): the live API answers introspection without binding query variables
# ("missing value for non-null variable"), field-verified 2026-12-07.
TYPE_QUERY = ("query MigratorType { __type(name: \"%%s\") { kind name "
              "fields(includeDeprecated: true) { name args { name type { %s } } type { %s } } "
              "inputFields { name type { %s } } enumValues { name } } }" % (TYPE_REF, TYPE_REF, TYPE_REF))


def render_type(t):
    if not t:
        return "String"
    if t["kind"] == "NON_NULL":
        return render_type(t["ofType"]) + "!"
    if t["kind"] == "LIST":
        return "[" + render_type(t["ofType"]) + "]"
    return t["name"]


def base_type(t):
    """-> (kind, name, is_list) with NON_NULL / LIST wrappers removed."""
    is_list = False
    while t and t.get("ofType"):
        if t["kind"] == "LIST":
            is_list = True
        t = t["ofType"]
    return (t or {}).get("kind"), (t or {}).get("name"), is_list


class Schema:
    def __init__(self, client):
        self.client = client
        self._types = {}
        self.available = True
        try:
            d = client.graphql("query MigratorRoots { __schema { queryType { name } mutationType { name } } }")
            self.query_type = d["__schema"]["queryType"]["name"]
            self.mutation_type = (d["__schema"].get("mutationType") or {}).get("name")
        except WizAPIError as exc:
            log.warning("[%s] introspection unavailable (%s) - falling back to documented field names",
                        client.label, str(exc)[:160])
            self.available = False
            self.query_type, self.mutation_type = "Query", "Mutation"

    def type(self, name):
        if not name or not self.available:
            return None
        if name not in self._types:
            try:
                if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
                    raise WizAPIError("unexpected type name %r" % name)
                self._types[name] = self.client.graphql(TYPE_QUERY % name).get("__type")
            except WizAPIError as exc:
                log.warning("[%s] introspection of %s failed: %s", self.client.label, name, str(exc)[:160])
                self._types[name] = None
        return self._types[name]

    def fields(self, name):
        """name -> field dict for an OBJECT (fields) or INPUT_OBJECT (inputFields). {} when unknown."""
        t = self.type(name)
        if not t:
            return {}
        return {f["name"]: f for f in (t.get("fields") or t.get("inputFields") or [])}

    def field(self, tname, fname):
        return self.fields(tname).get(fname)

    def root(self, fname):
        return self.field(self.query_type, fname)

    def mutation(self, fname):
        return self.field(self.mutation_type, fname) if self.mutation_type else None

    @staticmethod
    def arg(field, name):
        for a in (field or {}).get("args") or []:
            if a["name"] == name:
                return a
        return None

    def scalar_fields(self, tname):
        """Names of argument-less scalar / enum fields (lists included) of an object type."""
        out = []
        for name, f in self.fields(tname).items():
            kind, _, _ = base_type(f["type"])
            if kind in ("SCALAR", "ENUM") and not f.get("args"):
                out.append(name)
        return out

    def enum_values(self, tname):
        t = self.type(tname)
        return [v["name"] for v in (t or {}).get("enumValues") or []]

    def pick(self, tname, wanted):
        """The subset of `wanted` present on the type; all of `wanted` when the type is unknown (then pruned)."""
        have = self.fields(tname)
        return [w for w in wanted if w in have] if have else list(wanted)

    def conn_selection(self, conn_type, node_sel):
        f = self.fields(conn_type)
        parts = ["nodes { %s }" % node_sel if (not f or "nodes" in f) else "edges { node { %s } }" % node_sel]
        if not f or "pageInfo" in f:
            parts.append("pageInfo { hasNextPage endCursor }")
        if not f or "totalCount" in f:
            parts.append("totalCount")
        return " ".join(parts)


def conn_nodes(conn):
    if not conn:
        return []
    if conn.get("nodes") is not None:
        return conn["nodes"]
    return [e["node"] for e in conn.get("edges") or []]


def paginate(client, query, variables, path, page_size):
    """Relay pagination over the connection found at `path` in the response."""
    out, after = [], None
    while True:
        data = client.query_pruning(query, dict(variables, first=page_size, after=after))
        conn = data
        for key in path:
            conn = (conn or {}).get(key)
        out.extend(conn_nodes(conn))
        info = (conn or {}).get("pageInfo") or {}
        if not info.get("hasNextPage") or not info.get("endCursor") or info["endCursor"] == after:
            return out, (conn or {}).get("totalCount")
        after = info["endCursor"]


# --------------------------------------------------------------------------- #
# Reading a framework (used for the source export AND for reading the target back)
# --------------------------------------------------------------------------- #

class Tenant:
    def __init__(self, client, page_size=500):
        self.client = client
        self.schema = Schema(client)
        self.page_size = page_size
        self.notes = []
        self.unread_fields = {}
        self.ref_types = {}
        s = self.schema
        self.fw_type = "SecurityFramework"
        cat_f = s.field(self.fw_type, "categories")
        self.cat_type = base_type(cat_f["type"])[1] if cat_f else "SecurityCategory"
        sub_f = s.field(self.cat_type, "subCategories")
        self.sub_type = base_type(sub_f["type"])[1] if sub_f else "SecuritySubCategory"
        # write-side input types
        self.create_m = s.mutation("createSecurityFramework")
        self.update_m = s.mutation("updateSecurityFramework")
        arg = Schema.arg(self.create_m, "input")
        self.fw_in = base_type(arg["type"])[1] if arg else None
        cin = s.field(self.fw_in, "categories") if self.fw_in else None
        self.cat_in = base_type(cin["type"])[1] if cin else None
        sin = s.field(self.cat_in, "subCategories") if self.cat_in else None
        self.sub_in = base_type(sin["type"])[1] if sin else None
        self._index = {}

    # ---- selections -------------------------------------------------------
    def _attrs(self, obj_type, input_type, always, fallback):
        """Scalar attributes worth carrying: identity + whatever the write-side input type accepts."""
        s = self.schema
        scalars = set(s.scalar_fields(obj_type))
        if not scalars:
            return list(dict.fromkeys(always + fallback))
        wanted = set(always) | (set(s.fields(input_type)) if input_type else set(fallback))
        return [f for f in dict.fromkeys(always + sorted(wanted)) if f in scalars]

    def _obj(self, tname, fname, sub):
        return "%s { %s }" % (fname, sub) if (not self.schema.fields(tname) or fname in self.schema.fields(tname)) else ""

    def framework_selection(self):
        s = self.schema
        fw = self._attrs(self.fw_type, self.fw_in, ["id", "name", "description", "enabled", "builtin", "policyTypes"], FALLBACK_FW)
        cat = self._attrs(self.cat_type, self.cat_in, ["id", "name", "description", "externalId"], FALLBACK_CAT)
        sub = self._attrs(self.sub_type, self.sub_in, ["id", "title", "description", "externalId"], FALLBACK_SUB)
        sub_sel = " ".join(sub + [self._obj(self.sub_type, "parent", "id title")]
                           + ([self._obj(self.sub_type, "tags", "key value")] if s.field(self.sub_type, "tags") else []))
        cat_sel = " ".join(cat + [self._obj(self.cat_type, "parent", "id name"), "subCategories { %s }" % sub_sel])
        return " ".join(fw + [self._obj(self.fw_type, "parentFramework", "id name"),
                              self._obj(self.fw_type, "project", "id name slug"),
                              "categories { %s }" % cat_sel])

    def node_selection(self, kind, with_subcats):
        s = self.schema
        f = s.root(kind)
        conn = base_type(f["type"])[1] if f else None
        nf = s.field(conn, "nodes") if conn else None
        ntype = base_type(nf["type"])[1] if nf else None
        parts = ["id", "name"] + s.pick(ntype, KINDS[kind]["optional"])
        if with_subcats:
            parts.append("securitySubCategories { id }")
        if kind == "controls" and (not s.fields(ntype) or "sourceCloudConfigurationRule" in s.fields(ntype)):
            parts.append("sourceCloudConfigurationRule { id name }")
        return " ".join(parts), conn

    # ---- frameworks -------------------------------------------------------
    def list_frameworks(self):
        sel = " ".join(["id", "name"] + self.schema.pick(self.fw_type, ["builtin", "enabled", "description"]))
        f = self.schema.root("securityFrameworks")
        conn = base_type(f["type"])[1] if f else None
        q = "query MigratorFrameworks($first: Int, $after: String) { securityFrameworks(first: $first, after: $after) { %s } }" \
            % self.schema.conn_selection(conn, sel)
        nodes, _ = paginate(self.client, q, {}, ["securityFrameworks"], min(self.page_size, 500))
        return nodes

    def find_framework(self, fw_id=None, name=None, custom_only=True):
        frameworks = self.list_frameworks()
        if fw_id:
            hits = [f for f in frameworks if f["id"] == fw_id]
        else:
            hits = [f for f in frameworks if norm(f["name"]) == norm(name)]
        if custom_only:
            hits = [f for f in hits if not f.get("builtin")]
        return hits, frameworks

    def read_framework(self, fw_id):
        """-> portable bundle-shaped dict for one framework, including every Policy mapping."""
        q = "query MigratorFramework($id: ID!) { securityFramework(id: $id) { %s } }" % self.framework_selection()
        fw = self.client.query_pruning(q, {"id": fw_id}).get("securityFramework")
        if not fw:
            raise WizAPIError("[%s] framework %s not found" % (self.client.label, fw_id))
        categories = fw.pop("categories", None) or []
        for kind in KINDS:
            fw.pop(kind, None)
        sub_ids = {s["id"] for c in categories for s in c.get("subCategories") or []}
        for c in categories:
            for s in c.get("subCategories") or []:
                s["policies"] = {k: [] for k in KINDS}
                s["controlsViaRules"] = []
        by_sub = {s["id"]: s for c in categories for s in c.get("subCategories") or []}
        policies, strategies = {}, {}
        for kind in KINDS:
            nodes, strategy = self._fetch_mapped(fw_id, sub_ids, kind)
            strategies[kind] = strategy
            policies[kind] = {}
            for n in nodes:
                mapped = sorted({s["id"] for s in n.pop("securitySubCategories", None) or [] if s["id"] in sub_ids})
                if not mapped:
                    continue
                n["builtin"] = is_builtin(kind, n)
                policies[kind][n["id"]] = n
                # A Cloud Configuration Rule functioning as a Control follows its rule: tracked, never written.
                via_rule = kind == "controls" and n.get("type") == "CLOUD_CONFIGURATION"
                for sid in mapped:
                    (by_sub[sid]["controlsViaRules"] if via_rule else by_sub[sid]["policies"][kind]).append(n["id"])
        for s in by_sub.values():
            s["controlsViaRules"].sort()
            for kind in KINDS:
                s["policies"][kind].sort()
        return {"framework": fw, "categories": categories, "policies": policies,
                "schema": {"mappingReadStrategy": strategies, "pruned": sorted(set(self.client.pruned)),
                           "attributeSources": {"framework": self.fw_in, "category": self.cat_in, "subCategory": self.sub_in}}}

    def _fetch_mapped(self, fw_id, sub_ids, kind):
        s, c = self.schema, self.client
        sel, conn = self.node_selection(kind, with_subcats=True)
        if not sub_ids:
            return [], "none"
        expected = None
        # A) the connection on SecurityFramework itself (documented in the WIN reference)
        f = s.field(self.fw_type, kind)
        if f and Schema.arg(f, "first"):
            can_page = bool(Schema.arg(f, "after"))
            nconn = base_type(f["type"])[1]
            q = ("query MigratorFw_%s($id: ID!, $first: Int%s) { securityFramework(id: $id) { %s(first: $first%s) { %s } } }"
                 % (kind, ", $after: String" if can_page else "", kind, ", after: $after" if can_page else "",
                    s.conn_selection(nconn, sel)))
            try:
                if can_page:
                    nodes, expected = paginate(c, q, {"id": fw_id}, ["securityFramework", kind], self.page_size)
                    return nodes, "framework-connection"
                data = c.query_pruning(q, {"id": fw_id, "first": self.page_size})
                conn_data = (data.get("securityFramework") or {}).get(kind) or {}
                nodes, expected = conn_nodes(conn_data), conn_data.get("totalCount")
                if not (conn_data.get("pageInfo") or {}).get("hasNextPage") and (expected is None or expected <= len(nodes)):
                    return nodes, "framework-connection"
                self.notes.append("%s: framework connection cannot page (%s of %s) - using the root query"
                                  % (kind, len(nodes), expected))
            except WizPermissionError:
                raise
            except WizAPIError as exc:
                self.notes.append("%s: framework connection failed (%s) - using the root query" % (kind, str(exc)[:120]))
        # B) root query with a framework filter
        root = s.root(kind)
        farg = Schema.arg(root, "filterBy")
        ftype = base_type(farg["type"])[1] if farg else None
        q = ("query Migrator_%s($first: Int, $after: String%s) { %s(first: $first, after: $after%s) { %s } }"
             % (kind, ", $filterBy: %s" % ftype if ftype else "", kind, ", filterBy: $filterBy" if ftype else "",
                s.conn_selection(conn, sel)))
        ffields = s.fields(ftype) if ftype else {}
        tried = []
        for key, value in (("securityFramework", [fw_id]), ("frameworkCategory", [fw_id]),
                           ("securitySubCategory", sorted(sub_ids)), ("securitySubCategories", sorted(sub_ids))):
            if key not in ffields:
                continue
            if not base_type(ffields[key]["type"])[2]:
                if len(value) != 1:
                    continue
                value = value[0]
            try:
                nodes, _ = paginate(c, q, {"filterBy": {key: value}}, [kind], self.page_size)
            except WizPermissionError:
                raise
            except WizAPIError as exc:
                self.notes.append("%s: filter %s rejected (%s)" % (kind, key, str(exc)[:120]))
                continue
            nodes = [n for n in nodes if {x["id"] for x in n.get("securitySubCategories") or []} & sub_ids]
            tried.append(key)
            if nodes:
                return nodes, "root-filter:%s" % key
        if tried and not expected:
            return [], "root-filter:%s (no mapped rules)" % "/".join(tried)
        # C) full scan, filtered client-side (slow for Host Configuration Rules, always correct)
        log.warning("[%s] %s: no usable framework filter - scanning every rule (slow)", c.label, kind)
        nodes, _ = paginate(c, q, {"filterBy": {}} if ftype else {}, [kind], self.page_size)
        return [n for n in nodes if {x["id"] for x in n.get("securitySubCategories") or []} & sub_ids], "full-scan"

    # ---- policy index on the target ---------------------------------------
    def policy_index(self, kind, wanted):
        """Candidate Policies of one kind on this tenant. `wanted` = {id: expected name or None}. An id filter is
        tried first; unless every wanted id comes back under its expected name, the whole type is listed."""
        wanted_ids = set(wanted)
        if kind in self._index:
            return self._index[kind]
        s, c = self.schema, self.client
        sel, conn = self.node_selection(kind, with_subcats=False)
        root = s.root(kind)
        farg = Schema.arg(root, "filterBy")
        ftype = base_type(farg["type"])[1] if farg else None
        q = ("query MigratorIndex_%s($first: Int, $after: String%s) { %s(first: $first, after: $after%s) { %s } }"
             % (kind, ", $filterBy: %s" % ftype if ftype else "", kind, ", filterBy: $filterBy" if ftype else "",
                s.conn_selection(conn, sel)))
        nodes, all_by_id = {}, False
        idf = s.fields(ftype).get("id") if ftype else None
        if idf and base_type(idf["type"])[2] and wanted_ids:
            ids = sorted(wanted_ids)
            try:
                for i in range(0, len(ids), 100):
                    got, _ = paginate(c, q, {"filterBy": {"id": ids[i:i + 100]}}, [kind], self.page_size)
                    nodes.update({n["id"]: n for n in got if n["id"] in wanted_ids})
                all_by_id = all(i in nodes and (wanted[i] is None or norm(nodes[i]["name"]) == norm(wanted[i]))
                                for i in ids)
            except WizPermissionError:
                raise
            except WizAPIError as exc:
                self.notes.append("%s: id filter not usable (%s)" % (kind, str(exc)[:120]))
        if not all_by_id:
            log.info("[%s] indexing %s (full listing)...", c.label, kind)
            got, _ = paginate(c, q, {"filterBy": {}} if ftype else {}, [kind], self.page_size)
            nodes.update({n["id"]: n for n in got})
        for n in nodes.values():
            n["builtin"] = is_builtin(kind, n)
        self._index[kind] = {"nodes": nodes, "complete": not all_by_id}
        return self._index[kind]

    def policy_subcategories(self, kind, pid):
        """Current sub-category ids of one Policy (every framework), read right before a policy-side patch."""
        s, c = self.schema, self.client
        single = KINDS[kind]["single"]
        if s.root(single) or not s.available:
            q = "query MigratorOne_%s($id: ID!) { %s(id: $id) { id securitySubCategories { id } } }" % (kind, single)
            node = c.graphql(q, {"id": pid}).get(single)
        else:
            root = s.root(kind)
            ftype = base_type(Schema.arg(root, "filterBy")["type"])[1]
            q = "query MigratorOneF_%s($f: %s) { %s(first: 1, filterBy: $f) { nodes { id securitySubCategories { id } } } }" \
                % (kind, ftype, kind)
            got = conn_nodes(c.graphql(q, {"f": {"id": [pid]}}).get(kind))
            node = got[0] if got else None
        if not node:
            raise WizAPIError("[%s] %s %s not found" % (c.label, kind, pid))
        return [x["id"] for x in node.get("securitySubCategories") or []]

    def find_project(self, project):
        f = self.schema.root("projects")
        if not f and self.schema.available:
            return None
        q = "query MigratorProjects($first: Int, $after: String) { projects(first: $first, after: $after) { nodes { id name slug } pageInfo { hasNextPage endCursor } } }"
        nodes, _ = paginate(self.client, q, {}, ["projects"], min(self.page_size, 500))
        for key in ("slug", "name"):
            hits = [p for p in nodes if project.get(key) and norm(p.get(key)) == norm(project.get(key))]
            if len(hits) == 1:
                return hits[0]
        return None

    def mapping_mode(self, kind):
        """framework = the framework mutation carries the mapping; policy = patch each Policy; none."""
        s = self.schema
        if self.sub_in and kind in s.fields(self.sub_in):
            return "framework"
        return "policy" if self.can_patch(kind) else "none"

    def can_patch(self, kind):
        return self.patch_shape(kind) is not None

    def patch_shape(self, kind):
        """Where a Policy update takes securitySubCategories: "" = directly on the input, a field name = inside
        that nested object (`patch`, `override`, ...), None = not possible."""
        arg = Schema.arg(self.schema.mutation(KINDS[kind]["mutation"]), "input")
        return update_container(self.schema, base_type(arg["type"])[1], ("securitySubCategories",)) if arg else None


def update_container(schema, in_type, needles):
    """Update inputs differ by tenant version: the changeable fields sit either directly on the input (next to `id`)
    or inside one nested input object. -> "" (flat) | nested field name | None when no `needles` field is found."""
    fields = schema.fields(in_type)
    if any(n in fields for n in needles):
        return ""
    for name, f in fields.items():
        kind, tname, _ = base_type(f["type"])
        if kind == "INPUT_OBJECT" and any(n in schema.fields(tname) for n in needles):
            return name
    return None


def is_builtin(kind, node):
    if isinstance(node.get("builtin"), bool):
        return node["builtin"]
    if kind == "controls":          # no `builtin` flag on Control: built-in ids are wc-id-<n>
        return str(node.get("id", "")).startswith("wc-id-")
    return None


# --------------------------------------------------------------------------- #
# export
# --------------------------------------------------------------------------- #

def do_export(src, fw_id, name):
    hits, frameworks = src.find_framework(fw_id=fw_id, name=name, custom_only=False)
    if not hits:
        custom = sorted(f["name"] for f in frameworks if not f.get("builtin"))
        raise WizAPIError("framework not found on the source tenant. Custom frameworks there: %s" % (custom or "none"))
    if len(hits) > 1:
        raise WizAPIError("%d frameworks share that name - use --framework-id (%s)" % (len(hits), [h["id"] for h in hits]))
    if hits[0].get("builtin"):
        raise WizAPIError("'%s' is a built-in framework - it already exists on every tenant. Duplicate it first "
                          "if you need a tailored copy." % hits[0]["name"])
    body = src.read_framework(hits[0]["id"])
    bundle = {"bundleVersion": BUNDLE_VERSION, "tool": USER_AGENT, "exportedAt": utcnow_iso(),
              "source": src.client.identity()}
    bundle.update(body)
    bundle["schema"]["definitionScalars"] = fetch_definitions(src, bundle["policies"])
    bundle["schema"]["sourceFieldsNotRead"] = src.unread_fields
    bundle["schema"]["referenceTypes"] = src.ref_types
    bundle["dependencies"] = fetch_dependencies(src, bundle["policies"])
    bundle["notes"] = list(src.notes)
    bundle["counts"] = counts_of(bundle)
    if bundle["counts"]["subCategories"] and not any(bundle["counts"][k] for k in KINDS):
        bundle["notes"].append("no Policy mapping was found for any sub-category - confirm in the console that the "
                               "framework really has none before trusting this bundle")
        log.warning(bundle["notes"][-1])
    bundle["sha256"] = sha256_of({k: bundle[k] for k in ("framework", "categories", "policies")})
    problems = structure_problems(bundle)
    if problems:
        raise WizAPIError("the source framework cannot be migrated safely:\n  - " + "\n  - ".join(problems))
    return bundle


def counts_of(b):
    subs = [s for c in b["categories"] for s in c.get("subCategories") or []]
    out = {"categories": len(b["categories"]), "subCategories": len(subs),
           "subCategoriesWithoutPolicies": sum(1 for s in subs if not any(s["policies"].values()))}
    for kind in KINDS:
        out[kind] = len(b["policies"].get(kind) or {})
        out[kind + "Mappings"] = sum(len(s["policies"][kind]) for s in subs)
    return out


def structure_problems(b):
    out, seen = [], set()
    if len(b["categories"]) > MAX_CATEGORIES:
        out.append("%d categories (limit %d)" % (len(b["categories"]), MAX_CATEGORIES))
    for c in b["categories"]:
        if norm(c["name"]) in seen:
            out.append("duplicate category name '%s' - names are the matching key between tenants" % c["name"])
        seen.add(norm(c["name"]))
        titles = set()
        if len(c.get("subCategories") or []) > MAX_SUBCATEGORIES:
            out.append("category '%s' has more than %d sub-categories" % (c["name"], MAX_SUBCATEGORIES))
        for s in c.get("subCategories") or []:
            if norm(s["title"]) in titles:
                out.append("duplicate sub-category title '%s' in category '%s'" % (s["title"], c["name"]))
            titles.add(norm(s["title"]))
    return out


def check_bundle(bundle):
    if bundle.get("bundleVersion") != BUNDLE_VERSION:
        raise WizAPIError("unsupported bundle version %r" % bundle.get("bundleVersion"))
    actual = sha256_of({k: bundle[k] for k in ("framework", "categories", "policies")})
    if actual != bundle.get("sha256"):
        raise WizAPIError("bundle checksum mismatch - the file was edited after export. Re-export, or put manual "
                          "decisions in --policy-map instead of editing the bundle.")


# --------------------------------------------------------------------------- #
# plan
# --------------------------------------------------------------------------- #

def resolve_policy(kind, src, index, override):
    """-> (target_id | None, how, warnings)"""
    nodes = index["nodes"]
    warns = []
    if override:
        if override not in nodes and index["complete"]:
            return None, "override-not-found", ["--policy-map points at %s which does not exist on the target" % override]
        return override, "policy-map", warns
    same = nodes.get(src["id"])
    if same:
        if norm(same["name"]) != norm(src["name"]):
            if not (src.get("builtin") and same.get("builtin")):
                same = None      # same id, different custom object: do not trust it
            else:
                warns.append("name differs on target ('%s') - built-in at a different policy-update version" % same["name"])
        if same:
            return same["id"], "id", warns + state_warnings(src, same)
    pool = list(nodes.values())
    key = KINDS[kind]["key"]
    if key and src.get(key):
        hits = [n for n in pool if n.get(key) == src[key] and n.get("builtin") == src.get("builtin")]
        if len(hits) == 1:
            if norm(hits[0]["name"]) != norm(src["name"]):
                warns.append("matched on %s; name differs on target ('%s')" % (key, hits[0]["name"]))
            return hits[0]["id"], key, warns + state_warnings(src, hits[0])
    hits = [n for n in pool if norm(n["name"]) == norm(src["name"])]
    if len(hits) > 1:
        narrowed = [n for n in hits if n.get("builtin") == src.get("builtin")]
        hits = narrowed or hits
    if len(hits) > 1 and src.get("type"):
        narrowed = [n for n in hits if n.get("type") == src.get("type")]
        hits = narrowed or hits
    if len(hits) == 1:
        if hits[0].get("builtin") != src.get("builtin") and None not in (hits[0].get("builtin"), src.get("builtin")):
            warns.append("origin differs: source is %s, target is %s"
                         % ("built-in" if src.get("builtin") else "custom", "built-in" if hits[0].get("builtin") else "custom"))
        return hits[0]["id"], "name", warns + state_warnings(src, hits[0])
    if len(hits) > 1:
        return None, "ambiguous", ["%d target Policies share this name: %s" % (len(hits), ", ".join(h["id"] for h in hits[:6]))]
    return None, "missing", []


def state_warnings(src, dst):
    out = []
    if src.get("enabled") is True and dst.get("enabled") is False:
        out.append("DISABLED on target - it will not be assessed (and silently raises the framework score)")
    if src.get("severity") and dst.get("severity") and src["severity"] != dst["severity"]:
        out.append("severity %s on source, %s on target" % (src["severity"], dst["severity"]))
    return out


def build_plan(bundle, dst, opts):
    check_bundle(bundle)
    src_fw = bundle["framework"]
    target_name = opts.get("target_name") or src_fw["name"]
    ident = dst.client.identity()
    same_tenant = ident.get("tenantId") and ident["tenantId"] == (bundle.get("source") or {}).get("tenantId")
    if same_tenant and not opts.get("same_tenant") and norm(target_name) == norm(src_fw["name"]):
        raise WizAPIError("source and target are the SAME tenant (%s). Check that the two credential sets are not "
                          "swapped; use --same-tenant only for an in-place restore." % ident["tenantId"])
    plan = {"tool": USER_AGENT, "plannedAt": utcnow_iso(), "bundleSha256": bundle["sha256"],
            "source": bundle.get("source"), "target": ident, "targetName": target_name,
            "blockers": [], "warnings": [], "notes": []}
    if not dst.create_m or not dst.fw_in:
        plan["blockers"].append("createSecurityFramework is not visible in the target schema (introspection)")

    # existing target framework?
    hits, frameworks = dst.find_framework(name=target_name, custom_only=False)
    if any(h.get("builtin") for h in hits):
        plan["blockers"].append("a BUILT-IN framework is already named '%s' on the target - use --target-name" % target_name)
        hits = [h for h in hits if not h.get("builtin")]
    if len(hits) > 1:
        plan["blockers"].append("%d custom frameworks are named '%s' on the target" % (len(hits), target_name))
    current = dst.read_framework(hits[0]["id"]) if len(hits) == 1 else None
    plan["action"] = "UPDATE" if current else "CREATE"
    plan["targetFrameworkId"] = hits[0]["id"] if current else None
    plan["targetStateSha256"] = sha256_of({k: current[k] for k in ("framework", "categories")}) if current else None
    plan["enabledFrameworksOnTarget"] = sum(1 for f in frameworks if f.get("enabled"))

    # enabled state
    want = opts.get("enabled", "disabled")
    if want == "keep":
        enabled = current["framework"].get("enabled") if current else False
    else:
        enabled = bool(src_fw.get("enabled")) if want == "source" else (want == "enabled")
    plan["enabled"] = enabled
    if enabled and not (current and current["framework"].get("enabled")) and plan["enabledFrameworksOnTarget"] >= MAX_ENABLED_FRAMEWORKS:
        plan["blockers"].append("target already has %d enabled frameworks (limit %d)" % (plan["enabledFrameworksOnTarget"], MAX_ENABLED_FRAMEWORKS))

    # policies
    overrides = opts.get("policy_map") or {}
    resolution, unresolved = {}, []
    for kind, meta in KINDS.items():
        resolution[kind] = {}
        src_pol = bundle["policies"].get(kind) or {}
        if not src_pol:
            continue
        mode = dst.mapping_mode(kind)
        wanted = {v: None for v in (overrides.get(kind) or {}).values()}
        wanted.update({pid: p["name"] for pid, p in src_pol.items()
                       if not (kind == "controls" and p.get("type") == "CLOUD_CONFIGURATION")})
        index = dst.policy_index(kind, wanted)
        for pid, p in sorted(src_pol.items(), key=lambda kv: kv[1]["name"]):
            entry = {"sourceId": pid, "name": p["name"], "builtin": p.get("builtin")}
            if kind == "controls" and p.get("type") == "CLOUD_CONFIGURATION":
                # A Cloud Configuration Rule functioning as a Control: the mapping lives on the rule.
                src_rule = (p.get("sourceCloudConfigurationRule") or {}).get("id")
                entry.update({"targetId": None, "how": "via-cloud-configuration-rule", "warnings": []})
                if src_rule not in (bundle["policies"].get("cloudConfigurationRules") or {}):
                    entry["warnings"].append("its source rule is not mapped in the bundle - check this Control by hand")
                resolution[kind][pid] = entry
                continue
            tid, how, warns = resolve_policy(kind, p, index, (overrides.get(kind) or {}).get(pid))
            entry.update({"targetId": tid, "how": how, "warnings": warns})
            resolution[kind][pid] = entry
            if not tid:
                unresolved.append({"kind": kind, "sourceId": pid, "name": p["name"], "builtin": p.get("builtin"),
                                   "reason": how, "detail": "; ".join(warns),
                                   "subCategories": sub_titles_of(bundle, kind, pid)})
        if mode == "none" and any(e.get("targetId") for e in resolution[kind].values()):
            plan["blockers"].append("%s mappings cannot be written: neither the sub-category input nor %s exposes them "
                                    "on the target schema" % (meta["label"], meta["mutation"]))
    disabled = sum(1 for k in KINDS for e in resolution[k].values()
                   if e.get("targetId") and any(w.startswith("DISABLED") for w in e["warnings"]))
    if disabled:
        plan["warnings"].append("%d mapped Policies are enabled on the source but DISABLED on the target: the framework "
                                "will score higher there for the wrong reason" % disabled)
    plan["mappingModes"] = {k: dst.mapping_mode(k) for k in KINDS if bundle["policies"].get(k)}
    plan["resolution"] = resolution
    plan["unresolved"] = unresolved
    if unresolved and opts.get("on_unresolved", "fail") == "fail":
        plan["blockers"].append("%d mapped Policies do not resolve on the target (see 'unresolved'). Create or fix them "
                                "there, add them to --policy-map, or accept the gap with --on-unresolved skip"
                                % len(unresolved))

    # project scope
    project = src_fw.get("project")
    plan["project"] = None
    if project and not opts.get("drop_project_scope"):
        mapped = (opts.get("project_map") or {}).get(project["id"])
        found = {"id": mapped, "name": "(--project-map)"} if mapped else dst.find_project(project)
        if not found:
            plan["blockers"].append("source framework is scoped to Project '%s' and no single Project with that slug/name "
                                    "exists on the target (--project-map SRC=DST or --drop-project-scope)" % project.get("name"))
        elif dst.fw_in and not ({"project", "projectId"} & set(dst.schema.fields(dst.fw_in))):
            plan["warnings"].append("target schema has no Project field on the framework input - scope must be set in the console")
        else:
            plan["project"] = found
    elif project:
        plan["warnings"].append("Project scope '%s' dropped on request - the target framework will be tenant-wide" % project.get("name"))

    plan["desired"] = desired_state(bundle, dst, current, resolution, opts, plan)
    plan["diff"] = diff_states(plan["desired"], current, opts.get("prune"))
    if current and plan["diff"]["extraCategories"] + plan["diff"]["extraSubCategories"] and not opts.get("prune"):
        plan["notes"].append("target has categories / sub-categories that are not in the bundle - kept (use --prune to mirror exactly)")
    plan["notes"].extend(dst.notes)
    plan["schemaPruned"] = sorted(set(dst.client.pruned))
    plan["fingerprint"] = sha256_of({k: plan[k] for k in ("bundleSha256", "targetName", "action", "targetFrameworkId",
                                                           "targetStateSha256", "enabled", "desired", "mappingModes")})
    plan["target"] = ident
    return plan, current


def sub_titles_of(bundle, kind, pid):
    return ["%s / %s" % (c["name"], s["title"]) for c in bundle["categories"]
            for s in c.get("subCategories") or [] if pid in s["policies"][kind]]


def desired_state(bundle, dst, current, resolution, opts, plan):
    """Target-shaped categories: target ids where a category / sub-category already exists, target policy ids."""
    cur_cats = {norm(c["name"]): c for c in (current or {}).get("categories") or []}
    out = []
    for c in bundle["categories"]:
        cc = cur_cats.get(norm(c["name"]))
        cur_subs = {norm(s["title"]): s for s in (cc or {}).get("subCategories") or []}
        dc = {"id": (cc or {}).get("id"), "attrs": {k: v for k, v in c.items() if k not in NON_ATTR},
              "parent": (c.get("parent") or {}).get("id"), "subCategories": []}
        for s in c.get("subCategories") or []:
            cs = cur_subs.get(norm(s["title"]))
            pol = {}
            for kind in KINDS:
                ids = [resolution[kind][p]["targetId"] for p in s["policies"][kind]
                       if resolution.get(kind, {}).get(p, {}).get("targetId")]
                pol[kind] = sorted(set(ids))
            dc["subCategories"].append({"id": (cs or {}).get("id"),
                                        "attrs": {k: v for k, v in s.items() if k not in NON_ATTR},
                                        "parent": (s.get("parent") or {}).get("id"), "policies": pol})
        if not opts.get("prune"):
            wanted = {norm(s["title"]) for s in c.get("subCategories") or []}
            for title, cs in cur_subs.items():
                if title not in wanted:
                    dc["subCategories"].append(carry(cs, "subCategory"))
        out.append(dc)
    if not opts.get("prune"):
        wanted = {norm(c["name"]) for c in bundle["categories"]}
        for name, cc in cur_cats.items():
            if name not in wanted:
                kept = carry(cc, "category")
                kept["subCategories"] = [carry(s, "subCategory") for s in cc.get("subCategories") or []]
                out.append(kept)
    fw_attrs = {k: v for k, v in bundle["framework"].items()
                if k not in ("id", "name", "enabled", "builtin", "policyTypes", "project", "parentFramework")}
    return {"frameworkAttrs": fw_attrs, "categories": out,
            "parentFrameworkId": (bundle["framework"].get("parentFramework") or {}).get("id")}


def carry(obj, what):
    out = {"id": obj["id"], "carried": True, "parent": (obj.get("parent") or {}).get("id"),
           "attrs": {k: v for k, v in obj.items() if k not in NON_ATTR}}
    if what == "subCategory":
        out["policies"] = {k: sorted(obj["policies"][k]) for k in KINDS}
    return out


def diff_states(desired, current, prune):
    d = {"newCategories": [], "newSubCategories": [], "extraCategories": [], "extraSubCategories": [],
         "mappingsToAdd": 0, "mappingsToRemove": 0}
    cur_subs = {s["id"]: s for c in (current or {}).get("categories") or [] for s in c.get("subCategories") or []}
    seen_c, seen_s = set(), set()
    for c in desired["categories"]:
        if c.get("carried"):
            d["extraCategories"].append(c["attrs"].get("name"))
        elif not c["id"]:
            d["newCategories"].append(c["attrs"].get("name"))
        seen_c.add(c["id"])
        for s in c["subCategories"]:
            label = "%s / %s" % (c["attrs"].get("name"), s["attrs"].get("title"))
            seen_s.add(s["id"])
            if s.get("carried"):
                if not c.get("carried"):
                    d["extraSubCategories"].append(label)
                continue
            if not s["id"]:
                d["newSubCategories"].append(label)
            cur = (cur_subs.get(s["id"]) or {}).get("policies") or {}
            for kind in KINDS:
                want, have = set(s["policies"][kind]), set(cur.get(kind) or [])
                d["mappingsToAdd"] += len(want - have)
                d["mappingsToRemove"] += len(have - want)
    if prune and current:
        for c in current["categories"]:
            if c["id"] not in seen_c:
                d["extraCategories"].append(c["name"])
            for s in c.get("subCategories") or []:
                if s["id"] not in seen_s and c["id"] in seen_c:
                    d["extraSubCategories"].append("%s / %s" % (c["name"], s["title"]))
    return d


def plan_markdown(plan, bundle):
    c, d, L = bundle["counts"], plan["diff"], []
    L.append("# Wiz framework migration plan - %s" % plan["targetName"])
    L.append("")
    L.append("| | |")
    L.append("|---|---|")
    L.append("| Source tenant | `%s` (dc %s) |" % ((plan.get("source") or {}).get("tenantId"), (plan.get("source") or {}).get("dc")))
    L.append("| Target tenant | `%s` (dc %s) |" % (plan["target"].get("tenantId"), plan["target"].get("dc")))
    L.append("| Action | **%s**%s |" % (plan["action"], " of `%s`" % plan["targetFrameworkId"] if plan["targetFrameworkId"] else ""))
    L.append("| Framework state after apply | %s |" % ("enabled" if plan["enabled"] else "disabled"))
    L.append("| Project scope | %s |" % ((plan.get("project") or {}).get("name") or "tenant-wide"))
    L.append("| Bundle | sha256 `%s`, exported %s |" % (plan["bundleSha256"][:16], bundle.get("exportedAt")))
    L.append("| Plan fingerprint | `%s` |" % plan["fingerprint"][:16])
    L.append("")
    L.append("## Structure")
    L.append("")
    L.append("%d categories, %d sub-categories in the bundle (%d sub-categories carry no Policy)."
             % (c["categories"], c["subCategories"], c["subCategoriesWithoutPolicies"]))
    L.append("New on target: %d categories, %d sub-categories. Mappings to add: %d, to remove: %d."
             % (len(d["newCategories"]), len(d["newSubCategories"]), d["mappingsToAdd"], d["mappingsToRemove"]))
    if d["extraCategories"] or d["extraSubCategories"]:
        L.append("Only on target: %d categories, %d sub-categories." % (len(d["extraCategories"]), len(d["extraSubCategories"])))
    L.append("")
    L.append("## Policy resolution")
    L.append("")
    L.append("| Policy type | In bundle | Resolved | By id | By key | By name | Via rule | Unresolved | Write mode |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for kind, meta in KINDS.items():
        r = list((plan["resolution"].get(kind) or {}).values())
        if not r:
            continue
        how = lambda *h: sum(1 for e in r if e["how"] in h)  # noqa: E731
        L.append("| %s | %d | %d | %d | %d | %d | %d | %d | %s |" % (
            meta["label"], len(r), sum(1 for e in r if e["targetId"]), how("id"), how("shortId", "externalId", "policy-map"),
            how("name"), how("via-cloud-configuration-rule"), how("missing", "ambiguous", "override-not-found"),
            plan["mappingModes"].get(kind)))
    L.append("")
    for title, items in (("Blockers", plan["blockers"]), ("Warnings", plan["warnings"]), ("Notes", plan["notes"])):
        if items:
            L.append("## %s" % title)
            L.append("")
            L.extend("- %s" % i for i in items)
            L.append("")
    if plan["unresolved"]:
        L.append("## Unresolved Policies")
        L.append("")
        L.append("| Type | Name | Origin | Reason | Mapped under |")
        L.append("|---|---|---|---|---|")
        for u in plan["unresolved"]:
            L.append("| %s | %s | %s | %s %s | %s |" % (KINDS[u["kind"]]["label"], u["name"].replace("|", "/"),
                                                         "built-in" if u["builtin"] else "custom", u["reason"],
                                                         u["detail"], "; ".join(u["subCategories"][:3]).replace("|", "/")))
        L.append("")
    flagged = [(k, e) for k in KINDS for e in (plan["resolution"].get(k) or {}).values() if e["warnings"] and e["targetId"]]
    if flagged:
        L.append("## Resolved with a warning (%d)" % len(flagged))
        L.append("")
        L.append("| Type | Name | Matched by | Warning |")
        L.append("|---|---|---|---|")
        for kind, e in flagged[:200]:
            L.append("| %s | %s | %s | %s |" % (KINDS[kind]["label"], e["name"].replace("|", "/"), e["how"], "; ".join(e["warnings"])))
        if len(flagged) > 200:
            L.append("| | ... %d more in plan.json | | |" % (len(flagged) - 200))
        L.append("")
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------- #
# apply
# --------------------------------------------------------------------------- #

def copy_scalars(schema, input_type, attrs, skip, dropped):
    """Carry every attribute that the target input type accepts as a scalar / enum; record what is dropped."""
    out, fields = {}, schema.fields(input_type)
    for name, value in attrs.items():
        if name in skip or value is None:
            continue
        f = fields.get(name)
        if not f:
            dropped.add("%s.%s" % (input_type, name))
            continue
        kind, tname, _ = base_type(f["type"])
        if kind == "ENUM":
            allowed = schema.enum_values(tname)
            if allowed and value not in allowed:
                dropped.add("%s.%s=%s (enum value unknown on target)" % (input_type, name, value))
                continue
        if kind in ("SCALAR", "ENUM"):
            out[name] = value
    return out


def framework_input(plan, dst, input_type, valid_parents, dropped):
    """Build the framework input / patch for the target, from its live input types."""
    s = dst.schema
    fields = s.fields(input_type)
    cat_in = base_type(fields["categories"]["type"])[1] if "categories" in fields else dst.cat_in
    sub_f = s.field(cat_in, "subCategories")
    sub_in = base_type(sub_f["type"])[1] if sub_f else dst.sub_in
    cat_fields, sub_fields = s.fields(cat_in), s.fields(sub_in)
    tag_in = base_type(sub_fields["tags"]["type"])[1] if "tags" in sub_fields else None
    body = copy_scalars(s, input_type, plan["desired"]["frameworkAttrs"], {"categories", "project", "projectId"}, dropped)
    if "name" in fields:
        body["name"] = plan["targetName"]
    if "enabled" in fields:
        body["enabled"] = plan["enabled"]
    if plan.get("project"):
        for key in ("project", "projectId"):
            if key in fields:
                body[key] = plan["project"]["id"]
                break
    cats = []
    for c in plan["desired"]["categories"]:
        ci = copy_scalars(s, cat_in, c["attrs"], {"subCategories", "id", "parent"}, dropped)
        if c.get("id") and "id" in cat_fields:
            ci["id"] = c["id"]
        if c.get("parent") in valid_parents and "parent" in cat_fields:
            ci["parent"] = c["parent"]
        ci["subCategories"] = []
        for sub in c["subCategories"]:
            si = copy_scalars(s, sub_in, sub["attrs"], {"id", "parent", "tags"} | set(KINDS), dropped)
            if sub.get("id") and "id" in sub_fields:
                si["id"] = sub["id"]
            if sub.get("parent") in valid_parents and "parent" in sub_fields:
                si["parent"] = sub["parent"]
            if tag_in and sub["attrs"].get("tags"):
                keys = set(s.fields(tag_in)) or {"key", "value"}
                si["tags"] = [{k: v for k, v in t.items() if k in keys and v is not None} for t in sub["attrs"]["tags"]]
            for kind in KINDS:
                if kind in sub_fields:
                    si[kind] = list(sub["policies"][kind])
            ci["subCategories"].append(si)
        cats.append(ci)
    if "categories" in fields or not fields:
        body["categories"] = cats
    else:
        dropped.add("%s.categories (this input cannot change the structure: mappings are written on each Policy instead)" % input_type)
    return body


def valid_parent_ids(plan, dst):
    """Lineage (category.parent / subCategory.parent) is carried only when the parent exists on the target, which
    is checked against the framework the source was duplicated from (built-in ids are the same on every tenant)."""
    wanted = {x for c in plan["desired"]["categories"]
              for x in [c.get("parent")] + [s.get("parent") for s in c["subCategories"]] if x}
    parent_fw = plan["desired"].get("parentFrameworkId")
    accepts = dst.cat_in and ("parent" in dst.schema.fields(dst.cat_in) or "parent" in dst.schema.fields(dst.sub_in))
    if not wanted or not accepts or not parent_fw:
        return set()
    q = "query MigratorLineage($id: ID!) { securityFramework(id: $id) { id categories { id subCategories { id } } } }"
    try:
        fw = dst.client.graphql(q, {"id": parent_fw}).get("securityFramework") or {}
    except WizAPIError as exc:
        dst.notes.append("lineage check failed (%s) - parent links not carried" % str(exc)[:120])
        return set()
    have = set()
    for c in fw.get("categories") or []:
        have.add(c["id"])
        have.update(s["id"] for s in c.get("subCategories") or [])
    return wanted & have


def payload_selection(schema, mutation):
    kind, tname, _ = base_type(mutation["type"])
    for name, f in schema.fields(tname).items():
        if base_type(f["type"])[0] == "OBJECT":
            return "%s { id }" % name
    return "__typename"


def write_framework(plan, dst, dropped, dry_run):
    s = dst.schema
    valid = valid_parent_ids(plan, dst)
    if plan["action"] == "CREATE":
        m, arg = dst.create_m, Schema.arg(dst.create_m, "input")
        variables = {"input": framework_input(plan, dst, dst.fw_in, valid, dropped)}
        name = "createSecurityFramework"
    else:
        m = dst.update_m
        arg = Schema.arg(m, "input")
        if not arg:
            raise WizAPIError("updateSecurityFramework is not visible in the target schema")
        in_type = base_type(arg["type"])[1]
        fields = s.fields(in_type)
        where = update_container(s, in_type, ("categories",))
        if where is None:
            where = update_container(s, in_type, ("name", "description", "enabled"))
        described = ", ".join("%s: %s" % (n, render_type(f["type"])) for n, f in sorted(fields.items()))
        if where is None:
            raise WizAPIError("cannot build %s: no field carries the framework's name or categories. Its fields are: %s"
                              % (in_type, described))
        body_type = in_type if where == "" else base_type(fields[where]["type"])[1]
        log.info("[%s] %s { %s } - framework fields go %s", dst.client.label, in_type, described,
                 "directly on the input" if where == "" else "in `%s` (%s: %s)" % (where, body_type, ", ".join(sorted(s.fields(body_type)))))
        body = framework_input(plan, dst, body_type, valid, dropped)
        variables = {"input": dict(body, id=plan["targetFrameworkId"]) if where == "" else {"id": plan["targetFrameworkId"], where: body}}
        name = "updateSecurityFramework"
    q = "mutation Migrator_%s($input: %s) { %s(input: $input) { %s } }" % (name, render_type(arg["type"]), name, payload_selection(s, m))
    if dry_run:
        return None, variables
    log.info("[%s] %s '%s' ...", dst.client.label, name, plan["targetName"])
    data = dst.client.graphql(q, variables, mutation=True).get(name) or {}
    fw_id = next((v["id"] for v in data.values() if isinstance(v, dict) and v.get("id")), None) or plan["targetFrameworkId"]
    return fw_id, variables


def compare(plan, actual, prune):
    """Differences between the planned state and what the target actually holds."""
    diffs = []
    act_cats = {norm(c["name"]): c for c in actual["categories"]}
    for c in plan["desired"]["categories"]:
        if c.get("carried"):
            continue
        ac = act_cats.get(norm(c["attrs"].get("name")))
        if not ac:
            diffs.append({"type": "category-missing", "category": c["attrs"].get("name")})
            continue
        act_subs = {norm(s["title"]): s for s in ac.get("subCategories") or []}
        for s in c["subCategories"]:
            if s.get("carried"):
                continue
            a = act_subs.get(norm(s["attrs"].get("title")))
            where = {"category": c["attrs"].get("name"), "subCategory": s["attrs"].get("title")}
            if not a:
                diffs.append(dict(where, type="subcategory-missing"))
                continue
            for kind in KINDS:
                want, have = set(s["policies"][kind]), set(a["policies"][kind])
                for pid in sorted(want - have):
                    diffs.append(dict(where, type="mapping-missing", kind=kind, policyId=pid, subCategoryId=a["id"]))
                for pid in sorted(have - want):
                    diffs.append(dict(where, type="mapping-extra", kind=kind, policyId=pid, subCategoryId=a["id"]))
    if prune:
        wanted = {norm(c["attrs"].get("name")) for c in plan["desired"]["categories"]}
        diffs.extend({"type": "category-extra", "category": c["name"]} for c in actual["categories"] if norm(c["name"]) not in wanted)
    return diffs


def reconcile_policy_side(plan, dst, actual, diffs, max_mutations):
    """Close mapping differences by patching each Policy's securitySubCategories (merge, never overwrite)."""
    fw_subs = {s["id"] for c in actual["categories"] for s in c.get("subCategories") or []}
    changes = {}
    for d in diffs:
        if d["type"] not in ("mapping-missing", "mapping-extra") or not dst.can_patch(d["kind"]):
            continue
        entry = changes.setdefault((d["kind"], d["policyId"]), {"add": set(), "remove": set()})
        entry["add" if d["type"] == "mapping-missing" else "remove"].add(d["subCategoryId"])
    if len(changes) > max_mutations:
        raise WizAPIError("%d Policy patches needed, above --max-policy-mutations %d - stopping" % (len(changes), max_mutations))
    done, failed = 0, []
    for (kind, pid), ch in sorted(changes.items()):
        m = dst.schema.mutation(KINDS[kind]["mutation"])
        arg = Schema.arg(m, "input")
        try:
            before = dst.policy_subcategories(kind, pid)
            after = sorted((set(before) - (ch["remove"] & fw_subs)) | ch["add"])
            if after == sorted(before):
                continue
            q = "mutation Migrator_%s($input: %s) { %s(input: $input) { %s } }" % (
                KINDS[kind]["mutation"], render_type(arg["type"]), KINDS[kind]["mutation"], payload_selection(dst.schema, m))
            where = dst.patch_shape(kind)
            change = {"securitySubCategories": after}
            dst.client.graphql(q, {"input": dict(change, id=pid) if where == "" else {"id": pid, where: change}}, mutation=True)
            done += 1
        except WizAPIError as exc:
            failed.append({"kind": kind, "policyId": pid, "error": str(exc)[:300]})
            if isinstance(exc, WizPermissionError):
                log.error("%s: permission denied patching %s - add the update scope for this Policy type", kind, pid)
                break
    return done, failed


def do_apply(bundle, dst, opts, reviewed_plan=None):
    plan, current = build_plan(bundle, dst, opts)
    ident = plan["target"]
    result = {"tool": USER_AGENT, "startedAt": utcnow_iso(), "plan": plan, "dryRun": bool(opts.get("dry_run")),
              "status": "FAILED", "differences": [], "policyPatches": 0, "policyPatchFailures": [], "droppedAttributes": []}
    if reviewed_plan is not None and reviewed_plan.get("fingerprint") != plan["fingerprint"]:
        raise WizAPIError("the target or the bundle changed since the reviewed plan was produced (fingerprint %s vs %s). "
                          "Re-run `plan` and review it again." % (reviewed_plan.get("fingerprint", "")[:16], plan["fingerprint"][:16]))
    if plan["blockers"]:
        raise WizAPIError("plan has blockers:\n  - " + "\n  - ".join(plan["blockers"]))
    if plan["action"] == "UPDATE" and not opts.get("allow_update"):
        raise WizAPIError("framework '%s' already exists on the target (%s). Re-run with --allow-update to change it, "
                          "or pick another --target-name." % (plan["targetName"], plan["targetFrameworkId"]))
    if not opts.get("dry_run"):
        expect = opts.get("expect_target_tenant")
        if not expect:
            raise WizAPIError("apply needs --expect-target-tenant %s (the target tenant id, shown by `plan`) as a guard "
                              "against swapped credentials" % ident.get("tenantId"))
        if expect != ident.get("tenantId"):
            raise WizAPIError("target credentials belong to tenant %s, not the expected %s - nothing was changed"
                              % (ident.get("tenantId"), expect))
        if current and opts.get("backup_path"):
            backup = {"bundleVersion": BUNDLE_VERSION, "tool": USER_AGENT, "exportedAt": utcnow_iso(), "source": ident,
                      "notes": ["pre-change backup of the target framework"]}
            backup.update(current)
            backup["counts"] = counts_of(backup)
            backup["sha256"] = sha256_of({k: backup[k] for k in ("framework", "categories", "policies")})
            write_json(opts["backup_path"], backup)
            log.info("pre-change backup of the target framework written to %s", opts["backup_path"])

    dropped = set()
    fw_id, variables = write_framework(plan, dst, dropped, opts.get("dry_run"))
    result["droppedAttributes"] = sorted(dropped)
    result["frameworkMutationInput"] = variables
    if opts.get("dry_run"):
        result["status"] = "DRY_RUN"
        return result
    result["targetFrameworkId"] = fw_id
    if not fw_id:
        hits, _ = dst.find_framework(name=plan["targetName"])
        fw_id = hits[0]["id"] if len(hits) == 1 else None
        if not fw_id:
            raise WizAPIError("framework mutation returned no id and the framework cannot be found by name")
        result["targetFrameworkId"] = fw_id

    diffs, reconciled = None, False
    for attempt in range(4):
        time.sleep(opts.get("settle_seconds", 3))
        actual = dst.read_framework(fw_id)
        diffs = compare(plan, actual, opts.get("prune"))
        mapping = [d for d in diffs if d["type"].startswith("mapping-")]
        if not mapping:
            break
        if attempt == 0 and all(plan["mappingModes"].get(d["kind"]) == "framework" for d in mapping):
            continue        # the framework mutation carried the mappings: give the tenant one more read
        if not reconciled:
            log.info("%d mapping differences after the framework mutation - reconciling on the Policy side", len(mapping))
            done, failed = reconcile_policy_side(plan, dst, actual, mapping, opts.get("max_policy_mutations", 2000))
            result["policyPatches"] += done
            result["policyPatchFailures"].extend(failed)
            reconciled = True
    result["differences"] = diffs
    result["finishedAt"] = utcnow_iso()
    result["mutations"] = dst.client.mutations_made
    result["status"] = "DIFFERENCES" if diffs else "VERIFIED_WITH_GAPS" if plan["unresolved"] else "VERIFIED"
    return result


def do_verify(bundle, dst, opts):
    plan, current = build_plan(bundle, dst, dict(opts, on_unresolved="skip", enabled="keep"))
    if not current:
        return plan, [{"type": "framework-missing", "name": plan["targetName"]}]
    return plan, compare(plan, current, opts.get("prune"))


def result_markdown(result):
    plan, L = result["plan"], []
    L.append("# Wiz framework migration result - %s" % plan["targetName"])
    L.append("")
    L.append("**%s** - %s on tenant `%s`, framework id `%s`, %s mutations, %d Policy patches."
             % (result["status"], plan["action"], plan["target"].get("tenantId"), result.get("targetFrameworkId"),
                result.get("mutations", 0), result["policyPatches"]))
    L.append("")
    if result["droppedAttributes"]:
        L.append("Attributes the target schema does not accept (not carried): %s" % ", ".join("`%s`" % d for d in result["droppedAttributes"]))
        L.append("")
    if plan["unresolved"]:
        L.append("%d Policies were not mapped because they do not resolve on the target (listed in the plan)." % len(plan["unresolved"]))
        L.append("")
    if result["differences"]:
        L.append("| Difference | Category | Sub-category | Policy |")
        L.append("|---|---|---|---|")
        for d in result["differences"][:300]:
            L.append("| %s | %s | %s | %s |" % (d["type"], d.get("category", ""), d.get("subCategory", ""),
                                               ("%s %s" % (d.get("kind", ""), d.get("policyId", ""))).strip()))
        L.append("")
    for f in result["policyPatchFailures"]:
        L.append("- patch failed: %s %s - %s" % (f["kind"], f["policyId"], f["error"]))
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------- #
# Custom Policy migration (rules-plan / rules-apply)
# --------------------------------------------------------------------------- #

CREATE = {"controls": "createControl", "cloudConfigurationRules": "createCloudConfigurationRule",
          "hostConfigurationRules": "createHostConfigurationRule"}
NODE_TYPE = {"controls": "Control", "cloudConfigurationRules": "CloudConfigurationRule",
             "hostConfigurationRules": "HostConfigurationRule"}
SKIP_CREATE_FIELDS = ("id", "securitySubCategories")       # mappings are written by the framework apply
# read although no create input has that name: `targetNativeType` backs an empty `targetNativeTypes`
EXTRA_SOURCE_FIELDS = {"cloudConfigurationRules": ("targetNativeType", "subjectEntityType", "matcherTypes")}
CUSTOM_RULE_REF = re.compile(r"^Custom-Rule-\d+$")
ACCOUNT_REF = re.compile(r"account|subscription", re.I)     # tenant-specific scope: never copied blindly
PROJECT_REF = re.compile(r"project", re.I)


def node_type_of(tenant, kind):
    f = tenant.schema.root(KINDS[kind]["single"])
    return base_type(f["type"])[1] if f else NODE_TYPE[kind]


def create_input_of(tenant, kind):
    arg = Schema.arg(tenant.schema.mutation(CREATE[kind]), "input")
    return (base_type(arg["type"])[1], arg) if arg else (None, None)


def alt_names(name):
    """Input field -> candidate object field names: scopeAccountIds -> scopeAccounts, targetPlatformId -> targetPlatform."""
    out = [name]
    for suffix, endings in (("Ids", ("s", "")), ("IDs", ("s", "")), ("Id", ("",)), ("ID", ("",))):
        if name.endswith(suffix) and len(name) > len(suffix):
            stem = name[:-len(suffix)]
            endings = tuple(dict.fromkeys(endings + ("s",)))
            out.extend(stem + e for e in endings)
            # live findings 2026-12-07: input `projectId` is `scopeProject` on a rule / Control and `projects` on a
            # Host Configuration Rule
            out.extend("scope" + stem[0].upper() + stem[1:] + e for e in endings)
    return out


def definition_selection(tenant, obj_type, in_type, scalars, path="", depth=0):
    """Selection of everything on a Policy that its create input accepts, read from the live schema."""
    s, parts = tenant.schema, []
    ofields = s.fields(obj_type)
    for name, inf in s.fields(in_type).items():
        if name in SKIP_CREATE_FIELDS:
            continue
        src = next((n for n in alt_names(name) if n in ofields), None)
        if not src or any(a["type"]["kind"] == "NON_NULL" for a in ofields[src].get("args") or []):
            continue
        okind, oname, _ = base_type(ofields[src]["type"])
        ikind, iname, _ = base_type(inf["type"])
        if okind in ("SCALAR", "ENUM"):
            parts.append(src)
            scalars.add(path + src)
        elif okind == "OBJECT":
            if ikind == "INPUT_OBJECT" and depth < 4:
                sub = definition_selection(tenant, oname, iname, scalars, path + src + ".", depth + 1)
                if sub:
                    parts.append("%s { %s }" % (src, sub))
            elif "id" in s.fields(oname):
                picked = ["id"] + s.pick(oname, ["name", "slug", "externalId", "cloudProvider"])
                parts.append("%s { %s }" % (src, " ".join(picked)))
                tenant.ref_types[path + src] = {"type": oname, "read": picked, "fields": sorted(s.scalar_fields(oname))}
    return " ".join(dict.fromkeys(parts))


def fetch_definitions(src, policies):
    """Attach the full definition of every mapped CUSTOM Policy, so it can be re-created on another tenant."""
    scalar_paths = {}
    for kind in KINDS:
        todo = [p for p in (policies.get(kind) or {}).values()
                if p.get("builtin") is False and p.get("type") != "CLOUD_CONFIGURATION"]
        in_type, _ = create_input_of(src, kind)
        if not todo:
            continue
        if not in_type:
            src.notes.append("%s: %s is not visible on the source schema - custom definitions not exported"
                             % (kind, CREATE[kind]))
            continue
        scalars = set()
        sel = definition_selection(src, node_type_of(src, kind), in_type, scalars)
        for extra in EXTRA_SOURCE_FIELDS.get(kind, ()):
            f = src.schema.field(node_type_of(src, kind), extra)
            if f and base_type(f["type"])[0] in ("SCALAR", "ENUM") and extra not in sel.split():
                sel += " " + extra
        scalar_paths[kind] = sorted(scalars)
        read = set(re.findall(r"[A-Za-z_]\w*", sel))
        src.unread_fields[kind] = sorted(f for f in src.schema.fields(node_type_of(src, kind)) if f not in read)
        single = KINDS[kind]["single"]
        q = "query MigratorDef_%s($id: ID!) { %s(id: $id) { id %s } }" % (kind, single, sel)
        log.info("[%s] reading %d custom %s definitions...", src.client.label, len(todo), kind)
        for i, p in enumerate(todo, 1):
            node = src.client.query_pruning(q, {"id": p["id"]}).get(single)
            if node:
                node.pop("id", None)
                p["definition"] = node
            else:
                src.notes.append("%s %s ('%s'): definition could not be read" % (kind, p["id"], p["name"]))
            if i % 100 == 0:
                log.info("[%s]   %d / %d", src.client.label, i, len(todo))
    return scalar_paths


def rule_refs_in(value):
    if isinstance(value, dict):
        return {r for v in value.values() for r in rule_refs_in(v)}
    if isinstance(value, list):
        return {r for v in value for r in rule_refs_in(v)}
    return {value} if isinstance(value, str) and CUSTOM_RULE_REF.match(value) else set()


def fetch_dependencies(src, policies):
    """Custom rules that a mapped custom Control names in its query (Custom-Rule-<n>) without the framework mapping
    them. They have to exist on the target before the Control can be created there."""
    kind = "cloudConfigurationRules"
    mapped = {p.get("shortId") for p in (policies.get(kind) or {}).values()}
    wanted = {}
    for c in (policies.get("controls") or {}).values():
        for ref in rule_refs_in(c.get("definition") or {}):
            if ref not in mapped:
                wanted.setdefault(ref, []).append(c["name"])
    if not wanted:
        return {}
    log.info("[%s] Control queries reference %d custom rule(s) outside the framework: %s", src.client.label,
             len(wanted), ", ".join(sorted(wanted)))
    index = src.policy_index(kind, {})["nodes"]
    in_type, _ = create_input_of(src, kind)
    scalars = set()
    sel = definition_selection(src, node_type_of(src, kind), in_type, scalars) if in_type else ""
    for extra in EXTRA_SOURCE_FIELDS.get(kind, ()):
        f = src.schema.field(node_type_of(src, kind), extra)
        if f and base_type(f["type"])[0] in ("SCALAR", "ENUM") and extra not in sel.split():
            sel += " " + extra
    out = {}
    for ref, users in sorted(wanted.items()):
        node = next((n for n in index.values() if n.get("shortId") == ref), None)
        if not node:
            src.notes.append("rule %s (named in the query of Control '%s') was not found on the source" % (ref, users[0]))
            continue
        dep = dict(node, requiredBy=sorted(users))
        q = "query MigratorDef_%s($id: ID!) { %s(id: $id) { id %s } }" % (kind, KINDS[kind]["single"], sel)
        got = src.client.query_pruning(q, {"id": node["id"]}).get(KINDS[kind]["single"]) if sel else None
        if got:
            got.pop("id", None)
            dep["definition"] = got
        out[node["id"]] = dep
    return {kind: out}


def target_cloud_accounts(dst):
    """Cloud accounts connected to the target tenant, indexed for matching a source account: by the cloud provider's
    own account id (externalId: AWS account id, Azure subscription id, GCP project id) and by Wiz id."""
    if getattr(dst, "_accounts", None) is not None:
        return dst._accounts
    s = dst.schema
    root = s.root("cloudAccounts")
    if not root and s.available:
        dst._accounts = {"error": "the target schema has no cloudAccounts query"}
        return dst._accounts
    conn = base_type(root["type"])[1] if root else None
    nf = s.field(conn, "nodes") if conn else None
    ntype = base_type(nf["type"])[1] if nf else "CloudAccount"
    sel = " ".join(["id"] + s.pick(ntype, ["name", "externalId", "cloudProvider"]))
    q = "query MigratorAccounts($first: Int, $after: String) { cloudAccounts(first: $first, after: $after) { %s } }" \
        % s.conn_selection(conn, sel)
    try:
        log.info("[%s] listing cloud accounts to match account-scoped rules...", dst.client.label)
        nodes, _ = paginate(dst.client, q, {}, ["cloudAccounts"], min(dst.page_size, 500))
    except WizAPIError as exc:
        hint = " (the target service account needs read:cloud_accounts)" if isinstance(exc, WizPermissionError) else ""
        dst._accounts = {"error": "cloud accounts could not be listed on the target%s: %s" % (hint, str(exc)[:160])}
        return dst._accounts
    by_ext, by_name = {}, {}
    for n in nodes:
        if n.get("externalId"):
            by_ext.setdefault(str(n["externalId"]).strip().casefold(), []).append(n)
        if n.get("name"):
            by_name.setdefault(norm(n["name"]), []).append(n)
    dst._accounts = {"byId": {n["id"]: n for n in nodes}, "byExternalId": by_ext, "byName": by_name, "count": len(nodes),
                     "nodeType": ntype, "read": sel.split(), "fields": sorted(s.scalar_fields(ntype)),
                     "sample": [{k: n.get(k) for k in ("id", "name", "externalId", "cloudProvider")} for n in nodes[:3]]}
    log.info("[%s] %d cloud accounts listed", dst.client.label, len(nodes))
    return dst._accounts


def match_cloud_account(dst, ref):
    """-> (target account id | None, why not). Order: same Wiz id, cloud-provider account id, unique name.
    Every decision is kept on the tenant so rules-plan can report the whole check."""
    memo = dst.__dict__.setdefault("_account_matches", {})
    if ref["id"] in memo:
        memo[ref["id"]]["rules"] += 1
        return memo[ref["id"]]["targetId"], memo[ref["id"]]["why"]
    idx = target_cloud_accounts(dst)
    tid, how, why = None, None, None
    label = "%s (%s)" % (ref.get("name") or ref["id"], ref.get("externalId") or "no external id in the bundle")
    if idx.get("error"):
        why = idx["error"]
    elif ref["id"] in idx["byId"]:
        tid, how = ref["id"], "same Wiz id"
    else:
        hits = idx["byExternalId"].get(str(ref.get("externalId") or "").strip().casefold()) or []
        how = "cloud account id"
        if not hits and ref.get("name"):
            hits, how = idx["byName"].get(norm(ref["name"])) or [], "name"
        if len(hits) > 1 and ref.get("cloudProvider"):
            hits = [h for h in hits if h.get("cloudProvider") == ref["cloudProvider"]] or hits
        if len(hits) == 1:
            tid = hits[0]["id"]
        elif len(hits) > 1:
            why = "cloud account %s matches %d accounts on the target (by %s)" % (label, len(hits), how)
        else:
            why = "cloud account %s is not connected to the target tenant" % label
    memo[ref["id"]] = {"source": {k: ref.get(k) for k in ("id", "name", "externalId", "cloudProvider")},
                       "sourceKeys": sorted(ref), "targetId": tid, "how": how if tid else None, "why": why, "rules": 1}
    return tid, why


def account_check_report(bundle, dst):
    memo = getattr(dst, "_account_matches", None)
    if not memo:
        return None
    idx = target_cloud_accounts(dst)
    how = {}
    for m in memo.values():
        how[m["how"] or "not found"] = how.get(m["how"] or "not found", 0) + 1
    src_type = next((v for k, v in ((bundle.get("schema") or {}).get("referenceTypes") or {}).items()
                     if ACCOUNT_REF.search(k)), None)
    return {"distinctSourceAccounts": len(memo), "byOutcome": how, "targetError": idx.get("error"),
            "targetAccountsListed": idx.get("count"), "targetType": idx.get("nodeType"), "targetFieldsRead": idx.get("read"),
            "targetTypeFields": idx.get("fields"), "targetSample": idx.get("sample"), "sourceType": src_type,
            "notFound": sorted(({"account": m["source"], "keysInBundle": m["sourceKeys"], "rules": m["rules"], "why": m["why"]}
                                for m in memo.values() if not m["targetId"]), key=lambda x: -x["rules"])}


class CreateContext:
    def __init__(self, dst, opts, scalar_paths):
        self.dst, self.opts, self.scalar_paths = dst, opts, set(scalar_paths or [])
        self.reasons, self.notes = [], []
        self._projects = {}

    def project(self, ref):
        mapped = (self.opts.get("project_map") or {}).get(ref.get("id"))
        if mapped:
            return mapped
        key = ref.get("id")
        if key not in self._projects:
            found = self.dst.find_project(ref)
            self._projects[key] = found["id"] if found else None
        return self._projects[key]


def convert_input(ctx, in_type, value, path="", top=True):
    """Build a create input for the TARGET schema from an exported definition. Unknown never becomes a guess:
    anything required that cannot be filled, or any tenant-specific scope, is recorded in ctx.reasons."""
    s, out = ctx.dst.schema, {}
    for name, inf in s.fields(in_type).items():
        ikind, iname, ilist = base_type(inf["type"])
        required = inf["type"]["kind"] == "NON_NULL"
        if name == "securitySubCategories":
            if required:
                out[name] = []
            continue
        if name == "id":
            continue
        src = next((n for n in alt_names(name) if n in value), None)
        v = value.get(src) if src else None
        if top and name == "enabled" and ctx.opts.get("rules_enabled") == "disabled":
            v = False
        if v is None or v == []:
            if required and v == []:
                out[name] = []
            elif required and PROJECT_REF.search(name) and (src or ctx.opts.get("assume_unscoped")):
                out[name] = "*"                         # documented: "Use * for all Projects"
                ctx.notes.append("%s%s set to * (all Projects)" % (path, name))
            elif required and PROJECT_REF.search(name):
                ctx.reasons.append("required input field %s%s: the source bundle has no Project scope field for this "
                                   "Policy type, so whether it is scoped is unknown (--assume-unscoped sets *)" % (path, name))
            elif required:
                ctx.reasons.append("required input field %s%s has no value on the source" % (path, name))
            continue
        if (path + src) in ctx.scalar_paths and ikind != "INPUT_OBJECT":
            refs = None                                 # a plain scalar on the source (JSON included): copy as is
        elif isinstance(v, dict) and "id" in v and ikind in ("SCALAR", "ENUM"):
            refs = [v]
        elif isinstance(v, list) and v and all(isinstance(x, dict) and "id" in x for x in v) and ikind in ("SCALAR", "ENUM"):
            refs = v
        else:
            refs = None
        if refs is not None:                            # an object on the source, an id on the input
            if ACCOUNT_REF.search(name):
                # Same cloud environment connected to both tenants: the account exists on the target, under the same
                # cloud-provider account id but possibly another Wiz id. Match it there instead of assuming.
                matched = [match_cloud_account(ctx.dst, r) for r in refs]
                missing = [why for tid, why in matched if not tid]
                if not missing:
                    ids = [tid for tid, _ in matched]
                    ctx.notes.append("cloud-account scope carried: every scoped account was found on the target")
                elif ctx.opts.get("drop_account_scope"):
                    ctx.notes.append("cloud-account scope dropped (%d accounts) - runs tenant-wide on the target" % len(refs))
                    continue
                else:
                    ctx.reasons.append("scoped to %d cloud accounts (%s), not all found on the target: %s - "
                                       "--drop-account-scope creates it tenant-wide" % (len(refs), name, missing[0]))
                    continue
            elif PROJECT_REF.search(name):
                ids = [ctx.project(r) for r in refs]
                if None in ids:
                    if ctx.opts.get("drop_project_scope"):
                        ctx.notes.append("Project scope dropped")
                    else:
                        ctx.reasons.append("scoped to Project '%s' which has no match on the target (--project-map or "
                                           "--drop-project-scope)" % (refs[ids.index(None)].get("name") or refs[ids.index(None)]["id"]))
                    continue
            else:
                ids = [r["id"] for r in refs]
                ctx.notes.append("%s%s carries ids copied from the source (%s)" % (
                    path, name, ", ".join(str(r.get("name") or r["id"]) for r in refs[:3])))
            if not ilist and len(ids) > 1:
                ctx.reasons.append("%s%s takes one value, the source has %d" % (path, name, len(ids)))
                continue
            out[name] = ids if ilist else ids[0]
        elif ikind == "INPUT_OBJECT" and (path + src) not in ctx.scalar_paths:
            if ilist:
                out[name] = [convert_input(ctx, iname, x, path + src + ".", False) for x in v if isinstance(x, dict)]
            elif isinstance(v, dict):
                out[name] = convert_input(ctx, iname, v, path + src + ".", False)
        else:
            if ikind == "ENUM":
                allowed = s.enum_values(iname)
                bad = [x for x in (v if isinstance(v, list) else [v]) if allowed and x not in allowed]
                if bad:
                    ctx.reasons.append("%s%s=%s is not a valid value on the target" % (path, name, bad[0]))
                    continue
            out[name] = v
    return out


def rewrite_rule_refs(ctx, value, short_ids, resolution, dst):
    """A Control query can name a custom rule by its short id. Translate it to the target's short id for the same
    rule, or block the Control until that rule exists on the target."""
    if isinstance(value, dict):
        return {k: rewrite_rule_refs(ctx, v, short_ids, resolution, dst) for k, v in value.items()}
    if isinstance(value, list):
        return [rewrite_rule_refs(ctx, v, short_ids, resolution, dst) for v in value]
    if not isinstance(value, str) or not (value in short_ids or CUSTOM_RULE_REF.match(value)):
        return value
    pid = short_ids.get(value)
    if not pid:
        ctx.reasons.append("its query references custom rule %s, which is neither mapped in this framework nor in the "
                           "bundle's dependencies (export again with this version)" % value)
        return value
    tid = (resolution.get("cloudConfigurationRules", {}).get(pid) or {}).get("targetId")
    node = (dst._index.get("cloudConfigurationRules") or {"nodes": {}})["nodes"].get(tid) if tid else None
    if not node or not node.get("shortId"):
        ctx.reasons.append("its query references custom rule %s, which does not exist on the target yet - create the "
                           "rules first, then run rules-apply again for this Control" % value)
        return value
    if node["shortId"] != value:
        ctx.notes.append("rule reference %s rewritten to %s" % (value, node["shortId"]))
    return node["shortId"]


def build_rules_plan(bundle, dst, opts):
    plan, _ = build_plan(bundle, dst, dict(opts, on_unresolved="skip"))
    scalar_paths = (bundle.get("schema") or {}).get("definitionScalars")
    if scalar_paths is None:
        raise WizAPIError("this bundle was exported by an older version and carries no custom Policy definitions - "
                          "run `export` again with this version")
    rp = {"tool": USER_AGENT, "plannedAt": utcnow_iso(), "bundleSha256": bundle["sha256"], "source": bundle.get("source"),
          "target": plan["target"], "items": [], "notFixable": [], "blockers": [], "kinds": {},
          "sourceFieldsNotRead": (bundle.get("schema") or {}).get("sourceFieldsNotRead") or {}}
    kinds = opts.get("kinds") or list(KINDS)
    # custom rules are referenced from Control queries by short id (Custom-Rule-<n>), which differs per tenant
    short_ids = {p["shortId"]: pid for pid, p in (bundle["policies"].get("cloudConfigurationRules") or {}).items()
                 if p.get("shortId") and p.get("builtin") is False}
    deps = (bundle.get("dependencies") or {}).get("cloudConfigurationRules") or {}
    resolution = {"cloudConfigurationRules": dict(plan["resolution"].get("cloudConfigurationRules") or {})}
    candidates = [(u, bundle["policies"][u["kind"]][u["sourceId"]]) for u in plan["unresolved"]]
    if deps:
        index = dst.policy_index("cloudConfigurationRules", {pid: d["name"] for pid, d in deps.items()})
        for pid, d in deps.items():
            short_ids[d.get("shortId")] = pid
            tid, how, warns = resolve_policy("cloudConfigurationRules", d, index, None)
            resolution["cloudConfigurationRules"][pid] = {"targetId": tid, "how": how}
            if not tid:
                candidates.append(({"kind": "cloudConfigurationRules", "sourceId": pid, "name": d["name"], "reason": how,
                                    "subCategories": ["(not mapped: needed by Control '%s')" % d["requiredBy"][0]]}, d))
    for u, p in candidates:
        kind = u["kind"]
        if u["reason"] != "missing" or p.get("builtin") is not False or kind not in kinds:
            rp["notFixable"].append({"kind": kind, "name": u["name"], "reason":
                                     "not selected (--kinds)" if kind not in kinds else
                                     u["reason"] if u["reason"] != "missing" else
                                     "built-in Policy absent from the target - cannot be created, raise with Wiz"})
            continue
        in_type, arg = create_input_of(dst, kind)
        item = {"kind": kind, "sourceId": p["id"], "name": p["name"], "status": "create", "reasons": [], "notes": [],
                "mappedUnder": u["subCategories"]}
        if not in_type:
            item["reasons"].append("%s is not visible on the target schema" % CREATE[kind])
        elif not p.get("definition"):
            item["reasons"].append("definition was not exported (see bundle notes)")
        else:
            ctx = CreateContext(dst, opts, [x for x in scalar_paths.get(kind) or []])
            defn = dict(p["definition"])
            if kind == "cloudConfigurationRules" and not defn.get("targetNativeTypes"):
                if defn.get("targetNativeType"):
                    defn["targetNativeTypes"] = [defn["targetNativeType"]]
                    ctx.notes.append("targetNativeTypes taken from the singular targetNativeType")
                elif defn.get("iacMatchers"):
                    defn["targetNativeTypes"] = []      # IaC-only rule: no cloud Rego, no cloud target type
                    ctx.notes.append("IaC-only rule (no Rego, no target type on the source): targetNativeTypes sent empty")
            item["input"] = convert_input(ctx, in_type, defn)
            if kind == "controls":
                item["input"] = rewrite_rule_refs(ctx, item["input"], short_ids, resolution, dst)
            scanner = (item["input"].get("matchers") or {}).get("workloadScanner")
            if kind == "hostConfigurationRules" and scanner and scanner.get("ovalDefinition") and "directOVAL" in item["input"]:
                del item["input"]["directOVAL"]         # deprecated twin of matchers.workloadScanner.ovalDefinition
                ctx.notes.append("directOVAL (deprecated) left out, the OVAL travels in matchers.workloadScanner")
            if kind == "hostConfigurationRules" and scanner and "enabled" in item["input"]:
                # live 2026-12-08: "Can't have both 'Enabled' and 'WorkloadScanner'" - the matcher carries the state
                scanner["enabled"] = bool(item["input"].pop("enabled")) and scanner.get("enabled", True) is not False
                ctx.notes.append("enabled state sent in matchers.workloadScanner.enabled (top-level enabled left out)")
            item["reasons"], item["notes"] = ctx.reasons, sorted(set(ctx.notes))
        if item["reasons"]:
            item["status"] = "blocked"
            d = p.get("definition") or {}
            item["has"] = sorted(k for k, v in d.items() if v not in (None, [], ""))
            item["empty"] = sorted(k for k, v in d.items() if v in (None, [], ""))
        rp["items"].append(item)
    for kind in KINDS:
        items = [i for i in rp["items"] if i["kind"] == kind]
        if items:
            in_type, _ = create_input_of(dst, kind)
            seen = {k for i in items for k in ((bundle["policies"][kind].get(i["sourceId"]) or deps.get(i["sourceId"])
                                                or {}).get("definition") or {})}
            unsourced = sorted(f for f in dst.schema.fields(in_type or "") if f not in SKIP_CREATE_FIELDS
                               and not any(n in seen for n in alt_names(f)))
            rp["kinds"][kind] = {"create": sum(1 for i in items if i["status"] == "create"), "inputFieldsWithoutSource": unsourced,
                                 "blocked": sum(1 for i in items if i["status"] == "blocked"),
                                 "mutation": CREATE[kind], "inputType": in_type,
                                 "inputFields": sorted(dst.schema.fields(in_type)) if in_type else []}
    rp["accountCheck"] = account_check_report(bundle, dst)
    rp["fingerprint"] = sha256_of({"b": rp["bundleSha256"], "t": rp["target"].get("tenantId"),
                                   "i": [(i["kind"], i["sourceId"], i["status"], i.get("input")) for i in rp["items"]]})
    return rp


def shorten(value, limit=110):
    if isinstance(value, dict):
        return {k: shorten(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [shorten(v, limit) for v in value[:4]] + (["... %d more" % (len(value) - 4)] if len(value) > 4 else [])
    if isinstance(value, str) and len(value) > limit:
        return value[:limit].replace("\n", "\\n") + "... (%d chars)" % len(value)
    return value


def rules_plan_markdown(rp):
    L = ["# Wiz custom Policy migration plan", "",
         "Source tenant `%s`, target tenant `%s`." % ((rp.get("source") or {}).get("tenantId"), rp["target"].get("tenantId")), "",
         "| Policy type | To create | Blocked | Mutation | Input type |", "|---|---|---|---|---|"]
    for kind, k in rp["kinds"].items():
        L.append("| %s | %d | %d | `%s` | `%s` |" % (KINDS[kind]["label"], k["create"], k["blocked"], k["mutation"], k["inputType"]))
    L.append("")
    reasons = {}
    for i in rp["items"]:
        for r in i["reasons"]:
            reasons.setdefault((i["kind"], re.sub(r"\d+ cloud accounts", "N cloud accounts",
                                                  re.sub(r"cloud account .*? is not connected", "an account is not connected", r))), []).append(i)
    if reasons:
        L += ["## Blocked", "", "| Policy type | Reason | Count | Example |", "|---|---|---|---|"]
        for (kind, r), items in sorted(reasons.items(), key=lambda kv: -len(kv[1])):
            L.append("| %s | %s | %d | %s |" % (KINDS[kind]["label"], r.replace("|", "/"), len(items), items[0]["name"].replace("|", "/")))
        L.append("")
        for (kind, r), items in sorted(reasons.items(), key=lambda kv: -len(kv[1])):
            if "has no value on the source" in r:
                L += ["Example '%s' has values for: %s. Empty on the source: %s." % (
                    items[0]["name"], ", ".join("`%s`" % f for f in items[0].get("has", [])) or "nothing",
                    ", ".join("`%s`" % f for f in items[0].get("empty", [])) or "nothing"), ""]
    ac = rp.get("accountCheck")
    if ac:
        L += ["## Cloud account check (account-scoped rules)", ""]
        if ac["targetError"]:
            L += ["**The target's cloud accounts could not be listed:** %s" % ac["targetError"], ""]
        L += ["- Distinct cloud accounts referenced by the source rules: %d" % ac["distinctSourceAccounts"],
              "- Outcome: %s" % ", ".join("%d %s" % (n, k) for k, n in sorted(ac["byOutcome"].items())),
              "- Cloud accounts listed on the target: %s (type `%s`, fields read: %s)" % (
                  ac["targetAccountsListed"], ac["targetType"], ", ".join(ac["targetFieldsRead"] or [])),
              "- Sample target accounts: %s" % "; ".join("%s = %s [%s]" % (x.get("name"), x.get("externalId"), x.get("cloudProvider"))
                                                          for x in ac["targetSample"] or []),
              "- Source account type `%s`, fields read: %s" % ((ac["sourceType"] or {}).get("type"),
                                                               ", ".join((ac["sourceType"] or {}).get("read") or [])), ""]
        if ac["notFound"]:
            L += ["| Not found on the target: name | Cloud account id | Provider | Source Wiz id | Rules affected |", "|---|---|---|---|---|"]
            for x in ac["notFound"][:25]:
                a = x["account"]
                L.append("| %s | %s | %s | %s | %d |" % (a.get("name"), a.get("externalId"), a.get("cloudProvider"), a.get("id"), x["rules"]))
            if len(ac["notFound"]) > 25:
                L.append("| ... %d more in rules-plan.json | | | | |" % (len(ac["notFound"]) - 25))
            L += ["", "Keys the bundle holds for a source account: %s" % ", ".join("`%s`" % k for k in ac["notFound"][0]["keysInBundle"]),
                  "All scalar fields of the source account type: %s" % ", ".join("`%s`" % f for f in (ac["sourceType"] or {}).get("fields") or []),
                  "All scalar fields of the target account type: %s" % ", ".join("`%s`" % f for f in ac["targetTypeFields"] or []), ""]
    notes = {}
    for i in rp["items"]:
        for n in i["notes"]:
            notes.setdefault(re.sub(r"\(.*\)", "", n).strip(), []).append(i["name"])
    if notes:
        L += ["## Notes", ""] + ["- %s: %d Policies (for example '%s')" % (n, len(v), v[0]) for n, v in notes.items()] + [""]
    if rp["notFixable"]:
        L += ["## Not handled by rules-apply (%d)" % len(rp["notFixable"]), ""]
        L += ["- %s '%s': %s" % (KINDS[n["kind"]]["label"], n["name"], n["reason"]) for n in rp["notFixable"][:40]] + [""]
    for kind, k in rp["kinds"].items():
        sample = next((i for i in rp["items"] if i["kind"] == kind and i.get("input")), None)
        L += ["## %s: input fields on the target" % KINDS[kind]["label"], "", ", ".join("`%s`" % f for f in k["inputFields"]), ""]
        if rp["sourceFieldsNotRead"].get(kind):
            L += ["Source fields that were not read: " + ", ".join("`%s`" % f for f in rp["sourceFieldsNotRead"][kind]), ""]
        if k["inputFieldsWithoutSource"]:
            L += ["Not carried, because no source rule has a value under that name: "
                  + ", ".join("`%s`" % f for f in k["inputFieldsWithoutSource"]), ""]
        if sample:
            L += ["Sample input ('%s', long values shortened):" % sample["name"], "", "```json",
                  json.dumps(shorten(sample["input"]), indent=2, ensure_ascii=False), "```", ""]
    return "\n".join(L) + "\n"


def do_rules_apply(bundle, dst, opts):
    rp = build_rules_plan(bundle, dst, opts)
    result = {"tool": USER_AGENT, "startedAt": utcnow_iso(), "target": rp["target"], "dryRun": bool(opts.get("dry_run")),
              "created": [], "failed": [], "blocked": [i for i in rp["items"] if i["status"] == "blocked"],
              "notFixable": rp["notFixable"], "status": "DRY_RUN"}
    todo = [i for i in rp["items"] if i["status"] == "create"]
    if opts.get("limit"):
        todo = todo[:opts["limit"]]
    result["planned"] = len(todo)
    if opts.get("dry_run"):
        result["sampleInputs"] = {i["kind"]: i["input"] for i in reversed(todo)}
        return result, rp
    expect = opts.get("expect_target_tenant")
    if not expect:
        raise WizAPIError("rules-apply needs --expect-target-tenant %s (the target tenant id) as a guard against "
                          "swapped credentials" % rp["target"].get("tenantId"))
    if expect != rp["target"].get("tenantId"):
        raise WizAPIError("target credentials belong to tenant %s, not the expected %s - nothing was changed"
                          % (rp["target"].get("tenantId"), expect))
    streak = 0
    for n, item in enumerate(todo, 1):
        kind = item["kind"]
        m = dst.schema.mutation(CREATE[kind])
        _, arg = create_input_of(dst, kind)
        q = "mutation Migrator_%s($input: %s) { %s(input: $input) { %s } }" % (
            CREATE[kind], render_type(arg["type"]), CREATE[kind], payload_selection(dst.schema, m))
        try:
            data = dst.client.graphql(q, {"input": item["input"]}, mutation=True).get(CREATE[kind]) or {}
            new_id = next((v["id"] for v in data.values() if isinstance(v, dict) and v.get("id")), None)
            result["created"].append({"kind": kind, "sourceId": item["sourceId"], "name": item["name"], "targetId": new_id})
            streak = 0
        except WizAPIError as exc:
            result["failed"].append({"kind": kind, "sourceId": item["sourceId"], "name": item["name"], "error": str(exc)[:600]})
            log.error("create failed for %s '%s': %s", kind, item["name"], str(exc)[:300])
            streak += 1
            if isinstance(exc, WizPermissionError) or streak >= 3:
                log.error("stopping: %s", "permission denied - the target service account lacks the create scope"
                          if isinstance(exc, WizPermissionError) else "3 creations failed in a row")
                break
        if n % 25 == 0:
            log.info("  %d / %d processed (%d created, %d failed)", n, len(todo), len(result["created"]), len(result["failed"]))
    result["finishedAt"] = utcnow_iso()
    done = len(result["created"])
    result["status"] = ("CREATED" if done == len(todo) and not result["blocked"] else
                        "CREATED_WITH_GAPS" if done == len(todo) else "PARTIAL" if done else "FAILED")
    return result, rp


def rules_result_markdown(result):
    L = ["# Wiz custom Policy migration result", "",
         "**%s** on tenant `%s`: %d created of %d planned, %d failed, %d blocked."
         % (result["status"], result["target"].get("tenantId"), len(result["created"]), result.get("planned", 0),
            len(result["failed"]), len(result["blocked"])), ""]
    if result["failed"]:
        L += ["| Failed | Name | Error |", "|---|---|---|"]
        L += ["| %s | %s | %s |" % (KINDS[f["kind"]]["label"], f["name"].replace("|", "/"), f["error"].replace("|", "/").replace("\n", " "))
              for f in result["failed"][:50]] + [""]
    if result["blocked"]:
        L += ["| Blocked | Name | Reason |", "|---|---|---|"]
        L += ["| %s | %s | %s |" % (KINDS[b["kind"]]["label"], b["name"].replace("|", "/"), "; ".join(b["reasons"]).replace("|", "/"))
              for b in result["blocked"][:100]] + [""]
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

CREDENTIALS_FILE = "wiz-credentials.env"


def load_credentials_file(path=None):
    """Load WIZ_* settings from a KEY=VALUE file next to the script. Environment variables win.
    -> the path that was loaded, or None."""
    explicit = path or os.environ.get("WIZ_CREDENTIALS_FILE")
    path = explicit or os.path.join(os.path.dirname(os.path.abspath(__file__)), CREDENTIALS_FILE)
    if not os.path.isfile(path):
        if explicit:
            raise WizAPIError("credentials file not found: %s" % path)
        return None
    with open(path, "rb") as fh:
        raw = fh.read()
    # Notepad and Windows PowerShell 5.1 write a BOM, and 5.1's `>` redirection writes UTF-16
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8-sig")
    loaded = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("export "):
            line = line[7:].lstrip()
        if line.startswith("$env:"):
            line = line[5:]
        key, sep, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not sep or not re.match(r"^WIZ_[A-Z0-9_]+$", key):
            raise WizAPIError("%s line %d: expected WIZ_NAME=value" % (path, number))
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if not value or (value.startswith("<") and value.endswith(">")):
            continue                                    # empty or still the template placeholder
        if not os.environ.get(key):
            os.environ[key] = value
            loaded.append(key)
    log.info("credentials file %s: loaded %s", path, ", ".join(sorted(loaded)) or "nothing (environment already set)")
    warn_if_tracked(path)
    return path


def warn_if_tracked(path):
    """A secrets file committed to Git is the failure this layout invites: say so loudly."""
    import subprocess
    try:
        done = subprocess.run(["git", "ls-files", "--error-unmatch", os.path.basename(path)],
                              cwd=os.path.dirname(os.path.abspath(path)), capture_output=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return
    if done.returncode == 0:
        log.warning("%s is TRACKED BY GIT - remove it from the repository (git rm --cached) and rotate both secrets", path)


def make_client(side, args):
    p = "WIZ_%s_" % side
    cid, secret = os.environ.get(p + "CLIENT_ID"), os.environ.get(p + "CLIENT_SECRET")
    if not cid or not secret:
        raise WizAPIError("%sCLIENT_ID / %sCLIENT_SECRET are not set (environment, or %s next to the script)"
                          % (p, p, CREDENTIALS_FILE))
    return WizClient("source" if side == "SRC" else "target", os.environ.get(p + "AUTH_URL") or DEFAULT_AUTH_URL,
                     os.environ.get(p + "API_URL"), cid, secret, os.environ.get(p + "AUDIENCE") or "wiz-api",
                     pause=float(os.environ.get("WIZ_REQUEST_PAUSE") or 0.15),
                     mutation_pause=getattr(args, "mutation_pause", 0.5))


def load_map(path):
    if not path:
        return {}
    data = read_json(path)
    bad = set(data) - set(KINDS)
    if bad:
        raise WizAPIError("--policy-map: unknown keys %s (expected %s)" % (sorted(bad), list(KINDS)))
    return data


def plan_options(args):
    pm = {}
    for item in getattr(args, "project_map", None) or []:
        if "=" not in item:
            raise WizAPIError("--project-map expects SRC_PROJECT_ID=DST_PROJECT_ID")
        k, v = item.split("=", 1)
        pm[k.strip()] = v.strip()
    return {"target_name": args.target_name, "policy_map": load_map(args.policy_map), "project_map": pm,
            "drop_project_scope": args.drop_project_scope, "prune": args.prune, "on_unresolved": args.on_unresolved,
            "enabled": args.enabled, "same_tenant": args.same_tenant}


def emit_summary(text, path):
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")


def build_parser():
    p = argparse.ArgumentParser(description="Move a custom Wiz compliance framework between tenants.")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("-v", "--verbose", action="store_true")
        sp.add_argument("--page-size", type=int, default=500)
        sp.add_argument("--credentials-file", help="KEY=VALUE file with the WIZ_* settings "
                        "(default: %s next to this script, if present)" % CREDENTIALS_FILE)

    def source_sel(sp):
        g = sp.add_mutually_exclusive_group(required=True)
        g.add_argument("--framework-id", help="source framework id (from the console URL)")
        g.add_argument("--framework-name", help="exact source framework name")

    def target_opts(sp):
        sp.add_argument("--target-name", help="name on the target (default: the source name)")
        sp.add_argument("--policy-map", help="JSON {kind: {sourcePolicyId: targetPolicyId}} for manual decisions")
        sp.add_argument("--project-map", action="append", metavar="SRC=DST", help="map a source Project id to a target Project id")
        sp.add_argument("--drop-project-scope", action="store_true", help="create the framework tenant-wide")
        sp.add_argument("--prune", action="store_true", help="remove target categories / sub-categories / mappings absent from the bundle")
        sp.add_argument("--on-unresolved", choices=["fail", "skip"], default="fail")
        sp.add_argument("--enabled", choices=["disabled", "enabled", "source", "keep"], default="disabled",
                        help="framework state after apply (default: disabled, enable after review)")
        sp.add_argument("--same-tenant", action="store_true", help="allow source tenant == target tenant (in-place restore)")

    def apply_opts(sp):
        sp.add_argument("--expect-target-tenant", help="target tenant id - required guard for a real apply")
        sp.add_argument("--allow-update", action="store_true", help="allow changing a framework that already exists on the target")
        sp.add_argument("--dry-run", action="store_true", help="build the mutation input, change nothing")
        sp.add_argument("--backup", default="target-backup.json", help="where to save the target framework before an update")
        sp.add_argument("--result", default="apply-result.json")
        sp.add_argument("--summary", default="apply-summary.md")
        sp.add_argument("--settle-seconds", type=float, default=3)
        sp.add_argument("--mutation-pause", type=float, default=0.5)
        sp.add_argument("--max-policy-mutations", type=int, default=2000)

    s = sub.add_parser("list", help="list frameworks on one tenant")
    common(s)
    s.add_argument("--side", choices=["src", "dst"], default="src")
    s.add_argument("--all", action="store_true", help="include built-in frameworks")

    s = sub.add_parser("export", help="source tenant -> bundle")
    common(s)
    source_sel(s)
    s.add_argument("-o", "--output", default="framework-bundle.json")

    s = sub.add_parser("plan", help="bundle + target tenant -> plan (read-only)")
    common(s)
    s.add_argument("--bundle", required=True)
    target_opts(s)
    s.add_argument("-o", "--output", default="plan.json")
    s.add_argument("--summary", default="plan.md")

    s = sub.add_parser("apply", help="execute on the target, then verify")
    common(s)
    s.add_argument("--bundle", required=True)
    s.add_argument("--plan", help="reviewed plan.json - apply refuses to run if the fingerprint no longer matches")
    target_opts(s)
    apply_opts(s)

    s = sub.add_parser("verify", help="compare the target with the bundle (read-only)")
    common(s)
    s.add_argument("--bundle", required=True)
    target_opts(s)
    s.add_argument("-o", "--output", default="verify.json")

    def rules_opts(sp):
        sp.add_argument("--rules-enabled", choices=["source", "disabled"], default="source",
                        help="enabled state of the created Policies (default: same as on the source)")
        sp.add_argument("--drop-account-scope", action="store_true",
                        help="create account-scoped rules tenant-wide instead of blocking them")
        sp.add_argument("--kinds", nargs="+", choices=list(KINDS), help="limit to these Policy types")
        sp.add_argument("--assume-unscoped", action="store_true",
                        help="treat a Policy as tenant-wide when the bundle carries no Project scope field for it")

    s = sub.add_parser("rules-plan", help="which mapped custom Policies are missing on the target (read-only)")
    common(s)
    s.add_argument("--bundle", required=True)
    target_opts(s)
    rules_opts(s)
    s.add_argument("-o", "--output", default="rules-plan.json")
    s.add_argument("--summary", default="rules-plan.md")

    s = sub.add_parser("rules-apply", help="create the missing custom Policies on the target")
    common(s)
    s.add_argument("--bundle", required=True)
    target_opts(s)
    rules_opts(s)
    s.add_argument("--expect-target-tenant", help="target tenant id - required guard for a real run")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--limit", type=int, help="create at most N Policies (use a small number for the first run)")
    s.add_argument("--mutation-pause", type=float, default=0.5)
    s.add_argument("--result", default="rules-result.json")
    s.add_argument("--summary", default="rules-result.md")

    s = sub.add_parser("migrate", help="export -> plan -> apply -> verify in one run")
    common(s)
    source_sel(s)
    target_opts(s)
    apply_opts(s)
    s.add_argument("--bundle-out", default="framework-bundle.json")
    return p


def run(args):
    if args.cmd == "list":
        t = Tenant(make_client("SRC" if args.side == "src" else "DST", args), args.page_size)
        ident = t.client.identity()
        print("tenant %s (dc %s) as '%s'" % (ident["tenantId"], ident["dc"], ident["serviceAccount"]))
        for f in sorted(t.list_frameworks(), key=lambda x: x["name"].lower()):
            if args.all or not f.get("builtin"):
                print("%-40s %-9s %-8s %s" % (f["id"], "built-in" if f.get("builtin") else "custom",
                                               "enabled" if f.get("enabled") else "disabled", f["name"]))
        return 0

    if args.cmd in ("export", "migrate"):
        src = Tenant(make_client("SRC", args), args.page_size)
        bundle = do_export(src, args.framework_id, args.framework_name)
        out = args.output if args.cmd == "export" else args.bundle_out
        write_json(out, bundle)
        c = bundle["counts"]
        log.info("exported '%s': %d categories, %d sub-categories, %d controls, %d cloud configuration rules, "
                 "%d host configuration rules -> %s", bundle["framework"]["name"], c["categories"], c["subCategories"],
                 c["controls"], c["cloudConfigurationRules"], c["hostConfigurationRules"], out)
        if args.cmd == "export":
            return 0
    else:
        bundle = read_json(args.bundle)

    dst = Tenant(make_client("DST", args), args.page_size)
    opts = plan_options(args)

    if args.cmd in ("rules-plan", "rules-apply"):
        opts.update({"rules_enabled": args.rules_enabled, "drop_account_scope": args.drop_account_scope, "kinds": args.kinds,
                     "assume_unscoped": args.assume_unscoped})
        if args.cmd == "rules-plan":
            rp = build_rules_plan(bundle, dst, opts)
            write_json(args.output, rp)
            emit_summary(rules_plan_markdown(rp), args.summary)
            for kind, k in rp["kinds"].items():
                log.info("rules-plan: %s - %d to create, %d blocked", kind, k["create"], k["blocked"])
            ac = rp.get("accountCheck")
            if ac:
                log.info("account check: %d distinct source accounts -> %s; target lists %s cloud accounts%s",
                         ac["distinctSourceAccounts"], ", ".join("%d %s" % (n, k) for k, n in sorted(ac["byOutcome"].items())),
                         ac["targetAccountsListed"], " (ERROR: %s)" % ac["targetError"] if ac["targetError"] else "")
                for x in ac["notFound"][:10]:
                    log.info("  not found on target: %s | %s | %s | affects %d rules", x["account"].get("name"),
                             x["account"].get("externalId"), x["account"].get("cloudProvider"), x["rules"])
            log.info("rules-plan: %d not handled -> %s / %s", len(rp["notFixable"]), args.output, args.summary)
            return 2 if any(k["blocked"] for k in rp["kinds"].values()) else 0
        opts.update({"expect_target_tenant": args.expect_target_tenant, "dry_run": args.dry_run, "limit": args.limit})
        result, rp = do_rules_apply(bundle, dst, opts)
        write_json(args.result, result)
        emit_summary(rules_result_markdown(result), args.summary)
        log.info("rules-apply: %s - %d created, %d failed, %d blocked -> %s", result["status"], len(result["created"]),
                 len(result["failed"]), len(result["blocked"]), args.result)
        return 0 if result["status"] in ("CREATED", "DRY_RUN") else 2

    if args.cmd == "plan":
        plan, _ = build_plan(bundle, dst, opts)
        write_json(args.output, plan)
        emit_summary(plan_markdown(plan, bundle), args.summary)
        log.info("plan: %s on tenant %s - %d blockers, %d unresolved, %d warnings -> %s / %s", plan["action"],
                 plan["target"].get("tenantId"), len(plan["blockers"]), len(plan["unresolved"]), len(plan["warnings"]),
                 args.output, args.summary)
        for b in plan["blockers"]:
            log.error("BLOCKER: %s", b)
        return 2 if plan["blockers"] else 0

    if args.cmd == "verify":
        plan, diffs = do_verify(bundle, dst, opts)
        write_json(args.output, {"verifiedAt": utcnow_iso(), "target": plan["target"], "targetName": plan["targetName"],
                                 "unresolved": plan["unresolved"], "differences": diffs})
        log.info("verify: %d differences, %d unresolved Policies -> %s", len(diffs), len(plan["unresolved"]), args.output)
        return 2 if diffs or plan["unresolved"] else 0

    # apply / migrate
    opts.update({"expect_target_tenant": args.expect_target_tenant, "allow_update": args.allow_update,
                 "dry_run": args.dry_run, "backup_path": args.backup, "settle_seconds": args.settle_seconds,
                 "max_policy_mutations": args.max_policy_mutations})
    reviewed = read_json(args.plan) if getattr(args, "plan", None) else None
    result = do_apply(bundle, dst, opts, reviewed)
    write_json(args.result, result)
    emit_summary(plan_markdown(result["plan"], bundle) + "\n" + result_markdown(result), args.summary)
    log.info("apply: %s (%d differences, %d Policy patches) -> %s", result["status"], len(result["differences"]),
             result["policyPatches"], args.result)
    return 0 if result["status"] in ("VERIFIED", "DRY_RUN") else 2


def main(argv=None):
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    try:
        load_credentials_file(getattr(args, "credentials_file", None))
        return run(args)
    except WizPermissionError as exc:
        log.error("permission error: %s", exc)
        log.error("check the service-account scopes listed at the top of this script")
        return 1
    except WizAPIError as exc:
        log.error("%s", exc)
        return 1
    except (OSError, ValueError) as exc:
        log.error("%s: %s", exc.__class__.__name__, exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
