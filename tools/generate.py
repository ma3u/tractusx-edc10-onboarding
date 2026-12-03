#  Copyright (c) 2026 Contributors to the Eclipse Foundation
#
#  See the NOTICE file(s) distributed with this work for additional
#  information regarding copyright ownership.
#
#  This program and the accompanying materials are made available under the
#  terms of the Apache License, Version 2.0 which is available at
#  https://www.apache.org/licenses/LICENSE-2.0.
#
#  SPDX-License-Identifier: Apache-2.0
"""Generates this Bruno (OpenCollection YAML) collection: python3 tools/generate.py . (rewrites the request folders)."""
import glob
import os
import re
import sys
import textwrap

OUT = sys.argv[1]

# Write in place and only what changed: the Bruno app watches these files, and deleting and recreating a folder
# within milliseconds makes it lose requests. Stale files are removed at the end (sweep()).
WRITTEN = set()


class out:
    def __init__(self, path):
        self.path, self.parts = path, []

    def __enter__(self):
        return self

    def write(self, text):
        self.parts.append(text)

    def __exit__(self, *exc):
        text = "".join(self.parts)
        WRITTEN.add(os.path.abspath(self.path))
        try:
            with open(self.path) as f:
                if f.read() == text:
                    return
        except FileNotFoundError:
            pass
        with open(self.path, "w") as f:
            f.write(text)


def sweep():
    """Removes request files (and numbered folders) this run did not write."""
    for path in glob.glob(os.path.join(OUT, "[0-9][0-9]-*", "*.yml")):
        if os.path.abspath(path) not in WRITTEN:
            os.remove(path)
    for d in glob.glob(os.path.join(OUT, "[0-9][0-9]-*")):
        if os.path.isdir(d) and not os.listdir(d):
            os.rmdir(d)
SU = [("X-Api-Key", "{{super_user_key}}")]
DCP_CTX = "https://w3id.org/dspace-dcp/v1.0/dcp.jsonld"

# JWT and data-URL helpers for the scripts (no atob in Bruno's safe sandbox)
JWT = r'''const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
function b64urlDecode(s) {
  let bits = 0, val = 0, out = "";
  for (const ch of String(s).replace(/=+$/, "")) {
    const i = B64.indexOf(ch === "+" ? "-" : ch === "/" ? "_" : ch);
    if (i < 0) continue;
    val = ((val << 6) | i) & 0xffffff; bits += 6;
    if (bits >= 8) { bits -= 8; out += String.fromCharCode((val >> bits) & 255); }
  }
  return decodeURIComponent(escape(out));
}
function claims(jwt) { return JSON.parse(b64urlDecode(String(jwt).split(".")[1])); }
// VCDM 2.0 envelopes: {"id": "data:application/vp+jwt,<jwt>"}
function enveloped(id) { return claims(String(id).slice(String(id).indexOf(",") + 1)); }'''


def block(text, indent):
    pad = " " * indent
    return "\n".join(pad + line if line.strip() else "" for line in textwrap.dedent(text).strip("\n").splitlines())


def prose(text):
    """One line per paragraph: Bruno's Docs tab renders every newline as a break. Lists, tables, code keep their lines."""
    out, fence = [], False
    for line in textwrap.dedent(text).strip("\n").splitlines():
        s = line.strip()
        prev = out[-1].strip() if out else ""
        if s.startswith("```"):
            fence = not fence
        elif (not fence and s and prev and not prev.startswith(("|", "#", "```"))
              and not s.startswith(("-", "*", "|", "#", ">")) and not re.match(r"\d+\.\s", s)):
            out[-1] = out[-1].rstrip() + " " + s
            continue
        out.append(line)
    return "\n".join(out)


# Tags for the Runner's and bru run's include / exclude filters (README: "Tags").
FOLDER_TAGS = {"00-Preflight": ["smoke"], "01-Identity": ["identity"], "02-Onboard": ["onboard"],
               "03-Refusals": [], "04-Cleanup": ["cleanup"]}
# 04/04 removes Eve, whom the refusal 03/05 creates: it runs with the refusals
NEGATIVE = {("02-Onboard", 7), ("02-Onboard", 8), ("04-Cleanup", 4)}
COMPONENTS = [("{{identity_api}}", ["identityhub"]), ("{{credentials_api}}", ["identityhub", "dcp"]),
              ("{{did_web}}", ["identityhub", "did"]), ("{{sts}}", ["identityhub", "sts"]),
              ("{{issuer_admin}}", ["issuer"]), ("{{issuer_did_web}}", ["issuer", "did"]),
              ("{{bdrs_mgmt}}", ["bdrs"]), ("{{bdrs_directory}}", ["bdrs"])]
BDRS_KEY = ("X-Api-Key", "{{bdrs_api_key}}")


def tags_for(folder, seq, url):
    tags = list(FOLDER_TAGS.get(folder, []))
    tags.append("negative" if folder == "03-Refusals" or (folder, seq) in NEGATIVE else "positive")
    for prefix, comps in COMPONENTS:
        if url.startswith(prefix):
            tags += comps
    return list(dict.fromkeys(tags))


def request(folder, seq, name, method, url, *, headers=(), body=None, form=None, before=None, after=None, tests=None,
            docs=""):
    # The super-user key of IdentityHub and IssuerService comes from the collection (Auth: API Key, inherited); BDRS
    # requests carry their own key as request auth. Refusals that send a wrong key keep it as a plain header.
    headers = [tuple(h) for h in headers]
    auth = None
    if tuple(SU[0]) in headers:
        auth = ["  auth: inherit"]
    elif BDRS_KEY in headers:
        auth = ["  auth:", "    type: apikey", "    key: X-Api-Key", '    value: "{{bdrs_api_key}}"', "    placement: header"]
    headers = [h for h in headers if h not in (tuple(SU[0]), BDRS_KEY)]
    lines = ["info:", f"  name: {seq:02d}-{name}", "  type: http", f"  seq: {seq}", "  tags:"]
    lines += [f"    - {tag}" for tag in tags_for(folder, seq, url)]
    lines += ["", "http:", f"  method: {method}", f'  url: "{url}"']
    if headers:
        lines.append("  headers:")
        for k, v in headers:
            lines += [f"    - name: {k}", f'      value: "{v}"']
    if auth:
        lines += auth
    if body is not None:
        lines += ["  body:", "    type: json", "    data: |-", block(body, 6)]
    if form is not None:
        lines += ["  body:", "    type: form-urlencoded", "    data:"]
        for k, v in form:
            lines += [f"      - name: {k}", f'        value: "{v}"']
    scripts = [("before-request", before), ("after-response", after), ("tests", tests)]
    if any(code for _, code in scripts):
        lines += ["", "runtime:", "  scripts:"]
        for kind, code in scripts:
            if code:
                lines += [f"    - type: {kind}", "      code: |-", block(code, 8)]
    lines += ["", "settings:", "  encodeUrl: false", "  timeout: 0", "  followRedirects: true", "  maxRedirects: 5", "",
              "docs: |-", block(prose(docs), 2), ""]
    with out(os.path.join(OUT, folder, f"{seq:02d}-{name}.yml")) as f:
        f.write("\n".join(lines))


def folder(name, seq, docs):
    os.makedirs(os.path.join(OUT, name), exist_ok=True)
    with out(os.path.join(OUT, name, "folder.yml")) as f:
        f.write("\n".join(["info:", f"  name: {name}", "  type: folder", f"  seq: {seq}", "", "request:", "  auth: inherit", "", "docs:",
                           "  content: |-", block(prose(docs), 4), "  type: text/markdown", ""]))


def need(var, hint):
    return f'if (!bru.getVar("{var}")) {{\n  throw new Error("{hint}");\n}}'


def sts_form(client_id, secret, audience, extra=()):
    return [("grant_type", "client_credentials"), ("client_id", client_id), ("client_secret", secret),
            ("audience", audience), *extra]


def sts_call(client_id_expr, secret_expr, audience_expr, extra):
    """JS: one STS call from a script; resolves to the access token."""
    fields = [("grant_type", '"client_credentials"'), ("client_id", client_id_expr), ("client_secret", secret_expr),
              ("audience", audience_expr), *extra]
    data = " + \"&\" + ".join(f'"{k}=" + encodeURIComponent({v})' for k, v in fields)
    return f'''(await bru.sendRequest({{
    method: "POST",
    url: bru.getEnvVar("sts"),
    headers: {{ "Content-Type": "application/x-www-form-urlencoded" }},
    data: {data}
  }})).data.access_token'''


def fresh_bob_vp():
    """JS for 01/08 and 02/10: Bob's presentation lives 60 s; get a new one (01/05-07 in one go) when it is
    missing or about to expire. Sending the requests by hand in the app takes longer than that."""
    return JWT + f'''
const old = bru.getVar("bob_vp");
const fresh = old && claims(old).exp - Math.floor(Date.now() / 1000) > 10;
if (!fresh) {{
  if (!bru.getProcessEnv("PROVIDER_STS_SECRET")) {{
    throw new Error("No STS secret for Bob: run tools/sync-secrets.sh, then reopen the collection.");
  }}
  const outer = {sts_call('bru.getEnvVar("provider_did")', 'bru.getProcessEnv("PROVIDER_STS_SECRET")',
                         'bru.getEnvVar("provider_did")', [("bearer_access_scope", 'bru.getEnvVar("membership_scope")')])};
  const query = {sts_call('bru.getEnvVar("provider_did")', 'bru.getProcessEnv("PROVIDER_STS_SECRET")',
                         'bru.getEnvVar("provider_did")', [("token", "claims(outer).token")])};
  const r = await bru.sendRequest({{
    method: "POST",
    url: bru.getEnvVar("credentials_api") + "/participants/provider/presentations/query",
    headers: {{ "Authorization": "Bearer " + query, "Content-Type": "application/json" }},
    data: {{ "@context": [ "{DCP_CTX}" ], type: "PresentationQueryMessage", scope: [ bru.getEnvVar("membership_scope") ] }}
  }});
  bru.setVar("bob_vp", r.data.presentation[0]);
  console.log(old ? "Bob's presentation had expired (it lives 60 s): fetched a new one" : "fetched Bob's presentation");
}}'''


QUERY = f'''{{
  "@context": [ "{DCP_CTX}" ],
  "type": "PresentationQueryMessage",
  "scope": [ "{{{{membership_scope}}}}" ]
}}'''


def manifest(ctx_var, did_var, name):
    return f'''{{
  "participantContextId": "{{{{{ctx_var}}}}}",
  "did": "{{{{{did_var}}}}}",
  "active": true,
  "provisionStsAccount": true,
  "keys": [
    {{
      "keyId": "{{{{{did_var}}}}}#key-1",
      "privateKeyAlias": "{{{{{ctx_var}}}}}-private-key",
      "keyGeneratorParams": {{ "algorithm": "EC", "curve": "secp256r1" }},
      "active": true
    }}
  ],
  "serviceEndpoints": [
    {{
      "id": "credential-service",
      "type": "CredentialService",
      "serviceEndpoint": "http://identityhub:7082/api/credentials/v1/participants/{{{{{ctx_var}}}}}"
    }}
  ]
}}'''


# ---------------------------------------------------------------------------------------------------------------- 00
folder("00-Preflight", 1, """
# 00 · Preflight: is the identity layer up?

`stack.sh up` onboarded Bob (provider), Alice (consumer) and Charlie (partner): IdentityHub holds their participant
contexts, the IssuerService knows them as holders, and BDRS maps their BPNs to their DIDs.

The positive DCP requests of 01 act as Bob and need his STS client secret. `stack.sh up` generates it anew every time:
run `tools/sync-secrets.sh` after every `stack.sh up` (it writes `.env`, which git ignores).
""")
request("00-Preflight", 1, "IdentityHub knows the participants", "GET", "{{identity_api}}/participants", headers=SU,
        tests='''const ids = (res.getBody() || []).map(function (p) { return p.participantContextId; });
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("Bob, Alice and Charlie have participant contexts", function () {
  expect(ids).to.include.members(["provider", "consumer", "partner"]);
});
test("Bob's STS secret is in .env (run tools/sync-secrets.sh after stack.sh up)", function () {
  expect(bru.getProcessEnv("PROVIDER_STS_SECRET")).to.be.a("string").and.not.empty;
});''',
        docs="""
**Who:** the operator → IdentityHub's Identity API (`GET /v1/participants`, `localhost:17081`) with the super-user key.

**What:** a **participant context** is one participant's slice of IdentityHub: its keys, its DID document, its STS
account and its credential store. One IdentityHub serves Bob, Alice and Charlie here.

**Look at:** the `super-user` context is the administrator; the API key of a participant context only manages that
participant.
""")
request("00-Preflight", 2, "The issuer knows the holders", "POST", "{{issuer_admin}}/holders/query", headers=SU,
        body="{}",
        tests='''const dids = (res.getBody() || []).map(function (h) { return h.did; });
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("Bob, Alice and Charlie are holders", function () {
  expect(dids).to.include.members([bru.getEnvVar("provider_did"), bru.getEnvVar("consumer_did"), bru.getEnvVar("partner_did")]);
});''',
        docs="""
**Who:** the operator → the IssuerService admin API (`POST /v1/participants/issuer/holders/query`, `localhost:10013`).

**What:** the issuer issues credentials only to **holders** it knows. `stack.sh` registered the three DIDs and put their
attestation claims (BPN, membership, framework agreement) into the issuer's database table.
""")
request("00-Preflight", 3, "BDRS knows the three BPNs", "GET", "{{bdrs_mgmt}}", headers=[("X-Api-Key", "{{bdrs_api_key}}")],
        tests='''const dir = res.getBody() || {};
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("Bob's BPN → Bob's DID", function () { expect(dir[bru.getEnvVar("provider_bpn")]).to.equal(bru.getEnvVar("provider_did")); });
test("Alice's BPN → Alice's DID", function () { expect(dir[bru.getEnvVar("consumer_bpn")]).to.equal(bru.getEnvVar("consumer_did")); });
test("Charlie's BPN → Charlie's DID", function () { expect(dir[bru.getEnvVar("partner_bpn")]).to.equal(bru.getEnvVar("partner_did")); });''',
        docs="""
**Who:** the operator → BDRS management API (`GET /api/management/bpn-directory`, `localhost:18581`).

**What:** the **BPN-DID Resolution Service** turns the BPNs in policies (`BusinessPartnerNumber isAnyOf …`) into the DIDs
the connectors talk to. The management API is the operator's; connectors use the directory API (01/08).
""")

# ---------------------------------------------------------------------------------------------------------------- 01
folder("01-Identity", 2, """
# 01 · Identity: what Bob is, and how he proves it

**Actor: Bob** (`BPNL000000000001`, `did:web:identityhub%3A7083:provider`).

```
01 Bob's DID document          keys and services anyone can resolve (did:web)
02 Bob's wallet                three credentials: Membership, BPN, DataExchangeGovernance (VCDM 2.0 JOSE)
03 the issuer's DID document   the key the credentials are signed with
04 the issuer's records        what it issued, to whom
05 STS: a self-issued token    with an access token for Bob's own credential service (bearer_access_scope)
06 STS: the token for a query  wraps that access token
07 DCP presentation query      Bob's credential service presents the MembershipCredential
08 BDRS directory              accepts the presentation and resolves BPNs to DIDs
```

05 to 08 is what Bob's connector does before it asks BDRS who a BPN is.
""")
HOST_IH = ("Host", "identityhub:7083")
request("01-Identity", 1, "Bob's DID document", "GET", "{{did_web}}/provider/did.json", headers=[HOST_IH],
        tests='''const doc = res.getBody() || {};
const vm = (doc.verificationMethod || [])[0] || {};
const services = {};
(doc.service || []).forEach(function (s) { services[s.type] = s.serviceEndpoint; });
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("id is Bob's DID", function () { expect(doc.id).to.equal(bru.getEnvVar("provider_did")); });
test("one EC P-256 key", function () {
  expect(vm.id).to.equal(bru.getEnvVar("provider_did") + "#key-1");
  expect(vm.publicKeyJwk.kty).to.equal("EC");
  expect(vm.publicKeyJwk.crv).to.equal("P-256");
});
test("only the public key: no private part (d) in the JWK", function () { expect(vm.publicKeyJwk).to.not.have.property("d"); });
test("the key may authenticate, assert and invoke (DCP 1.0, 4.3)", function () {
  ["authentication", "assertionMethod", "capabilityInvocation"].forEach(function (rel) { expect(doc[rel]).to.include(vm.id); });
});
test("services: credential service and DSP endpoint", function () {
  expect(services.CredentialService).to.equal("http://identityhub:7082/api/credentials/v1/participants/provider");
  expect(services.DataService).to.equal("http://provider:8082/api/v1/dsp");
});''',
        docs="""
**Who:** anyone → IdentityHub's DID endpoint (`GET /provider/did.json`, `localhost:17083`).

**What:** `did:web:identityhub%3A7083:provider` resolves to `http://identityhub:7083/provider/did.json`. The document holds
Bob's **public key** (to check his tokens and presentations) and his **services**: where his credential service is
(DCP) and where his connector speaks DSP.

**Look at:** the `Host` header. IdentityHub finds the DID by host and path, so from this machine the request names the
host the DID was published under (`identityhub:7083`).
""")
request("01-Identity", 2, "Bob's wallet holds three credentials", "GET", "{{identity_api}}/participants/provider/credentials",
        headers=SU,
        tests='''const rows = res.getBody() || [];
const byType = {};
rows.forEach(function (r) {
  const c = r.verifiableCredential.credential;
  c.type.forEach(function (t) { if (t !== "VerifiableCredential") byType[t] = r; });
});
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("Membership, BPN and DataExchangeGovernance credentials", function () {
  expect(Object.keys(byType)).to.include.members(["MembershipCredential", "BpnCredential", "DataExchangeGovernanceCredential"]);
});
test("all VCDM 2.0 JOSE, issued (state 500) by the stack's issuer", function () {
  rows.forEach(function (r) {
    expect(r.verifiableCredential.format).to.equal("VC2_0_JOSE");
    expect(r.state).to.equal(500);
    expect(r.issuerId).to.equal(bru.getEnvVar("issuer_did"));
  });
});
test("the BpnCredential names Bob's BPN", function () {
  expect([].concat(byType.BpnCredential.verifiableCredential.credential.credentialSubject)[0].bpn).to.equal(bru.getEnvVar("provider_bpn"));
});
test("the DataExchangeGovernanceCredential is the framework agreement 1.0", function () {
  const s = [].concat(byType.DataExchangeGovernanceCredential.verifiableCredential.credential.credentialSubject)[0];
  expect(s.useCase).to.equal("DataExchangeGovernance");
  expect(s.contractVersion).to.equal("1.0");
});''',
        docs="""
**Who:** the operator → IdentityHub's Identity API (`GET /v1/participants/provider/credentials`).

**What:** the three credentials Tractus-X policies ask for: `Membership` (Catena-X member), `BpnCredential` (Bob's BPN),
`DataExchangeGovernanceCredential` (the framework agreement policies check with `FrameworkAgreement`). The IssuerService
1.0 issues them as **VCDM 2.0 JOSE** (`VC2_0_JOSE`), each a signed JWT (`rawVc`).
""")
request("01-Identity", 3, "The issuer's DID document", "GET", "{{issuer_did_web}}/issuer/did.json",
        headers=[("Host", "issuerservice:10016")],
        tests='''const doc = res.getBody() || {};
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("id is the issuer's DID", function () { expect(doc.id).to.equal(bru.getEnvVar("issuer_did")); });
test("a public signing key", function () {
  expect(doc.verificationMethod[0].publicKeyJwk.kty).to.equal("EC");
  expect(doc.verificationMethod[0].publicKeyJwk).to.not.have.property("d");
});
test("an IssuerService endpoint (DCP issuance)", function () {
  expect(JSON.stringify(doc.service)).to.contain("IssuerService");
});''',
        docs="""
**Who:** anyone → the IssuerService's DID endpoint (`GET /issuer/did.json`, `localhost:10016`).

**What:** whoever checks a credential resolves the **issuer's** DID for the key it was signed with. Connectors trust
this one issuer (`edc.iam.trustedissuer.*`).
""")
request("01-Identity", 4, "The issuer's records", "POST", "{{issuer_admin}}/credentials/query", headers=SU, body="{}",
        tests='''const rows = res.getBody() || [];
const bobs = rows.filter(function (r) {
  return JSON.stringify(r.credential.credentialSubject).indexOf(bru.getEnvVar("provider_did")) >= 0;
});
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("at least three credentials per participant", function () { expect(rows.length).to.be.at.least(9); });
test("three of them are Bob's", function () { expect(bobs.length).to.equal(3); });
test("each one with a status list entry (revocation)", function () {
  bobs.forEach(function (r) { expect(r.credential.credentialStatus).to.be.an("array").that.is.not.empty; });
});''',
        docs="""
**Who:** the operator → IssuerService admin API (`POST /v1/participants/issuer/credentials/query`).

**What:** the issuer keeps what it issued, so it can **revoke** a credential later: every credential carries a status list
entry, which verifiers (connectors, BDRS) check.
""")
request("01-Identity", 5, "Bob's STS issues a self-issued token", "POST", "{{sts}}",
        form=sts_form("{{provider_did}}", "{{process.env.PROVIDER_STS_SECRET}}", "{{provider_did}}",
                      [("bearer_access_scope", "{{membership_scope}}")]),
        tests=JWT + '''
const t = (res.getBody() || {}).access_token;
const c = claims(t);
const inner = claims(c.token);
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("self-issued: iss = sub = Bob's DID", function () {
  expect(c.iss).to.equal(bru.getEnvVar("provider_did"));
  expect(c.sub).to.equal(bru.getEnvVar("provider_did"));
});
test("valid for 5 minutes, with a unique jti", function () {
  expect(c.exp - c.iat).to.equal(300);
  expect(c.jti).to.be.a("string").and.not.empty;
});
test("carries an access token for Bob's credential service, scoped to the MembershipCredential", function () {
  expect(inner.scope).to.equal(bru.getEnvVar("membership_scope"));
  expect(inner.jti).to.match(/^accesstoken-/);
});
bru.setVar("bob_access_token", c.token);''',
        docs="""
**Who:** Bob → IdentityHub's **STS** (`POST /api/sts/token`, OAuth2 client credentials, `localhost:17084`).

**What:** the Secure Token Service signs **self-issued ID tokens** with Bob's key. With `bearer_access_scope` it also
puts an **access token** in the `token` claim: a permission for someone else to read Bob's MembershipCredential. Bob's
connector sends such a token with every DSP request, and the other side uses the access token to ask Bob's credential
service for a presentation.

**Look at:** the client secret comes from `.env` (`PROVIDER_STS_SECRET`), written by `tools/sync-secrets.sh`.
""")
request("01-Identity", 6, "Bob wraps the access token for a query", "POST", "{{sts}}",
        form=sts_form("{{provider_did}}", "{{process.env.PROVIDER_STS_SECRET}}", "{{provider_did}}",
                      [("token", "{{bob_access_token}}")]),
        before=need("bob_access_token", "No access token yet: send 01-Identity/05 first."),
        tests=JWT + '''
const t = (res.getBody() || {}).access_token;
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("the token claim is the access token from 05", function () { expect(claims(t).token).to.equal(bru.getVar("bob_access_token")); });
bru.setVar("bob_query_token", t);''',
        docs="""
**Who:** the verifier → its STS. Here Bob plays both sides: he queries his own credential service, as BDRS clients do.

**What:** a presentation query must be authorised by a self-issued token of the **caller** that carries the holder's
**access token** (`token`). Normally the caller is the other connector; for BDRS the connector asks for a presentation of
its own MembershipCredential, so caller and holder are the same.
""")
request("01-Identity", 7, "Bob's credential service presents the MembershipCredential", "POST",
        "{{credentials_api}}/participants/provider/presentations/query",
        headers=[("Authorization", "Bearer {{bob_query_token}}")], body=QUERY,
        before=need("bob_query_token", "No query token yet: send 01-Identity/05 and 06 first."),
        tests=JWT + '''
const b = res.getBody() || {};
const vp = enveloped(claims(b.presentation[0]).id);
const vcs = (vp.verifiableCredential || []).map(function (v) { return enveloped(v.id); });
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("a DCP PresentationResponseMessage with one presentation", function () {
  expect(b.type).to.equal("PresentationResponseMessage");
  expect(b.presentation).to.have.length(1);
});
test("an enveloped VCDM 2.0 presentation by Bob", function () {
  expect(claims(b.presentation[0]).type).to.equal("EnvelopedVerifiablePresentation");
  expect(vp.holder).to.equal(bru.getEnvVar("provider_did"));
});
test("exactly the MembershipCredential: the scope asked for no more", function () {
  expect(vcs).to.have.length(1);
  expect(vcs[0].type).to.include("MembershipCredential");
  expect(vcs[0].issuer).to.equal(bru.getEnvVar("issuer_did"));
});
bru.setVar("bob_vp", b.presentation[0]);''',
        docs="""
**Who:** Bob → his **credential service** (`POST /api/credentials/v1/participants/provider/presentations/query`,
`localhost:17082`), with the token of 06.

**What:** the **Decentralized Claims Protocol** (DCP): the credential service checks the token (signature, audience, the
access token inside it, its scope) and answers with a **verifiable presentation** of exactly the credentials the scope
allows. VCDM 2.0 envelopes each one: a JWT whose `id` is `data:application/vp+jwt,<presentation>`.
""")
request("01-Identity", 8, "BDRS resolves BPNs for Bob", "GET", "{{bdrs_directory}}",
        headers=[("Authorization", "Bearer {{bob_vp}}")],
        before=fresh_bob_vp(),
        tests='''const dir = res.getBody() || {};
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("Alice's BPN → Alice's DID", function () { expect(dir[bru.getEnvVar("consumer_bpn")]).to.equal(bru.getEnvVar("consumer_did")); });
test("Charlie's BPN → Charlie's DID", function () { expect(dir[bru.getEnvVar("partner_bpn")]).to.equal(bru.getEnvVar("partner_did")); });''',
        docs="""
**Who:** Bob → BDRS directory API (`GET /api/directory/bpn-directory`, `localhost:18582`).

**What:** BDRS answers only Catena-X **members**: the bearer token is the presentation of 07. BDRS checks it like a
connector would (signatures, issuer, status list) and returns the BPN → DID map (gzip). This is how a Tractus-X
connector learns that `BPNL000000000002` is `did:web:identityhub%3A7083:consumer`.

**Look at:** a presentation is valid for **60 seconds** (`exp - iat`). When you send the requests by hand, 07's has
usually expired by now and BDRS would answer 401; the pre-request script then gets a new one (05-07 in one go) and
says so in the console. Connectors do the same: they ask for a presentation per BDRS call and cache the directory.
""")

# ---------------------------------------------------------------------------------------------------------------- 02
folder("02-Onboard", 3, """
# 02 · Onboard: a new participant, Dave

**Actor: the operator**, onboarding **Dave** with fresh ids every run (`dave-<run>`).

```
01 participant context   keys, DID, STS account   (IdentityHub)
02 publish the DID
03 the DID resolves
04 Dave's STS works
05 Dave becomes a holder at the issuer
06 Dave requests a MembershipCredential (DCP issuance)
07 the issuer approves, but has no claims for Dave
08 so Dave's wallet stays empty
09 Dave's BPN in BDRS
10 BDRS resolves it for Bob
```

**What Bruno cannot do:** the issuer's attestation reads Dave's claims (BPN, membership) from a database table, which
`stack.sh` fills with `psql`. Without that row the issuer approves the request but cannot build the credential
(`Failed to apply mapping definition`, retried up to 80 times). 07 and 08 show exactly that: no credential without
attested claims.
""")
request("02-Onboard", 1, "Create Dave's participant context", "POST", "{{identity_api}}/participants", headers=SU,
        body=manifest("dave_ctx", "dave_did", "Dave"),
        before='''// fresh ids for every run
const run = Date.now().toString(36);
bru.setVar("run_id", run);
bru.setVar("dave_ctx", "dave-" + run);
bru.setVar("dave_did", "did:web:identityhub%3A7083:dave-" + run);
bru.setVar("dave_holder_id", "dave-" + run);
bru.setVar("dave_bpn", "BPNL" + ("000000000000" + run.toUpperCase()).slice(-12));
bru.setVar("eve_ctx", "eve-" + run);
bru.setVar("eve_did", "did:web:identityhub%3A7083:eve-" + run);
["dave_sts_secret", "dave_holder_pid", "eve_holder_pid"].forEach(function (v) { bru.setVar(v, ""); });''',
        tests='''const b = res.getBody() || {};
test("created (200)", function () { expect(res.getStatus()).to.equal(200); });
test("the STS client id is Dave's DID", function () { expect(b.clientId).to.equal(bru.getVar("dave_did")); });
test("an STS client secret and an API key for Dave", function () {
  expect(b.clientSecret).to.be.a("string").and.not.empty;
  expect(b.apiKey).to.be.a("string").and.not.empty;
});
bru.setVar("dave_sts_secret", b.clientSecret);''',
        docs="""
**Who:** the operator → IdentityHub (`POST /v1/participants`).

**What:** one call creates Dave's **participant context**: an EC key pair (the private key stays in IdentityHub's vault),
the DID document with that key and his credential service, and an **STS account**. The answer holds the STS client
secret (Dave's connector would need it) and Dave's own API key for the Identity API.
""")
request("02-Onboard", 2, "Publish Dave's DID", "POST", "{{identity_api}}/participants/{{dave_ctx}}/dids/publish",
        headers=SU, body='{ "did": "{{dave_did}}" }',
        before=need("dave_ctx", "No participant yet: send 02-Onboard/01 first."),
        tests='test("published (204)", function () { expect(res.getStatus()).to.equal(204); });',
        docs="**What:** a DID document is resolvable only once it is **published**.")
request("02-Onboard", 3, "Dave's DID document resolves", "GET", "{{did_web}}/{{dave_ctx}}/did.json", headers=[HOST_IH],
        tests='''const doc = res.getBody() || {};
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("id is Dave's DID", function () { expect(doc.id).to.equal(bru.getVar("dave_did")); });
test("Dave's public key", function () { expect(doc.verificationMethod[0].id).to.equal(bru.getVar("dave_did") + "#key-1"); });''',
        docs="**What:** from now on anyone can check what Dave signs.")
request("02-Onboard", 4, "Dave's STS issues tokens", "POST", "{{sts}}",
        form=sts_form("{{dave_did}}", "{{dave_sts_secret}}", "{{provider_did}}"),
        tests=JWT + '''
const c = claims((res.getBody() || {}).access_token);
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("iss = sub = Dave, audience Bob", function () {
  expect(c.iss).to.equal(bru.getVar("dave_did"));
  expect(c.aud).to.equal(bru.getEnvVar("provider_did"));
});''',
        docs="**What:** Dave's STS account works: his connector could now sign DSP requests.")
request("02-Onboard", 5, "Dave becomes a holder at the issuer", "POST", "{{issuer_admin}}/holders", headers=SU,
        body='{ "holderId": "{{dave_holder_id}}", "did": "{{dave_did}}", "name": "Dave", "properties": {} }',
        tests='test("registered (201)", function () { expect(res.getStatus()).to.equal(201); });',
        docs="""
**Who:** the operator → IssuerService admin API (`POST /v1/participants/issuer/holders`).

**What:** the issuer answers DCP credential requests only from holders it knows (03-Refusals/06 shows the refusal).
""")
request("02-Onboard", 6, "Dave requests a MembershipCredential", "POST",
        "{{identity_api}}/participants/{{dave_ctx}}/credentials/request", headers=SU,
        body='''{
  "issuerDid": "{{issuer_did}}",
  "credentials": [ { "format": "VC2_0_JOSE", "type": "MembershipCredential", "id": "membership-credential" } ]
}''',
        tests='''const loc = res.getHeader("location") || "";
test("accepted (201)", function () { expect(res.getStatus()).to.equal(201); });
test("Location names the holder's request id", function () { expect(loc).to.match(/credentials\\/request\\/[0-9a-f-]+$/); });
bru.setVar("dave_holder_pid", loc.slice(loc.lastIndexOf("/") + 1));''',
        docs="""
**Who:** the operator, for Dave → IdentityHub (`POST /v1/participants/<dave>/credentials/request`), which sends a DCP
`CredentialRequestMessage` to the issuer, signed with Dave's key.

**What:** asynchronous: IdentityHub keeps a **holder request** (its id is in `Location`), the issuer an **issuance
process**. Normally the issuer then delivers the credential to Dave's credential service.
""")
request("02-Onboard", 7, "The issuer approves, but has no claims for Dave", "POST",
        "{{issuer_admin}}/issuanceprocesses/query", headers=SU,
        body='''{ "filterExpression": [ { "operandLeft": "holderPid", "operator": "=", "operandRight": "{{dave_holder_pid}}" } ] }''',
        before=need("dave_holder_pid", "No credential request yet: send 02-Onboard/06 first."),
        after='''// the issuer works asynchronously: ask until the process is APPROVED (or delivered), up to 10 times
let rows = res.getBody() || [];
for (let i = 0; i < 10 && !(rows[0] && ["APPROVED", "DELIVERED"].indexOf(rows[0].state) >= 0); i++) {
  await bru.sleep(1000);
  const r = await bru.sendRequest({
    method: "POST",
    url: bru.getEnvVar("issuer_admin") + "/issuanceprocesses/query",
    headers: { "X-Api-Key": bru.getEnvVar("super_user_key"), "Content-Type": "application/json" },
    data: { filterExpression: [ { operandLeft: "holderPid", operator: "=", operandRight: bru.getVar("dave_holder_pid") } ] }
  });
  rows = (r && r.data) || [];
}
bru.setVar("dave_process", JSON.stringify(rows[0] || {}));''',
        tests='''const p = JSON.parse(bru.getVar("dave_process") || "{}");
test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("the issuer has a process for Dave's request", function () { expect(p.holderId).to.equal(bru.getVar("dave_holder_id")); });
test("APPROVED, not DELIVERED", function () { expect(p.state).to.equal("APPROVED"); });
test("with no attested claims", function () { expect(p.claims).to.eql({}); });''',
        docs="""
**Who:** the operator → IssuerService admin API (`POST /v1/participants/issuer/issuanceprocesses/query`).

**What:** the issuer accepted the request and ran its **attestation**: the database attestation looks up Dave's row in
`custom_attestation_claims` and finds none, so the claims are empty. The credential definition maps `holder_identifier`
and `member_of` into the credential and marks them required, so the issuer cannot build the credential. The process
stays `APPROVED` and is retried.

**Finding:** IssuerService 1.0 approves a request whose attestation found nothing, instead of rejecting it; the holder is
not told and keeps waiting (08).
""")
request("02-Onboard", 8, "Dave's wallet stays empty", "GET", "{{identity_api}}/participants/{{dave_ctx}}/credentials",
        headers=SU,
        after='''const r = await bru.sendRequest({
  method: "GET",
  url: bru.getEnvVar("identity_api") + "/participants/" + bru.getVar("dave_ctx") + "/credentials/request/" + bru.getVar("dave_holder_pid"),
  headers: { "X-Api-Key": bru.getEnvVar("super_user_key") }
});
bru.setVar("dave_request_status", (r && r.data && r.data.status) || "");''',
        tests='''test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("no credential", function () { expect(res.getBody()).to.eql([]); });
test("Dave's request is still REQUESTED", function () { expect(bru.getVar("dave_request_status")).to.equal("REQUESTED"); });''',
        docs="""
**What:** no credential without attested claims. Dave's request stays `REQUESTED`: IdentityHub has not heard back.
""")
request("02-Onboard", 9, "Dave's BPN in BDRS", "POST", "{{bdrs_mgmt}}", headers=[("X-Api-Key", "{{bdrs_api_key}}")],
        body='{ "bpn": "{{dave_bpn}}", "did": "{{dave_did}}" }',
        tests='test("stored (204)", function () { expect(res.getStatus()).to.equal(204); });',
        docs="""
**Who:** the operator → BDRS management API (`POST /api/management/bpn-directory`).

**What:** maps Dave's BPN to his DID, so policies with his BPN can be resolved.
""")
request("02-Onboard", 10, "BDRS resolves Dave's BPN for Bob", "GET", "{{bdrs_directory}}",
        headers=[("Authorization", "Bearer {{bob_vp}}")],
        before=fresh_bob_vp(),
        tests='''test("status 200", function () { expect(res.getStatus()).to.equal(200); });
test("Dave's BPN → Dave's DID", function () { expect((res.getBody() || {})[bru.getVar("dave_bpn")]).to.equal(bru.getVar("dave_did")); });''',
        docs="**What:** Bob's connector would now find Dave's DID by his BPN, through the same directory call as 01/08. Bob's presentation lives 60 s: the pre-request script gets a new one when it has expired.")

# ---------------------------------------------------------------------------------------------------------------- 03
folder("03-Refusals", 4, """
# 03 · Refusals: what must **not** work

| Request | Expected |
|---|---|
| IdentityHub admin API without the key, with a wrong key | 401 |
| STS with a wrong client secret | 401 `invalid_client` |
| presentation query without a token | 401 |
| Dave's token at Bob's credential service | 401 |
| a credential request from a participant the issuer does not know | request `ERROR` (issuer answered 401) |
| BDRS directory without a presentation, with a made-up one | 401 |
| a DID nobody published | 404 |
""")
request("03-Refusals", 1, "IdentityHub admin API without the key", "GET", "{{identity_api}}/participants",
        after='''// bru.sendRequest throws on an error status: the status is in the error
let status = "";
try {
  const r = await bru.sendRequest({
    method: "GET",
    url: bru.getEnvVar("identity_api") + "/participants",
    headers: { "X-Api-Key": "c3VwZXItdXNlcg==.d3Jvbmc=" }
  });
  status = String(r.status);
} catch (e) {
  status = String((e.response && e.response.status) || (String(e.message).match(/status code (\\d+)/) || [])[1] || "");
}
bru.setVar("wrong_key_status", status);''',
        tests='''test("401 without a key", function () { expect(res.getStatus()).to.equal(401); });
test("401 with the super-user's name and a wrong secret", function () { expect(bru.getVar("wrong_key_status")).to.equal("401"); });''',
        docs="**What:** the Identity API manages keys and credentials: no key, or a wrong one, gets nothing.")
request("03-Refusals", 2, "STS refuses a wrong secret", "POST", "{{sts}}",
        form=sts_form("{{provider_did}}", "not-the-secret", "{{consumer_did}}"),
        tests='''test("401", function () { expect(res.getStatus()).to.equal(401); });
test("invalid_client", function () { expect(res.getBody().error).to.equal("invalid_client"); });''',
        docs="**What:** nobody signs tokens in Bob's name without his client secret.")
request("03-Refusals", 3, "A presentation query needs a token", "POST",
        "{{credentials_api}}/participants/provider/presentations/query", body=QUERY,
        tests='''test("401", function () { expect(res.getStatus()).to.equal(401); });
test("Authorization header missing", function () { expect(JSON.stringify(res.getBody())).to.contain("Authorization header missing"); });''',
        docs="**What:** Bob's credentials are presented only to callers with a token.")
request("03-Refusals", 4, "Dave's token does not open Bob's credentials", "POST",
        "{{credentials_api}}/participants/provider/presentations/query",
        headers=[("Authorization", "Bearer {{dave_query_token}}")], body=QUERY,
        before=need("dave_sts_secret", "Dave is not onboarded yet: run 02-Onboard first.") + f'''
// Dave asks his STS for an access token to his own credential service and wraps it, as in 01/05-06
const outer = {sts_call('bru.getVar("dave_did")', 'bru.getVar("dave_sts_secret")', 'bru.getVar("dave_did")',
                         [("bearer_access_scope", 'bru.getEnvVar("membership_scope")')])};
''' + JWT + f'''
const query = {sts_call('bru.getVar("dave_did")', 'bru.getVar("dave_sts_secret")', 'bru.getVar("dave_did")',
                         [("token", "claims(outer).token")])};
bru.setVar("dave_query_token", query);''',
        tests='''test("401", function () { expect(res.getStatus()).to.equal(401); });
test("the ID token does not verify for Bob", function () { expect(JSON.stringify(res.getBody())).to.contain("ID token verification failed"); });''',
        docs="""
**What:** Dave holds a perfectly valid token, but for **his own** credential service. Bob's credential service checks
audience and access token and refuses it: a participant reads another one's credentials only with an access token that
participant's STS issued.
""")
request("03-Refusals", 5, "The issuer refuses a holder it does not know", "POST",
        "{{identity_api}}/participants/{{eve_ctx}}/credentials/request", headers=SU,
        body='''{
  "issuerDid": "{{issuer_did}}",
  "credentials": [ { "format": "VC2_0_JOSE", "type": "MembershipCredential", "id": "membership-credential" } ]
}''',
        before=need("eve_ctx", "No run ids yet: run 02-Onboard first.") + '''
// Eve gets a participant context and a published DID, but is never registered at the issuer
const su = { "X-Api-Key": bru.getEnvVar("super_user_key"), "Content-Type": "application/json" };
const did = bru.getVar("eve_did"), ctx = bru.getVar("eve_ctx");
await bru.sendRequest({ method: "POST", url: bru.getEnvVar("identity_api") + "/participants", headers: su, data: {
  participantContextId: ctx, did: did, active: true, provisionStsAccount: true,
  keys: [ { keyId: did + "#key-1", privateKeyAlias: ctx + "-private-key", keyGeneratorParams: { algorithm: "EC", curve: "secp256r1" }, active: true } ],
  serviceEndpoints: [ { id: "credential-service", type: "CredentialService", serviceEndpoint: "http://identityhub:7082/api/credentials/v1/participants/" + ctx } ]
} });
await bru.sendRequest({ method: "POST", url: bru.getEnvVar("identity_api") + "/participants/" + ctx + "/dids/publish", headers: su, data: { did: did } });''',
        after='''const loc = res.getHeader("location") || "";
const pid = loc.slice(loc.lastIndexOf("/") + 1);
let status = "";
for (let i = 0; i < 15 && ["ERROR", "ISSUED"].indexOf(status) < 0; i++) {
  await bru.sleep(1000);
  const r = await bru.sendRequest({
    method: "GET",
    url: bru.getEnvVar("identity_api") + "/participants/" + bru.getVar("eve_ctx") + "/credentials/request/" + pid,
    headers: { "X-Api-Key": bru.getEnvVar("super_user_key") }
  });
  status = (r && r.data && r.data.status) || "";
}
bru.setVar("eve_request_status", status);''',
        tests='''test("IdentityHub accepts the request (201)", function () { expect(res.getStatus()).to.equal(201); });
test("the issuer refuses it: request in ERROR", function () { expect(bru.getVar("eve_request_status")).to.equal("ERROR"); });''',
        docs="""
**What:** Eve has keys and a published DID, but the issuer never registered her as a holder. The issuer answers her DCP
credential request with 401 and IdentityHub marks the request `ERROR`. (Dave, a known holder without claims, is
approved instead: 02/07.)
""")
request("03-Refusals", 6, "BDRS needs a presentation", "GET", "{{bdrs_directory}}",
        tests='test("401", function () { expect(res.getStatus()).to.equal(401); });',
        docs="**What:** the BPN-DID directory is for Catena-X members only.")
request("03-Refusals", 7, "BDRS refuses a made-up presentation", "GET", "{{bdrs_directory}}",
        headers=[("Authorization", "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJpc3MiOiJkaWQ6d2ViOm1hbGxvcnkiLCJ0eXBlIjoiVmVyaWZpYWJsZVByZXNlbnRhdGlvbiJ9.")],
        tests='test("401", function () { expect(res.getStatus()).to.equal(401); });',
        docs="**What:** an unsigned token that claims to be a presentation is refused.")
request("03-Refusals", 8, "A DID nobody published does not resolve", "GET", "{{did_web}}/nobody-{{run_id}}/did.json",
        headers=[HOST_IH],
        tests='test("404", function () { expect(res.getStatus()).to.equal(404); });',
        docs="**What:** IdentityHub serves only published DID documents.")

# ---------------------------------------------------------------------------------------------------------------- 04
folder("04-Cleanup", 5, """
# 04 · Cleanup: Dave and Eve leave

Dave's issuance process stays at the issuer until it gives up (its retries end after 80 attempts).
""")
request("04-Cleanup", 1, "Remove Dave's BPN from BDRS", "DELETE", "{{bdrs_mgmt}}/{{dave_bpn}}",
        headers=[("X-Api-Key", "{{bdrs_api_key}}")],
        tests='test("removed (204)", function () { expect(res.getStatus()).to.equal(204); });',
        docs="**What:** Dave's BPN no longer resolves.")
request("04-Cleanup", 2, "Remove Dave as a holder", "DELETE", "{{issuer_admin}}/holders/{{dave_holder_id}}", headers=SU,
        tests='test("removed (204)", function () { expect(res.getStatus()).to.equal(204); });',
        docs="""
**What:** the issuer forgets Dave. (Holder ids that contain `%3A`, like a DID, cannot be deleted through the API: the
web server refuses the encoded path. That is why Dave's holder id is not his DID.)
""")
for seq, (var, who) in enumerate([("dave_ctx", "Dave"), ("eve_ctx", "Eve")], 3):
    request("04-Cleanup", seq, f"Delete {who}'s participant context", "DELETE", "{{identity_api}}/participants/{{" + var + "}}",
            headers=SU, tests='test("deleted (204)", function () { expect(res.getStatus()).to.equal(204); });',
            docs=f"**What:** {who}'s keys, DID document and STS account are gone.")

# ---------------------------------------------------------------------------------------------------------------- env
env = [("identity_api", "http://127.0.0.1:17081/api/identity/v1"), ("credentials_api", "http://127.0.0.1:17082/api/credentials/v1"),
       ("did_web", "http://127.0.0.1:17083"), ("sts", "http://127.0.0.1:17084/api/sts/token"),
       ("issuer_admin", "http://127.0.0.1:10013/api/admin/v1/participants/issuer"), ("issuer_did_web", "http://127.0.0.1:10016"),
       ("issuer_did", "did:web:issuerservice%3A10016:issuer"),
       ("bdrs_mgmt", "http://127.0.0.1:18581/api/management/bpn-directory"),
       ("bdrs_directory", "http://127.0.0.1:18582/api/directory/bpn-directory"),
       ("super_user_key", "c3VwZXItdXNlcg==.c3VwZXItc2VjcmV0LWtleQo="), ("bdrs_api_key", "password"),
       ("provider_did", "did:web:identityhub%3A7083:provider"), ("provider_bpn", "BPNL000000000001"),
       ("consumer_did", "did:web:identityhub%3A7083:consumer"), ("consumer_bpn", "BPNL000000000002"),
       ("partner_did", "did:web:identityhub%3A7083:partner"), ("partner_bpn", "BPNL000000000003"),
       ("membership_scope", "org.eclipse.dspace.dcp.vc.type:MembershipCredential:read")]
os.makedirs(os.path.join(OUT, "environments"), exist_ok=True)
with out(os.path.join(OUT, "environments", "edc10-local.yml")) as f:
    f.write("# local test values only (stack.sh's super-user key and BDRS key)\nvariables:\n"
            + "".join(f"  - name: {k}\n    value: {v}\n" for k, v in env))

sweep()
