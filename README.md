# Tractus-X EDC 1.0 Onboarding and Identity (Bruno)

The identity layer under the Tractus-X connectors on **Eclipse EDC 1.0.0-RC8**: **IdentityHub 1.0** (participant
contexts, DID documents, the Secure Token Service, the DCP credential service), the **IssuerService 1.0** (DCP
issuance) and **BDRS** (BPN → DID). Bob shows how a participant proves who he is; the operator onboards a new
participant, Dave; the refusals show what must not work. 33 requests, 80 tests, all passing on the local stack.

Why it matters: every catalog request, negotiation and transfer of the connectors starts with this layer. Bob's
connector asks Alice's credential service for a presentation (DCP), checks it against the issuer's DID, and maps
BPNs to DIDs with BDRS. When a contract fails with "not authorized", the cause is usually here.

It runs against [`edc-1.0-stack`](https://github.com/ma3u/tractusx-edc10-stack). All keys and secrets are local test
values.

## Start

```bash
cd ../../edc-1.0-stack && ./stack.sh up && cd -       # about 2 minutes
tools/sync-secrets.sh                                  # after every stack.sh up
bru run --env edc10-local --sandbox safe -r            # about 5 s
```

`tools/sync-secrets.sh` writes Bob's STS client secret into `.env` (git ignores it): `stack.sh up` creates a new one
every time. Bruno reads it as `{{process.env.PROVIDER_STS_SECRET}}`.

In the Bruno app (3.x): open this folder as a collection, select the environment **edc10-local**, then
**Runner → Run**, or send the requests in order. Every request explains itself in its **Docs** tab; **Tests** shows
what it checked. The collection's *Overview* has the words (DID, participant context, STS, DCP, VP, BDRS) and the acronyms of all collections.

## The folders

| Folder | Requests | What it shows |
|---|---|---|
| `00-Preflight` | 3 | IdentityHub, the issuer and BDRS know Bob, Alice and Charlie |
| `01-Identity` | 8 | Bob's DID document, his wallet (three VCDM 2.0 JOSE credentials), the issuer's DID and records, an STS token, a DCP presentation query, the BDRS directory with Bob's presentation |
| `02-Onboard` | 10 | Dave, new every run: participant context, DID published and resolvable, STS, holder at the issuer, credential request (approved without claims, so no credential), BPN in BDRS |
| `03-Refusals` | 8 | admin API without or with a wrong key, STS with a wrong secret, presentation query without or with another participant's token, an unknown holder, BDRS without or with a made-up presentation, an unpublished DID |
| `04-Cleanup` | 4 | Dave and Eve removed from BDRS, the issuer and IdentityHub |

`01-Identity` needs nothing but the stack; `03-Refusals` and `04-Cleanup` use Dave from `02-Onboard`.

## Tags: run a part of it

The Runner has **Include tags** and **Exclude tags**; the CLI has `--tags` and `--exclude-tags`. These run on their own
and pass:

| You want | Runner | CLI | Requests |
|---|---|---|---|
| Is the identity layer up? | include `smoke` | `--tags=smoke` | 3 |
| How a participant proves who he is | include `identity` | `--tags=identity` | 8 |
| Both | include `smoke`, `identity` | `--tags=smoke,identity` | 11 |
| Everything but the refusals | exclude `negative` | `--exclude-tags=negative` | 22 |

| Tag | Meaning |
|---|---|
| `smoke`, `identity`, `onboard`, `cleanup` | the folders 00, 01, 02, 04 |
| `positive` / `negative` | it must work / it must be refused (03, and the two checks in 02 that Dave gets no credential) |
| `identityhub`, `issuer`, `bdrs`, `sts`, `dcp`, `did` | the component the request talks to |

## Auth

| Service | Key | Where it is set |
|---|---|---|
| IdentityHub Identity API, IssuerService admin API | `X-Api-Key: {{super_user_key}}` | once, on the collection (*Collection settings → Auth*); folders and requests inherit it |
| BDRS management API | `X-Api-Key: {{bdrs_api_key}}` | the request's own *Auth* |
| STS | client id and secret (form body) | the request body; Bob's secret from `.env` |
| DCP credential service, BDRS directory | `Authorization: Bearer <token or presentation>` | the request's headers, from earlier steps |
| DID documents | none | |

The refusals that test a missing or wrong key set it as a plain header (or none), so they do not inherit the right one.

## The environment

`environments/edc10-local.yml`, all on `127.0.0.1`:

| Variable | Port | What |
|---|---|---|
| `identity_api` | 17081 | IdentityHub Identity API (participants, keys, DIDs, credentials) |
| `credentials_api` | 17082 | IdentityHub DCP credential service (presentation query) |
| `did_web` | 17083 | the participants' `did:web` documents |
| `sts` | 17084 | Secure Token Service |
| `issuer_admin`, `issuer_did_web` | 10013, 10016 | IssuerService admin API, the issuer's DID |
| `bdrs_mgmt`, `bdrs_directory` | 18581, 18582 | BDRS management and directory |

## Change it

The request files are **generated**: edit `tools/generate.py`, then `python3 tools/generate.py .` (it writes only what
changed and removes what it no longer writes). Tags: `FOLDER_TAGS`, `NEGATIVE`, `COMPONENTS`. The *Overview* is
`opencollection.yml`.

The OpenAPI specs of IdentityHub (Identity, Credentials, Presentation API 1.0.0), IssuerService (Issuer Admin and
Issuer API 1.0.0) and BDRS are in the [Bruno workspace](https://github.com/ma3u/tractusx-bruno-workspace) (`specs/`): open it with *Open Workspace* and they show in the **API Specs** panel.

## Troubleshooting

| Symptom | Fix |
|---|---|
| STS answers 401 | Bob's secret changed with `stack.sh up`: `tools/sync-secrets.sh` |
| BDRS answers 401 in 01/08 or 02/10 | Bob's presentation lives 60 s; both requests fetch a new one before they run. If it still fails, the STS secret is old: `tools/sync-secrets.sh` |
| BDRS does not know the BPNs | BDRS was recreated: `./stack.sh bdrs` in the stack |
| `02-Onboard` fails because Dave exists | an earlier run stopped half way: send `04-Cleanup` |
| connection refused | `stack.sh up`; environment `edc10-local` |

## The other collections

Read this one first, then [data exchange](https://github.com/ma3u/tractusx-edc10-data-exchange) (one exchange, step
by step) and the [Industry Core](https://github.com/ma3u/tractusx-edc10-industry-core) (the twins and the standards).

## License

Apache-2.0. Local test values only; do not reuse them anywhere else.
