# ThreatShare — Threat model

Scope: the proof of concept in this repository: the web app, the API, the hosted Supabase project and
the private local Compellio stack (BCBCTI, the DCAP.Web Registry API and an Anvil chain). It is a
STRIDE-style review of what is built, not of a production deployment.

## 1. Assets

| Asset | Why it matters |
|---|---|
| Threat reports, versions, reviews | Shared intelligence; TLP:AMBER/RED content must not leak |
| Internal `sourceNote` | Can reveal sources and methods; never leaves the publishing organization |
| Organization membership and roles | Decide who can read, review, publish and share |
| Sharing groups and shares | Decide which other organizations see which exact versions |
| Publication records (TAR id, version, receipt) | Link a report version to its on-chain commitment |
| Verification history | Shows which copies were checked and what the result was |
| Audit events | Accountability for every state change |
| Supabase service-role key, DB password | Bypass RLS; full database access |
| Chain signer key (Registry API) | Can write TAR versions |

## 2. Actors

- **Organization members** in four roles: owner, admin, analyst, viewer.
- **Other organizations' members**, including members of the same sharing group and outsiders.
- **Unauthenticated internet clients** that can reach the web app and API.
- **Anyone who can reach BCBCTI or the Registry API.** Both have no authentication.
- **Operators** with the service-role key or database access.

## 3. Trust boundaries

```text
browser ──(JWT)──► API ──(user JWT: RLS)──────► Supabase Postgres
                     │──(service role: ts_* functions only)──►
                     │
                     └──(private network)──► BCBCTI ─► Registry API ─► chain
recipient verifier ──────────────────────────► Registry API (read) + chain RPC (read)
```

1. **Browser → API.** The browser is untrusted. Every request carries a Supabase access token. The API
   verifies it against JWKS and checks membership and role itself.
2. **API → database.** Reads run with the caller's JWT, so RLS applies. Writes go through
   `SECURITY DEFINER` functions. The `ts_*` functions can be executed only by `service_role` and take
   the API-verified actor id; the sharing functions use `auth.uid()`. Every function checks role and
   state again: the second layer.
3. **API → BCBCTI.** BCBCTI is trusted only to forward what it receives. It is reachable only from
   the API host (`127.0.0.1` bindings).
4. **Verifier → Registry API and chain.** The chain is the root of trust. The Registry API payload is
   accepted only if its hash equals the on-chain checksum.

## 4. Threats and mitigations

| # | STRIDE | Threat | Mitigation in this PoC | Tested by |
|---|---|---|---|---|
| T1 | Spoofing | Forged or replayed token; anon/service key used as a user token | JWKS signature, `exp`, `iss`, `aud=authenticated`; anon/service/anonymous tokens rejected | `apps/api/test` auth tests |
| T2 | Elevation | Analyst promotes themself, or the last owner is removed | SQL functions forbid self-change, keep one active owner; admins manage analysts/viewers only | `supabase/tests/rls_phase1.sql` |
| T3 | Info disclosure | Org C reads Org A's reports by guessing ids | RLS on every table; non-members get `404`; recipients read only through functions limited to live shares | `rls_phase3_5.sql`, e2e "Org C denied" |
| T4 | Info disclosure | Recipient sees `sourceNote` or a later unshared version | Shares point to an exact version; the shared view strips `sourceNote`; newer versions need a new share | `rls_phase3_5.sql`, `sharing-verify.test.ts` |
| T5 | Info disclosure | TLP:RED or AMBER reaches the unauthenticated BCBCTI collection | Never publish or share TLP:RED; publishing is capped at `BCBCTI_PUBLISH_MAX_TLP` (default `green`), enforced in the API and SQL | unit + SQL tests |
| T6 | Tampering | A copy is modified after registration | Verification recomputes SHA-256(JCS(object)), compares it with the TAR artifact digest, and checks the TAR payload against the on-chain checksum | e2e tamper step → `mismatch` |
| T7 | Tampering | Registry API serves a modified TAR payload | The payload hash must equal `getChecksum(version−1)` on chain | verifier unit tests |
| T8 | Tampering | Reports, reviews, audit or verifications rewritten | Versions, reviews, publication events, verifications and audit are append-only (no update/delete grants) | SQL tests |
| T9 | Repudiation | "I didn't approve that" | Four-eyes review (author cannot review) and an audit event per action with the actor id | SQL tests |
| T10 | Tampering / DoS | Double submission, or a worker crash while a publication is in flight | One live publication per version (partial unique index); leased claims (`for update skip locked`); the manifest is checked before resubmitting; duplicate failures are resolved through the manifest | `publication-worker.test.ts` |
| T11 | Spoofing | A "verified" result shown without a chain check | `verified` only when both checks pass; no TAR → `not_registered`; network failures → `unavailable` | verifier + route tests |
| T12 | Injection | SQL injection, XSS through report fields | Parameterized PostgREST/RPC calls; zod validation; React escapes output; reference URLs are shown as text and never fetched | unit tests |
| T13 | SSRF | API fetches attacker-controlled URLs | The API fetches only configured BCBCTI, Registry API and RPC URLs. The TAR id selects the contract, but the RPC endpoint is fixed | code review |
| T14 | DoS | Flooding submit, publish, verify or invite | Global rate limit 300/min and tighter limits per route; 256 KB body limit; 64 KB for verification objects; bounded worker polling | config |
| T15 | Info disclosure | Error text leaks schema details | Only messages marked `hint='ts'` in our own SQL functions are forwarded; others become generic messages | code review (`apps/api/src/errors.ts`) |
| T16 | Info disclosure | Secrets in the repo or bundle | `.env` is git-ignored; the web bundle gets only `VITE_*` public values; the service-role key is server-side only | review |
| T17 | Misuse | Real IOCs of third parties published in a demo | `SYNTHETIC_DATA_ONLY=true` allows only reserved domains and RFC 5737 IPs | unit tests |

## 5. Trust assumptions

- Supabase Auth and Postgres enforce RLS and function grants correctly.
- The chain is honest for the chosen network. Locally, Anvil is a single-operator chain: it shows the
  mechanism but gives **no** independent trust. Etherlink Shadownet would be the next step.
- Whoever controls the Registry API signer can register new TAR versions. Verification proves that a
  copy matches a registered version, not who should have been allowed to register it. Publisher
  identity comes from ThreatShare's records.
- BCBCTI computes the artifact hash over the object it receives. This was confirmed by the smoke test;
  see `architecture.md`.

## 6. Known limitations

- **BCBCTI and DCAP.Web have no authentication.** Anyone on their network can submit objects or read
  the whole collection. They must stay private (127.0.0.1 or a private network); that is why only
  TLP:CLEAR/GREEN goes in by default.
- The TAR payload (artifact URL and digest) is public to anyone who can read the Registry API. The digest
  covers the whole object, including a random UUID and timestamps, so guessing a low-entropy indicator
  from it is not practical.
- Verification proves **integrity and registration**, not truth. Confidence and review are human signals.
- Revocation in ThreatShare does not remove the TAR. The chain history stays; recipients see the
  revoked state in ThreatShare.
- There is one shared BCBCTI collection. Per-organization collections and BCBCTI-level access control
  are out of scope.
- There is no MFA and no SSO, and there is no external penetration test.
- The worker runs inside the API process. With several API instances, leases prevent double work, but
  there is no separate monitoring.
- Several upstream rc issues are documented in `architecture.md` and handled by the verifier: a
  base64 artifact hash and a placeholder profile id.

## 7. Supabase security advisor (2026-12-07)

- **18 × "signed-in users can execute SECURITY DEFINER function"**: this is intentional. These are the
  organization, membership and sharing functions that make up the write and recipient-read API. Each
  one checks `auth.uid()`, active membership, role and state, and the SQL tests cover them. None of the
  service-only `ts_*` functions are flagged; they are not executable by `authenticated`.
- **Leaked password protection disabled**: enable it in the Supabase dashboard (Auth → Passwords)
  before a pilot with real users.
