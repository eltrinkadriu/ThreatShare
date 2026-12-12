# ThreatShare

**Trusted Cyber Threat Intelligence Network** — a proof of concept for BlockJump Open Innovation Challenges 2026, Challenge 03 (Cybersecurity).

> Share cyber threats. Verify their origin. Preserve their history.

ThreatShare lets participating organizations submit, review, share and verify structured threat intelligence. Reports are represented as **STIX 2.1**, published over **TAXII 2.1** to **Compellio BCBCTI**, which registers each object as a Tokenized Asset Record (TAR) through the Compellio Registry API.

A successful verification proves that a copy matches the version that was registered. It does **not** prove that the intelligence is true — analyst confidence and review are separate concerns.

## Live site

https://threatshare-poc.vercel.app — sign in with one of the [demo logins](#demo-logins).

Signing in, submitting, reviewing and sharing run online. Publishing to BCBCTI and verification need
the local Compellio stack (see [Quick start](#quick-start)). The API is on a free plan, so the first
request after a quiet period can take about a minute.

## Status

| Phase | Scope | State |
|---|---|---|
| 0 | Workspace, health checks, private Compellio stack, real smoke test | done — `docs/evidence/phase0-smoke-*.json` |
| 1 | Supabase schema, RLS, auth, organizations | done — migrations applied, `supabase/tests/rls_phase1.sql` |
| 2 | Threat submission, STIX generation, review | done — `rls_phase2.sql`, API tests |
| 3 | BCBCTI publishing state machine (queue, worker, status polling, manifest/TAR) | done — worker tests + real e2e |
| 4 | Integrity verification in the app (stored, BCBCTI and provided copies) | done — real e2e: `verified` / tamper → `mismatch` |
| 5 | Sharing groups, exact-version shares, recipient feed, notifications | done — `rls_phase3_5.sql`, real e2e |
| 6 | Demo seed, e2e script, hardening, docs | done — `docs/evidence/e2e-2026-12-07T13-39-22-231Z.json` |

Real runs on **Etherlink Shadownet** (chain 127823) passed on 8 Dec 2026: `docs/evidence/phase0-smoke-2026-12-08T13-48-03-796Z.json` and `docs/evidence/e2e-2026-12-08T13-49-10-070Z.json`. Start that stack with `pnpm compellio:up:shadownet` (needs a funded test-only wallet in `.env` as `DCAP_PRIVATE_KEY`).

**Demo video:** [watch on Google Drive](https://drive.google.com/file/d/1V6vIZabwbIs08YCcSrXGghpoROnFdlYj/view?usp=sharing), or [download from GitHub](https://github.com/eltrinkadriu/ThreatShare/releases/download/demo-video/ThreatShare_Demo_Video.mp4).

Still open (not code): pilot evidence. No pilot has run yet; see `docs/adoption-plan.md`.

## Repository layout

```text
apps/api                 Fastify + TypeScript REST API
apps/web                 React + Vite + Tailwind dashboard
packages/shared          shared status vocabulary and types
packages/stix            STIX 2.1 builders (indicator patterns, ids, timestamps)
packages/bcbcti-client   the only module that talks TAXII 2.1 to BCBCTI
packages/verifier        TAR payload ↔ on-chain checksum, STIX object ↔ artifact hash
infra/compellio          private local BCBCTI + Registry API (DCAP.Web) + Anvil chain
scripts/bcbcti-smoke.ts  BCBCTI → Registry → chain check against the real stack
scripts/e2e.ts           full Definition-of-Done run through the real API (writes docs/evidence/)
scripts/seed-demo.ts     synthetic demo organizations, users, group and reports
supabase/                migrations and SQL isolation tests
docs/                    architecture, threat model, API, demo script, adoption plan, evidence
```

## Prerequisites

- Node.js ≥ 22 and pnpm 9 (`npm i -g pnpm@9`)
- Docker Desktop (for the local Compellio stack)
- A Supabase project (database and auth)

## Quick start

```bash
pnpm install
cp .env.example .env            # then fill in the Supabase values (see below); Compellio defaults work as is
pnpm compellio:up               # BCBCTI :8080, Registry API :6060, Anvil :8545 — bound to 127.0.0.1 only
pnpm smoke:bcbcti               # real submit → status → manifest → TAR → on-chain verification
pnpm db:migrate                 # needs SUPABASE_DB_URL in .env; applies supabase/migrations
pnpm db:test                    # database isolation/role tests (each rolls back)
pnpm dev                        # API (+ publication worker) on :4000, web on :5173
pnpm test                       # unit tests
pnpm typecheck
pnpm e2e                        # real end-to-end run (stack + Supabase), writes docs/evidence/e2e-*.json
pnpm seed:demo                  # demo data; needs DEMO_PASSWORD (≥ 12 chars) in .env
pnpm seed:fill                  # optional: more reports and a second group, on top of seed:demo
pnpm seed:video                 # cleaner demo data for recording; safe to run between takes
```

Supabase values to set in `.env` (from your project's settings):

| Variable | Used for |
|---|---|
| `SUPABASE_URL`, `SUPABASE_ANON_KEY` | API access as the signed-in user |
| `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY` | sign-in in the web app (same public values) |
| `SUPABASE_SERVICE_ROLE_KEY` | threat writes, the publication worker and seed/e2e scripts; server side only |
| `SUPABASE_DB_URL` | `pnpm db:migrate` and `pnpm db:test` (contains the database password) |

Open http://localhost:5173, create an account, then create or join an organization.

### Demo logins

To try it with ready-made data, set this in your `.env`, then run `pnpm seed:demo`
(with `pnpm dev` running):

```
DEMO_PASSWORD=ThreatShare-demo-2026
```

| Email | Password | Role |
|---|---|---|
| `demo-anna@threatshare-demo.example.test` | `ThreatShare-demo-2026` | Org A analyst (submits) |
| `demo-alice@threatshare-demo.example.test` | `ThreatShare-demo-2026` | Org A owner (reviews) |
| `demo-bob@threatshare-demo.example.test` | `ThreatShare-demo-2026` | Org B owner (receives) |
| `demo-carol@threatshare-demo.example.test` | `ThreatShare-demo-2026` | Org C owner (outside the group) |

These are synthetic accounts, shared by the live site and local setups. Anyone can sign in to them,
so never enter real data. The two-minute walkthrough is in `docs/demo-script.md`.

The e2e and seed scripts use the service-role key directly only to create the synthetic
`*.example.test` users; their other steps go through the API as those users.

## Authentication and authorization (Phase 1)

- Supabase Auth (email + password). The API verifies every access token against the project's
  JWKS (ES256): signature, expiry, issuer, audience `authenticated`. Anon, service-role and
  anonymous-user tokens are rejected.
- The API reads from Supabase **with the caller's own token**, so Postgres RLS applies to those
  reads. The service-role key is used server side for the `ts_*` write functions and the
  publication worker; it never reaches the browser.
- Two layers: the API checks active membership and role first (`apps/api/src/authz.ts`), and the
  database enforces the same rules again in RLS policies and `SECURITY DEFINER` functions
  (`supabase/migrations/`). Clients can only read tables directly; every write that changes
  access goes through a function that checks the caller's role and writes an audit event.
- Roles: `owner` (everything), `admin` (invites and manages analysts/viewers), `analyst`,
  `viewer`. Nobody can change their own membership; an organization keeps at least one owner;
  invitations must be accepted; `verification_status` is platform-controlled.
- Non-members get `404` for another organization's resources, so existence is not revealed.

## Threat reports (Phase 2)

- Indicator types: domain, IPv4, URL (http/https, no credentials), SHA-256. Values are
  normalized (lower-case, IDNA, WHATWG URL form) before storage and duplicate detection.
- `SYNTHETIC_DATA_ONLY=true` (default) accepts only reserved domains (`.test`, `.example`,
  `.invalid`, `example.com`…) and RFC 5737 documentation IPs, so the PoC cannot publish real
  infrastructure.
- Each version stores the exact STIX 2.1 bundle (publisher `identity`, `indicator`, `report`),
  validated by `packages/stix` before it is saved, plus a local SHA-256 of the canonical indicator
  (diagnostic only, not a TAR verification). TLP uses the STIX 2.1 predefined TLP marking
  definitions. The internal source note never goes into STIX.
- Versions and reviews are append-only. Editing creates version n+1 (same STIX id, later
  `modified`) and sends the report back to review.
- Review: analysts/admins/owners, never on a version they wrote (four-eyes). Reject and
  request-changes require a reason. Only `approved`, non-`TLP:RED` reports can be published.
- Duplicate scope: exact normalized indicator within the publishing organization (other
  organizations' reports are never consulted).
- TLP:RED reports are visible only to their author and the organization's analysts, admins and
  owners, never to viewers.
- Writes go through `ts_*` SQL functions executable only by `service_role`; the API calls them
  after verifying the caller, and the functions re-check membership, role and status.

## Publishing to BCBCTI (Phase 3)

- *Publish* queues the current approved version (`202`). A background worker in the API process
  claims queued rows with a lease, submits the STIX **indicator** over TAXII 2.1, polls the status,
  and reads the TAR id, registry version and receipt from the manifest.
- `queued → submitted → registered` or `failed` with an error code. The worker checks the manifest
  before any resubmission, resolves `duplicate object` through the manifest, and retries
  `pending registration`, timeouts and 5xx responses with backoff up to `PUBLICATION_MAX_SUBMIT_ATTEMPTS`.
- Only TLP up to `BCBCTI_PUBLISH_MAX_TLP` (default `green`) is published, because the BCBCTI collection
  has no access control. A correction re-publishes as the next version of the **same TAR**.

## Verification (Phase 4)

- Any member of the publishing or receiving organization can verify a registered publication against
  the stored copy, the copy BCBCTI serves, or a pasted copy (the controlled tamper demo).
- `verified` requires both checks: the TAR payload matches the on-chain checksum, and SHA-256(JCS(object))
  matches the registered artifact hash. Other results are `mismatch`, `not_registered`,
  `unavailable` and `verification_error`. Each result is stored in the verification history.
- Verification proves integrity and registration, not that the intelligence is correct.

## Sharing (Phase 5)

- Owners and admins create sharing groups and invite other organizations by slug. The invited
  organization must accept.
- Analysts and above share the **exact current version** of an approved or published report with a
  group; a later share supersedes it. Shares can be revoked with a reason. TLP:RED is never shared.
- Recipients see the shared version under *Threats → Shared with us*, without the internal source
  note, and can download the STIX bundle and verify it. Organizations outside the group get `404`.

More detail: `docs/architecture.md` (design), `docs/api.md` (routes), `docs/threat-model.md`.

## Environment variables

See `.env.example`. Variables added in Phases 3–6:

| Variable | Default | Purpose |
|---|---|---|
| `PUBLICATION_WORKER` | `true` | run the publication worker inside the API process |
| `BCBCTI_PUBLISH_MAX_TLP` | `green` | most permissive TLP allowed into BCBCTI (`white`, `green` or `amber`) |
| `PUBLICATION_MAX_SUBMIT_ATTEMPTS` | `5` | submit attempts before a publication fails |
| `DEMO_PASSWORD` | — | password for the synthetic demo users (`pnpm seed:demo`) |

## Security notes

- BCBCTI and DCAP.Web have **no authentication**. The compose file binds them to `127.0.0.1`; only the ThreatShare API calls them. Never expose them publicly.
- The Anvil key in `infra/compellio/docker-compose.yml` is Anvil's publicly-known dev key, valid only for the throwaway local chain. Use a dedicated, test-only wallet for Etherlink Shadownet and pass it via an untracked `.env`.
- Use synthetic indicators only (reserved `.test` domains, RFC 5737 documentation IPs).

## Limitations

- ThreatShare is a TAXII **client** of BCBCTI; it does not claim TAXII 2.1 server conformance.
- Verified runs exist on local Anvil (single operator, no independent trust) and on the public **Etherlink Shadownet testnet**, which is a test network, not production.
- BCBCTI and DCAP.Web are unauthenticated release candidates; see `docs/threat-model.md` §6 and the integration findings in `docs/architecture.md`.
- Revoking a report in ThreatShare does not remove its TAR history.
- No MFA or SSO; the worker runs inside the API process.
