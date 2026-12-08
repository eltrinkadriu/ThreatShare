# ThreatShare — Architecture

Status: **Phases 0–6 implemented** (PoC). This document records the exact external service versions,
the integration contract as verified against running services, and the publishing, sharing and
verification design (§7–§9). Anything marked *observed* was
confirmed by `scripts/bcbcti-smoke.ts`; evidence files are in `docs/evidence/`.

## 1. Components

```text
 Browser (untrusted)
   │  HTTPS, Supabase JWT
   ▼
 apps/web  React + Vite + Tailwind ──/api proxy──►  apps/api  Fastify + TypeScript
                                                     │  auth / RBAC / review / sharing / publication worker
                                                     │
              ┌──────────────────────────────────────┼─────────────────────────────┐
              ▼                                      ▼                             ▼
   Supabase Postgres + Auth (hosted)     packages/bcbcti-client           packages/verifier
   RLS = second protection layer         TAXII 2.1 client only            Registry API + chain reads
                                                     │                             │
 ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ private network (127.0.0.1 / docker bridge) ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─
                                                     ▼                             ▼
                                         BCBCTI :8080 (no auth) ──► Registry API / DCAP.Web :6060 (no auth)
                                                                                   │
                                                                                   ▼
                                                                   Anvil :8545 (local) / Etherlink Shadownet
```

Boundaries:
- Only `packages/bcbcti-client` constructs TAXII URLs. Only `packages/verifier` reads the Registry API and the chain.
- The web app never calls BCBCTI, the Registry API or the chain.
- BCBCTI and DCAP.Web have no authentication; all ports are bound to `127.0.0.1` (see `infra/compellio/docker-compose.yml`).

## 2. Service versions (pinned / observed 2026-12-07)

| Service | Image | Notes |
|---|---|---|
| BCBCTI | `ghcr.io/compellio/bcbcti:v1.0.0-rc.3` | release candidate, released 2026-10-09 |
| Registry API | `ghcr.io/compellio/dcap-web:latest` | DCAP.Web, repo `master` last pushed 2026-12-01 |
| Chain (local) | `ghcr.io/foundry-rs/foundry:stable` (anvil) | chain id 31337 |

Required BCBCTI settings for DCAP.Web: `BCBCTI__Ingestion__MaxConcurrentIngestions=1`
(DCAP.Web cannot register concurrently). `BCBCTI__Ingestion__ReconciliationFrequency`
defaults to **30 minutes**; set to `00:00:05` locally so status completes in seconds.

## 3. BCBCTI TAXII 2.1 contract (API root `/api`)

| Method | Path | Use |
|---|---|---|
| GET | `/taxii2/` | discovery |
| POST | `/api/collections/default/objects` | submit envelope `{objects:[…]}` → **202** + status |
| GET | `/api/status/{id}` | `status` is only `complete` or `pending`; failures via `failure_count`/`failures[].message` |
| GET | `/api/collections/default/manifest` | `x_bcbcti_registry_tar_id`, `x_bcbcti_registry_receipt_id`, `x_bcbcti_registry_version_id` |
| GET | `/api/collections/default/objects` | stored objects (only after registration completes) |

- Headers: `Content-Type` and `Accept: application/taxii+json;version=2.1`.
- No GET-by-object-id, no `match[]` filter: lookups page through the manifest with `added_after` + `X-TAXII-Date-Added-Last`.
- Each STIX object in an envelope becomes **its own TAR**.
- *Observed:* status went `pending` → `complete` within one 3 s poll interval.
- *Observed:* identical resubmission → `failure_count: 1`, message `"duplicate object"`, no new manifest record.
- Same STIX id with a newer `modified` → TAR **update** (new registry version on the same TAR id). Submitting a modification while the previous version is still pending fails with `"pending registration"` (BCBCTI docs).

## 4. What gets registered

BCBCTI does **not** put the STIX object in the TAR. For each object it:
1. canonicalizes the object with RFC 8785 (JCS) and stores it at `objects/{base64url(sha256)}.json`;
2. builds a STIX `artifact` pointing to that location with the SHA-256 of the canonical bytes;
3. registers a TAR payload `{"@context","@type":"stixBundle","version":"2.1","bundle":{…artifact…}}`.

*Observed payload (abridged):*
```json
{
  "@context": "urn:tar:...",
  "@type": "stixBundle",
  "version": "2.1",
  "bundle": { "type": "bundle", "id": "bundle--…", "objects": [ {
      "type": "artifact", "id": "artifact--…",
      "url": "http://bcbcti-storage.invalid:80/objects/obwxv1XZeCWKT13oodgGRDA83cjiNwXZ57E9c-MX33Y.json",
      "hashes": { "SHA-256": "obwxv1XZeCWKT13oodgGRDA83cjiNwXZ57E9c+MX33Y=" },
      "mime_type": "application/stix+json;version=2.1" } ] }
}
```

## 5. Verification algorithm (implemented in `packages/verifier`)

1. **TAR check** — fetch the exact payload text `GET /api/v1/TAR/version/raw/{tarId}:{registryVersion}`,
   hash it, compare with `getChecksum(registryVersion − 1)` on the TAR contract at the address in the TAR id
   (`urn:tar:eip155.{chainId}:{address}`).
2. **Artifact check** — require `@type` = `stixBundle` and exactly one `artifact`; compare its `SHA-256`
   with SHA-256(JCS(object being verified)).
3. `verified` only if both pass. Registry 404 / no contract / version beyond `totalVersions()` → `not_registered`.
   Network failures → `unavailable`. Malformed data → `verification_error`. Hash differences → `mismatch`.

### Integration findings (resolved empirically)

| Question | Finding | Evidence |
|---|---|---|
| TAR checksum rule of DCAP.Web | **raw**: SHA-256 of the exact JSON text received, *not* JCS. JCS gives a different digest. Configured via `REGISTRY_CHECKSUM_MODE=raw`. | smoke `checksumRule` |
| On-chain version indexing | Contract versions are **0-based**: registry version N ↔ `getChecksum(N−1)`; `getChecksum(N)` reverts "TAR: version does not exist". | smoke `onChain` |
| Artifact hash encoding | BCBCTI writes `hashes["SHA-256"]` as **standard base64**, not the hex STIX 2.1 expects. The verifier decodes hex/base64/base64url and compares bytes. | smoke `artifactCheck` |
| Does BCBCTI hash what we sent? | Yes: SHA-256(JCS(submitted object)) equals the artifact digest, and the copy returned by the objects endpoint canonicalizes identically. | smoke `artifactCheck` |
| Profile id | Literal placeholder `"urn:tar:..."`; `@type` is `stixBundle` (docs say `StixBundle`). Verifier compares case-insensitively. | smoke payload |

### Open questions

- The Compellio Gateway (hosted Registry API) is documented to use JCS; if it is used instead of DCAP.Web, switch `REGISTRY_CHECKSUM_MODE=jcs` and re-run the smoke test.
- Etherlink Shadownet: chain id `127823`, RPC `https://node.shadownet.etherlink.com` (verified 8 Dec 2026; `rpc.shadownet.etherlink.com` does not respond). Runs use a funded test-only wallet; see `infra/compellio/docker-compose.shadownet.yml`.
- The base64 artifact hash and the `urn:tar:...` placeholder look like BCBCTI rc issues worth reporting to Compellio.

## 6. Privacy notes

- The TAR payload (artifact URL + digest) is readable by anyone who can reach the Registry API; the STIX object itself stays in BCBCTI storage.
- The digest covers the whole STIX object (random UUID + timestamps), so it is not practical to guess a low-entropy indicator from it. The storage URL is derived from the same digest.
- BCBCTI collections have no access control: any client that can reach BCBCTI can list every object. Only intelligence approved for the collection's real audience may be published there (spec §5.2, §8.3).

## 7. Publishing state machine (Phase 3)

```text
POST /threats/:id/publish ──► ts_request_publication ──► publications(queued) ─┐
                                                                                │  PublicationWorker (in the API process)
           ┌────────────────────────────────────────────────────────────────────┘  ts_claim_publications: lease, FOR UPDATE SKIP LOCKED
           ▼
  submitAttempts > 0 ? look up manifest first (crash recovery, no double submit)
           │
           ▼
  TAXII POST envelope{indicator} ──202──► submitted(taxiiStatusId) ──poll /status──► complete
           │                                                                         │
           │ failures[]: "pending registration" → retry with backoff                 ▼
           │             "duplicate object"     → resolve via manifest   manifest lookup by STIX id + modified
           │ 4xx → failed(bcbcti_http_error)                                         │
           │ timeout/5xx → retry … failed(bcbcti_unavailable)                         ▼
           ▼                                                        registered(tarId, tarVersion, receiptId)
  bounded polls → failed(poll_timeout | manifest_missing)           report → published (if current version)
```

- Only the STIX **indicator** is submitted, so a publication has exactly one TAR. The stored bundle also
  holds the identity and report objects; recipients receive them through sharing, not through BCBCTI.
- One row per attempt. A partial unique index allows only one live publication (queued, submitted or
  registered) per version. `registered` and `failed` are final, and every transition appends a
  `publication_events` row and an audit event.
- A correction (version n+1, same STIX id, newer `modified`) is published as an update to the **same
  TAR** at registry version n+1. Older versions still verify against their own registry version.
  Observed in `docs/evidence/e2e-2026-12-07T13-39-22-231Z.json`.
- Editing is blocked while a publication for the report is queued or submitted.
- `BCBCTI_PUBLISH_MAX_TLP` (default `green`) caps what can enter the unauthenticated collection.
  TLP:RED can never be published.

## 8. Verification in the app (Phase 4)

`POST /publications/:id/verify` runs the §5 algorithm with the TAR id and registry version from the
publication. It verifies one of three copies:

- the object ThreatShare stored for that version (`threatshare`);
- the copy BCBCTI serves (`bcbcti`);
- a user-supplied object (`provided`), used for the controlled tamper demo.

Results are stored append-only in `verifications`, scoped to the verifying organization. A
publication without a TAR returns `not_registered`, never `verified`.

## 9. Sharing (Phase 5)

- **Sharing groups** are owned by one organization. Other organizations are invited by slug and must
  accept; owners and admins act for their organization.
- **A share points to an exact version.** Sharing a newer version supersedes the older share for that
  group, and revoking a share removes access immediately.
- Recipients never read the publisher's tables directly. They read through `SECURITY DEFINER` functions
  (`list_shared_threats`, `get_shared_threat`, `list_org_publications`, `get_org_publication`), which
  require a live share and strip the internal `sourceNote`. The publication RLS policy for recipients
  uses `private.version_shared_with_me()`.
- TLP:RED reports are never shared. Revoking a report keeps existing shares visible with a revoked
  banner, so recipients learn that they should stop using it.
- Notifications are written for group invitations and joins, newly received shares, and publication results
  (registered or failed). Revocation shows up on the shared report itself; there is no notification for it yet.

## 10. Deployment topology (PoC)

| Component | Where it runs |
|---|---|
| Web (static Vite build) | any static host, or `pnpm dev` on :5173 |
| API + publication worker | Node 22 on the same private network as BCBCTI (:4000) |
| Supabase | hosted project, eu-central-1 |
| BCBCTI, Registry API, chain | docker compose on the API host, bound to 127.0.0.1 |

To run several API instances, set `PUBLICATION_WORKER=false` on all but a few. Leases make concurrent
workers safe in any case.

## 11. Verified end to end

`pnpm e2e` starts the real API with the worker and runs the whole Definition of Done against the real
services. On 2026-12-07 all 42 steps passed. Evidence:
`docs/evidence/e2e-2026-12-07T13-39-22-231Z.json` (TAR
`urn:tar:eip155.31337:0xcf7ed3acca5a467e9e704c703e8d87f634fb0fc9`, version 1, then version 2 after a
correction; stored copy `verified`, tampered copy `mismatch`).
