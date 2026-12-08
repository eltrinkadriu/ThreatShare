# ThreatShare API

Base URL: `http://localhost:4000` (dev). All routes are under `/api/v1`. JSON in, JSON out.

## Authentication

- Every route except `/api/v1/health*` requires `Authorization: Bearer <Supabase access token>`.
- The token is verified against the project's JWKS (signature, expiry, issuer, audience
  `authenticated`). Anon keys, service-role keys and anonymous-user tokens are rejected (`401`).
- The API reads Supabase **with the caller's token**, so Postgres RLS applies to every read. Writes go
  through `SECURITY DEFINER` SQL functions that re-check membership, role and state.
- Most routes act on behalf of one organization, given as `orgId` (query or body). The caller must
  be an **active** member. A non-member gets `404`, so the API does not reveal that the resource exists.

## Errors

```json
{ "error": { "code": "invalid_input", "message": "Request validation failed", "details": [{ "path": "title", "message": "…" }], "requestId": "req-1a" } }
```

| HTTP | code (examples) | When |
|---|---|---|
| 400 | `invalid_input` | zod validation failed, or a SQL function rejected the input (`22023`) |
| 401 | `unauthenticated`, `invalid_token` | missing or invalid/expired token |
| 403 | `forbidden` | member, but the role or state does not allow it (`42501`) |
| 404 | `not_found` | does not exist **or** the caller may not see it (`P0002`); also invalid path ids |
| 409 | `conflict`, `duplicate`, `version_conflict`, `already_published` | state conflict, live duplicate indicator (`23505`), stale `expectedVersion` (`40001`) |
| 429 | `rate_limited` | global 300/min; tighter limits on submit, publish, invite and verify |
| 502 | `database_error` | unexpected database failure (message never forwarded) |
| 503 | `auth_not_configured`, … | a dependency is not configured |

Request bodies are limited to 256 KB; a `provided` verification object to 64 KB.

## Health

| Method | Path | Notes |
|---|---|---|
| GET | `/health` | liveness, no auth |
| GET | `/health/dependencies` | Supabase, BCBCTI, Registry API and chain reachability |

## Users and organizations

| Method | Path | Who | Body / query |
|---|---|---|---|
| GET | `/me` | any user | — |
| GET | `/organizations` | any user | lists the caller's memberships |
| POST | `/organizations` | any user (becomes owner) | `{ name, slug, description?, organizationType }` |
| GET | `/organizations/:orgId` | member | — |
| GET | `/organizations/:orgId/members` | member (emails only for owner/admin) | — |
| POST | `/organizations/:orgId/invitations` | owner/admin | `{ email, role: admin\|analyst\|viewer }` → `201` |
| POST | `/organizations/:orgId/invitation/accept` | invitee | — |
| POST | `/organizations/:orgId/invitation/decline` | invitee | — |
| PATCH | `/organizations/:orgId/members/:memberId` | owner/admin | `{ role?, status?: active\|suspended }` |

## Threat reports

| Method | Path | Who | Notes |
|---|---|---|---|
| GET | `/threats?orgId&status=a,b&severity&indicatorType&q&limit` | member | the organization's own reports (limit ≤ 100) |
| POST | `/threats/preview` | analyst+ | validates, normalizes and returns the STIX bundle without saving |
| POST | `/threats` | analyst+ | creates version 1 → `201` |
| GET | `/threats/:id` | member | report, current version, reviews, audit, `permissions`, `publishBlockers`, `shareBlockers`, `publications`, `shares` |
| GET | `/threats/:id/versions` | member | all versions (append-only) |
| GET | `/threats/:id/stix?version=n` | member | downloads the stored STIX bundle |
| POST | `/threats/:id/versions` | analyst+ | `{ …fields, expectedVersion, changeReason }` → new version, back to review |
| POST | `/threats/:id/review/start` | analyst+, not the author | `submitted` → `under_review` |
| POST | `/threats/:id/review` | analyst+, not the author | `{ version, decision: approved\|rejected\|needs_changes, reason?, confidenceNote? }` |
| POST | `/threats/:id/publish` | analyst+ | queues the current approved version for BCBCTI → `202 { publication }` |
| POST | `/threats/:id/revoke` | owner/admin | `{ reason }`; recipients see a revoked banner |
| POST | `/threats/:id/shares` | analyst+ | `{ groupId }` shares the **current** version → `201 { share }` |
| DELETE | `/threats/:id/shares/:shareId` | analyst+ | `{ reason }` |

Submit body (`orgId` plus the report fields):

```json
{
  "orgId": "75c833ac-…",
  "title": "Credential-phishing domain imitating a webmail login (synthetic)",
  "description": "SYNTHETIC DEMO DATA.",
  "indicatorType": "domain",
  "indicatorValue": "webmail-login.demo.example.test",
  "indicatorCategory": "malicious-activity",
  "confidence": 80,
  "severity": "high",
  "tlp": "green",
  "sourceNote": "internal only — never shared or put into STIX",
  "references": [],
  "firstSeenAt": "2026-12-05T10:00:00Z",
  "expiresAt": "2027-03-05T10:00:00Z"
}
```

`indicatorType` is `domain | ipv4 | url | sha256`. With `SYNTHETIC_DATA_ONLY=true`, only reserved
domains and RFC 5737 documentation addresses are accepted.

Publish rules (`publishBlockers`): the report is `approved` (or `published` with a newer approved
correction), its TLP is at most `BCBCTI_PUBLISH_MAX_TLP` (default `green`, never `red`), it is not
revoked, and no publication for the current version is queued, submitted or registered
(`409 already_published`).

## Publications and verification

| Method | Path | Who | Notes |
|---|---|---|---|
| GET | `/publications?orgId` | member | own publications plus those of versions shared with the organization |
| GET | `/publications/:id?orgId` | member (publisher or recipient) | publication, events, verifications |
| GET | `/publications/:id/history?orgId` | same | events and verifications only |
| POST | `/publications/:id/verify` | same | `{ orgId, source: threatshare\|bcbcti\|provided, object? }` |

Publication response (abridged, real values from `docs/evidence/e2e-2026-12-07T13-39-22-231Z.json`):

```json
{
  "publication": {
    "id": "…",
    "versionNumber": 1,
    "publicationStatus": "registered",
    "stixObjectId": "indicator--aa9400dd-0fe0-4a36-8f80-f633ed030f8f",
    "taxiiStatusId": "…",
    "tarId": "urn:tar:eip155.31337:0xcf7ed3acca5a467e9e704c703e8d87f634fb0fc9",
    "tarVersion": 1,
    "receiptId": "5cbf8fc0-ef27-4773-93d9-7d0444e21e9b",
    "submitAttempts": 1,
    "errorCode": null
  },
  "events": [{ "event": "queued" }, { "event": "submitted" }, { "event": "polled" }, { "event": "registered" }]
}
```

`publicationStatus`: `queued → submitted → registered`, or `failed` with `errorCode`
(`bcbcti_http_error`, `bcbcti_unavailable`, `duplicate_without_manifest`, `poll_timeout`,
`manifest_missing`). `registered` and `failed` are final; a failed publication can be retried with
a new `POST /threats/:id/publish`.

Verify sources:

- `threatshare` — the STIX indicator stored in ThreatShare for that version.
- `bcbcti` — the copy BCBCTI serves from its objects endpoint.
- `provided` — an object pasted by the user (the controlled tamper demo).

```json
{
  "verification": {
    "id": "…",
    "source": "provided",
    "status": "mismatch",
    "tarId": "urn:tar:eip155.31337:0x…",
    "tarVersion": 1,
    "checks": {
      "tarPayloadChecksum": "…", "onChainChecksum": "…", "tarChecksumMatch": true,
      "artifactHash": "…", "objectHash": "…", "artifactHashMatch": false
    }
  }
}
```

`status`: `verified | mismatch | not_registered | unavailable | verification_error`. `verified`
requires both the on-chain TAR checksum check and the artifact hash check. Every result is stored
(append-only) for the organization that ran it.

## Sharing groups

| Method | Path | Who | Body / query |
|---|---|---|---|
| GET | `/sharing-groups?orgId` | member | groups the organization belongs to or is invited to |
| POST | `/sharing-groups` | owner/admin | `{ orgId, name, description?, sharingPolicy? }` → `201` |
| GET | `/sharing-groups/:groupId?orgId` | member of a member org | group, members |
| POST | `/sharing-groups/:groupId/members` | owner/admin of a member org (`invite_only`: owning org only) | `{ orgId, organizationSlug }` invites another organization → `201` |
| POST | `/sharing-groups/:groupId/invitation/accept` | owner/admin of the invited org | `{ orgId }` |
| POST | `/sharing-groups/:groupId/invitation/decline` | owner/admin of the invited org | `{ orgId }` |
| DELETE | `/sharing-groups/:groupId/members/:orgId?actingOrgId=` | owner/admin of the group's owning org, or of the member org leaving | the owning org cannot be removed |

## Shared feed, notifications, dashboard

| Method | Path | Notes |
|---|---|---|
| GET | `/shared?orgId&limit` | report versions shared with the organization (live shares only) |
| GET | `/shared/:shareId?orgId` | the exact shared version (no `sourceNote`), report status, publications |
| GET | `/shared/:shareId/stix?orgId` | download the shared STIX bundle |
| GET | `/notifications?orgId` | group invitations/joins, received shares, publication registered/failed |
| GET | `/dashboard?orgId` | counts for the overview page |
