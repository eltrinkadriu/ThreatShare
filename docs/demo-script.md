# Two-minute demo script

Everything shown is real: the local BCBCTI, the Registry API and the chain, plus the hosted Supabase project.
All organizations, users and indicators are **synthetic**. If any service is down on the recording
machine, do not fake a result. Record the real `unavailable` state, or label a local test clearly.

## Preparation (before recording)

```bash
pnpm compellio:up            # BCBCTI :8080, Registry API :6060, Anvil :8545
pnpm smoke:bcbcti            # must end with "verified"
# .env must contain DEMO_PASSWORD (≥ 12 chars, local only)
pnpm seed:demo               # demo users, Org A/B/C, "Demo pilot group", three synthetic reports
pnpm dev                     # API :4000, web :5173
```

Seeded state:

| Login | Role |
|---|---|
| `demo-anna@threatshare-demo.example.test` | Org A analyst (submits) |
| `demo-alice@threatshare-demo.example.test` | Org A owner (reviews) |
| `demo-bob@threatshare-demo.example.test` | Org B owner (recipient, member of the group) |
| `demo-carol@threatshare-demo.example.test` | Org C owner (outside the group, sees nothing) |

- Report 1 (domain): published, registered and shared with Org B. This is the fallback if live
  registration is slow.
- Report 2 (IPv4, TLP:AMBER): waiting for review.
- Report 3 (SHA-256): approved and not yet published, for the live publishing step.

Use two browser profiles, one for Anna/Alice (Org A) and one for Bob (Org B), so you do not have to sign in during the recording.

## Sequence

| Time | Screen / action | Narration |
|---|---|---|
| 0:00–0:12 | Org A **Overview** (`/dashboard`): counts, recent activity | "Threat intelligence is only useful when organizations can share it and trust the integrity of what they receive." |
| 0:12–0:30 | Anna: **Threats → Submit threat** → domain `phish-<n>.demo.example.test`, TLP:GREEN → show the STIX preview → *Submit for review* | "An analyst submits a threat report. ThreatShare validates the indicator and generates a structured STIX 2.1 object." |
| 0:30–0:45 | Alice: open the report → *Start review* → *Approve* with a confidence note. Point out that Anna cannot review her own report. | "A reviewer checks the source context and confidence before the report can be shared." |
| 0:45–1:05 | *Publish to BCBCTI* → the publication card goes queued → submitted → **registered**; show the TAR id, registry version, receipt and TAXII status id. Then *Share* → "Demo pilot group". | "ThreatShare submits the approved object through TAXII 2.1 to Compellio BCBCTI. The registration completes and the TAR reference is recorded." |
| 1:05–1:22 | Bob (Org B): **Threats → Shared with us** → open the report. The internal source note is absent. | "A second organization receives the report through its approved sharing group." |
| 1:22–1:38 | *Verify stored copy* → **verified**; expand the checks: the TAR payload checksum equals the on-chain checksum, and the artifact hash equals the object hash. Optionally *Verify BCBCTI copy*. | "The recipient checks the registered object against its blockchain-backed commitment." |
| 1:38–1:52 | **Tamper demo**: edit the JSON (for example change `confidence` 80 → 95) → *Verify this local copy* → **mismatch**; the artifact hash differs. | "When a copy is changed, the commitment no longer matches and verification fails." |
| 1:52–2:00 | Closing card: ThreatShare, the repository link, "Compellio BCBCTI + TAR" | "ThreatShare: share cyber threats, verify their origin, preserve their history." |

Optional extra beat, if time allows: Carol (Org C) opens Bob's shared link and gets "not found".

## Fallbacks

- If live registration takes longer than about 20 seconds, cut to Report 1, which the seed already
  registered. Say that this was registered earlier.
- If the stack is down, the verify button shows **unavailable**. Show that; do not claim success.
- `pnpm e2e` runs the whole flow headless and writes `docs/evidence/e2e-<timestamp>.json`. That file
  can back up the video.
