# Two-minute demo script

Everything shown is real: the local BCBCTI, the Registry API and the chain, plus the hosted Supabase project.
All organizations, users and indicators are **synthetic**. If any service is down on the recording
machine, do not fake a result. Record the real `unavailable` state, or label a local test clearly.

## Preparation (before recording)

```bash
pnpm compellio:up:shadownet  # BCBCTI :8080, Registry API :6060, on Etherlink Shadownet
# .env must contain DEMO_PASSWORD (≥ 12 chars, local only)
pnpm seed:video              # demo banks and reports; run again between takes to top up
pnpm dev                     # API :4000, web :5173
```

Do not record with the older `demo-*` accounts. Their reports were registered on the local Anvil
chain, so they no longer verify when the stack runs on Shadownet.

All logins end in `@threatshare-demo.example.test`. The password is `DEMO_PASSWORD` from `.env`.

| Login | Role |
|---|---|
| `video-arta` | Demo Bank One, analyst (submits) |
| `video-driton` | Demo Bank One, owner (reviews, publishes) |
| `video-mimoza` | Demo Bank Two, owner (receives, verifies) |
| `video-vesa` | Demo Outsider, owner (not in the group, sees nothing) |

Seeded state:

- **Phishing site imitating an e-banking login**: registered twice (version 2 is a correction of the
  same TAR) and shared with Demo Bank Two. This is the fallback if live registration is slow.
- Two more reports from Demo Bank One and one from Demo Bank Two, all registered and shared.
- **Ransomware loader found on a test server**: approved, ready for the live publishing step.
- **Card-data phishing page** and **Password guessing against the VPN gateway**: waiting for review.

Sign in before recording, in three separate browser profiles: Arta, Driton and Mimoza.

## Sequence

| Time | Screen / action | Narration |
|---|---|---|
| 0:00–0:12 | Arta, **Overview** (`/dashboard`): counts, recent activity | "Threat intelligence is only useful when organizations can share it and trust the integrity of what they receive." |
| 0:12–0:30 | Arta: **Threats → Submit threat** → domain `phish-<n>.demo.example.test`, TLP:GREEN → show the STIX preview → *Submit for review* | "An analyst submits a threat report. ThreatShare validates the indicator and generates a structured STIX 2.1 object." |
| 0:30–0:45 | Driton: open the report → *Start review* → *Approve* with a confidence note → *Submit decision*. Point out that Arta cannot review their own report. | "A reviewer checks the source context and confidence before the report can be shared." |
| 0:45–1:05 | *Publish to BCBCTI* → the publication card goes queued → submitted → **registered**; show the TAR id, registry version, receipt and TAXII status id. Then *Share* → "Banking sector pilot". | "ThreatShare submits the approved object through TAXII 2.1 to Compellio BCBCTI. The registration completes and the TAR reference is recorded." |
| 1:05–1:22 | Mimoza (Demo Bank Two): **Threats → Shared with us** → open the report. The internal source note is absent. | "A second organization receives the report through its approved sharing group." |
| 1:22–1:38 | *Verify stored copy* → **verified**; expand the checks: the TAR payload checksum equals the on-chain checksum, and the artifact hash equals the object hash. Optionally *Verify BCBCTI copy*. | "The recipient checks the registered object against its blockchain-backed commitment." |
| 1:38–1:52 | **Tamper demo**: click *Change confidence by 1* → *Verify this local copy* → **mismatch**; the artifact hash differs. | "When a copy is changed, the commitment no longer matches and verification fails." |
| 1:52–2:00 | Closing card: ThreatShare, the repository link, "Compellio BCBCTI + TAR" | "ThreatShare: share cyber threats, verify their origin, preserve their history." |

Optional extra beat, if time allows: Vesa (Demo Outsider) opens Mimoza's shared link and gets "not found".

## Fallbacks

- If live registration takes longer than about 20 seconds, cut to the e-banking phishing report, which the
  seed already registered. Say that this was registered earlier.
- If the stack is down, the verify button shows **unavailable**. Show that; do not claim success.
- `pnpm e2e` runs the whole flow headless and writes `docs/evidence/e2e-<timestamp>.json`. That file
  can back up the video.
