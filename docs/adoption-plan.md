# ThreatShare: Plan to adoption

> **How to read this document.** Every statement here is one of three things:
>
> - a **fact** with a source (listed in §12);
> - a **hypothesis**, marked *(H)*, that the pilot must test;
> - an **evidence slot**, marked *to fill*, that may contain only real, dated records.
>
> The buyer analysis is based on **desk research of public, dated sources** (§3.3). No discovery
> interviews were run, and none are claimed. No letters or pilots are invented. An organization is
> named as a *target*, never as a partner, unless it has agreed in writing.

## 1. The problem

Organizations in Kosovo are already attacked, and regulation now expects them to share threat
intelligence. What is missing is a simple, local way to share it that a recipient can trust.

- **Real attacks in the region.**
  - Kosovo government websites, including those of the President and the Prime Minister, were hit
    by pro-Russian DDoS attacks in May 2024. [3][4]
  - Albania's government systems were disrupted in July 2022 by attacks that Mandiant and Microsoft
    attributed to Iran. Albania cut diplomatic ties with Iran over it. [7]
  - Montenegro's government systems were crippled in August 2022. [8]
- **Regulation now asks for sharing.**
  - **Kosovo, financial sector.** The Central Bank of Kosovo's *Regulation on Information Systems
    and Cyber Risk Management* was approved on 29 Aug 2025 and applies to every licensed or
    supervised financial institution. Article 39 says: *"The FI should consider implementing cyber
    intelligence monitoring services and actively participate in cyber threat information sharing
    agreements with trusted parties."* [5] This is guidance ("should"), not an absolute duty, so we
    sell it as a supervisory expectation and not as a fine to avoid.
  - **Kosovo, national level.** Law No. 08/L-173 on Cyber Security created the Cyber Security
    Agency, which also performs the national CERT function. [1][2]
  - **Albania.** Law No. 25/2024 "On Cybersecurity" covers critical and important infrastructure.
    Amendments bring it in line with the EU's NIS2 directive and add fines of up to 10 million lek
    (about €100,000). [9]
  - **EU.** NIS2 Article 29 sets up voluntary cybersecurity information-sharing arrangements. These
    can use *"dedicated ICT platforms and automation tools"*, and essential and important entities
    must notify their authority when they join one or leave it. [10]
- **The gaps.**
  - Analysts report a shortage of cyber experts, low awareness of reporting mechanisms and poor
    coordination between institutions in Kosovo. [4]
  - Trust in existing sharing platforms such as MISP is mostly social: closed circles and
    face-to-face meetings. [11]
  - Research still lists provenance and trustworthiness of shared intelligence as open problems. [12]

**In one sentence:** Kosovo organizations are now expected to share threat intelligence, but they
lack a local, affordable platform where a recipient can prove that what they received is exactly
what a known organization published, unchanged.

## 2. Market gaps ThreatShare fills

| Gap | Current situation | What ThreatShare does | Built? |
|---|---|---|---|
| **Proof of integrity** | Indicators arrive by email or chat, or through MISP, and the recipient trusts the sender *(H for Kosovo)* | Each published STIX object is registered as a Compellio TAR. Any recipient can check its copy against the on-chain commitment, and tampering is detected | **Yes** (e2e evidence) |
| **Price** | Commercial threat-intelligence platforms cost thousands per user: one Recorded Future seat is listed at £10,125 a year on UK G-Cloud [13] | Priced per organization, in euro, for local budgets (§6) | Pricing *(H)* |
| **Skills** | Expert shortage [4]; MISP and OpenCTI are free but need people to run them | Hosted web app, guided submission form, automatic STIX 2.1 generation | **Yes** |
| **Quality control** | Unreviewed indicators spread | Four-eyes review, confidence score, versioned corrections, revocation | **Yes** |
| **Controlled sharing** | Everything or nothing | Private sharing groups, sharing of exact versions, TLP enforcement; TLP:RED is never shared | **Yes** |
| **Compliance evidence** | It is hard to show a supervisor (Central Bank Art. 39, NIS2 Art. 29) that you take part in sharing | An audit trail of every share, review and verification | Data **yes**; report export is roadmap |
| **Fit with existing tools** | Teams already run MISP, OpenCTI or Wazuh | STIX 2.1 download today; TAXII consumer feed and connectors on the roadmap | Partly |

**Positioning:** ThreatShare does not replace MISP or OpenCTI. It is the **trusted, verifiable
sharing layer** between organizations: *"share it, and they can prove it's yours and unchanged."*

## 3. Customers: who uses it and who pays

### 3.1 Personas (fictional examples)

| | Persona | Pain | What wins them |
|---|---|---|---|
| **User** | *Arta*, SOC analyst at a Prishtina security provider | Copies indicators from emails into tools; cannot tell which version is current | Submitting in 2 minutes, a feed of verified reports, one-click STIX |
| **Champion** | *Driton*, SOC manager | No record of who shared what and when; repeated questions from clients | Review workflow, audit trail, verification badge |
| **Buyer** | *Mimoza*, CISO of a Kosovo bank | The Central Bank expects her to "actively participate in information sharing"; Recorded Future is too expensive | A sharing arrangement that is cheap, compliant and provable, plus an export for the supervisor |
| **Network anchor** | National CERT or sector association | Wants many organizations sharing, but has no budget per organization | Free tier, an aggregated view, a convening role |

### 3.2 Segment map and order

| Stage | Segment | Why them | Role | Sales cycle *(H)* |
|---|---|---|---|---|
| **0. Pilot** | 2–3 fast movers: a security provider (MSSP), an IT or software company, a university CERT or lab | Quick decisions, low-risk synthetic data, can give a letter of intent within weeks | Pilot users, proof | Weeks |
| **1. Beachhead (first revenue)** | **Financial institutions supervised by the Central Bank of Kosovo** (banks, microfinance, insurers), directly and **through the MSSPs that run their SOCs** | Regulatory pull (Art. 39), real budgets, a closed and trusting community, high fraud and phishing exposure | Paying customers | 2–4 months |
| **2. National network** | Cyber Security Agency (national CERT), GovCERT XK, regulators, universities | They make the network credible and bring members | **Free** anchors | Partnership |
| **3. Critical infrastructure** | Telecoms, energy, water, health | Covered by the cyber-security law; NIS2-style duties are coming | Paying | 6+ months |
| **4. Defence and government** | Ministry of Defence and the Kosovo Security Force (KSF) Cyber Unit (the KSF took part in NATO's *Cyber Unity 25* exercise [6]) | High value, high trust needs | **Sovereign on-premises deployment** | 12+ months, procurement |
| **5. Region** | Albania, then North Macedonia and Montenegro (§8) | Same language and similar laws | Paying and partners | After a repeatable pilot |

**Why the Ministry of Defence is not first:** defence and classified data will never go through a
public registry or a shared collection. The realistic route is:

1. Use ThreatShare **in a cyber exercise, with synthetic data**. The KSF already takes part in
   NATO exercises.
2. Then offer a **sovereign deployment** (their own servers and a permissioned registry), possibly
   funded through NATO Science for Peace and Security or EU IPA programmes, which a DCAF paper names
   as available routes [14].

The pitch is *"proven with Kosovo banks and providers, now deployable on your own infrastructure."*

### 3.3 Is there a real user and buyer? Evidence from public sources

The beachhead is not a guess. Kosovo's banks already have the **budget owner, the regulatory reason,
the forum and a stated wish to share threat information**. What they lack is a way to *prove* what
was shared.

| Question | Evidence (dated, public) | What it means for ThreatShare |
|---|---|---|
| **Who must share?** | Central Bank of Kosovo regulation (approved 29 Aug 2025), Art. 39: financial institutions should *"actively participate in cyber threat information sharing agreements with trusted parties"*. [5] | A regulatory reason to buy, and a supervisor who will ask for evidence |
| **How many buyers?** | 11 commercial banks (8 foreign-owned) and 30 microfinance institutions [15]; 12 licensed insurers [16]. All are supervised by the Central Bank. | ~53 regulated organizations in the first market |
| **Is there an organized group of users?** | The Kosovo Banking Association (KBA) runs a **Cybersecurity Committee** of the member banks' security heads. The chair since Nov 2026 is the Head of Information Security at TEB; before that, ProCredit Bank Kosova (chair) and Ziraat Bankası (vice chair). Its mandate includes *"exchange of experiences and best practices among member banks"* and *"identifying and addressing new cyber threats"*. [17][18] | One committee reaches every bank's security lead: this is the **user group** and the **first sales channel** |
| **Do they already want to share threat intelligence?** | On 26 Feb 2025 the KBA, through that committee, agreed to join **MISP** to strengthen *"collaboration and data sharing"* on cyber threats. [19] | The demand is proven. ThreatShare does not have to convince them to share, only to add **verifiable provenance** on top of the MISP-style sharing they chose |
| **Are they actively investing?** | Jul–Sep 2025: an EU-funded *Cyber Balkans* cyber-risk assessment of Kosovo banks, built with the KBA, covering threat management, incident response and third-party risk [20]. 22 Oct 2026: KBA member banks joined the national cyber exercise *DIGITAL SIEGE – KOSOVA 2026* with the Ministry of Defence and the KSF [21]. | Cyber is on the boards' agenda now, with donor money around it |
| **Is there a bridge to the next market?** | 24 Oct 2025: the KBA and the **Albanian Association of Banks** co-organized *Cybersecurity in the Banking Sector 2025* in Tirana, with Albania's cyber authority (AKSK) and Italy's financial CERT (CertFin) [22]. The Bank of Albania is aligning its cyber framework with the EU's **DORA** [23], whose Art. 45 covers cyber threat information-sharing arrangements between financial entities. | The same two associations are the route from Kosovo to Albania |
| **Who else uses it?** | Kosovo's ICT association STIKK has 120+ member companies [24]; about three in four Kosovo IT companies export, and ISO 27001 is the certification foreign clients ask for most [25]. KOS-CERT exists but has limited staff [4]. | Second wave: IT companies and MSSPs that must show security practice to EU clients; CERT as a free anchor |
| **What do they pay today?** | A commercial CTI platform seat costs about £10,000 a year [13]. The US financial ISAC charges small banks from about $250 a year up to ~$50,000 for large institutions [26]. MISP is free but self-hosted. | A per-organization price between "free but no proof" and "enterprise CTI" (§6) |
| **How big is the opportunity?** | Europe's threat-intelligence platform market is estimated at about USD 1.6 billion in 2025 [27] (estimates vary widely by definition). | Kosovo is a beachhead, not the market. The verification layer can be sold to any MISP/OpenCTI community in the EU (§8) |

**Answer in one line:** the **user** is the security analyst in a Kosovo bank's SOC; the **buyer** is
that bank's CISO or Head of Information Security, who sits on the KBA Cybersecurity Committee and
needs evidence for the Central Bank that the bank takes part in threat sharing; the **way to reach them** is
that committee, through the KBA, with the Albanian Association of Banks as the next step.

## 4. Reaching the first customers

### 4.1 Channels

| Channel | How | Target |
|---|---|---|
| **Warm introductions** | University network (UBT, University of Prishtina FIEK), lecturers and alumni working in SOCs and banks | Pilot organizations |
| **Kosovo Banking Association, Cybersecurity Committee** | Ask the KBA for a 20-minute demo slot at a committee meeting; offer a free 4-week sector pilot on synthetic data that adds verification to the sector's MISP sharing | The member banks at once |
| **STIKK** | Demo at a member event; MSSP and IT-company track | MSSPs, IT companies |
| **Through MSSPs** | One MSSP brings 5–20 client organizations into a group (§6 MSSP tier) | Beachhead at scale |
| **Community** | A monthly Prishtina "CTI hour" with real, safe cases, and a student CTF built on ThreatShare | Analysts, the talent pipeline |
| **Institutional** | Present to the Cyber Security Agency and GovCERT XK as a **free** platform for a national sharing circle | Anchors |
| **Content** | Albanian and English posts: "how we caught a tampered indicator", a demo video | Inbound interest |
| **Donor and NATO programmes** | NATO SPS, EU IPA cyber capacity projects [14] | Government and defence stage |

### 4.2 First contact (no interviews)

The first contact is a **demo and a pilot offer**, not a research interview: a one-page summary and
the 2-minute video, sent to the KBA secretariat and the Cybersecurity Committee chair, asking for a
demo slot and a pilot decision.

**E-mail to the KBA, ready to send:**

> **Subject:** 20-minute demo for the Cybersecurity Committee: proving that shared threat data was not changed
>
> Dear KBA team,
>
> In February 2025 the KBA agreed to join MISP. I have built ThreatShare, a working prototype that
> adds one thing to that kind of sharing: a bank that receives an indicator can prove which
> organization published it and that nobody changed it on the way.
>
> Could I show it to the Cybersecurity Committee in 20 minutes? If it is useful, I would offer two or
> three member banks a free four-week pilot. It uses synthetic data only and needs no connection to
> any bank system.
>
> Two-minute video: [video link]
>
> Kind regards,
> Eltrin Kadriu

### 4.3 Letter of intent template (non-binding)

> [Organization] is interested in evaluating ThreatShare in a 4-week pilot starting [date], using
> synthetic or approved low-sensitivity data, with [n] users. This letter is not a commitment to
> purchase. Contact: [name, role]. Date and signature.

## 5. Pilot: 4 weeks, free

**Scope:**
- 2–3 organizations and one private sharing group;
- synthetic or explicitly approved low-sensitivity indicators;
- real BCBCTI registration and verification.

| Week | Activity | Exit criterion |
|---|---|---|
| 1 | Onboard organizations, roles and data rules | Named users; written scope signed |
| 2 | Submit, review and publish | ≥ 10 reports processed and registered |
| 3 | Exchange and verify, including one tamper exercise | ≥ 2 organizations consume and verify; tampering caught |
| 4 | Feedback, price questions, decision | Written pilot review; convert or stop |

**Data rules:**
- No live sensitive indicators without written approval of the data, markings, storage and access
  policy.
- BCBCTI stays private.
- By default only TLP:CLEAR or GREEN goes into the shared collection (`BCBCTI_PUBLISH_MAX_TLP`).
- TLP:RED never leaves the publishing organization.

**Already supported for a pilot:**
- organizations and roles, invitations, four-eyes review, sharing groups;
- STIX 2.1, real Compellio registration, recipient verification, audit trail;
- `pnpm seed:demo` creates a pilot workspace in minutes.

## 6. Pricing (test prices, in euro)

**Price anchor:** one seat of a commercial threat-intelligence platform costs about £10,000 a year
[13]. ThreatShare is priced **per organization** so that a whole team pays less than that one seat.

| Tier | For | Includes | Test price *(H)* |
|---|---|---|---:|
| **Community** | CERTs, government agencies, universities, NGOs | Up to 3 users, join groups, verify, STIX download | **Free** |
| **Team** | SMEs and software companies | 10 users, 3 groups, review workflow | **€99 / month** (€990 / year) |
| **Regulated** | Banks, insurers, microfinance institutions, critical infrastructure | Unlimited users and groups, compliance export (Central Bank Art. 39 / NIS2 Art. 29), SLA, priority support | **€399 / month** (€3,990 / year) |
| **MSSP** | Security providers | Manage client organizations, white-label group, bulk onboarding | **€299 / month + €25 per client org / month** |
| **Sovereign** | Defence, government, large enterprises | On-premises or air-gapped, permissioned registry, integration | **from €25,000 / year + setup** |

**Launch offer:** the first 5 paying organizations get 50% off for 12 months as *founding members*,
in exchange for a public reference.

**Why the free tier exists:** every organization that verifies or contributes makes the network more
valuable for those who pay. CERTs and universities bring trust and members, not revenue.

**Illustrative year-1 scenario** (a scenario, not a forecast):

| | Count | Annual |
|---|---|---:|
| Regulated | 3 | €14,364 |
| MSSP (5 clients each) | 2 | €10,176 |
| Team | 5 | €5,940 |
| **Total ARR** | | **≈ €30,500** |

**How we validate the prices:**
- Benchmarks from public prices (§3.3): enterprise CTI seats, ISAC membership tiers, free MISP.
- Price stated in the pilot offer; the week-4 pilot decision shows whether the price holds.
- Pilot conversion rate at the test price, recorded in §10.

## 7. Making ThreatShare a daily habit (retention)

The goal is that teams use ThreatShare every day because it saves work, and that leaving would mean
losing their network and history. No dark patterns are used, and security information is never held
back behind a paywall: anything shared with you, you always see.

| Loop | Mechanism | Why it keeps people | Built? |
|---|---|---|---|
| **Network effect** | Every organization that joins a group makes the feed more valuable for all; the in-app "invite organization" flow lets members grow the group | Value grows with every member | **Yes** (group invites) |
| **Embed in tools** | A TAXII 2.1 consumer feed and MISP, OpenCTI and Wazuh connectors, so verified indicators flow into firewalls and SIEMs automatically | Once blocking depends on the feed, removing it costs real work | STIX download yes; feed and connectors roadmap |
| **Feedback to publishers** | "Sightings": one click for "we saw this too", so the publisher sees "seen by 4 orgs, 2 sightings" | Analysts come back to see the impact of their reports | Roadmap |
| **Reputation** | A per-organization contributor score (reports registered, verified, sightings) and a "Verified publisher" badge | Status inside the community | Roadmap (data exists) |
| **Weekly digest** | Email: "12 new verified indicators in your groups, 3 for your sector" | A reason to log in every week | In-app notifications yes; email roadmap |
| **Compliance report** | Monthly PDF: "participated in sharing arrangement X, N reports, N verifications" for the supervisor | Renewal becomes a compliance need, not a choice | Data yes; export roadmap |
| **Viral verification** | A public verify page: anyone pastes a STIX object and sees "registered by Org A, unchanged" | Every forwarded report advertises ThreatShare | Roadmap (the verifier package exists) |
| **History lock-in** | The full, verifiable version history of everything shared | Years of provable history are hard to leave | **Yes** |
| **Community** | The monthly CTI hour, CTFs, a Kosovo threat landscape report from aggregated data | People belong to the community, not just the tool | Plan |

**Retention metrics:**
- weekly active organizations;
- % of organizations that contribute at least 1 report a month;
- sightings and verifications per report;
- 30- and 90-day organization retention;
- net revenue retention.

## 8. Expansion beyond Kosovo

| Step | Market | Why | Entry |
|---|---|---|---|
| 1 | **Albania** | Same language; Law 25/2024, AKSK and NIS2 alignment with fines [9]; the 2022 Iran attacks [7] | Albanian UI, Tirana MSSPs and banks, AKSK |
| 2 | **North Macedonia, Montenegro** | Large Albanian-speaking community in North Macedonia; Montenegro's 2022 attack [8]; EU accession and NIS2 alignment | Through partner MSSPs |
| 3 | **A cross-border Western Balkans group** | Threats cross borders; a shared, verified feed between countries | A regional financial-sector circle |
| 4 | **EU** | NIS2 Art. 29 sharing arrangements need platforms [10] | Sell the *verification layer* as an add-on to existing MISP and OpenCTI communities |

**Rule:** expand only after one repeatable pilot-to-paid conversion in Kosovo.

## 9. Risks

| Risk | Mitigation |
|---|---|
| Organizations are reluctant to share sensitive indicators | TLP enforcement, private groups, synthetic data in pilots, TLP:RED never leaves |
| Too few participants (empty network) | Free anchors (CERTs, universities); MSSPs bring many clients at once |
| "We already have MISP" | Complement it: a verification layer plus a connector |
| Scepticism about blockchain | Only an integrity commitment goes on chain, not intelligence, not tokens |
| BCBCTI has no authentication | Keep it private; ThreatShare enforces access control |
| Slow public procurement | Government and defence come late; banks and MSSPs come first |
| Pricing is wrong | Test prices against public benchmarks, founding-member discount, week-4 pilot decision |
| No pilot signed by the deadline | Report honestly that the plan rests on desk research; show the dated evidence in §3.3 and the outreach status |

## 10. Validation evidence (real records only)

### 10.1 Desk research

The market evidence in §3.3 comes from public, dated sources [4][5][13]–[27]. It shows the
regulatory pull, the number of buyers, the existing sharing initiative (KBA and MISP) and the
channel. It does **not** show willingness to pay for ThreatShare; only a pilot can show that.

### 10.2 Outreach log

Status on 11 Dec 2026: **no organization has been contacted yet.** This is the contact order. A date
goes in only when a message has really been sent.

| Order | Organization (target) | Channel | Ask | Date sent | Response |
|---|---|---|---|---|---|
| 1 | Kosovo Banking Association, Cybersecurity Committee | KBA secretariat, +383 38 246 171 [17] | 20-minute demo slot (§4.2) | not yet | |
| 2 | STIKK | Member-event team | Demo at a member event; introduction to two MSSPs | not yet | |
| 3 | University lab (UBT, UIBM or FIEK) | Lecturer introduction | Test users for a pilot on synthetic data | not yet | |
| 4 | Cyber Academy | Direct | Student exercise on ThreatShare | not yet | |
| 5 | KOS-CERT | Official contact | Free anchor account, feedback | not yet | |

### 10.3 Letters of intent and pilots

None yet (11 Dec 2026). Signed letters go in `docs/evidence/adoption/`.

## 11. Success metrics for the pilot

No pilot has run yet, so there are no pilot results. The test column shows what we measured ourselves
on Etherlink Shadownet (8 and 11 Dec 2026) with synthetic data and our own demo organizations. It
shows that the system works, not that customers want it.

| Metric | Source | Pilot target *(H)* | Our own test | Pilot result |
|---|---|---|---|---|
| Active organizations | memberships plus activity | ≥ 2 | 2 demo organizations per run | no pilot yet |
| Report versions registered | `publications` with status `registered` | ≥ 10 | 7 | no pilot yet |
| % of publications that reach registered | `publications` | ≥ 95% | 7 of 7 (100%) | no pilot yet |
| % of untampered verifications that pass | `verifications` | 100% | 9 of 9, not counting one check run during a simulated outage | no pilot yet |
| % of tampered copies detected | `verifications` (source `provided`) | 100% | 5 of 5 | no pilot yet |
| Time from publish request to registration | `publications` | < 1 min | 8 to 12 s in six cases, 56 s in one | no pilot yet |
| Willing to continue or pay | week-4 pilot decision | ≥ 1 organization | cannot be tested alone | no pilot yet |

## 12. Sources

1. Kosovo Law No. 08/L-173 on Cyber Security: <https://cybilportal.org/publications/kosovo-law-no-08-l-173-on-cyber-security>
2. Regulation (Office of the Prime Minister) No. 05/2024 on the Cyber Security Agency (national CERT function): <https://kryeministri.rks-gov.net/wp-content/uploads/2024/03/REGULATION-OPM-NO-052024-ON-INTERNAL-ORGANIZATION-AND-SYSTEMIZATION-OF-JOBS-IN-THE-CYBER-SECURITY-AGENCY.pdf>
3. The Record, *Kosovo's government reportedly faces Kremlin-backed cyberattacks* (May 2024): <https://therecord.media/russian-hackers-kosovo-ddos-pristina>
4. DCAF Young Faces 2026 (S. Dumani), on Kosovo's cyber capacity and gaps: <https://www.dcaf.ch/sites/default/files/imce/ECA/DCAFYoungFaces2026-SaraDumani.pdf>
5. Central Bank of Kosovo, *Regulation on Information Systems and Cyber Risk Management* (approved 29 Aug 2025), Art. 1 and 39: <https://bqk-kos.org/wp-content/uploads/2025/09/ENG-Rregullore-per-sistemet-e-informacionit-1-1.pdf>
6. Periskopi, *KSF part of the exercise "Cyber Unity 25", organised by NATO*: <https://periskopi.com/en/2025/1/ksf-exercise-cyber-unity-25-organised-nato>
7. SecurityWeek, *Disruptive cyberattacks on NATO member Albania linked to Iran*: <https://www.securityweek.com/disruptive-cyberattacks-nato-member-albania-linked-iran/amp/>
8. NBC News, *Montenegro wrestles with massive cyberattack*: <https://www.nbcnews.com/tech/security/montenegro-wrestles-massive-cyberattack-russia-blamed-rcna47277>
9. PwC Albania, *Law No. 25/2024 "On Cybersecurity"*: <https://pwc.com/al/en/Publications/Law_On_Cybersecurity.html>. Albanian Daily News on the proposed fines: <https://albaniandailynews.com/news/albania-proposes-cybersecurity-fines-of-up-to-10-million-lek-for-critical-infrastructure-operators>
10. NIS2 Directive (EU) 2022/2555, Art. 29: <https://www.nis-2-directive.com/NIS_2_Directive_Article_29.html>
11. Aston University, *Sharing Is Caring: Hurdles and Prospects of Open Crowd-Sourced CTI*: <https://research.aston.ac.uk/files/111375678/Sharing_Is_Caring_Hurdles_and_Prospects_of_Open_Crowd_Sourced_Cyber_Threat_Intelligence.pdf>
12. A 2020 peer-reviewed paper on security, trust and provenance challenges in CTI sharing: <https://www.doi.org/10.1155/2020/8833765>
13. UK Digital Marketplace, Recorded Future threat-intelligence listing: <https://www.applytosupply.digitalmarketplace.service.gov.uk/g-cloud/services/499116403981471>
14. DCAF Young Faces 2026 (M. Vrajolli), on NATO SPS and cyber programmes for Kosovo: <https://www.dcaf.ch/sites/default/files/imce/ECA/DCAFYoungFaces2026-MarigoneVrajolli.pdf>

15. U.S. Department of State, *2025 Investment Climate Statement: Kosovo* (11 banks, 30 MFIs): <https://www.state.gov/reports/2025-investment-climate-statements/kosovo>
16. IMF, Kosovo country report 2026 (12 licensed insurers): <https://www.elibrary.imf.org/downloadpdf/view/journals/019/2026/027/019.2026.issue-027-en.pdf>
17. KBA, *Cyber Security Committee elects new chairmanship* (28 Jul 2025): <https://bankassoc-kos.com/cyber-security-committee-elects-new-chairmanship/>
18. KBA, *The Cybersecurity Committee elects a new chairperson* (2 Nov 2026): <https://bankassoc-kos.com/the-cybersecurity-committee-elects-a-new-chairperson/>
19. KBA, *Kosovo Banking Association joins the international cybersecurity platform MISP* (26 Feb 2025): <https://bankassoc-kos.com/kosovo-banking-association-joins-the-international-cybersecurity-platform-misp-%F0%9F%8C%8D%F0%9F%92%BB/>
20. KnowCyber, *Kosovo banks to undergo comprehensive cyber risk assessment* (24 Jul 2025): <https://knowcyber.eu/kosovo-banks-to-undergo-comprehensive-cyber-risk-assessment/>
21. KBA, *Kosovo's banks are part of the cyber exercise "DIGITAL SIEGE – KOSOVA 2026"* (23 Oct 2026): <https://bankassoc-kos.com/kosovos-banks-are-part-of-the-cyber-exercise-digital-siege-kosova-2026>
22. Albanian Association of Banks, *"Cybersecurity in the Banking Sector 2025" Forum* (24 Oct 2025): <https://aab.al/en/cybersecurity-in-the-banking-sector-2025-forum/>
23. Bank of Albania Governor, address at the Israel–Albania Cyber Summit (May 2026): <https://www.bis.org/review/r260519a.htm>
24. STIKK, about / membership (120+ member companies): <https://stikk.org/en/about-stikk/>
25. STIKK, *Kosovo IT Barometer 2025*: <https://stikk.org/wp-content/uploads/2026/10/Kosovo-IT-Barometer-2025.pdf>
26. FS-ISAC membership tiers (<https://www.fsisac.com/hubfs/25_Member%20Tiers%20Chart.pdf>); fee range as reported by NY DFS (2014): <https://www.dfs.ny.gov/industry_guidance/industry_letters/il20140206_fs_isac_participation>
27. Market Research Future, *Europe Threat Intelligence Platform Market*: <https://www.marketresearchfuture.com/reports/europe-threat-intelligence-platform-market-62820>

Re-checked on 11 Dec 2026: the wording and date of [5], and the pages [10], [17], [18], [19] and
[21]. The other sources are cited as first read.
