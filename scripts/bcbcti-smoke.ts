/**
 * Phase 0 smoke test against the REAL local Compellio stack (no mocks).
 *
 *   pnpm compellio:up && pnpm smoke:bcbcti
 *
 * Submits one synthetic STIX 2.1 indicator (reserved .test domain) to BCBCTI over TAXII 2.1,
 * polls the status, maps the STIX id to TAR metadata via the manifest, then independently
 * checks the commitment against the Registry API payload and the on-chain TAR contract.
 *
 * It also empirically settles the integration unknowns recorded in docs/architecture.md:
 *  - which checksum rule the Registry API uses for TAR payloads (raw vs JCS)
 *  - whether SHA-256(JCS(our object)) equals BCBCTI's artifact hash
 *  - how on-chain TAR versions are indexed
 *  - how BCBCTI handles an identical resubmission
 *
 * Evidence is written to docs/evidence/phase0-smoke-<timestamp>.json.
 */
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { BcbctiClient, type ManifestRecord } from '@threatshare/bcbcti-client';
import { buildIndicator } from '@threatshare/stix';
import {
  RegistryClient,
  TarChainReader,
  digestToHex,
  jcsSha256Base64Url,
  jcsSha256Hex,
  normalizeHex,
  parseTarId,
  sha256Hex,
  verifyRegisteredObject,
  type ChecksumMode,
} from '@threatshare/verifier';

if (existsSync('.env')) process.loadEnvFile('.env');

const env = (k: string, d: string) => process.env[k] || d;
const cfg = {
  bcbctiBaseUrl: env('BCBCTI_BASE_URL', 'http://127.0.0.1:8080/api'),
  collectionId: env('BCBCTI_COLLECTION_ID', 'default'),
  timeoutMs: Number(env('BCBCTI_TIMEOUT_MS', '15000')),
  pollIntervalMs: Number(env('BCBCTI_POLL_INTERVAL_MS', '3000')),
  maxPollAttempts: Number(env('BCBCTI_MAX_POLL_ATTEMPTS', '40')),
  registryBaseUrl: env('REGISTRY_API_BASE_URL', 'http://127.0.0.1:6060'),
  checksumMode: env('REGISTRY_CHECKSUM_MODE', 'raw') as ChecksumMode,
  chainRpcUrl: env('CHAIN_RPC_URL', 'http://127.0.0.1:8545'),
  chainId: Number(env('CHAIN_ID', '31337')),
};

type StepResult = { step: string; outcome: 'pass' | 'fail' | 'blocked' | 'info'; detail?: unknown };
const steps: StepResult[] = [];
const record = (step: string, outcome: StepResult['outcome'], detail?: unknown) => {
  steps.push({ step, outcome, detail });
  const tag = { pass: 'PASS   ', fail: 'FAIL   ', blocked: 'BLOCKED', info: 'INFO   ' }[outcome];
  console.log(`[${tag}] ${step}`);
  if (detail !== undefined) console.log(`          ${JSON.stringify(detail, null, 2).replace(/\n/g, '\n          ')}`);
};

const startedAt = new Date().toISOString();
const evidence: Record<string, unknown> = { startedAt, config: cfg };

function finish(code: number): never {
  evidence.finishedAt = new Date().toISOString();
  evidence.steps = steps;
  mkdirSync('docs/evidence', { recursive: true });
  const file = `docs/evidence/phase0-smoke-${startedAt.replace(/[:.]/g, '-')}.json`;
  writeFileSync(file, JSON.stringify(evidence, null, 2));
  console.log(`\nEvidence written to ${file}`);
  process.exit(code);
}

const bcbcti = new BcbctiClient({ baseUrl: cfg.bcbctiBaseUrl, collectionId: cfg.collectionId, timeoutMs: cfg.timeoutMs });
const registry = new RegistryClient(cfg.registryBaseUrl);
const chain = new TarChainReader(cfg.chainRpcUrl, cfg.chainId);

// 1. Discovery
try {
  const d = await bcbcti.discovery();
  record('BCBCTI TAXII discovery', 'pass', d);
} catch (err) {
  record('BCBCTI TAXII discovery', 'blocked', (err as Error).message);
  finish(2);
}

// 2. Build synthetic indicator
const domain = `login-${randomBytes(4).toString('hex')}.example.test`;
const indicator = buildIndicator({
  name: 'Synthetic phishing domain (ThreatShare smoke test)',
  description: 'SYNTHETIC TEST DATA — not real threat intelligence.',
  indicatorType: 'domain',
  value: domain,
  indicatorTypes: ['malicious-activity'],
  confidence: 50,
});
evidence.submittedObject = indicator;
const localJcsHash = jcsSha256Hex(indicator);
record('Built synthetic STIX 2.1 indicator', 'info', {
  id: indicator.id,
  pattern: indicator.pattern,
  jcsSha256: localJcsHash,
  expectedStorageKey: `objects/${jcsSha256Base64Url(indicator)}.json`,
});

// 3. Submit (HTTP 202 = accepted, NOT registered)
let statusId: string;
try {
  const st = await bcbcti.addObjects([indicator as unknown as Record<string, unknown>]);
  statusId = st.id;
  evidence.submitStatus = st;
  record('TAXII POST objects returned HTTP 202 (submitted, not yet registered)', 'pass', {
    statusId: st.id,
    status: st.status,
    pending: st.pending_count,
    failures: st.failure_count,
    receiptId: st.pendings?.[0]?.x_bcbcti_registry_receipt_id ?? st.successes?.[0]?.x_bcbcti_registry_receipt_id,
  });
} catch (err) {
  record('TAXII POST objects', 'fail', (err as Error).message);
  finish(1);
}

// 4. Poll status
const polled = await bcbcti.pollStatus(statusId, {
  intervalMs: cfg.pollIntervalMs,
  maxAttempts: cfg.maxPollAttempts,
  onPoll: (s, n) => console.log(`          poll #${n}: ${s.status} (success=${s.success_count} pending=${s.pending_count} failed=${s.failure_count})`),
});
evidence.finalStatus = polled.status;
if (polled.timedOut) {
  record('TAXII status reached complete', 'fail', `still pending after ${polled.attempts} polls`);
  finish(1);
}
if (polled.status.success_count !== 1) {
  record('Registration succeeded', 'fail', polled.status.failures);
  finish(1);
}
record('TAXII status complete with 1 success', 'pass', { attempts: polled.attempts });

// 5. Manifest → TAR metadata
let manifest: ManifestRecord | undefined;
try {
  const recs = await bcbcti.findManifestRecords(indicator.id);
  manifest = recs.find((r) => r.version === indicator.modified) ?? recs[recs.length - 1];
  evidence.manifestRecord = manifest;
} catch (err) {
  record('Manifest lookup', 'fail', (err as Error).message);
  finish(1);
}
if (!manifest?.x_bcbcti_registry_tar_id || !manifest.x_bcbcti_registry_version_id) {
  record('Manifest maps STIX id to TAR metadata', 'fail', manifest ?? 'no manifest record for STIX id');
  finish(1);
}
const tarId = manifest.x_bcbcti_registry_tar_id;
const tarVersion = manifest.x_bcbcti_registry_version_id;
record('Manifest maps STIX id to TAR metadata', 'pass', {
  stixId: manifest.id,
  version: manifest.version,
  versionMatchesModified: manifest.version === indicator.modified,
  tarId,
  receiptId: manifest.x_bcbcti_registry_receipt_id,
  registryVersion: tarVersion,
});

// 6. Registry API payload
let rawPayload: string;
try {
  rawPayload = await registry.getTarPayloadRaw(tarId, tarVersion);
  const tar = await registry.getTar(tarId);
  evidence.registryTar = { id: tar.id, receipt: tar.receipt, checksum: tar.checksum, version: tar.version };
  evidence.tarPayloadRaw = rawPayload;
  record('Registry API returned TAR payload', 'pass', {
    registryChecksum: tar.checksum,
    registryVersion: tar.version,
    payload: JSON.parse(rawPayload),
  });
} catch (err) {
  record('Registry API TAR payload', 'blocked', (err as Error).message);
  finish(1);
}

// 7. On-chain commitment and version indexing
const tar = parseTarId(tarId);
let onChainForVersion: string | undefined;
try {
  await chain.assertChain(tar);
  const total = await chain.totalVersions(tar);
  const byIndex: Record<string, string> = {};
  for (let i = 0n; i <= total; i++) {
    try {
      byIndex[i.toString()] = normalizeHex(await chain.getChecksum(tar, i));
    } catch (err) {
      byIndex[i.toString()] = `error: ${(err as Error).message.split('\n')[0]}`;
    }
  }
  // Observed: contract indices are 0-based; registry version N lives at index N-1.
  onChainForVersion = byIndex[String(tarVersion - 1)];
  evidence.onChain = { contract: tar.address, totalVersions: total.toString(), checksumsByIndex: byIndex };
  record('Read TAR contract on-chain', 'pass', {
    contract: tar.address,
    totalVersions: total.toString(),
    checksumsByIndex: byIndex,
    registryVersion: tarVersion,
    onChainIndexUsed: tarVersion - 1,
  });
} catch (err) {
  record('Read TAR contract on-chain', 'blocked', (err as Error).message);
  finish(1);
}

// 8. Which checksum rule does the Registry API use?
const rawSha = sha256Hex(Buffer.from(rawPayload, 'utf8'));
const jcsSha = jcsSha256Hex(JSON.parse(rawPayload));
const rule = {
  rawSha256: rawSha,
  jcsSha256: jcsSha,
  onChain: onChainForVersion,
  rawMatchesOnChain: rawSha === onChainForVersion,
  jcsMatchesOnChain: jcsSha === onChainForVersion,
  configuredMode: cfg.checksumMode,
};
evidence.checksumRule = rule;
const configuredOk = cfg.checksumMode === 'raw' ? rule.rawMatchesOnChain : rule.jcsMatchesOnChain;
record(
  `TAR payload checksum rule (configured: ${cfg.checksumMode})`,
  configuredOk ? 'pass' : 'fail',
  rule,
);

// 9. Artifact hash vs JCS(object) — ours and BCBCTI's stored copy
const payload = JSON.parse(rawPayload) as { bundle?: { objects?: { type: string; url?: string; hashes?: Record<string, string> }[] } };
const artifact = payload.bundle?.objects?.find((o) => o.type === 'artifact');
const artifactHashRaw = artifact?.hashes?.['SHA-256'];
const artifactHash = artifactHashRaw ? digestToHex(artifactHashRaw) : undefined;
let storedCopy: Record<string, unknown> | undefined;
try {
  storedCopy = await bcbcti.findObject(indicator.id);
} catch (err) {
  record('Fetch stored object via TAXII objects endpoint', 'blocked', (err as Error).message);
}
evidence.storedCopy = storedCopy;
const artifactCheck = {
  artifactUrl: artifact?.url,
  artifactHashAsWritten: artifactHashRaw,
  artifactHashEncoding: artifactHashRaw && /^[0-9a-f]{64}$/i.test(artifactHashRaw) ? 'hex' : 'base64',
  artifactHash,
  ourObjectJcsSha256: localJcsHash,
  ourObjectMatches: artifactHash === localJcsHash,
  storedCopyJcsSha256: storedCopy ? jcsSha256Hex(storedCopy) : undefined,
  storedCopyMatches: storedCopy ? jcsSha256Hex(storedCopy) === artifactHash : undefined,
  storedCopyIdenticalToSubmitted: storedCopy ? jcsSha256Hex(storedCopy) === localJcsHash : undefined,
};
evidence.artifactCheck = artifactCheck;
record('Artifact hash equals SHA-256(JCS(submitted STIX object))', artifactCheck.ourObjectMatches ? 'pass' : 'fail', artifactCheck);

// 10. End-to-end verifier: clean, tampered, wrong version, wrong contract
const deps = { registry, chain };
const clean = await verifyRegisteredObject(
  { stixObject: indicator as unknown as Record<string, unknown>, tarId, tarVersion, checksumMode: cfg.checksumMode },
  deps,
);
record('Verifier: untampered object → verified', clean.status === 'verified' ? 'pass' : 'fail', clean);

const tampered = { ...indicator, pattern: indicator.pattern.replace('login-', 'l0gin-') };
const tamperRes = await verifyRegisteredObject(
  { stixObject: tampered as unknown as Record<string, unknown>, tarId, tarVersion, checksumMode: cfg.checksumMode },
  deps,
);
record('Verifier: tampered local copy → mismatch', tamperRes.status === 'mismatch' ? 'pass' : 'fail', {
  status: tamperRes.status,
  message: tamperRes.message,
});

const wrongVersion = await verifyRegisteredObject(
  { stixObject: indicator as unknown as Record<string, unknown>, tarId, tarVersion: tarVersion + 5, checksumMode: cfg.checksumMode },
  deps,
);
record('Verifier: non-existent TAR version → not green', wrongVersion.status !== 'verified' ? 'pass' : 'fail', {
  status: wrongVersion.status,
  message: wrongVersion.message,
});

const bogusTar = `urn:tar:eip155.${cfg.chainId}:${'00'.repeat(19)}01`;
const wrongTar = await verifyRegisteredObject(
  { stixObject: indicator as unknown as Record<string, unknown>, tarId: bogusTar, tarVersion: 1, checksumMode: cfg.checksumMode },
  deps,
);
record('Verifier: unknown TAR → not green', wrongTar.status !== 'verified' ? 'pass' : 'fail', {
  status: wrongTar.status,
  message: wrongTar.message,
});

const deadRegistry = new RegistryClient('http://127.0.0.1:9', 1500);
const down = await verifyRegisteredObject(
  { stixObject: indicator as unknown as Record<string, unknown>, tarId, tarVersion, checksumMode: cfg.checksumMode },
  { registry: deadRegistry, chain },
);
record('Verifier: Registry API down → unavailable (not green)', down.status === 'unavailable' ? 'pass' : 'fail', {
  status: down.status,
  message: down.message,
});

// 11. Identical resubmission behaviour (informational — documents BCBCTI duplicate handling)
try {
  const dup = await bcbcti.addObjects([indicator as unknown as Record<string, unknown>]);
  const dupFinal = dup.status === 'complete' ? dup : (await bcbcti.pollStatus(dup.id, { intervalMs: cfg.pollIntervalMs, maxAttempts: 10 })).status;
  const after = await bcbcti.findManifestRecords(indicator.id);
  evidence.duplicateResubmission = { status: dupFinal, manifestRecordsAfter: after };
  record('Identical resubmission behaviour', 'info', {
    success: dupFinal.success_count,
    failed: dupFinal.failure_count,
    failureMessages: dupFinal.failures?.map((f) => f.message),
    manifestRecordsForIdAfter: after.length,
  });
} catch (err) {
  record('Identical resubmission behaviour', 'info', `error: ${(err as Error).message}`);
}

// 12. Correction: same STIX id, newer `modified` → expected TAR update (registry version 2)
const corrected = {
  ...indicator,
  modified: new Date(Date.parse(indicator.modified) + 1000).toISOString(),
  confidence: 70,
  description: 'SYNTHETIC TEST DATA — corrected version (confidence revised).',
};
evidence.correctedObject = corrected;
try {
  const st = await bcbcti.addObjects([corrected as unknown as Record<string, unknown>]);
  const fin = st.status === 'complete' ? st : (await bcbcti.pollStatus(st.id, { intervalMs: cfg.pollIntervalMs, maxAttempts: cfg.maxPollAttempts })).status;
  const recs = await bcbcti.findManifestRecords(indicator.id);
  const v2 = recs.find((r) => r.version === corrected.modified);
  evidence.correction = { status: fin, manifestRecords: recs };
  if (fin.success_count !== 1 || !v2?.x_bcbcti_registry_tar_id || !v2.x_bcbcti_registry_version_id) {
    record('Correction registered as a new TAR version', 'fail', { status: fin, manifestRecords: recs });
  } else {
    record('Correction registered as a new TAR version', v2.x_bcbcti_registry_tar_id === tarId ? 'pass' : 'fail', {
      sameTarId: v2.x_bcbcti_registry_tar_id === tarId,
      registryVersion: v2.x_bcbcti_registry_version_id,
      manifestRecordsForId: recs.length,
    });
    const v2Res = await verifyRegisteredObject(
      { stixObject: corrected as unknown as Record<string, unknown>, tarId, tarVersion: v2.x_bcbcti_registry_version_id, checksumMode: cfg.checksumMode },
      deps,
    );
    record('Verifier: corrected object against its own TAR version → verified', v2Res.status === 'verified' ? 'pass' : 'fail', {
      status: v2Res.status,
      tarVersion: v2Res.tarVersion,
      checks: v2Res.checks,
    });
    const v1Still = await verifyRegisteredObject(
      { stixObject: indicator as unknown as Record<string, unknown>, tarId, tarVersion, checksumMode: cfg.checksumMode },
      deps,
    );
    record('Verifier: original object still verifies against TAR version 1 (history preserved)', v1Still.status === 'verified' ? 'pass' : 'fail', {
      status: v1Still.status,
    });
    const crossed = await verifyRegisteredObject(
      { stixObject: indicator as unknown as Record<string, unknown>, tarId, tarVersion: v2.x_bcbcti_registry_version_id, checksumMode: cfg.checksumMode },
      deps,
    );
    record('Verifier: original object against version 2 → mismatch', crossed.status === 'mismatch' ? 'pass' : 'fail', {
      status: crossed.status,
    });
  }
} catch (err) {
  record('Correction registered as a new TAR version', 'fail', (err as Error).message);
}

const failed = steps.filter((s) => s.outcome === 'fail' || s.outcome === 'blocked');
console.log(`\n${failed.length === 0 ? 'SMOKE TEST PASSED' : `SMOKE TEST FAILED (${failed.length} step(s))`}`);
finish(failed.length === 0 ? 0 : 1);
