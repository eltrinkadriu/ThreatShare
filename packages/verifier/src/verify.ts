/**
 * Two-step integrity verification of a STIX object registered through BCBCTI
 * (per compellio/bcbcti docs/architecture.md "Verification"):
 *
 *  1. TAR verification — fetch the TAR payload for the exact TAR version, recompute its
 *     checksum with the deployment's rule, compare with the on-chain getChecksum(version).
 *  2. Artifact verification — the payload is a StixBundle holding one STIX `artifact`
 *     whose hashes["SHA-256"] is SHA-256(JCS(submitted STIX object)). Recompute from the
 *     copy being checked and compare.
 *
 * `verified` is returned only if both steps pass. This proves the copy matches what was
 * registered; it says nothing about whether the intelligence itself is true.
 */
import type { VerificationStatus } from '@threatshare/shared';
import {
  digestEquals,
  digestToHex,
  hexEquals,
  jcsSha256Hex,
  normalizeHex,
  tarPayloadChecksum,
  type ChecksumMode,
} from './checksum.js';
import { RegistryError, type RegistryClient } from './registry.js';
import { parseTarId, type TarChainReader, type TarId } from './tar.js';

export interface VerificationInput {
  stixObject: Record<string, unknown>;
  tarId: string;
  tarVersion: number;
  checksumMode: ChecksumMode;
}

export interface VerificationResult {
  status: VerificationStatus;
  message: string;
  stixObjectId?: string;
  tarId: string;
  tarVersion: number;
  verifiedAt: string;
  checks: {
    tarPayloadChecksum?: string;
    onChainChecksum?: string;
    tarChecksumMatch?: boolean;
    artifactHash?: string;
    objectHash?: string;
    artifactHashMatch?: boolean;
    artifactUrl?: string;
    payloadType?: string;
  };
}

interface Deps {
  registry: RegistryClient;
  chain: TarChainReader;
}

interface StixArtifactLike {
  type?: string;
  url?: string;
  hashes?: Record<string, string>;
}

export async function verifyRegisteredObject(input: VerificationInput, deps: Deps): Promise<VerificationResult> {
  const base = {
    stixObjectId: typeof input.stixObject.id === 'string' ? input.stixObject.id : undefined,
    tarId: input.tarId,
    tarVersion: input.tarVersion,
  };
  const checks: VerificationResult['checks'] = {};
  const done = (status: VerificationStatus, message: string): VerificationResult => ({
    ...base,
    status,
    message,
    checks,
    verifiedAt: new Date().toISOString(),
  });

  let tar: TarId;
  try {
    tar = parseTarId(input.tarId);
  } catch (err) {
    return done('verification_error', (err as Error).message);
  }
  if (!Number.isInteger(input.tarVersion) || input.tarVersion < 1) {
    return done('verification_error', 'TAR version must be a positive integer');
  }

  // Step 1a: payload from the Registry API
  let rawPayload: string;
  try {
    rawPayload = await deps.registry.getTarPayloadRaw(tar.raw, input.tarVersion);
  } catch (err) {
    if (err instanceof RegistryError && err.kind === 'not_found') {
      return done('not_registered', 'The Registry API has no payload for this TAR version.');
    }
    return done('unavailable', `Registry API unavailable: ${(err as Error).message}`);
  }

  // Step 1b: on-chain commitment
  let onChain: string;
  try {
    await deps.chain.assertChain(tar);
    if (!(await deps.chain.hasCode(tar))) {
      return done('not_registered', 'No TAR contract exists at this address on the configured chain.');
    }
    const total = await deps.chain.totalVersions(tar);
    if (BigInt(input.tarVersion) > total) {
      return done('not_registered', `TAR has ${total} on-chain version(s); version ${input.tarVersion} not found.`);
    }
    onChain = await deps.chain.getChecksumForRegistryVersion(tar, input.tarVersion);
  } catch (err) {
    return done('unavailable', `Chain read failed: ${(err as Error).message}`);
  }
  checks.onChainChecksum = normalizeHex(onChain);

  try {
    checks.tarPayloadChecksum = tarPayloadChecksum(rawPayload, input.checksumMode);
  } catch (err) {
    return done('verification_error', `Could not compute TAR payload checksum: ${(err as Error).message}`);
  }
  checks.tarChecksumMatch = hexEquals(checks.tarPayloadChecksum, onChain);
  if (!checks.tarChecksumMatch) {
    return done('mismatch', 'The TAR payload does not match the checksum committed on-chain.');
  }

  // Step 2: artifact pointer inside the StixBundle payload
  let payload: { ['@type']?: string; bundle?: { objects?: StixArtifactLike[] } };
  try {
    payload = JSON.parse(rawPayload);
  } catch {
    return done('verification_error', 'TAR payload is not valid JSON.');
  }
  checks.payloadType = payload['@type'];
  if (typeof payload['@type'] !== 'string' || payload['@type'].toLowerCase() !== 'stixbundle') {
    return done('verification_error', `TAR payload type "${payload['@type']}" is not a StixBundle.`);
  }
  const artifacts = (payload.bundle?.objects ?? []).filter((o) => o?.type === 'artifact');
  if (artifacts.length !== 1) {
    return done('verification_error', `Expected exactly one STIX artifact in the TAR bundle, found ${artifacts.length}.`);
  }
  const artifact = artifacts[0]!;
  const artifactHash = artifact.hashes?.['SHA-256'];
  checks.artifactUrl = artifact.url;
  if (!artifactHash) return done('verification_error', 'STIX artifact has no SHA-256 hash.');
  const artifactHex = digestToHex(artifactHash);
  if (!artifactHex) return done('verification_error', 'STIX artifact SHA-256 is not a recognizable digest encoding.');
  checks.artifactHash = artifactHex;

  try {
    checks.objectHash = jcsSha256Hex(input.stixObject);
  } catch (err) {
    return done('verification_error', `Could not canonicalize the STIX object: ${(err as Error).message}`);
  }
  checks.artifactHashMatch = digestEquals(checks.objectHash, artifactHash);
  if (!checks.artifactHashMatch) {
    return done('mismatch', 'The STIX object does not match the registered artifact hash.');
  }

  return done('verified', 'The retrieved object matches the registered TAR commitment.');
}
