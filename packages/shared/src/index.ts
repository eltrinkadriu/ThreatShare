/**
 * Shared vocabulary used by the API, the web app and the integration packages.
 * Status names deliberately mirror spec §0.12 / §9.2 so the UI can keep them distinct.
 */

export const REPORT_STATUSES = [
  'submitted',
  'under_review',
  'changes_requested',
  'approved',
  'rejected',
  'published',
  'expired',
  'revoked',
] as const;
export type ReportStatus = (typeof REPORT_STATUSES)[number];

export const PUBLICATION_STATUSES = ['queued', 'submitted', 'registered', 'failed'] as const;
export type PublicationStatus = (typeof PUBLICATION_STATUSES)[number];

/**
 * Integrity verification outcome. `verified` is only ever produced after BOTH
 * checks pass: TAR payload vs on-chain checksum, and STIX object vs artifact hash.
 * A TAR ID on its own never implies `verified`.
 */
export const VERIFICATION_STATUSES = [
  'verified',
  'mismatch',
  'not_registered',
  'unavailable',
  'verification_error',
] as const;
export type VerificationStatus = (typeof VERIFICATION_STATUSES)[number];

export const INDICATOR_TYPES = ['domain', 'ipv4', 'url', 'sha256'] as const;
export type IndicatorType = (typeof INDICATOR_TYPES)[number];

export const ORG_ROLES = ['owner', 'admin', 'analyst', 'viewer'] as const;
export type OrgRole = (typeof ORG_ROLES)[number];

export type StatusTone = 'green' | 'amber' | 'red' | 'grey';

/** Visual status semantics from spec §9.2. */
export function statusTone(status: string): StatusTone {
  switch (status) {
    case 'verified':
    case 'registered':
    case 'approved':
    case 'published':
      return 'green';
    case 'submitted':
    case 'pending':
    case 'queued':
    case 'under_review':
    case 'changes_requested':
    case 'unavailable':
      return 'amber';
    case 'mismatch':
    case 'failed':
    case 'rejected':
    case 'verification_error':
      return 'red';
    default:
      return 'grey';
  }
}

export interface HealthDependency {
  name: string;
  ok: boolean;
  latencyMs?: number;
  detail?: string;
}
