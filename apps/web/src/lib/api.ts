import type { OrgRole } from '@threatshare/shared';
import { supabase } from './supabase';

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details?: { path: string; message: string }[],
  ) {
    super(message);
  }
}

/** Calls the ThreatShare API with the current Supabase access token. */
export async function api<T>(method: 'GET' | 'POST' | 'PATCH' | 'DELETE', path: string, body?: unknown): Promise<T> {
  const session = supabase ? (await supabase.auth.getSession()).data.session : null;
  const headers: Record<string, string> = {};
  if (session) headers.Authorization = `Bearer ${session.access_token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  const json = text ? (JSON.parse(text) as unknown) : undefined;
  if (!res.ok) {
    const e = (json as { error?: { code?: string; message?: string; details?: ApiError['details'] } } | undefined)?.error;
    throw new ApiError(res.status, e?.code ?? 'http_error', e?.message ?? `Request failed (${res.status})`, e?.details);
  }
  return json as T;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  description: string | null;
  organizationType: string;
  verificationStatus: string;
  createdAt: string;
}

export interface MeResponse {
  user: { id: string; email: string | null; displayName: string | null };
  memberships: { membershipId: string; role: OrgRole; status: 'invited' | 'active' | 'suspended'; organization: Organization }[];
}

export type Tlp = 'white' | 'green' | 'amber' | 'red';

export const TLP_OPTIONS: { value: Tlp; label: string; hint: string }[] = [
  { value: 'white', label: 'TLP:CLEAR (WHITE)', hint: 'No restriction on disclosure' },
  { value: 'green', label: 'TLP:GREEN', hint: 'Community-wide, not public' },
  { value: 'amber', label: 'TLP:AMBER', hint: 'Limited disclosure to participants’ organizations' },
  { value: 'red', label: 'TLP:RED', hint: 'Named recipients only; never in a general feed or published' },
];

export interface ThreatFeedItem {
  id: string;
  title: string;
  indicatorType: string;
  severity: string;
  confidence: number;
  tlp: Tlp;
  tlpLabel: string;
  status: string;
  currentVersion: number;
  publisherOrganizationId: string;
  updatedAt: string;
}

export interface ThreatReport {
  id: string;
  publisherOrganizationId: string;
  createdBy: string | null;
  title: string;
  description: string | null;
  indicatorType: 'domain' | 'ipv4' | 'url' | 'sha256';
  indicatorValue: string;
  indicatorCategory: string;
  confidence: number;
  severity: string;
  tlp: Tlp;
  tlpLabel: string;
  sourceNote: string | null;
  referenceUrls: string[];
  status: string;
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  expiresAt: string | null;
  currentVersion: number;
  stixIndicatorId: string;
  stixReportId: string;
  revokedAt: string | null;
  revokedReason: string | null;
  updatedAt: string;
  createdAt: string;
}

export interface ThreatDetail {
  threat: ThreatReport;
  role: OrgRole | null;
  permissions: {
    canEdit: boolean;
    canStartReview: boolean;
    canReview: boolean;
    canPublish: boolean;
    canShare: boolean;
    canRevoke: boolean;
    canSeeSourceNote: boolean;
  };
  publishBlockers: string[];
  shareBlockers: string[];
  publications: Publication[];
  shares: ReportShare[];
  currentVersion: { versionNumber: number; stixBundleJson: unknown; contentSha256: string; createdBy: string | null } | null;
  versions: { id: string; versionNumber: number; stixObjectId: string; contentSha256: string; createdBy: string | null; createdAt: string; changeReason: string | null }[];
  reviews: { id: string; threatVersionId: string; reviewerUserId: string | null; decision: string; reason: string | null; confidenceNote: string | null; createdAt: string }[];
}

export interface Member {
  membershipId: string;
  userId: string;
  displayName: string | null;
  email: string | null;
  role: OrgRole;
  status: 'invited' | 'active' | 'suspended';
  createdAt: string;
}

/** Download an authenticated API response as a file (e.g. a STIX bundle). */
export async function downloadFile(path: string, filename: string): Promise<void> {
  const session = supabase ? (await supabase.auth.getSession()).data.session : null;
  const res = await fetch(path, { headers: session ? { Authorization: `Bearer ${session.access_token}` } : {} });
  if (!res.ok) throw new ApiError(res.status, 'download_failed', `Download failed (${res.status})`);
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export type PublicationStatus = 'queued' | 'submitted' | 'registered' | 'failed';

export interface Publication {
  id: string;
  threatReportId: string;
  versionNumber: number;
  collectionId: string;
  stixObjectId: string;
  stixObjectVersion: string;
  publicationStatus: PublicationStatus;
  taxiiStatusId: string | null;
  tarId: string | null;
  tarVersion: number | null;
  receiptId: string | null;
  submitAttempts: number;
  pollCount: number;
  submittedAt: string | null;
  registeredAt: string | null;
  lastPolledAt: string | null;
  errorCode: string | null;
  errorMessage: string | null;
  createdAt: string;
}

export interface ReportShare {
  id: string;
  threatVersionId: string;
  sharingGroupId: string;
  groupName: string | null;
  sharedAt: string;
  revokedAt: string | null;
  revokeReason: string | null;
}

export type VerificationStatus = 'verified' | 'mismatch' | 'not_registered' | 'unavailable' | 'verification_error';
export type VerificationSource = 'threatshare' | 'bcbcti' | 'provided';

export interface Verification {
  id: string;
  status: VerificationStatus;
  message: string;
  source: VerificationSource;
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

export interface VerificationRecord {
  id: string;
  source: VerificationSource;
  status: VerificationStatus;
  message: string;
  tarId: string | null;
  tarVersion: number | null;
  verifiedAt: string;
  checks: Verification['checks'];
}

export interface OrgPublication {
  publication: Publication;
  origin: 'own' | 'shared';
  title: string;
  tlp: string;
  reportStatus: string;
  publisherOrganizationId: string;
  publisherName: string;
  stixObject: Record<string, unknown> | null;
  events: { id: string; event: string; detail: Record<string, unknown>; createdAt: string }[];
  verifications: VerificationRecord[];
}

export interface PublicationListItem {
  publicationId: string;
  origin: 'own' | 'shared';
  threatReportId: string;
  title: string;
  reportStatus: string;
  tlp: string;
  publisherName: string;
  versionNumber: number;
  publicationStatus: PublicationStatus;
  stixObjectId: string;
  tarId: string | null;
  tarVersion: number | null;
  registeredAt: string | null;
  errorMessage: string | null;
  createdAt: string;
  lastVerificationStatus: VerificationStatus | null;
  lastVerifiedAt: string | null;
}

export interface GroupSummary {
  id: string;
  name: string;
  description: string | null;
  sharingPolicy: 'invite_only' | 'approved_members';
  ownerOrganizationId: string;
  ownerName: string;
  myStatus: 'pending' | 'active';
  activeMembers: number;
  createdAt: string;
}

export interface GroupDetail {
  group: { id: string; name: string; description: string | null; sharingPolicy: string; ownerOrganizationId: string; ownerName: string };
  myStatus: 'pending' | 'active';
  members: { organizationId: string; name: string; slug: string; status: 'pending' | 'active'; joinedAt: string | null }[];
  shares: { shareId: string; title: string; version: number; publisherName: string; sharedAt: string }[];
}

export interface SharedFeedItem {
  shareId: string;
  threatReportId: string;
  versionNumber: number;
  title: string;
  indicatorType: string;
  severity: string;
  confidence: number;
  tlp: string;
  tlpLabel: string;
  reportStatus: string;
  publisherName: string;
  groupName: string;
  sharedAt: string;
  publicationId: string | null;
  publicationStatus: PublicationStatus | null;
  lastVerificationStatus: VerificationStatus | null;
}

export interface SharedThreat {
  share: { id: string; sharedAt: string; sharingGroupId: string; groupName: string };
  report: { id: string; status: string; revokedAt: string | null; revokedReason: string | null; publisherName: string; stixIndicatorId: string };
  version: {
    versionNumber: number;
    content: {
      title: string;
      description?: string;
      indicatorType: string;
      indicatorValue: string;
      indicatorCategory?: string;
      confidence: number;
      severity: string;
      tlp: string;
      references?: string[];
      firstSeenAt?: string | null;
      lastSeenAt?: string | null;
      expiresAt?: string | null;
    };
    stixBundle: unknown;
    stixObjectId: string;
    createdAt: string;
    changeReason: string | null;
  };
  publications: { id: string; publicationStatus: PublicationStatus; tarId: string | null; tarVersion: number | null; registeredAt: string | null }[];
  tlpLabel: string;
}

export interface DashboardSummary {
  reportsVisible: number;
  ownReports: number;
  sharedWithUs: number;
  awaitingReview: number;
  registeredPublications: number;
  publicationsInProgress: number;
  publicationsFailed: number;
  verificationsPassed: number;
  verificationsMismatch: number;
  verificationsTotal: number;
  recentSharing: { direction: 'incoming' | 'outgoing'; shareId: string; title: string; groupName: string; version: number; at: string; event: string }[];
}

export interface AppNotification {
  id: string;
  kind: string;
  title: string;
  body: string | null;
  resourceType: string | null;
  resourceId: string | null;
  createdAt: string;
}

export const PUBLICATION_LABEL: Record<PublicationStatus, string> = {
  queued: 'Queued',
  submitted: 'Submitted · awaiting registration',
  registered: 'Registered',
  failed: 'Failed',
};

export const VERIFICATION_LABEL: Record<VerificationStatus, string> = {
  verified: 'Verified',
  mismatch: 'Mismatch',
  not_registered: 'Not registered',
  unavailable: 'Service unavailable',
  verification_error: 'Verification error',
};
