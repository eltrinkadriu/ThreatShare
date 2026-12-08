/**
 * Publication worker: drives each queued BCBCTI publication through
 *
 *   queued ──POST objects (HTTP 202)──► submitted ──poll status / manifest──► registered
 *      │                                     │
 *      └──────────── failed ◄────────────────┘
 *
 * Rules (spec §5.3, §8.4):
 *  - HTTP 202 means accepted, never registered. `registered` needs a manifest record with a TAR id.
 *  - A submission is never retried blindly. If an earlier attempt's outcome is unknown (timeout,
 *    network error), the manifest is checked for the exact STIX id + version first.
 *  - BCBCTI reports "duplicate object" for an identical resubmission: resolved via the manifest.
 *  - BCBCTI reports "pending registration" when an earlier version of the same object is still
 *    being registered: retried later with backoff.
 *  - Polling is bounded (BCBCTI_MAX_POLL_ATTEMPTS); then the publication fails with a clear code and
 *    an authorized user can queue a new attempt.
 *  - Only sanitized error text is stored; the STIX payload is never logged.
 */
import { BcbctiError, type ManifestRecord, type TaxiiStatus } from '@threatshare/bcbcti-client';

export interface ClaimedPublication {
  id: string;
  publicationStatus: 'queued' | 'submitted';
  stixObjectId: string;
  stixObjectVersion: string;
  taxiiStatusId: string | null;
  submitAttempts: number;
  pollCount: number;
  stixObject: Record<string, unknown> | null;
}

/** Columns the worker may change (snake_case, as ts_update_publication expects). */
export interface PublicationPatch {
  publication_status?: 'queued' | 'submitted' | 'registered' | 'failed';
  taxii_status_id?: string | null;
  tar_id?: string | null;
  tar_version?: number | null;
  receipt_id?: string | null;
  submit_attempts?: number;
  poll_count?: number;
  submitted_at?: string;
  registered_at?: string;
  last_polled_at?: string;
  next_attempt_at?: string;
  error_code?: string | null;
  error_message?: string | null;
  taxii_status_json?: unknown;
  manifest_json?: unknown;
}

export type PublicationEvent = 'submitted' | 'polled' | 'registered' | 'failed' | 'retry_scheduled';

export interface PublicationStore {
  claim(limit: number, leaseSeconds: number): Promise<ClaimedPublication[]>;
  update(id: string, patch: PublicationPatch, event: PublicationEvent | null, detail?: Record<string, unknown>): Promise<void>;
}

/** The subset of BcbctiClient the worker uses (so tests can substitute it). */
export interface BcbctiPort {
  addObjects(objects: Record<string, unknown>[]): Promise<TaxiiStatus>;
  getStatus(statusId: string): Promise<TaxiiStatus>;
  findManifestRecords(stixId: string, opts?: { version?: string }): Promise<ManifestRecord[]>;
}

export interface WorkerSettings {
  pollIntervalMs: number;
  maxPollAttempts: number;
  maxSubmitAttempts: number;
}

interface Log {
  info(obj: object, msg?: string): void;
  warn(obj: object, msg?: string): void;
  error(obj: object, msg?: string): void;
}

const MAX_BACKOFF_MS = 5 * 60_000;
const later = (now: Date, ms: number) => new Date(now.getTime() + ms).toISOString();
const clip = (s: string) => s.replace(/[\u0000-\u001F\u007F]/g, ' ').slice(0, 500);

function entryFor(status: TaxiiStatus, stixId: string) {
  const find = (list?: { id: string; version: string; message?: string; x_bcbcti_registry_receipt_id?: string }[]) =>
    list?.find((d) => d.id === stixId);
  return { success: find(status.successes), failure: find(status.failures), pending: find(status.pendings) };
}

/** Registered manifest record for exactly this object version, if BCBCTI has one. */
async function registeredRecord(bcbcti: BcbctiPort, p: ClaimedPublication): Promise<ManifestRecord | undefined> {
  const records = await bcbcti.findManifestRecords(p.stixObjectId, { version: p.stixObjectVersion });
  return records.find((r) => typeof r.x_bcbcti_registry_tar_id === 'string' && r.x_bcbcti_registry_tar_id.length > 0);
}

function registeredPatch(rec: ManifestRecord, now: Date): PublicationPatch {
  const version = rec.x_bcbcti_registry_version_id;
  return {
    publication_status: 'registered',
    tar_id: rec.x_bcbcti_registry_tar_id!,
    // Older BCBCTI builds may omit the version field; registry versions start at 1.
    tar_version: typeof version === 'number' && version > 0 ? version : 1,
    receipt_id: rec.x_bcbcti_registry_receipt_id ?? null,
    registered_at: now.toISOString(),
    manifest_json: rec,
    error_code: null,
    error_message: null,
  };
}

/**
 * Advance one publication by one step. Returns the patch that was stored (for tests/logs).
 * Never throws for BCBCTI problems; store errors propagate to the caller.
 */
export async function processPublication(
  p: ClaimedPublication,
  deps: { bcbcti: BcbctiPort; store: PublicationStore; settings: WorkerSettings; now?: () => Date },
): Promise<PublicationPatch> {
  const { bcbcti, store, settings } = deps;
  const now = (deps.now ?? (() => new Date()))();
  const save = async (patch: PublicationPatch, event: PublicationEvent | null, detail?: Record<string, unknown>) => {
    await store.update(p.id, patch, event, detail);
    return patch;
  };
  const fail = (code: string, message: string, extra: PublicationPatch = {}) =>
    save({ ...extra, publication_status: 'failed', error_code: code, error_message: clip(message) }, 'failed', { code, message: clip(message) });

  // A failure entry for our object in a TAXII status resource.
  const handleFailure = async (message: string, base: PublicationPatch) => {
    if (/duplicate/i.test(message)) {
      // Identical object already stored: registered earlier (e.g. a retry after an unknown outcome).
      const rec = await registeredRecord(bcbcti, p);
      if (rec) return save({ ...base, ...registeredPatch(rec, now) }, 'registered', { via: 'duplicate_resolved_by_manifest' });
      return fail('duplicate_without_manifest', `BCBCTI reported a duplicate but has no manifest record yet: ${message}`, base);
    }
    if (/pending registration/i.test(message)) {
      const attempts = base.submit_attempts ?? p.submitAttempts;
      if (attempts >= settings.maxSubmitAttempts) return fail('pending_registration', message, base);
      return save(
        {
          ...base,
          publication_status: 'queued',
          taxii_status_id: null,
          next_attempt_at: later(now, Math.min(settings.pollIntervalMs * 2 ** attempts, MAX_BACKOFF_MS)),
          error_code: 'pending_registration',
          error_message: clip(message),
        },
        'retry_scheduled',
        { reason: 'an earlier version of this object is still being registered' },
      );
    }
    return fail('bcbcti_rejected', message, base);
  };

  if (!p.stixObject) return fail('stix_object_missing', 'The stored STIX bundle does not contain the object to publish');

  try {
    if (p.publicationStatus === 'queued') {
      // Never resubmit blindly: an earlier attempt may have been accepted.
      if (p.submitAttempts > 0) {
        const rec = await registeredRecord(bcbcti, p);
        if (rec) return save(registeredPatch(rec, now), 'registered', { via: 'manifest_check_before_resubmit' });
      }

      const attempts = p.submitAttempts + 1;
      let status: TaxiiStatus;
      try {
        status = await bcbcti.addObjects([p.stixObject]);
      } catch (err) {
        if (err instanceof BcbctiError && err.code === 'http_error' && err.httpStatus && err.httpStatus < 500 && ![408, 429].includes(err.httpStatus)) {
          return fail('bcbcti_http_error', err.message, { submit_attempts: attempts });
        }
        // Timeout / network / 5xx: outcome unknown. Retry later, checking the manifest first.
        if (attempts >= settings.maxSubmitAttempts) {
          return fail('bcbcti_unavailable', (err as Error).message, { submit_attempts: attempts });
        }
        return save(
          {
            submit_attempts: attempts,
            next_attempt_at: later(now, Math.min(settings.pollIntervalMs * 2 ** attempts, MAX_BACKOFF_MS)),
            error_code: 'bcbcti_unavailable',
            error_message: clip((err as Error).message),
          },
          'retry_scheduled',
          { reason: clip((err as Error).message) },
        );
      }

      const e = entryFor(status, p.stixObjectId);
      const base: PublicationPatch = { submit_attempts: attempts, taxii_status_id: status.id, taxii_status_json: status };
      if (e.failure) return handleFailure(e.failure.message ?? 'rejected by BCBCTI', base);
      return save(
        {
          ...base,
          publication_status: 'submitted',
          receipt_id: e.pending?.x_bcbcti_registry_receipt_id ?? e.success?.x_bcbcti_registry_receipt_id ?? null,
          submitted_at: now.toISOString(),
          poll_count: 0,
          next_attempt_at: later(now, settings.pollIntervalMs),
          error_code: null,
          error_message: null,
        },
        'submitted',
        { taxii_status_id: status.id, http: 202, status: status.status },
      );
    }

    // submitted: poll the TAXII status, then map the object to its TAR via the manifest.
    const polls = p.pollCount + 1;
    const pollBase: PublicationPatch = { poll_count: polls, last_polled_at: now.toISOString() };
    const retryOrFail = (code: string, message: string, extra: PublicationPatch = {}) =>
      polls >= settings.maxPollAttempts
        ? fail(code, `${message} (after ${polls} polls)`, { ...pollBase, ...extra })
        : save({ ...pollBase, ...extra, next_attempt_at: later(now, settings.pollIntervalMs) }, null);

    if (!p.taxiiStatusId) return fail('status_id_missing', 'Submitted publication has no TAXII status id');
    let status: TaxiiStatus;
    try {
      status = await bcbcti.getStatus(p.taxiiStatusId);
    } catch (err) {
      return retryOrFail('status_unavailable', `TAXII status could not be read: ${(err as Error).message}`);
    }

    const e = entryFor(status, p.stixObjectId);
    if (e.failure) return handleFailure(e.failure.message ?? 'rejected by BCBCTI', { ...pollBase, taxii_status_json: status });
    if (status.status === 'pending' || e.pending) {
      return retryOrFail('poll_timeout', 'BCBCTI still reports the submission as pending', { taxii_status_json: status });
    }
    if (!e.success) {
      return fail('status_missing_object', 'The TAXII status does not mention the submitted object', { ...pollBase, taxii_status_json: status });
    }

    const rec = await registeredRecord(bcbcti, p);
    if (!rec) {
      return retryOrFail('manifest_missing', 'Status is complete but the manifest has no TAR record for this object version', {
        taxii_status_json: status,
      });
    }
    return save({ ...pollBase, taxii_status_json: status, ...registeredPatch(rec, now) }, 'registered', {
      tar_id: rec.x_bcbcti_registry_tar_id,
      tar_version: rec.x_bcbcti_registry_version_id ?? null,
    });
  } catch (err) {
    // Unexpected BCBCTI failure during a manifest lookup: keep the state, try again later.
    if (err instanceof BcbctiError) {
      return save(
        { next_attempt_at: later(now, settings.pollIntervalMs), error_code: 'bcbcti_unavailable', error_message: clip(err.message) },
        null,
      );
    }
    throw err;
  }
}

/** Runs processPublication on a timer. One tick at a time; rows are leased in the database. */
export class PublicationWorker {
  private timer: NodeJS.Timeout | undefined;
  private running: Promise<void> | undefined;

  constructor(
    private readonly deps: { bcbcti: BcbctiPort; store: PublicationStore; settings: WorkerSettings; log: Log },
    private readonly intervalMs: number,
  ) {}

  start() {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick(), this.intervalMs);
    this.timer.unref();
  }

  async stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
    await this.running;
  }

  /** Process due publications once (also used by tests). */
  tick(): Promise<void> {
    if (this.running) return this.running;
    this.running = (async () => {
      try {
        const due = await this.deps.store.claim(5, 120);
        // Sequential on purpose: the local Registry API cannot register concurrently.
        for (const p of due) {
          try {
            const patch = await processPublication(p, this.deps);
            if (patch.publication_status && patch.publication_status !== p.publicationStatus) {
              this.deps.log.info(
                { publicationId: p.id, from: p.publicationStatus, to: patch.publication_status, errorCode: patch.error_code },
                'publication state changed',
              );
            }
          } catch (err) {
            this.deps.log.error({ publicationId: p.id, err: (err as Error).message }, 'publication step failed');
          }
        }
      } catch (err) {
        this.deps.log.warn({ err: (err as Error).message }, 'publication worker could not claim work');
      } finally {
        this.running = undefined;
      }
    })();
    return this.running;
  }
}
