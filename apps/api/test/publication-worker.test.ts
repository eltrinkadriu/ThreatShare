import { describe, expect, it } from 'vitest';
import { BcbctiError, type ManifestRecord, type TaxiiStatus } from '@threatshare/bcbcti-client';
import {
  processPublication,
  PublicationWorker,
  type BcbctiPort,
  type ClaimedPublication,
  type PublicationPatch,
  type PublicationStore,
} from '../src/publication-worker.js';

const STIX_ID = 'indicator--11111111-2222-4333-8444-555555555555';
const VERSION = '2026-12-07T12:00:00.000Z';
const TAR = 'urn:tar:eip155.31337:0xe7f1725e7734ce288f8367e1bb143e90bb3f0512';
const settings = { pollIntervalMs: 1000, maxPollAttempts: 3, maxSubmitAttempts: 3 };
const now = () => new Date('2026-12-07T12:00:10.000Z');

const status = (over: Partial<TaxiiStatus>): TaxiiStatus => ({
  id: 'status-1',
  status: 'pending',
  total_count: 1,
  success_count: 0,
  successes: [],
  failure_count: 0,
  failures: [],
  pending_count: 0,
  pendings: [],
  ...over,
});
const pendingFor = { id: STIX_ID, version: VERSION, x_bcbcti_registry_receipt_id: 'receipt-1' };
const manifest: ManifestRecord = {
  id: STIX_ID,
  date_added: '2026-12-07T12:00:05Z',
  version: VERSION,
  x_bcbcti_registry_tar_id: TAR,
  x_bcbcti_registry_receipt_id: 'receipt-1',
  x_bcbcti_registry_version_id: 1,
};

function pub(over: Partial<ClaimedPublication> = {}): ClaimedPublication {
  return {
    id: 'pub-1',
    publicationStatus: 'queued',
    stixObjectId: STIX_ID,
    stixObjectVersion: VERSION,
    taxiiStatusId: null,
    submitAttempts: 0,
    pollCount: 0,
    stixObject: { type: 'indicator', id: STIX_ID, modified: VERSION },
    ...over,
  };
}

class RecordingStore implements PublicationStore {
  updates: { patch: PublicationPatch; event: string | null }[] = [];
  queue: ClaimedPublication[] = [];
  async claim() {
    const q = this.queue;
    this.queue = [];
    return q;
  }
  async update(_id: string, patch: PublicationPatch, event: string | null) {
    this.updates.push({ patch, event });
  }
}

function bcbcti(over: Partial<BcbctiPort> & { calls?: string[] } = {}): BcbctiPort & { calls: string[] } {
  const calls = over.calls ?? [];
  return {
    calls,
    addObjects: over.addObjects ?? (async () => (calls.push('add'), status({ pending_count: 1, pendings: [pendingFor] }))),
    getStatus: over.getStatus ?? (async () => (calls.push('status'), status({ status: 'complete', success_count: 1, successes: [pendingFor] }))),
    findManifestRecords: over.findManifestRecords ?? (async () => (calls.push('manifest'), [manifest])),
  };
}

const run = (p: ClaimedPublication, b: BcbctiPort, store = new RecordingStore()) =>
  processPublication(p, { bcbcti: b, store, settings, now }).then((patch) => ({ patch, store }));

describe('publication worker state machine', () => {
  it('HTTP 202 is stored as submitted (never registered) with the TAXII status id and receipt', async () => {
    const b = bcbcti();
    const { patch, store } = await run(pub(), b);
    expect(patch).toMatchObject({ publication_status: 'submitted', taxii_status_id: 'status-1', receipt_id: 'receipt-1', submit_attempts: 1 });
    expect(patch.tar_id).toBeUndefined();
    expect(store.updates[0]!.event).toBe('submitted');
    expect(b.calls).toEqual(['add']); // first attempt: no manifest lookup needed
  });

  it('pending status keeps polling; complete + manifest record → registered with exact TAR metadata', async () => {
    const pending = await run(pub({ publicationStatus: 'submitted', taxiiStatusId: 'status-1' }), bcbcti({ getStatus: async () => status({ pending_count: 1, pendings: [pendingFor] }) }));
    expect(pending.patch.publication_status).toBeUndefined();
    expect(pending.patch.poll_count).toBe(1);
    expect(pending.store.updates[0]!.event).toBeNull();

    const done = await run(pub({ publicationStatus: 'submitted', taxiiStatusId: 'status-1', pollCount: 1 }), bcbcti());
    expect(done.patch).toMatchObject({ publication_status: 'registered', tar_id: TAR, tar_version: 1, receipt_id: 'receipt-1', manifest_json: manifest });
    expect(done.store.updates[0]!.event).toBe('registered');
  });

  it('manifest lookup is for the exact STIX id AND version', async () => {
    let asked: { id: string; version?: string } | undefined;
    await run(pub({ publicationStatus: 'submitted', taxiiStatusId: 'status-1' }), bcbcti({
      findManifestRecords: async (id, o) => ((asked = { id, version: o?.version }), [manifest]),
    }));
    expect(asked).toEqual({ id: STIX_ID, version: VERSION });
  });

  it('complete status without a manifest TAR record is not registered; it fails after bounded polls', async () => {
    const b = bcbcti({ findManifestRecords: async () => [{ ...manifest, x_bcbcti_registry_tar_id: undefined }] });
    const first = await run(pub({ publicationStatus: 'submitted', taxiiStatusId: 'status-1' }), b);
    expect(first.patch.publication_status).toBeUndefined();
    const last = await run(pub({ publicationStatus: 'submitted', taxiiStatusId: 'status-1', pollCount: 2 }), b);
    expect(last.patch).toMatchObject({ publication_status: 'failed', error_code: 'manifest_missing' });
  });

  it('status still pending after the maximum polls → failed with poll_timeout', async () => {
    const { patch } = await run(
      pub({ publicationStatus: 'submitted', taxiiStatusId: 'status-1', pollCount: 2 }),
      bcbcti({ getStatus: async () => status({ pending_count: 1, pendings: [pendingFor] }) }),
    );
    expect(patch).toMatchObject({ publication_status: 'failed', error_code: 'poll_timeout' });
  });

  it('a BCBCTI rejection of the object → failed with the sanitized message', async () => {
    const { patch } = await run(
      pub(),
      bcbcti({ addObjects: async () => status({ status: 'complete', failure_count: 1, failures: [{ id: STIX_ID, version: VERSION, message: 'invalid\nobject' }] }) }),
    );
    expect(patch).toMatchObject({ publication_status: 'failed', error_code: 'bcbcti_rejected', error_message: 'invalid object' });
  });

  it('"duplicate object" is resolved through the manifest instead of failing', async () => {
    const { patch } = await run(
      pub(),
      bcbcti({ addObjects: async () => status({ status: 'complete', failure_count: 1, failures: [{ id: STIX_ID, version: VERSION, message: 'duplicate object' }] }) }),
    );
    expect(patch).toMatchObject({ publication_status: 'registered', tar_id: TAR });
  });

  it('"duplicate object" without a manifest record is not shown as registered', async () => {
    const { patch } = await run(
      pub(),
      bcbcti({
        addObjects: async () => status({ status: 'complete', failure_count: 1, failures: [{ id: STIX_ID, version: VERSION, message: 'duplicate object' }] }),
        findManifestRecords: async () => [],
      }),
    );
    expect(patch).toMatchObject({ publication_status: 'failed', error_code: 'duplicate_without_manifest' });
  });

  it('"pending registration" (earlier version still registering) is retried later with backoff', async () => {
    const { patch, store } = await run(
      pub(),
      bcbcti({ addObjects: async () => status({ status: 'complete', failure_count: 1, failures: [{ id: STIX_ID, version: VERSION, message: 'pending registration' }] }) }),
    );
    expect(patch).toMatchObject({ publication_status: 'queued', error_code: 'pending_registration', taxii_status_id: null });
    expect(Date.parse(patch.next_attempt_at!)).toBeGreaterThan(now().getTime());
    expect(store.updates[0]!.event).toBe('retry_scheduled');
  });

  it('unknown submit outcome (timeout) → retry later; the next attempt checks the manifest BEFORE resubmitting', async () => {
    const timeout = await run(pub(), bcbcti({ addObjects: async () => { throw new BcbctiError('timeout', 'BCBCTI POST timed out'); } }));
    expect(timeout.patch).toMatchObject({ submit_attempts: 1, error_code: 'bcbcti_unavailable' });
    expect(timeout.patch.publication_status).toBeUndefined();

    // The earlier POST was in fact accepted and registered: no second POST is made.
    const b = bcbcti();
    const retry = await run(pub({ submitAttempts: 1 }), b);
    expect(b.calls).toEqual(['manifest']);
    expect(retry.patch).toMatchObject({ publication_status: 'registered', tar_id: TAR });
  });

  it('gives up after the maximum submit attempts', async () => {
    const { patch } = await run(
      pub({ submitAttempts: 2 }),
      bcbcti({ addObjects: async () => { throw new BcbctiError('network_error', 'ECONNREFUSED'); }, findManifestRecords: async () => [] }),
    );
    expect(patch).toMatchObject({ publication_status: 'failed', error_code: 'bcbcti_unavailable', submit_attempts: 3 });
  });

  it('HTTP 4xx from BCBCTI fails immediately (not retried)', async () => {
    const { patch } = await run(pub(), bcbcti({ addObjects: async () => { throw new BcbctiError('http_error', 'BCBCTI POST returned HTTP 400', 400); } }));
    expect(patch).toMatchObject({ publication_status: 'failed', error_code: 'bcbcti_http_error' });
  });

  it('the worker processes claimed rows sequentially and survives a failing row', async () => {
    const store = new RecordingStore();
    store.queue = [pub({ id: 'a' }), pub({ id: 'b', stixObject: null }), pub({ id: 'c' })];
    const logs: string[] = [];
    const log = { info: (_o: object, m?: string) => logs.push(m ?? ''), warn: () => {}, error: () => {} };
    const w = new PublicationWorker({ bcbcti: bcbcti(), store, settings, log }, 60_000);
    await w.tick();
    expect(store.updates.map((u) => u.patch.publication_status)).toEqual(['submitted', 'failed', 'submitted']);
    expect(store.updates[1]!.patch.error_code).toBe('stix_object_missing');
  });
});
