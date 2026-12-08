import { describe, expect, it } from 'vitest';
import {
  buildIndicator,
  buildPattern,
  isValidStixId,
  isValidStixTimestamp,
} from '../src/index.js';

describe('buildPattern', () => {
  it('maps each MVP indicator type to the correct STIX object path', () => {
    expect(buildPattern('domain', 'login-example.test')).toBe("[domain-name:value = 'login-example.test']");
    expect(buildPattern('ipv4', '192.0.2.10')).toBe("[ipv4-addr:value = '192.0.2.10']");
    expect(buildPattern('url', 'http://login-example.test/a')).toBe(
      "[url:value = 'http://login-example.test/a']",
    );
    expect(buildPattern('sha256', 'a'.repeat(64))).toBe(`[file:hashes.'SHA-256' = '${'a'.repeat(64)}']`);
  });

  it('escapes quotes and backslashes inside the literal', () => {
    expect(buildPattern('url', "http://x.test/a'b\\c")).toBe("[url:value = 'http://x.test/a\\'b\\\\c']");
  });
});

describe('buildIndicator', () => {
  const now = new Date('2026-12-07T12:00:00.000Z');

  it('produces a STIX 2.1 indicator with valid id, timestamps and pattern', () => {
    const ind = buildIndicator({
      name: 'Synthetic phishing domain',
      indicatorType: 'domain',
      value: 'login-example.test',
      confidence: 85,
      now,
    });
    expect(ind.type).toBe('indicator');
    expect(ind.spec_version).toBe('2.1');
    expect(isValidStixId(ind.id, 'indicator')).toBe(true);
    expect(isValidStixTimestamp(ind.created)).toBe(true);
    expect(ind.created).toBe('2026-12-07T12:00:00.000Z');
    expect(ind.modified).toBe(ind.created);
    expect(ind.valid_from).toBe(ind.created);
    expect(ind.pattern_type).toBe('stix');
    expect(ind.confidence).toBe(85);
  });

  it('never emits null or undefined properties (BCBCTI drops nulls before hashing)', () => {
    const ind = buildIndicator({ name: 'x', indicatorType: 'ipv4', value: '192.0.2.1', now });
    for (const [k, v] of Object.entries(ind)) {
      expect(v, k).not.toBeUndefined();
      expect(v, k).not.toBeNull();
    }
    expect('description' in ind).toBe(false);
    expect('labels' in ind).toBe(false);
  });

  it('rejects out-of-range confidence', () => {
    expect(() =>
      buildIndicator({ name: 'x', indicatorType: 'ipv4', value: '192.0.2.1', confidence: 101 }),
    ).toThrow(RangeError);
  });
});
