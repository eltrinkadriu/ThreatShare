import { describe, expect, it } from 'vitest';
import {
  decodeSha256Digest,
  digestEquals,
  digestToHex,
  hexEquals,
  jcs,
  jcsSha256Hex,
  sha256Hex,
  tarPayloadChecksum,
} from '../src/checksum.js';
import { parseTarId } from '../src/tar.js';

describe('RFC 8785 canonicalization', () => {
  it('sorts keys and removes insignificant whitespace', () => {
    expect(jcs({ b: 1, a: [true, null, 'x'], '@type': 's' })).toBe('{"@type":"s","a":[true,null,"x"],"b":1}');
  });

  it('serializes numbers per ECMAScript (RFC 8785 §3.2.2.3)', () => {
    expect(jcs({ n: 1.0, e: 1e21, f: 0.000001 })).toBe('{"e":1e+21,"f":0.000001,"n":1}');
  });

  it('hashes identically regardless of key order', () => {
    expect(jcsSha256Hex({ a: 1, b: 2 })).toBe(jcsSha256Hex({ b: 2, a: 1 }));
  });

  it('detects a single-character tamper', () => {
    const original = { type: 'indicator', pattern: "[domain-name:value = 'login-example.test']" };
    const tampered = { ...original, pattern: "[domain-name:value = 'login-examp1e.test']" };
    expect(jcsSha256Hex(original)).not.toBe(jcsSha256Hex(tampered));
  });
});

describe('TAR payload checksum modes', () => {
  const raw = '{"@context":"urn:tar:...","@type":"stixBundle","version":"2.1","bundle":{"type":"bundle"}}';

  it('raw mode hashes the exact text', () => {
    expect(tarPayloadChecksum(raw, 'raw')).toBe(sha256Hex(raw));
  });

  it('jcs mode differs when the received text is not already canonical', () => {
    // "version" sorts after "bundle" in JCS, so the two modes produce different digests.
    expect(tarPayloadChecksum(raw, 'jcs')).not.toBe(tarPayloadChecksum(raw, 'raw'));
  });

  it('compares hex case-insensitively with optional 0x', () => {
    expect(hexEquals('0xABCDEF', 'abcdef')).toBe(true);
    expect(hexEquals('0xABCDEF', 'abcde0')).toBe(false);
  });
});

describe('SHA-256 digest encodings', () => {
  // Real values observed from BCBCTI v1.0.0-rc.3 (docs/evidence/phase0-smoke-*.json):
  // artifact hashes["SHA-256"] is standard base64; the storage key is base64url of the same digest.
  const hex = 'a1bc31bf55d978258a4f5de8a1d80644303cddc8e23705d9e7b13d73e317df76';
  const b64 = Buffer.from(hex, 'hex').toString('base64');
  const b64url = Buffer.from(hex, 'hex').toString('base64url');

  it('decodes hex, 0x-hex, base64 and base64url to the same bytes', () => {
    expect(digestToHex(hex)).toBe(hex);
    expect(digestToHex(`0x${hex.toUpperCase()}`)).toBe(hex);
    expect(digestToHex(b64)).toBe(hex);
    expect(digestToHex(b64url)).toBe(hex);
    expect(digestEquals(b64, hex)).toBe(true);
  });

  it('rejects non-digest values and different digests', () => {
    expect(decodeSha256Digest('abc')).toBeUndefined();
    expect(digestEquals(b64, 'b'.repeat(64))).toBe(false);
    expect(digestEquals('not-a-digest', hex)).toBe(false);
  });
});

describe('parseTarId', () => {
  it('parses eip155 TAR ids with or without 0x', () => {
    const a = parseTarId('urn:tar:eip155.31337:5FbDB2315678afecb367f032d93F642f64180aa3');
    expect(a.chainId).toBe(31337);
    expect(a.address).toBe('0x5fbdb2315678afecb367f032d93f642f64180aa3');
    expect(parseTarId('urn:tar:eip155.127823:0x5FbDB2315678afecb367f032d93F642f64180aa3').chainId).toBe(127823);
  });

  it('rejects malformed ids', () => {
    expect(() => parseTarId('urn:tar:foo')).toThrow();
    expect(() => parseTarId('urn:tar:eip155.1:1234')).toThrow();
  });
});
