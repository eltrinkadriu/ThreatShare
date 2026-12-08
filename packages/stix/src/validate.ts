import type { IndicatorType } from '@threatshare/shared';
import { isValidStixId, isValidStixTimestamp } from './index.js';
import { normalizeIndicator } from './normalize.js';
import { isTlpMarkingId } from './tlp.js';

/**
 * Structural STIX 2.1 validation for the object subset ThreatShare produces
 * (bundle, identity, indicator, report). It checks the rules of the STIX 2.1 specification
 * that apply to these objects; it is not a general-purpose validator for arbitrary STIX.
 */

const PATTERN_RE = /^\[(domain-name:value|ipv4-addr:value|url:value|file:hashes\.'SHA-256') = '((?:[^'\\]|\\.)*)'\]$/;
const PATH_TO_TYPE: Record<string, IndicatorType> = {
  'domain-name:value': 'domain',
  'ipv4-addr:value': 'ipv4',
  'url:value': 'url',
  "file:hashes.'SHA-256'": 'sha256',
};

export interface ParsedPattern {
  indicatorType: IndicatorType;
  value: string;
}

/** Parse the single-comparison patterns ThreatShare emits; undefined when the pattern is not one of them. */
export function parsePattern(pattern: string): ParsedPattern | undefined {
  const m = PATTERN_RE.exec(pattern);
  if (!m) return undefined;
  const value = m[2]!.replace(/\\(.)/g, '$1');
  return { indicatorType: PATH_TO_TYPE[m[1]!]!, value };
}

const IDENTITY_CLASSES = ['individual', 'group', 'system', 'organization', 'class', 'unknown'];
const LOWER_HYPHEN = /^[a-z0-9]+(-[a-z0-9]+)*$/;

type Obj = Record<string, unknown>;

function containsNull(v: unknown): boolean {
  if (v === null || v === undefined) return true;
  if (Array.isArray(v)) return v.some(containsNull);
  if (typeof v === 'object') return Object.values(v as Obj).some(containsNull);
  return false;
}

export function validateStixObject(o: Obj): string[] {
  const errors: string[] = [];
  const err = (m: string) => errors.push(`${String(o.id ?? o.type ?? 'object')}: ${m}`);
  const type = o.type;
  if (typeof type !== 'string') return ['object without type'];

  if (o.spec_version !== '2.1') err('spec_version must be "2.1"');
  if (typeof o.id !== 'string' || !isValidStixId(o.id, type)) err('id must be <type>--<uuid> matching the type');
  for (const k of ['created', 'modified'] as const) {
    if (typeof o[k] !== 'string' || !isValidStixTimestamp(o[k] as string)) err(`${k} must be a UTC STIX timestamp`);
  }
  if (typeof o.created === 'string' && typeof o.modified === 'string' && Date.parse(o.modified) < Date.parse(o.created)) {
    err('modified must not be earlier than created');
  }
  if (containsNull(o)) err('must not contain null values');
  if (o.created_by_ref !== undefined && (typeof o.created_by_ref !== 'string' || !isValidStixId(o.created_by_ref, 'identity'))) {
    err('created_by_ref must reference an identity');
  }
  if (o.object_marking_refs !== undefined) {
    const refs = o.object_marking_refs;
    if (!Array.isArray(refs) || refs.length === 0 || !refs.every((r) => typeof r === 'string' && isValidStixId(r, 'marking-definition'))) {
      err('object_marking_refs must be a non-empty list of marking-definition ids');
    }
  }
  if (o.confidence !== undefined && (!Number.isInteger(o.confidence) || (o.confidence as number) < 0 || (o.confidence as number) > 100)) {
    err('confidence must be an integer 0–100');
  }

  switch (type) {
    case 'identity':
      if (typeof o.name !== 'string' || !o.name) err('identity requires name');
      if (o.identity_class !== undefined && !IDENTITY_CLASSES.includes(o.identity_class as string)) err('unknown identity_class');
      break;
    case 'indicator': {
      if (o.pattern_type !== 'stix') err('pattern_type must be "stix"');
      if (typeof o.valid_from !== 'string' || !isValidStixTimestamp(o.valid_from)) err('valid_from must be a STIX timestamp');
      if (o.valid_until !== undefined) {
        if (typeof o.valid_until !== 'string' || !isValidStixTimestamp(o.valid_until)) err('valid_until must be a STIX timestamp');
        else if (typeof o.valid_from === 'string' && Date.parse(o.valid_until) <= Date.parse(o.valid_from)) {
          err('valid_until must be later than valid_from');
        }
      }
      if (o.indicator_types !== undefined && (!Array.isArray(o.indicator_types) || !o.indicator_types.every((t) => typeof t === 'string' && LOWER_HYPHEN.test(t)))) {
        err('indicator_types must be lower-case hyphenated vocabulary terms');
      }
      const parsed = typeof o.pattern === 'string' ? parsePattern(o.pattern) : undefined;
      if (!parsed) err('pattern is not a supported STIX comparison expression');
      else {
        const n = normalizeIndicator(parsed.indicatorType, parsed.value);
        if (!n.ok || n.value !== parsed.value) err(`pattern value is not a valid normalized ${parsed.indicatorType}`);
      }
      break;
    }
    case 'report':
      if (typeof o.name !== 'string' || !o.name) err('report requires name');
      if (typeof o.published !== 'string' || !isValidStixTimestamp(o.published)) err('published must be a STIX timestamp');
      if (!Array.isArray(o.object_refs) || o.object_refs.length === 0 || !o.object_refs.every((r) => typeof r === 'string' && isValidStixId(r))) {
        err('object_refs must be a non-empty list of STIX ids');
      }
      break;
    default:
      err(`unsupported object type "${type}"`);
  }
  return errors;
}

export function validateBundle(bundle: unknown): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  const b = bundle as Obj;
  if (!b || b.type !== 'bundle') return { valid: false, errors: ['type must be "bundle"'] };
  if (typeof b.id !== 'string' || !isValidStixId(b.id, 'bundle')) errors.push('bundle id must be bundle--<uuid>');
  if ('spec_version' in b) errors.push('a STIX 2.1 bundle has no spec_version');
  if (!Array.isArray(b.objects) || b.objects.length === 0) return { valid: false, errors: [...errors, 'bundle has no objects'] };

  const ids = new Set<string>();
  for (const o of b.objects as Obj[]) {
    errors.push(...validateStixObject(o));
    if (typeof o.id === 'string') {
      if (ids.has(o.id)) errors.push(`${o.id}: duplicate object in bundle`);
      ids.add(o.id);
    }
  }
  // Every reference must resolve inside the bundle (TLP markings are predefined by STIX 2.1).
  for (const o of b.objects as Obj[]) {
    const refs = [o.created_by_ref, ...(Array.isArray(o.object_refs) ? o.object_refs : [])].filter(Boolean) as string[];
    for (const r of refs) if (!ids.has(r)) errors.push(`${String(o.id)}: reference ${r} not found in bundle`);
    for (const m of (o.object_marking_refs as string[] | undefined) ?? []) {
      if (!isTlpMarkingId(m) && !ids.has(m)) errors.push(`${String(o.id)}: marking ${m} is neither a TLP definition nor in the bundle`);
    }
  }
  return { valid: errors.length === 0, errors };
}
