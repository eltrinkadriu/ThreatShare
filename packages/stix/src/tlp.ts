/**
 * TLP marking definitions predefined by the STIX 2.1 specification (section 7.2.1.4).
 * These are TLP 1.0 markings with fixed, normative ids; consumers recognise them without the
 * definition objects being shipped. TLP:WHITE is shown to users as "TLP:CLEAR (WHITE)", its
 * TLP 2.0 equivalent. TLP 2.0 marking objects exist only as OASIS extension definitions and are
 * not used here until a partner requires them.
 */
export const TLP_LEVELS = ['white', 'green', 'amber', 'red'] as const;
export type TlpLevel = (typeof TLP_LEVELS)[number];

export const TLP_MARKING_IDS: Record<TlpLevel, `marking-definition--${string}`> = {
  white: 'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9',
  green: 'marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da',
  amber: 'marking-definition--f88d31f6-486f-44da-b317-01333bde0b82',
  red: 'marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed',
};

export const TLP_LABELS: Record<TlpLevel, string> = {
  white: 'TLP:CLEAR (WHITE)',
  green: 'TLP:GREEN',
  amber: 'TLP:AMBER',
  red: 'TLP:RED',
};

/** The normative marking-definition object, for export/download only. */
export function tlpMarkingDefinition(level: TlpLevel) {
  return {
    type: 'marking-definition' as const,
    spec_version: '2.1' as const,
    id: TLP_MARKING_IDS[level],
    created: '2017-01-20T00:00:00.000Z',
    definition_type: 'tlp',
    name: `TLP:${level.toUpperCase()}`,
    definition: { tlp: level },
  };
}

export const isTlpMarkingId = (id: string) => Object.values(TLP_MARKING_IDS).includes(id as never);
