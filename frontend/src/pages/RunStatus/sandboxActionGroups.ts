import type { ManualActionSchema } from '../../api/types';

// The group each known action is listed under in the sandbox toolbar. Anything not listed
// (eg an action added server side since) falls into OTHER_GROUP.
export const ACTION_GROUPS: Record<string, string> = {
  'create-der-control': 'DERControl',
  'create-der-program': 'DERControl',
  'set-default-der-control': 'DERControl',
  'cancel-active-der-controls': 'DERControl',

  'edev-registration-links': 'EndDevice',
  'register-end-device': 'EndDevice',

  'create-tariff-profile': 'Pricing',
  'create-rate-component': 'Pricing',
  'create-time-tariff-interval': 'Pricing',
  'cancel-time-tariff-intervals': 'Pricing',
  'delete-rate-component': 'Pricing',

  'enable-steps': 'Test Flow',
  'remove-steps': 'Test Flow',
  'finish-test': 'Test Flow',

  'set-comms-rate': 'Utility Server',
  'communications-status': 'Utility Server',
  'remove-function-set-assignment': 'Utility Server',
};

export const OTHER_GROUP = 'Other';

// The order groups are listed in - OTHER_GROUP always last.
export const GROUP_ORDER: string[] = [
  'DERControl',
  'EndDevice',
  'Pricing',
  'Test Flow',
  'Utility Server',
  OTHER_GROUP,
];

export const actionGroup = (actionId: string): string => ACTION_GROUPS[actionId] ?? OTHER_GROUP;

export type ActionSection = {
  // null for the pinned section (listed first, without a group header)
  group: string | null;
  schemas: ManualActionSchema[];
};

const byActionId = (a: ManualActionSchema, b: ManualActionSchema) =>
  a.action_id.localeCompare(b.action_id);

// Splits the actions into the sections the toolbar lists: pinned actions first, then each group
// (in GROUP_ORDER) of what's left. Actions are alphabetical within a section, and a group with
// nothing left in it (eg all of its actions are pinned) is dropped.
export function sectionActions(
  schemas: ManualActionSchema[],
  pinned: ReadonlySet<string>
): ActionSection[] {
  const sections: ActionSection[] = [];

  const pinnedSchemas = schemas.filter((s) => pinned.has(s.action_id)).sort(byActionId);
  if (pinnedSchemas.length > 0) {
    sections.push({ group: null, schemas: pinnedSchemas });
  }

  const grouped = new Map<string, ManualActionSchema[]>();
  for (const schema of schemas) {
    if (pinned.has(schema.action_id)) continue;
    const group = actionGroup(schema.action_id);
    grouped.set(group, [...(grouped.get(group) ?? []), schema]);
  }
  for (const group of GROUP_ORDER) {
    const members = grouped.get(group);
    if (members) {
      sections.push({ group, schemas: members.sort(byActionId) });
    }
  }

  return sections;
}
