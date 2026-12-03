import { describe, expect, it } from 'vitest';
import type { ManualActionSchema } from '../src/api/types';
import { actionGroup, sectionActions } from '../src/pages/RunStatus/sandboxActionGroups';

const schema = (action_id: string): ManualActionSchema => ({ action_id, parameter_schema: {} });
const summarise = (sections: ReturnType<typeof sectionActions>) =>
  sections.map(({ group, schemas }) => [group, schemas.map((s) => s.action_id)]);

describe('sandbox action groups', () => {
  it('defaults unknown actions to Other', () => {
    expect(actionGroup('create-der-program')).toBe('DERControl');
    expect(actionGroup('brand-new-action')).toBe('Other');
  });

  it('orders groups by their sort index and actions alphabetically, Other last', () => {
    const schemas = [
      'zzz-new',
      'set-comms-rate',
      'finish-test',
      'register-end-device',
      'create-tariff-profile',
      'enable-steps',
      'create-der-program',
      'cancel-active-der-controls',
    ].map(schema);
    expect(summarise(sectionActions(schemas, new Set()))).toEqual([
      ['DERControl', ['cancel-active-der-controls', 'create-der-program']],
      ['EndDevice', ['register-end-device']],
      ['Pricing', ['create-tariff-profile']],
      ['Test Flow', ['enable-steps', 'finish-test']],
      ['Utility Server', ['set-comms-rate']],
      ['Other', ['zzz-new']],
    ]);
  });

  it('lists pinned actions first and drops groups left empty', () => {
    const schemas = ['register-end-device', 'zzz-new', 'enable-steps', 'finish-test'].map(schema);
    const pinned = new Set(['zzz-new', 'register-end-device', 'not-available']);
    expect(summarise(sectionActions(schemas, pinned))).toEqual([
      [null, ['register-end-device', 'zzz-new']],
      ['Test Flow', ['enable-steps', 'finish-test']],
    ]);
  });
});
