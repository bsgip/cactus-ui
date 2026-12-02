import { describe, expect, it } from 'vitest';
import type { ManualActionSchema } from '../src/api/types';
import {
  addOneMinute,
  buildParameters,
  dateTimeNow,
  defaultListItem,
  formValuesFromAction,
  initialFormValues,
  toDateTimeLocal,
} from '../src/pages/RunStatus/sandboxActionForm';

// Local time (as the datetime-local input is) - 2026-06-17 10:30:45.678
const NOW = new Date(2026, 5, 17, 10, 30, 45, 678);

const schema: ManualActionSchema = {
  action_id: 'everything',
  parameter_schema: {
    name: { parameter_type: 'string', is_mandatory: true, is_list: false },
    watts: { parameter_type: 'number', is_mandatory: false, is_list: false },
    enabled: { parameter_type: 'boolean', is_mandatory: true, is_list: false },
    connect: { parameter_type: 'boolean', is_mandatory: false, is_list: false },
    start: { parameter_type: 'datetime', is_mandatory: false, is_list: false },
    steps: { parameter_type: 'string', is_mandatory: true, is_list: true },
    limits: { parameter_type: 'number', is_mandatory: false, is_list: true },
    duration_seconds: { parameter_type: 'number', is_mandatory: true, is_list: false },
    rampDuration: { parameter_type: 'string', is_mandatory: false, is_list: false },
    durations: { parameter_type: 'number', is_mandatory: false, is_list: true },
  },
};

describe('sandbox action form values', () => {
  it('prefills datetimes with now and durations with 300, otherwise leaving values unset', () => {
    expect(initialFormValues(schema, NOW)).toEqual({
      name: '',
      watts: '',
      enabled: 'false', // mandatory booleans are a checkbox
      connect: '',
      start: '2026-06-17T10:30:45', // milliseconds dropped
      steps: [],
      limits: [],
      duration_seconds: '300',
      rampDuration: '300', // matched case-insensitively
      durations: [],
    });
  });

  it('prefills new list rows the same way', () => {
    expect(defaultListItem('flags', 'boolean', NOW)).toBe('true');
    expect(defaultListItem('limits', 'number', NOW)).toBe('');
    expect(defaultListItem('durations', 'number', NOW)).toBe('300');
    expect(defaultListItem('times', 'datetime', NOW)).toBe('2026-06-17T10:30:45');
    expect(defaultListItem('duration_flag', 'boolean', NOW)).toBe('true');
  });

  it('converts each type and omits unset optional parameters', () => {
    const result = buildParameters(schema, {
      ...initialFormValues(schema, NOW),
      name: ' spaced name ',
      watts: ' -1.5e3 ',
      enabled: 'true',
      start: '2026-06-17T10:30:00',
      steps: ['STEP-1', '  ', 'STEP-2'],
    });

    expect(result).toEqual({
      ok: true,
      parameters: {
        name: ' spaced name ', // strings are sent as typed
        watts: -1500,
        enabled: true,
        // datetime-local input is local time - sent as UTC ISO 8601
        start: new Date('2026-06-17T10:30:00').toISOString(),
        steps: ['STEP-1', 'STEP-2'], // blank rows are dropped
        duration_seconds: 300, // prefilled
        rampDuration: '300', // prefilled (string parameter stays a string)
      },
    });
  });

  it('reports every invalid or missing value', () => {
    const result = buildParameters(schema, {
      ...initialFormValues(schema, NOW),
      watts: '12abc',
      connect: 'maybe',
      start: 'not a date',
      steps: ['', ' '],
      limits: ['1', 'x'],
    });

    expect(result).toEqual({
      ok: false,
      errors: {
        name: 'Required',
        watts: 'Must be a number',
        connect: 'Must be true or false',
        start: 'Must be a valid date/time',
        steps: 'At least one value is required',
        limits: 'Must be a number',
      },
    });
  });

  it('handles an action with no parameters', () => {
    const empty: ManualActionSchema = { action_id: 'noop', parameter_schema: {} };
    expect(initialFormValues(empty)).toEqual({});
    expect(buildParameters(empty, {})).toEqual({ ok: true, parameters: {} });
  });

  it('formats local datetimes for the datetime-local input', () => {
    expect(toDateTimeLocal(new Date(2026, 0, 2, 3, 4, 5, 999))).toBe('2026-01-02T03:04:05');
    expect(dateTimeNow(NOW)).toBe('2026-06-17T10:30:45');
  });

  it('adds one minute and zeroes the seconds', () => {
    expect(addOneMinute('2026-06-17T10:30:45', NOW)).toBe('2026-06-17T10:31:00');
    expect(addOneMinute('2026-06-17T10:30', NOW)).toBe('2026-06-17T10:31:00');
    // Rolls over the hour / day
    expect(addOneMinute('2026-06-17T23:59:30', NOW)).toBe('2026-06-18T00:00:00');
    // Empty / invalid values start from now
    expect(addOneMinute('', NOW)).toBe('2026-06-17T10:31:00');
    expect(addOneMinute('garbage', NOW)).toBe('2026-06-17T10:31:00');
  });

  it('rebuilds the form values for a previously executed action', () => {
    const sentStart = new Date(2026, 5, 17, 10, 31, 0).toISOString(); // UTC on the wire

    const values = formValuesFromAction(schema, {
      name: 'abc',
      watts: -1500,
      connect: false,
      start: sentStart,
      steps: ['STEP-1', 'STEP-2'],
      limits: 5, // a single value for a list parameter is treated as a one item list
      duration_seconds: 60,
      not_in_schema: 'dropped',
    });

    expect(values).toEqual({
      name: 'abc',
      watts: '-1500',
      enabled: 'false', // mandatory boolean (checkbox) - unset reads as false
      connect: 'false',
      start: '2026-06-17T10:31:00', // back to local time for the input
      steps: ['STEP-1', 'STEP-2'],
      limits: ['5'],
      duration_seconds: '60',
      rampDuration: '', // not supplied - left unset rather than prefilled
      durations: [],
    });
    // ...and it round trips to the same parameters
    expect(buildParameters(schema, values)).toEqual({
      ok: true,
      parameters: {
        name: 'abc',
        watts: -1500,
        enabled: false,
        connect: false,
        start: sentStart,
        steps: ['STEP-1', 'STEP-2'],
        limits: [5],
        duration_seconds: 60,
      },
    });
  });
});
