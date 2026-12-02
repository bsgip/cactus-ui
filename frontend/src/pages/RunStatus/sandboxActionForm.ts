import type { ManualActionSchema, ParameterSchema, ParameterType } from '../../api/types';

// Raw form state for one parameter: the text of each input (lists hold one string per row).
// Everything stays a string until submit so partially typed values (eg "1.", "-") survive.
export type FieldValue = string | string[];
export type FormValues = Record<string, FieldValue>;
export type ParameterValue = string | number | boolean;

// The default duration (seconds) prefilled into any parameter with "duration" in its name.
export const DEFAULT_DURATION = '300';

const isDuration = (name: string) => /duration/i.test(name);

// Formats a Date as the value of an <input type="datetime-local" step="1"> (local time,
// to the second - the input has no milliseconds).
export function toDateTimeLocal(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
  );
}

// "Now" for a datetime input (milliseconds dropped).
export function dateTimeNow(now: Date = new Date()): string {
  return toDateTimeLocal(now);
}

// "+1": one minute on from the current value (or from now if it's empty/invalid), with the
// seconds zeroed.
export function addOneMinute(value: string, now: Date = new Date()): string {
  const parsed = new Date(value);
  const base = value.trim() !== '' && !Number.isNaN(parsed.getTime()) ? parsed : now;
  const next = new Date(base.getTime() + 60_000);
  next.setSeconds(0, 0);
  return toDateTimeLocal(next);
}

// The prefilled value for a (scalar or list item) parameter: datetimes start at now, durations
// at DEFAULT_DURATION and anything else empty.
function prefill(name: string, type: ParameterType, now: Date): string {
  if (type === 'datetime') return dateTimeNow(now);
  if (isDuration(name) && (type === 'number' || type === 'string')) return DEFAULT_DURATION;
  return '';
}

export function initialFormValues(schema: ManualActionSchema, now: Date = new Date()): FormValues {
  return Object.fromEntries(
    Object.entries(schema.parameter_schema).map(([name, param]) => [
      name,
      param.is_list ? [] : defaultScalar(name, param, now),
    ])
  );
}

// A mandatory boolean renders as a checkbox, so it starts as an explicit false.
function defaultScalar(name: string, param: ParameterSchema, now: Date): string {
  if (param.parameter_type === 'boolean') return param.is_mandatory ? 'false' : '';
  return prefill(name, param.parameter_type, now);
}

// The default for a newly added list row.
export function defaultListItem(name: string, type: ParameterType, now: Date = new Date()): string {
  return type === 'boolean' ? 'true' : prefill(name, type, now);
}

// The form value (input text) for one previously sent parameter value.
function toFieldText(type: ParameterType, value: unknown): string {
  if (value === null || value === undefined) return '';
  if (type === 'datetime') {
    // Sent as UTC ISO 8601 - shown in the (local) datetime-local input
    const date = new Date(String(value));
    return Number.isNaN(date.getTime()) ? String(value) : toDateTimeLocal(date);
  }
  return String(value);
}

// Rebuilds the form state for a previously executed action (eg from the manual action history)
// so it can be re-run. Parameters it didn't supply are left unset (as they were when it ran);
// any no longer in the schema are dropped.
export function formValuesFromAction(
  schema: ManualActionSchema,
  parameters: Record<string, unknown>
): FormValues {
  return Object.fromEntries(
    Object.entries(schema.parameter_schema).map(([name, param]) => {
      const value = parameters[name];
      if (param.is_list) {
        const items = Array.isArray(value) ? value : value === undefined ? [] : [value];
        return [name, items.map((item) => toFieldText(param.parameter_type, item))];
      }
      if (value === undefined && param.parameter_type === 'boolean' && param.is_mandatory) {
        return [name, 'false']; // a mandatory boolean is a checkbox - always set
      }
      return [name, toFieldText(param.parameter_type, value)];
    })
  );
}

type Converted = { ok: true; value: ParameterValue } | { ok: false; error: string };

function convert(type: ParameterType, raw: string): Converted {
  switch (type) {
    case 'string':
      return { ok: true, value: raw };
    case 'number': {
      const value = Number(raw.trim());
      return raw.trim() !== '' && Number.isFinite(value)
        ? { ok: true, value }
        : { ok: false, error: 'Must be a number' };
    }
    case 'boolean':
      return raw === 'true' || raw === 'false'
        ? { ok: true, value: raw === 'true' }
        : { ok: false, error: 'Must be true or false' };
    case 'datetime': {
      // <input type="datetime-local"> gives a zone-less local time; send it as UTC ISO 8601.
      const date = new Date(raw);
      return Number.isNaN(date.getTime())
        ? { ok: false, error: 'Must be a valid date/time' }
        : { ok: true, value: date.toISOString() };
    }
  }
}

export type BuildResult =
  | { ok: true; parameters: Record<string, ParameterValue | ParameterValue[]> }
  | { ok: false; errors: Record<string, string> };

// Converts the raw form state into ManualAction.parameters, validating against the schema.
// Unset optional parameters are omitted entirely (rather than sent as empty/null).
export function buildParameters(schema: ManualActionSchema, values: FormValues): BuildResult {
  const parameters: Record<string, ParameterValue | ParameterValue[]> = {};
  const errors: Record<string, string> = {};

  for (const [name, param] of Object.entries(schema.parameter_schema)) {
    const raw = values[name];

    if (param.is_list) {
      const items = (Array.isArray(raw) ? raw : []).filter((item) => item.trim() !== '');
      if (items.length === 0) {
        if (param.is_mandatory) {
          errors[name] = 'At least one value is required';
        }
        continue;
      }
      const converted = items.map((item) => convert(param.parameter_type, item));
      const failure = converted.find((c) => !c.ok);
      if (failure && !failure.ok) {
        errors[name] = failure.error;
      } else {
        parameters[name] = converted.map((c) => (c.ok ? c.value : ''));
      }
      continue;
    }

    const scalar = typeof raw === 'string' ? raw : '';
    if (scalar.trim() === '') {
      if (param.is_mandatory) {
        errors[name] = 'Required';
      }
      continue;
    }
    const converted = convert(param.parameter_type, scalar);
    if (converted.ok) {
      parameters[name] = converted.value;
    } else {
      errors[name] = converted.error;
    }
  }

  return Object.keys(errors).length > 0 ? { ok: false, errors } : { ok: true, parameters };
}
