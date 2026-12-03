import {
  Badge,
  Box,
  Button,
  Checkbox,
  Code,
  Flex,
  IconButton,
  Select,
  Separator,
  Text,
  TextField,
} from '@radix-ui/themes';
import { IconPlus, IconX } from '@tabler/icons-react';
import { useMutation } from '@tanstack/react-query';
import { useId, useState } from 'react';
import { sendSandboxAction } from '../../api/sandbox';
import type { ManualActionSchema, ParameterSchema } from '../../api/types';
import { ErrorAlert } from '../../components/ErrorAlert';
import {
  addOneMinute,
  buildParameters,
  dateTimeNow,
  defaultListItem,
  type FieldValue,
  type FormValues,
} from './sandboxActionForm';

// Radix Select can't use '' as an item value - the "not set" option of an optional boolean.
const UNSET = '__unset__';

const byName = ([a]: [string, ParameterSchema], [b]: [string, ParameterSchema]) =>
  a.localeCompare(b);

// A form generated from a ManualActionSchema - one typed input per parameter - that executes
// the action against the run. Values are controlled by the caller so they outlive the form
// (the toolbar remembers them, making it easy to re-execute an action).
export function SandboxActionForm({
  runId,
  schema,
  values,
  onValuesChange,
  onExecuted,
  onCancel,
}: {
  runId: number;
  schema: ManualActionSchema;
  values: FormValues;
  onValuesChange: (values: FormValues) => void;
  onExecuted: () => void;
  onCancel: () => void;
}) {
  const [errors, setErrors] = useState<Record<string, string>>({});
  const parameters = Object.entries(schema.parameter_schema);
  // Mandatory parameters first, then the optional ones - each alphabetical.
  const mandatory = parameters.filter(([, p]) => p.is_mandatory).sort(byName);
  const optional = parameters.filter(([, p]) => !p.is_mandatory).sort(byName);

  const executeMutation = useMutation({
    mutationFn: (params: Record<string, unknown>) =>
      sendSandboxAction(runId, { action_id: schema.action_id, parameters: params }),
    onSuccess: onExecuted,
  });

  const setValue = (name: string, value: FieldValue) => {
    onValuesChange({ ...values, [name]: value });
    setErrors((current) => {
      const next = { ...current };
      delete next[name];
      return next;
    });
  };

  const renderField = ([name, param]: [string, ParameterSchema]) => (
    <ParameterField
      key={name}
      name={name}
      param={param}
      value={values[name]}
      error={errors[name]}
      onChange={(value) => setValue(name, value)}
    />
  );

  const onSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    const result = buildParameters(schema, values);
    if (!result.ok) {
      setErrors(result.errors);
      return;
    }
    setErrors({});
    executeMutation.mutate(result.parameters);
  };

  return (
    <form onSubmit={onSubmit} noValidate aria-label={`Execute ${schema.action_id}`}>
      <Flex direction="column" gap="3">
        <Code size="3" variant="ghost" weight="bold">
          {schema.action_id}
        </Code>

        {parameters.length === 0 ? (
          <Text size="2" color="gray">
            This action has no parameters.
          </Text>
        ) : (
          <Flex direction="column" gap="3" style={{ maxHeight: '55vh', overflowY: 'auto' }} pr="1">
            {mandatory.map(renderField)}
            {mandatory.length > 0 && optional.length > 0 && (
              <Flex align="center" gap="2" aria-hidden>
                <Separator size="4" style={{ flex: 1 }} />
                <Text size="1" color="gray">
                  Optional
                </Text>
                <Separator size="4" style={{ flex: 1 }} />
              </Flex>
            )}
            {optional.map(renderField)}
          </Flex>
        )}

        {executeMutation.error && <ErrorAlert message={executeMutation.error.message} />}

        <Flex justify="end" gap="2">
          <Button
            type="button"
            variant="soft"
            color="gray"
            onClick={onCancel}
            disabled={executeMutation.isPending}
          >
            Cancel
          </Button>
          <Button
            type="submit"
            loading={executeMutation.isPending}
            disabled={executeMutation.isPending}
          >
            Execute
          </Button>
        </Flex>
      </Flex>
    </form>
  );
}

function ParameterField({
  name,
  param,
  value,
  error,
  onChange,
}: {
  name: string;
  param: ParameterSchema;
  value: FieldValue | undefined;
  error: string | undefined;
  onChange: (value: FieldValue) => void;
}) {
  const id = useId();
  // Datetimes are entered in the browser's local time (converted to UTC on submit).
  const baseType = param.parameter_type === 'datetime' ? 'datetime (local)' : param.parameter_type;
  const typeLabel = param.is_list ? `list of ${baseType}` : baseType;

  // A mandatory (scalar) boolean is just a checkbox, labelled inline.
  if (param.parameter_type === 'boolean' && param.is_mandatory && !param.is_list) {
    return (
      <Box>
        <Text as="label" size="2">
          <Flex gap="2" align="center">
            <Checkbox
              checked={value === 'true'}
              onCheckedChange={(checked) => onChange(checked === true ? 'true' : 'false')}
            />
            <Text weight="medium">{name}</Text>
            <Badge size="1" color="gray">
              {typeLabel}
            </Badge>
          </Flex>
        </Text>
        {error && <FieldError message={error} />}
      </Box>
    );
  }

  return (
    <Box>
      <Flex align="center" gap="2" mb="1">
        <Text as="label" htmlFor={id} size="2" weight="medium">
          {name}
          {param.is_mandatory && (
            <Text color="red" aria-hidden>
              {' '}
              *
            </Text>
          )}
        </Text>
        <Badge size="1" color="gray">
          {typeLabel}
        </Badge>
      </Flex>

      {param.is_list ? (
        <ListInput
          id={id}
          name={name}
          param={param}
          items={Array.isArray(value) ? value : []}
          onChange={onChange}
        />
      ) : (
        <ScalarInput
          id={id}
          name={name}
          param={param}
          value={typeof value === 'string' ? value : ''}
          required={param.is_mandatory}
          invalid={error != null}
          onChange={onChange}
        />
      )}
      {error && <FieldError message={error} />}
    </Box>
  );
}

function ListInput({
  id,
  name,
  param,
  items,
  onChange,
}: {
  id: string;
  name: string;
  param: ParameterSchema;
  items: string[];
  onChange: (value: string[]) => void;
}) {
  return (
    <Flex direction="column" gap="1">
      {items.map((item, index) => (
        <Flex key={index} gap="1" align="center">
          <Box flexGrow="1">
            <ScalarInput
              id={index === 0 ? id : undefined}
              name={`${name} ${index + 1}`}
              param={param}
              value={item}
              required
              invalid={false}
              onChange={(value) => onChange(items.map((v, i) => (i === index ? value : v)))}
            />
          </Box>
          <IconButton
            type="button"
            size="1"
            variant="ghost"
            color="gray"
            aria-label={`Remove ${name} ${index + 1}`}
            onClick={() => onChange(items.filter((_, i) => i !== index))}
          >
            <IconX size={14} />
          </IconButton>
        </Flex>
      ))}
      <Button
        type="button"
        size="1"
        variant="soft"
        style={{ alignSelf: 'start' }}
        aria-label={`Add ${name} value`}
        onClick={() => onChange([...items, defaultListItem(name, param.parameter_type)])}
      >
        <IconPlus size={12} /> Add value
      </Button>
    </Flex>
  );
}

function ScalarInput({
  id,
  name,
  param,
  value,
  required,
  invalid,
  onChange,
}: {
  id: string | undefined;
  name: string;
  param: ParameterSchema;
  value: string;
  required: boolean;
  invalid: boolean;
  onChange: (value: string) => void;
}) {
  if (param.parameter_type === 'boolean') {
    return (
      <Select.Root
        value={value === '' ? UNSET : value}
        onValueChange={(v) => onChange(v === UNSET ? '' : v)}
      >
        <Select.Trigger id={id} aria-label={name} style={{ width: '100%' }} />
        <Select.Content position="popper">
          {!required && <Select.Item value={UNSET}>(not set)</Select.Item>}
          <Select.Item value="true">true</Select.Item>
          <Select.Item value="false">false</Select.Item>
        </Select.Content>
      </Select.Root>
    );
  }

  const inputProps = {
    string: { type: 'text' as const },
    number: { type: 'number' as const, step: 'any', inputMode: 'decimal' as const },
    // step=1 exposes seconds; the value is local time (converted to UTC on submit)
    datetime: { type: 'datetime-local' as const, step: 1 },
  }[param.parameter_type];

  const input = (
    <TextField.Root
      id={id}
      aria-label={name}
      aria-invalid={invalid || undefined}
      color={invalid ? 'red' : undefined}
      value={value}
      onChange={(event) => onChange(event.target.value)}
      {...inputProps}
    />
  );
  if (param.parameter_type !== 'datetime') {
    return input;
  }

  return (
    <Flex gap="1" align="center">
      {input}
      <Button
        type="button"
        size="1"
        variant="soft"
        aria-label={`Set ${name} to now`}
        onClick={() => onChange(dateTimeNow())}
      >
        Now
      </Button>
      <Button
        type="button"
        size="1"
        variant="soft"
        aria-label={`Add 1 minute to ${name}`}
        title="Add 1 minute (seconds zeroed)"
        onClick={() => onChange(addOneMinute(value))}
      >
        +1
      </Button>
    </Flex>
  );
}

function FieldError({ message }: { message: string }) {
  return (
    <Text as="div" size="1" color="red" mt="1" role="alert">
      {message}
    </Text>
  );
}
