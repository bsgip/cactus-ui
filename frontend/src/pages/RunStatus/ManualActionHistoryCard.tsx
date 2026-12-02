import {
  Badge,
  Code,
  Flex,
  IconButton,
  Table,
  Text,
  Tooltip,
  VisuallyHidden,
} from '@radix-ui/themes';
import { IconCheck, IconHistory, IconRepeat, IconX } from '@tabler/icons-react';
import type { ManualAction, ManualActionLog } from '../../api/types';
import { SectionCard } from '../../components/SectionCard';
import { formatDate, formatRelativeDate } from '../../utils/dates';
import type { RerunAvailability } from './useSandboxToolbar';

const RERUN_TOOLTIPS: Record<RerunAvailability, string> = {
  available: 'Open this action with the same parameters',
  loading: 'Loading the available actions…',
  unavailable: 'This action is no longer available',
};

function formatParameterValue(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map(formatParameterValue).join(', ')}]`;
  }
  return typeof value === 'string' ? value : JSON.stringify(value);
}

// The log of manual (sandbox) actions executed against a sandbox run, most recent first. With
// onRerun, each entry can be pulled back up (with its parameters) in the sandbox actions toolbar.
export function ManualActionHistoryCard({
  history,
  onRerun,
  rerunAvailability = () => 'available',
}: {
  history: ManualActionLog[];
  onRerun?: (action: ManualAction) => void;
  rerunAvailability?: (actionId: string) => RerunAvailability;
}) {
  const entries = [...history].sort(
    (a, b) => new Date(b.executed_at).getTime() - new Date(a.executed_at).getTime()
  );

  return (
    <section aria-label="Manual Action History">
      <SectionCard
        scroll
        title="Manual Action History"
        icon={<IconHistory size={18} />}
        action={
          <Badge color="gray" radius="full">
            {entries.length}
          </Badge>
        }
      >
        {entries.length === 0 ? (
          <Text as="p" size="2" color="gray" m="3">
            No manual actions have been executed yet.
          </Text>
        ) : (
          <Table.Root size="1">
            <Table.Header>
              <Table.Row>
                <Table.ColumnHeaderCell>Executed</Table.ColumnHeaderCell>
                <Table.ColumnHeaderCell>Action</Table.ColumnHeaderCell>
                <Table.ColumnHeaderCell>Parameters</Table.ColumnHeaderCell>
                <Table.ColumnHeaderCell>Result</Table.ColumnHeaderCell>
                {onRerun && (
                  <Table.ColumnHeaderCell>
                    <VisuallyHidden>Re-run</VisuallyHidden>
                  </Table.ColumnHeaderCell>
                )}
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {entries.map((entry, index) => {
                const executedAt = new Date(entry.executed_at);
                const parameters = Object.entries(entry.action.parameters);
                return (
                  <Table.Row key={`${entry.executed_at}-${index}`}>
                    <Table.Cell style={{ whiteSpace: 'nowrap' }}>
                      {formatDate(executedAt)}
                      <Text as="div" size="1" color="gray">
                        {formatRelativeDate(executedAt)}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Code variant="ghost">{entry.action.action_id}</Code>
                    </Table.Cell>
                    <Table.Cell>
                      {parameters.length === 0 ? (
                        <Text color="gray">-</Text>
                      ) : (
                        <Flex direction="column">
                          {parameters.map(([name, value]) => (
                            <Text key={name} size="1" style={{ wordBreak: 'break-word' }}>
                              <Text weight="medium">{name}</Text>: {formatParameterValue(value)}
                            </Text>
                          ))}
                        </Flex>
                      )}
                    </Table.Cell>
                    <Table.Cell>
                      {entry.error == null ? (
                        <Badge color="green">
                          <IconCheck size={12} /> OK
                        </Badge>
                      ) : (
                        <Flex direction="column" gap="1" align="start">
                          <Badge color="red">
                            <IconX size={12} /> Failed
                          </Badge>
                          <Text size="1" color="red">
                            {entry.error}
                          </Text>
                        </Flex>
                      )}
                    </Table.Cell>
                    {onRerun && (
                      <Table.Cell>
                        <RerunButton
                          action={entry.action}
                          availability={rerunAvailability(entry.action.action_id)}
                          onRerun={onRerun}
                        />
                      </Table.Cell>
                    )}
                  </Table.Row>
                );
              })}
            </Table.Body>
          </Table.Root>
        )}
      </SectionCard>
    </section>
  );
}

function RerunButton({
  action,
  availability,
  onRerun,
}: {
  action: ManualAction;
  availability: RerunAvailability;
  onRerun: (action: ManualAction) => void;
}) {
  return (
    <Tooltip content={RERUN_TOOLTIPS[availability]}>
      <IconButton
        size="1"
        variant="soft"
        aria-label={`Re-run ${action.action_id}`}
        disabled={availability !== 'available'}
        onClick={() => onRerun(action)}
      >
        <IconRepeat size={14} />
      </IconButton>
    </Tooltip>
  );
}
