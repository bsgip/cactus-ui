import {
  Badge,
  Box,
  Button,
  Callout,
  Flex,
  IconButton,
  Popover,
  ScrollArea,
  Spinner,
  Text,
  TextField,
  Tooltip,
} from '@radix-ui/themes';
import {
  IconChevronLeft,
  IconCircleCheck,
  IconFlask,
  IconPin,
  IconPinFilled,
  IconSearch,
} from '@tabler/icons-react';
import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import type { ManualActionSchema } from '../../api/types';
import { ErrorAlert } from '../../components/ErrorAlert';
import { SandboxActionForm } from './SandboxActionForm';
import { sectionActions } from './sandboxActionGroups';
import styles from './sandboxToolbar.module.css';
import type { SandboxToolbarState } from './useSandboxToolbar';

const CONFIRMATION_MS = 4000;

// A floating toolbar pinned to the left of a sandbox run's status page listing the manual
// actions that can be executed against the run. Collapses to a slim tab when not in use (which
// pulses until the toolbar is first opened, so it isn't missed). State comes from
// useSandboxToolbar (owned by the page) so other panels can drive it.
export function SandboxToolbar({ runId, state }: { runId: number; state: SandboxToolbarState }) {
  const { schemasQuery, expanded, setExpanded, seen } = state;
  const actionCount = schemasQuery.data?.action_schemas.length;

  if (!expanded) {
    return (
      <div className={styles.toolbar}>
        <Tooltip content="Sandbox actions" side="right">
          <button
            type="button"
            className={seen ? styles.collapsedTab : `${styles.collapsedTab} ${styles.attention}`}
            aria-label="Show sandbox actions"
            aria-expanded={false}
            data-attention={!seen || undefined}
            onClick={() => setExpanded(true)}
          >
            <IconFlask size={18} />
            <span className={styles.verticalLabel}>Actions</span>
            {actionCount != null && (
              <Badge size="1" variant="solid" radius="full">
                {actionCount}
              </Badge>
            )}
          </button>
        </Tooltip>
      </div>
    );
  }

  return (
    <div className={styles.toolbar}>
      <section className={styles.panel} aria-label="Sandbox actions">
        <Flex justify="between" align="center" px="3" pt="3" pb="2">
          <Flex align="center" gap="2">
            <IconFlask size={16} />
            <Text size="2" weight="bold">
              Sandbox Actions
            </Text>
          </Flex>
          <IconButton
            size="1"
            variant="ghost"
            color="gray"
            aria-label="Hide sandbox actions"
            aria-expanded
            onClick={() => setExpanded(false)}
          >
            <IconChevronLeft size={16} />
          </IconButton>
        </Flex>
        {schemasQuery.isPending ? (
          <Flex justify="center" p="4">
            <Spinner />
          </Flex>
        ) : schemasQuery.error ? (
          <Box p="3">
            <ErrorAlert message={schemasQuery.error.message} />
          </Box>
        ) : (
          <ActionList runId={runId} schemas={schemasQuery.data.action_schemas} state={state} />
        )}
      </section>
    </div>
  );
}

function ActionList({
  runId,
  schemas,
  state,
}: {
  runId: number;
  schemas: ManualActionSchema[];
  state: SandboxToolbarState;
}) {
  const {
    filter,
    setFilter,
    openActionId,
    openAction,
    formValues,
    setActionValues,
    pinned,
    togglePinned,
  } = state;
  const queryClient = useQueryClient();
  const listRef = useRef<HTMLDivElement>(null);
  const [lastExecuted, setLastExecuted] = useState<string | null>(null);

  // An action opened from elsewhere (eg re-run from the history) may be scrolled out of view -
  // bring it into view so its form has somewhere to anchor.
  useEffect(() => {
    if (!openActionId) return;
    listRef.current
      ?.querySelector(`[data-action-id="${CSS.escape(openActionId)}"]`)
      ?.scrollIntoView({ block: 'nearest' });
  }, [openActionId]);

  // The confirmation is transient - the Manual Action History card is the lasting record.
  useEffect(() => {
    if (!lastExecuted) return;
    const timeout = window.setTimeout(() => setLastExecuted(null), CONFIRMATION_MS);
    return () => window.clearTimeout(timeout);
  }, [lastExecuted]);

  const needle = filter.trim().toLowerCase();
  const filtered = needle
    ? schemas.filter((s) => s.action_id.toLowerCase().includes(needle))
    : schemas;
  const sections = sectionActions(filtered, pinned);

  const onExecuted = (actionId: string) => {
    openAction(null);
    setLastExecuted(actionId);
    // Pull the updated manual action history now rather than waiting for the next poll.
    void queryClient.invalidateQueries({ queryKey: ['run_status_runner', runId] });
  };

  return (
    <>
      <Box px="3" pb="2">
        <TextField.Root
          size="2"
          placeholder="Filter actions…"
          aria-label="Filter actions"
          value={filter}
          onChange={(event) => setFilter(event.target.value)}
        >
          <TextField.Slot>
            <IconSearch size={14} />
          </TextField.Slot>
        </TextField.Root>
      </Box>

      {lastExecuted && (
        <Box px="3" pb="2">
          <Callout.Root size="1" color="green" role="status">
            <Callout.Icon>
              <IconCircleCheck size={16} />
            </Callout.Icon>
            <Callout.Text>Executed {lastExecuted}</Callout.Text>
          </Callout.Root>
        </Box>
      )}

      <ScrollArea type="auto" scrollbars="vertical" style={{ maxHeight: '60vh' }}>
        <Flex ref={listRef} direction="column" px="2" pb="3" gap="1">
          {filtered.length === 0 && (
            <Text size="2" color="gray" mx="2">
              {schemas.length === 0 ? 'No actions are available.' : 'No matching actions.'}
            </Text>
          )}
          {sections.map(({ group, schemas: sectionSchemas }) => (
            <Flex
              key={group ?? 'pinned'}
              direction="column"
              gap="1"
              role="group"
              aria-label={group ?? 'Pinned'}
            >
              <Text as="div" size="1" color="gray" className={styles.groupHeader} aria-hidden>
                {group ?? 'Pinned'}
              </Text>
              {sectionSchemas.map((schema) => {
                const isPinned = pinned.has(schema.action_id);
                return (
                  <Flex key={schema.action_id} align="center" gap="1" className={styles.actionRow}>
                    <Popover.Root
                      open={openActionId === schema.action_id}
                      onOpenChange={(open) => openAction(open ? schema : null)}
                    >
                      <Popover.Trigger>
                        <Button
                          variant="ghost"
                          className={styles.actionButton}
                          data-action-id={schema.action_id}
                        >
                          <Text truncate>{schema.action_id}</Text>
                        </Button>
                      </Popover.Trigger>
                      <Popover.Content
                        side="right"
                        align="start"
                        width="380px"
                        maxWidth="90vw"
                        aria-label={schema.action_id}
                      >
                        <SandboxActionForm
                          runId={runId}
                          schema={schema}
                          values={formValues[schema.action_id] ?? {}}
                          onValuesChange={(values) => setActionValues(schema.action_id, values)}
                          onExecuted={() => onExecuted(schema.action_id)}
                          onCancel={() => openAction(null)}
                        />
                      </Popover.Content>
                    </Popover.Root>
                    <Tooltip content={isPinned ? 'Unpin' : 'Pin to top'} side="right">
                      <IconButton
                        size="1"
                        variant="ghost"
                        color="gray"
                        className={isPinned ? styles.pinned : styles.pin}
                        aria-label={`Pin ${schema.action_id}`}
                        aria-pressed={isPinned}
                        onClick={() => togglePinned(schema.action_id)}
                      >
                        {isPinned ? <IconPinFilled size={14} /> : <IconPin size={14} />}
                      </IconButton>
                    </Tooltip>
                  </Flex>
                );
              })}
            </Flex>
          ))}
        </Flex>
      </ScrollArea>
    </>
  );
}
