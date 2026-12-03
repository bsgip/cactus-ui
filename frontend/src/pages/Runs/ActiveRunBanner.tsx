import { Box, Flex, IconButton, Spinner, Text, Tooltip } from '@radix-ui/themes';
import { IconTrash } from '@tabler/icons-react';
import { Link as RouterLink } from 'react-router-dom';
import type { RunResponse } from '../../api/types';
import { formatDate, formatRelativeDate } from '../../utils/dates';
import styles from './activeRunBanner.module.css';

interface ActiveRunBannerProps {
  run: RunResponse;
  isAdminView: boolean;
  isDeleting: boolean;
  onDelete: (runId: number) => void;
}

// Solid strip highlighting a run that is still live in this run group. Lifecycle controls
// (start/finalise) live on the run status page; only delete is offered here.
export function ActiveRunBanner({ run, isAdminView, isDeleting, onDelete }: ActiveRunBannerProps) {
  const created = new Date(run.created_at);
  return (
    <Flex
      className={styles.banner}
      align="center"
      gap="3"
      px="3"
      py="2"
      role="status"
      aria-label={`Active run ${run.run_id}`}
    >
      <Spinner size="2" />
      <Text size="3" weight="bold">
        <RouterLink className={styles.link} to={`${isAdminView ? '/admin' : ''}/run/${run.run_id}`}>
          Run {run.run_id}
        </RouterLink>
      </Text>
      <Text size="2" className={styles.muted}>
        {run.test_procedure_id}
      </Text>
      <Tooltip content={formatDate(created)}>
        <Text size="2">Started {formatRelativeDate(created)}</Text>
      </Tooltip>
      <Box flexGrow="1" />
      {!isAdminView && (
        <IconButton
          variant="ghost"
          size="2"
          className={styles.delete}
          aria-label={`Delete run ${run.run_id}`}
          loading={isDeleting}
          onClick={() => onDelete(run.run_id)}
        >
          <IconTrash size={18} />
        </IconButton>
      )}
    </Flex>
  );
}
