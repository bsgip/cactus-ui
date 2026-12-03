import { Badge, Box, IconButton, TextField } from '@radix-ui/themes';
import { IconSearch, IconX } from '@tabler/icons-react';
import { useState } from 'react';
import type { ProcedureSummariesResponse, TestProcedureRunSummary } from '../../api/types';
import { ComplianceLibrary, type LibraryItem } from '../../components/ComplianceLibrary';
import type { RunsSelection } from './RunsPage';

interface ProcedureListProps {
  summaries: ProcedureSummariesResponse;
  selection: RunsSelection | null;
  onSelect: (selection: RunsSelection) => void;
}

function badgeColor(summary: TestProcedureRunSummary): 'green' | 'red' | 'gray' {
  if (summary.latest_all_criteria_met === true) {
    return 'green';
  }
  if (summary.latest_all_criteria_met === false) {
    return 'red';
  }
  return 'gray';
}

export function ProcedureList({ summaries, selection, onSelect }: ProcedureListProps) {
  const [filterText, setFilterText] = useState('');
  const needle = filterText.trim().toLowerCase();
  const matchesFilter = (p: TestProcedureRunSummary): boolean =>
    needle === '' ||
    p.test_procedure_id.toLowerCase().includes(needle) ||
    p.description.toLowerCase().includes(needle);

  const itemsByCategory: Record<string, LibraryItem[]> = {};
  const descriptions = new Map<string, string>();
  const runCounts = new Map<string, number>();
  for (const gp of summaries.grouped_procedures) {
    itemsByCategory[gp.category] = gp.summaries.filter(matchesFilter).map((p) => {
      descriptions.set(p.test_procedure_id, p.description);
      runCounts.set(p.test_procedure_id, p.run_count);
      return {
        id: p.test_procedure_id,
        description: p.description,
        classes: p.classes ?? [],
        badge: p.run_count > 0 ? <Badge color={badgeColor(p)}>{p.run_count}</Badge> : undefined,
      };
    });
  }

  return (
    <ComplianceLibrary
      title="Procedures"
      itemsByCategory={itemsByCategory}
      complianceClasses={summaries.classes}
      showDescription
      categoryCount={(items) =>
        items.reduce((total, item) => total + (runCounts.get(item.id) ?? 0), 0)
      }
      selectedIds={selection ? new Set([selection.id]) : new Set()}
      onSelect={(id) => onSelect({ id, description: descriptions.get(id) ?? '' })}
      topContent={
        <Box mb="2">
          <TextField.Root
            placeholder="Filter procedures…"
            aria-label="Filter procedures"
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
          >
            <TextField.Slot>
              <IconSearch size={16} />
            </TextField.Slot>
            {filterText && (
              <TextField.Slot>
                <IconButton
                  variant="ghost"
                  color="gray"
                  size="1"
                  aria-label="Clear filter"
                  onClick={() => setFilterText('')}
                >
                  <IconX size={14} />
                </IconButton>
              </TextField.Slot>
            )}
          </TextField.Root>
        </Box>
      }
    />
  );
}
