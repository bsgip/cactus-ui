import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { fetchSandboxActionSchemas } from '../../api/sandbox';
import type { ManualAction, ManualActionSchema } from '../../api/types';
import { formValuesFromAction, initialFormValues, type FormValues } from './sandboxActionForm';

const EXPANDED_KEY = 'cactus.sandboxToolbarExpanded';
// Set once the toolbar has ever been opened - until then its collapsed tab pulses for attention.
const SEEN_KEY = 'cactus.sandboxToolbarSeen';
// The action_ids pinned to the top of the toolbar's list - shared by every run.
const PINNED_KEY = 'cactus.sandboxPinnedActions';

// Storage may be unavailable - every access is best-effort.
function readFlag(key: string): boolean {
  try {
    return window.localStorage.getItem(key) === 'true';
  } catch {
    return false;
  }
}

function writeFlag(key: string, value: boolean) {
  try {
    window.localStorage.setItem(key, String(value));
  } catch {
    // Ignore - persistence is a convenience only.
  }
}

function readPinned(): Set<string> {
  try {
    const parsed: unknown = JSON.parse(window.localStorage.getItem(PINNED_KEY) ?? '[]');
    return new Set(
      Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : []
    );
  } catch {
    return new Set();
  }
}

function writePinned(pinned: ReadonlySet<string>) {
  try {
    window.localStorage.setItem(PINNED_KEY, JSON.stringify([...pinned].sort()));
  } catch {
    // Ignore - persistence is a convenience only.
  }
}

// State for the sandbox actions toolbar. Owned by the run status page (rather than the toolbar)
// so that other panels - the manual action history - can drive it, eg to re-run an action.
export function useSandboxToolbar(enabled: boolean) {
  const schemasQuery = useQuery({
    queryKey: ['sandbox_action_schemas'],
    queryFn: fetchSandboxActionSchemas,
    staleTime: Infinity, // The available actions don't change during a session
    enabled,
  });
  const schemas = schemasQuery.data?.action_schemas;

  const [expanded, setExpandedState] = useState(() => readFlag(EXPANDED_KEY));
  const [seen, setSeen] = useState(() => readFlag(SEEN_KEY) || readFlag(EXPANDED_KEY));
  const [filter, setFilter] = useState('');
  const [openActionId, setOpenActionId] = useState<string | null>(null);
  // Each action's last form values (by action_id), so an action can be re-executed without
  // re-entering them. In memory only - kept here so they survive collapsing the toolbar.
  const [formValues, setFormValues] = useState<Record<string, FormValues>>({});
  const [pinned, setPinned] = useState<ReadonlySet<string>>(readPinned);

  const setExpanded = (value: boolean) => {
    setExpandedState(value);
    writeFlag(EXPANDED_KEY, value);
    if (value && !seen) {
      setSeen(true);
      writeFlag(SEEN_KEY, true);
    }
  };

  const togglePinned = (actionId: string) => {
    const next = new Set(pinned);
    if (!next.delete(actionId)) next.add(actionId);
    setPinned(next);
    writePinned(next);
  };

  const setActionValues = (actionId: string, values: FormValues) =>
    setFormValues((current) => ({ ...current, [actionId]: values }));

  // Opens (or closes, with null) an action's form. First use of an action captures its
  // prefilled defaults (eg "now") once, so they don't shift on every re-render.
  const openAction = (schema: ManualActionSchema | null) => {
    if (schema && !formValues[schema.action_id]) {
      setActionValues(schema.action_id, initialFormValues(schema));
    }
    setOpenActionId(schema?.action_id ?? null);
  };

  const findSchema = (actionId: string) => schemas?.find((s) => s.action_id === actionId);

  // Pulls up a previously executed action's form, filled with the parameters it ran with.
  const rerun = (action: ManualAction) => {
    const schema = findSchema(action.action_id);
    if (!schema) return;
    setActionValues(schema.action_id, formValuesFromAction(schema, action.parameters));
    setFilter(''); // the action must be visible in the list to anchor its form
    setExpanded(true);
    setOpenActionId(schema.action_id);
  };

  return {
    schemasQuery,
    expanded,
    setExpanded,
    seen,
    filter,
    setFilter,
    openActionId,
    openAction,
    formValues,
    setActionValues,
    pinned,
    togglePinned,
    rerunAvailability: (actionId: string): RerunAvailability =>
      !schemas ? 'loading' : findSchema(actionId) ? 'available' : 'unavailable',
    rerun,
  };
}

export type SandboxToolbarState = ReturnType<typeof useSandboxToolbar>;
// Whether a previously executed action can be pulled back up (its schema may have gone).
export type RerunAvailability = 'available' | 'loading' | 'unavailable';
