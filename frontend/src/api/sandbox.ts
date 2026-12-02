import { apiFetch } from './client';
import type { ManualAction, SandboxActionSchemasResponse } from './types';

// Every manual action (and its parameter schema) that can be executed against a sandbox run.
export function fetchSandboxActionSchemas(): Promise<SandboxActionSchemasResponse> {
  return apiFetch('/api/sandbox/action_schemas');
}

// Executes a manual action against a (sandbox) run. Resolves with no body (204) on success.
export function sendSandboxAction(runId: number, action: ManualAction): Promise<void> {
  return apiFetch(`/api/runs/${runId}/sandbox_action`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(action),
  });
}
