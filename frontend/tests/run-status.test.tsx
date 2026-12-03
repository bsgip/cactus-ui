import { Theme } from '@radix-ui/themes';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import shellFinalised from '../fixtures/run_status_shell_finalised.json';
import shellLive from '../fixtures/run_status_shell.json';
import shellPlaylist from '../fixtures/run_status_shell_playlist.json';
import shellSandbox from '../fixtures/run_status_shell_sandbox.json';
import sandboxActionSchemas from '../fixtures/sandbox_action_schemas.json';
import runner from '../fixtures/run_status_runner.json';
import runnerInitialised from '../fixtures/run_status_runner_initialised.json';
import { RunStatusPage } from '../src/pages/RunStatus/RunStatusPage';
import { toDateTimeLocal } from '../src/pages/RunStatus/sandboxActionForm';
import { server } from './msw-server';

// The run status page is still "dark" (not wired into the router until 9d), so render it
// directly behind a minimal router that supplies the :runId param for both views.
function renderRunStatus(path: string) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const router = createMemoryRouter(
    [
      { path: '/run/:runId', element: <RunStatusPage isAdminView={false} /> },
      { path: '/admin/run/:runId', element: <RunStatusPage isAdminView /> },
      // Destination for End Playlist navigation; content is irrelevant to the assertions.
      { path: '/playlists', element: <div /> },
    ],
    { initialEntries: [path] }
  );
  return {
    router,
    ...render(
      <Theme accentColor="blue" grayColor="slate" radius="medium">
        <QueryClientProvider client={queryClient}>
          <RouterProvider router={router} />
        </QueryClientProvider>
      </Theme>
    ),
  };
}

// Make the shell endpoints return a specific payload for this test.
function useShell(payload: Record<string, unknown>) {
  server.use(
    http.get('/api/run/:runId', () => HttpResponse.json(payload)),
    http.get('/api/admin/run/:runId', () => HttpResponse.json(payload))
  );
}

describe('run status page chrome', () => {
  it('renders the live header card with a finalise control for a started standalone run', async () => {
    renderRunStatus('/run/123');

    expect(await screen.findByRole('heading', { name: 'Run 123 (started)' })).toBeInTheDocument();
    expect(screen.getByText('https://cactus.example/run/123')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Finalise' })).toBeEnabled();
    expect(screen.queryByText(/Playlist:/)).not.toBeInTheDocument();
  });

  it('disables the finalise control in the admin view', async () => {
    renderRunStatus('/admin/run/123');
    expect(await screen.findByRole('button', { name: 'Finalise' })).toBeDisabled();
  });

  it('shows a Start control while initialised', async () => {
    useShell({ ...shellLive, run: { ...shellLive.run, status: 'initialised' } });
    renderRunStatus('/run/123');
    expect(await screen.findByRole('button', { name: 'Start' })).toBeEnabled();
  });

  it('offers an artifact download and the active power chart for a finalised run', async () => {
    useShell(shellFinalised);
    const user = userEvent.setup();
    renderRunStatus('/run/120');

    expect(await screen.findByRole('heading', { name: 'Run 120 [Finalised]' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Download Artifacts' })).toHaveAttribute(
      'href',
      '/run/120/artifact'
    );

    // The chart form is revealed on demand and posts the video offset to the report route.
    await user.click(screen.getByRole('button', { name: 'Active Power Chart' }));
    const createChart = await screen.findByRole('button', { name: 'Create Chart' });
    expect(createChart.closest('form')).toHaveAttribute('action', '/run/120/html_report');
    expect(screen.getByLabelText('Video timestamp')).toBeInTheDocument();
  });

  it('shows the run summary panel with metadata and warnings for a finalised run', async () => {
    useShell(shellFinalised);
    const user = userEvent.setup();
    renderRunStatus('/run/120');

    expect(await screen.findByRole('heading', { name: 'Run Summary' })).toBeInTheDocument();
    expect(screen.getByText('ALL-08')).toBeInTheDocument();
    expect(screen.getByText('Passed (with warnings)')).toBeInTheDocument();
    expect(screen.getByText('1 warning')).toBeInTheDocument();
    expect(screen.getByText('setMaxW changed during the test')).toBeInTheDocument();

    // Clicking the warning row opens a popup with the full message and timestamp.
    await user.click(screen.getByText('setMaxW changed during the test'));
    expect(await screen.findByText(/setMaxW was changed from 5000W to 4500W/)).toBeInTheDocument();
  });

  it('hides the active power chart for immediate-start procedures', async () => {
    useShell({ ...shellFinalised, run: { ...shellFinalised.run, immediate_start: true } });
    renderRunStatus('/run/120');
    await screen.findByRole('heading', { name: 'Run 120 [Finalised]' });
    expect(screen.queryByRole('button', { name: 'Active Power Chart' })).not.toBeInTheDocument();
  });

  it('points the user at support when a finalised run has no artifacts', async () => {
    useShell({ ...shellFinalised, run: { ...shellFinalised.run, has_artifacts: false } });
    renderRunStatus('/run/120');

    await screen.findByRole('heading', { name: 'Run 120 [Finalised]' });
    expect(screen.getByText(/no artifacts/i)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'support@bsgip.com' })).toHaveAttribute(
      'href',
      'mailto:support@bsgip.com'
    );
    expect(screen.queryByRole('link', { name: 'Download Artifacts' })).not.toBeInTheDocument();
  });

  it('renders a not-found message for a missing run', async () => {
    useShell({
      run: null,
      run_is_live: false,
      playlist_name: null,
      playlist_runs: null,
    });
    renderRunStatus('/run/999');
    expect(await screen.findByRole('heading', { name: 'Run 999 Not Found' })).toBeInTheDocument();
    expect(screen.getByText(/does not exist/)).toBeInTheDocument();
  });

  it('renders a skipped message for a skipped run', async () => {
    useShell({
      ...shellFinalised,
      run: { ...shellFinalised.run, status: 'skipped', has_artifacts: false },
    });
    renderRunStatus('/run/120');
    expect(await screen.findByRole('heading', { name: 'Run 120 [Skipped]' })).toBeInTheDocument();
    expect(screen.getByText(/never executed/)).toBeInTheDocument();
  });
});

describe('run status playlist banner', () => {
  it('renders the playlist badges and current-test summary', async () => {
    useShell(shellPlaylist);
    renderRunStatus('/run/202');

    expect(await screen.findByText('Playlist: Smoke Test Playlist')).toBeInTheDocument();
    expect(screen.getByText(/Viewing: Test 2 of 3/)).toBeInTheDocument();

    // The finalised first run links to its run page and offers an artifact download.
    const banner = screen
      .getByText('Playlist: Smoke Test Playlist')
      .closest('[role="alert"]') as HTMLElement;
    expect(within(banner).getByRole('link', { name: /ALL-01/ })).toHaveAttribute(
      'href',
      '/run/201'
    );
    expect(within(banner).getByRole('link', { name: 'Download artifacts' })).toHaveAttribute(
      'href',
      '/run/201/artifact'
    );
  });

  it('confirms before ending the playlist and then finalises it', async () => {
    useShell(shellPlaylist);
    const finalised = vi.fn();
    server.use(
      http.post('/api/runs/:runId/finalise_playlist', ({ params }) => {
        finalised(Number(params.runId));
        return HttpResponse.json({ run_id: Number(params.runId) });
      })
    );

    const user = userEvent.setup();
    const { router } = renderRunStatus('/run/202');

    await user.click(await screen.findByRole('button', { name: /End Playlist/ }));
    // Confirmation modal (Radix AlertDialog) — confirm via the button inside it.
    const dialog = await screen.findByRole('alertdialog');
    await user.click(within(dialog).getByRole('button', { name: 'End Playlist' }));

    await waitFor(() => expect(finalised).toHaveBeenCalledWith(202));
    await waitFor(() => expect(router.state.location.pathname).toBe('/playlists'));
  });

  it('edits the upcoming tail: removes a queued test, adds another, and saves', async () => {
    useShell({ ...shellPlaylist, run: { ...shellPlaylist.run, run_group_id: 5 } });
    const updateBody = vi.fn();
    server.use(
      http.post('/api/run/:runId/playlist', async ({ request }) => {
        const body = (await request.json()) as { test_procedure_ids: string[] };
        updateBody(body);
        return HttpResponse.json({ playlist_runs: [] });
      })
    );
    const user = userEvent.setup();
    renderRunStatus('/run/202');

    await user.click(await screen.findByRole('button', { name: 'Edit Playlist' }));
    const dialog = await screen.findByRole('dialog');
    // ALL-03 is the only upcoming (initialised) run - remove it, then add ALL-04 from the library.
    await user.click(within(dialog).getByRole('button', { name: /Remove ALL-03/ }));
    await user.click(await within(dialog).findByText('ALL-04'));
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));

    await waitFor(() =>
      expect(updateBody).toHaveBeenCalledWith({
        test_procedure_ids: ['ALL-04'],
        expected_active_run_id: 202,
      })
    );
  });

  it('unqueues an upcoming test by clicking it in the library', async () => {
    useShell({ ...shellPlaylist, run: { ...shellPlaylist.run, run_group_id: 5 } });
    const updateBody = vi.fn();
    server.use(
      http.post('/api/run/:runId/playlist', async ({ request }) => {
        updateBody(await request.json());
        return HttpResponse.json({ playlist_runs: [] });
      })
    );
    const user = userEvent.setup();
    renderRunStatus('/run/202');

    await user.click(await screen.findByRole('button', { name: 'Edit Playlist' }));
    const dialog = await screen.findByRole('dialog');
    // ALL-03 is queued, so its library cell renders checked; clicking it removes it from the tail.
    const libraryCell = await within(dialog).findByRole('button', { name: 'ALL-03' });
    expect(libraryCell).toHaveAttribute('aria-pressed', 'true');
    await user.click(libraryCell);
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));

    await waitFor(() =>
      expect(updateBody).toHaveBeenCalledWith({
        test_procedure_ids: [],
        expected_active_run_id: 202,
      })
    );
  });

  it('retries a failed completed test by queuing it at the front of the upcoming tail', async () => {
    useShell({
      ...shellPlaylist,
      playlist_runs: [
        { ...shellPlaylist.playlist_runs[0], all_criteria_met: false },
        shellPlaylist.playlist_runs[1],
        shellPlaylist.playlist_runs[2],
      ],
    });
    const updateBody = vi.fn();
    server.use(
      http.post('/api/run/:runId/playlist', async ({ request }) => {
        const body = (await request.json()) as { test_procedure_ids: string[] };
        updateBody(body);
        return HttpResponse.json({ playlist_runs: [] });
      })
    );
    const user = userEvent.setup();
    renderRunStatus('/run/202');

    await user.click(await screen.findByRole('button', { name: 'Retry' }));

    await waitFor(() =>
      expect(updateBody).toHaveBeenCalledWith({
        test_procedure_ids: ['ALL-01', 'ALL-03'],
        expected_active_run_id: 202,
      })
    );
  });

  it('finalises the running test and immediately retries it after confirmation', async () => {
    useShell(shellPlaylist);
    const updateBody = vi.fn();
    const finalised = vi.fn();
    server.use(
      http.post('/api/run/:runId/playlist', async ({ request }) => {
        updateBody(await request.json());
        return HttpResponse.json({
          playlist_runs: [
            { run_id: 900, test_procedure_id: 'ALL-02', status: 'initialised' },
            { run_id: 901, test_procedure_id: 'ALL-03', status: 'initialised' },
          ],
        });
      }),
      http.post('/api/runs/:runId/finalise', ({ params }) => {
        finalised(Number(params.runId));
        return HttpResponse.json({ run_id: Number(params.runId) });
      })
    );
    const user = userEvent.setup();
    const { router } = renderRunStatus('/run/202');

    await user.click(await screen.findByRole('button', { name: 'Finalise and retry' }));
    const dialog = await screen.findByRole('alertdialog');
    await user.click(within(dialog).getByRole('button', { name: 'Finalise & Retry' }));

    // ALL-02 (the running test) is queued at the front of the tail, then run 202 is finalised
    // and the page navigates to the fresh attempt.
    await waitFor(() => expect(finalised).toHaveBeenCalledWith(202));
    expect(updateBody).toHaveBeenCalledWith({
      test_procedure_ids: ['ALL-02', 'ALL-03'],
      expected_active_run_id: 202,
    });
    await waitFor(() => expect(router.state.location.pathname).toBe('/run/900'));
  });

  it('shows a conflict notice and refreshes when the playlist advanced mid-edit', async () => {
    useShell(shellPlaylist);
    server.use(
      http.post('/api/run/:runId/playlist', () =>
        HttpResponse.json(
          { error: 'Playlist has advanced. Refresh and try again.', conflict: true },
          { status: 409 }
        )
      )
    );
    const user = userEvent.setup();
    renderRunStatus('/run/202');

    await user.click(await screen.findByRole('button', { name: 'Edit Playlist' }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));

    expect(await within(dialog).findByText(/playlist advanced/i)).toBeInTheDocument();
  });

  it('warns and links to the active test when viewing a not-yet-active run', async () => {
    useShell({
      ...shellPlaylist,
      run: {
        ...shellPlaylist.run,
        run_id: 203,
        test_procedure_id: 'ALL-03',
        status: 'initialised',
        playlist_order: 2,
      },
    });
    renderRunStatus('/run/203');

    expect(await screen.findByText('This Test is Not Yet Active')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Go to Active Test/ })).toHaveAttribute(
      'href',
      '/run/202'
    );
  });
});

describe('run status live panels', () => {
  it('renders the general, criteria, steps, requests and log panels', async () => {
    renderRunStatus('/run/123');

    // Procedure heading links to the procedure YAML page.
    expect(await screen.findByRole('link', { name: 'ALL-08' })).toHaveAttribute(
      'href',
      '/procedure/ALL-08'
    );
    expect(screen.getByText('Test in progress - 1 of 3 steps complete')).toBeInTheDocument();
    // Preconditions only matter during the init phase; this run has started so they're hidden.
    expect(screen.queryByText('Precondition Checks')).not.toBeInTheDocument();
    // Synthetic all-xsd-valid criterion (1 of 3 requests failed validation).
    expect(screen.getByText('all-xsd-valid')).toBeInTheDocument();
    expect(screen.getByText('1 of 3 request(s) have XSD validation errors')).toBeInTheDocument();
    // Steps (POST-DERSTATUS only appears in the steps table) + the Envoy log text.
    expect(screen.getByText('POST-DERSTATUS')).toBeInTheDocument();
    expect(screen.getByText(/GET \/edev -> 200/)).toBeInTheDocument();
    // Timeline card renders (the chart canvas itself is verified in Playwright).
    expect(screen.getByText('Timeline')).toBeInTheDocument();
  });

  it('flags failing criteria next to the finalise button', async () => {
    renderRunStatus('/run/123');
    expect(await screen.findByLabelText('Criteria failing')).toBeInTheDocument();
  });

  it('does not flag criteria whose success is true or missing', async () => {
    server.use(
      http.get('/api/run/:runId/status', () =>
        HttpResponse.json({
          ...runner,
          criteria: [
            { success: true, type: 'passing', details: '' },
            { success: null, type: 'unknown', details: '' },
          ],
          request_history: [],
        })
      )
    );
    renderRunStatus('/run/123');

    expect(await screen.findByText('unknown')).toBeInTheDocument();
    expect(screen.queryByLabelText('Criteria failing')).not.toBeInTheDocument();
    // Unevaluated (null) criteria render greyed out; evaluated ones don't.
    expect(screen.getByText('unknown').closest('tr')).toHaveAttribute('title', 'Not yet evaluated');
    expect(screen.getByText('passing').closest('tr')).not.toHaveAttribute('title');
  });

  it('shows precondition checks while the run has not yet started', async () => {
    server.use(http.get('/api/run/:runId/status', () => HttpResponse.json(runnerInitialised)));
    renderRunStatus('/run/123');

    expect(await screen.findByText('Precondition Checks')).toBeInTheDocument();
    expect(screen.getByText('edevice-registered')).toBeInTheDocument();
  });

  it('opens the request details modal from the requests table', async () => {
    const user = userEvent.setup();
    renderRunStatus('/run/123');

    const detailButtons = await screen.findAllByRole('button', { name: 'Details' });
    await user.click(detailButtons[0]);

    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/DERCapability/)).toBeInTheDocument();
    expect(within(dialog).getByText(/400 Bad Request/)).toBeInTheDocument();
  });

  it('shows the latest XSD validation error', async () => {
    renderRunStatus('/run/123');
    expect(await screen.findByText('Latest XSD Validation Error')).toBeInTheDocument();
    expect(screen.getByText(/Element 'rtgMaxW': This element is not expected/)).toBeInTheDocument();
  });

  it('opens the DER device details modal', async () => {
    const user = userEvent.setup();
    renderRunStatus('/run/123');

    await user.click(await screen.findByRole('button', { name: 'Device Details' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('DER Capability')).toBeInTheDocument();
    expect(within(dialog).getByText('COMBINED_PV_AND_STORAGE')).toBeInTheDocument();
  });

  it('sends a proceed signal for a step blocked on proceed', async () => {
    const proceeded = vi.fn();
    server.use(
      http.post('/api/runs/:runId/proceed', ({ params }) => {
        proceeded(Number(params.runId));
        return HttpResponse.json({ handled: true });
      })
    );
    const user = userEvent.setup();
    renderRunStatus('/run/123');

    await user.click(await screen.findByRole('button', { name: /Proceed to next step/ }));
    await waitFor(() => expect(proceeded).toHaveBeenCalledWith(123));
  });

  it('shows the active step in the bottom status banner', async () => {
    renderRunStatus('/run/123');
    expect(await screen.findByText('Step 2: POST-DERSETTINGS')).toBeInTheDocument();
  });

  it('enriches the initialised header card with pre-start instructions', async () => {
    useShell({ ...shellLive, run: { ...shellLive.run, status: 'initialised' } });
    renderRunStatus('/run/123');

    expect(
      await screen.findByText('Please ensure the following before starting the test:')
    ).toBeInTheDocument();
    expect(
      screen.getByText('Confirm the inverter is exporting before proceeding')
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start' })).toBeEnabled();
  });
});

beforeEach(() => {
  vi.stubGlobal('scrollTo', vi.fn());
});

afterEach(() => {
  vi.unstubAllGlobals();
});

// The time a datetime-local input holds. Compared via a parse/format round trip because the
// input normalises its value (jsdom adds ".000", and drops ":00" seconds).
const dateTimeValue = (input: HTMLElement) =>
  toDateTimeLocal(new Date((input as HTMLInputElement).value));

describe('sandbox runs', () => {
  beforeEach(() => window.localStorage.clear());
  afterEach(() => vi.useRealTimers());

  const SANDBOX_RUN_ID = shellSandbox.run.run_id;
  const [historyEntry] = runner.manual_action_history;

  it('titles the run as a sandbox run and shows the manual action history', async () => {
    renderRunStatus(`/run/${SANDBOX_RUN_ID}`);

    expect(
      await screen.findByRole('heading', { name: `Sandbox Run ${SANDBOX_RUN_ID} (started)` })
    ).toBeInTheDocument();

    const history = await screen.findByRole('region', { name: 'Manual Action History' });
    const row = (await within(history).findByText(historyEntry.action.action_id)).closest('tr')!;
    for (const [name, value] of Object.entries(historyEntry.action.parameters)) {
      expect(row).toHaveTextContent(`${name}: ${String(value)}`);
    }
    expect(within(row).getByText('OK')).toBeInTheDocument();
  });

  it('shows neither the history nor the toolbar on a normal run', async () => {
    renderRunStatus('/run/123');

    expect(await screen.findByRole('heading', { name: 'Run 123 (started)' })).toBeInTheDocument();
    await screen.findByText('Current Criteria');
    expect(screen.queryByText('Manual Action History')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Show sandbox actions' })).not.toBeInTheDocument();
  });

  it('lists failed actions with their error, most recent first', async () => {
    server.use(
      http.get('/api/run/:runId/status', () =>
        HttpResponse.json({
          ...runner,
          manual_action_history: [
            historyEntry,
            {
              action: { action_id: 'enable-steps', parameters: { steps: ['A', 'B'] } },
              executed_at: '2026-06-17T05:09:00+00:00',
              error: "Unknown step 'B'",
            },
          ],
        })
      )
    );
    renderRunStatus(`/run/${SANDBOX_RUN_ID}`);

    await screen.findByText('enable-steps');
    const rows = within(screen.getByRole('region', { name: 'Manual Action History' }))
      .getAllByRole('row')
      .slice(1); // skip the header row
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent('enable-steps');
    expect(rows[0]).toHaveTextContent('steps: [A, B]');
    expect(rows[0]).toHaveTextContent("FailedUnknown step 'B'");
    expect(rows[1]).toHaveTextContent(historyEntry.action.action_id);
  });

  it('shows the history but no action toolbar in the admin view', async () => {
    useShell(shellSandbox);
    renderRunStatus(`/admin/run/${SANDBOX_RUN_ID}`);

    expect(await screen.findByText('Manual Action History')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Show sandbox actions' })).not.toBeInTheDocument();
  });

  it('titles a finalised sandbox run', async () => {
    useShell({ ...shellFinalised, run: { ...shellFinalised.run, is_sandbox: true } });
    renderRunStatus(`/run/${shellFinalised.run.run_id}`);

    expect(
      await screen.findByRole('heading', {
        name: `Sandbox Run ${shellFinalised.run.run_id} [Finalised]`,
      })
    ).toBeInTheDocument();
  });

  it('collapses the toolbar to a tab, and filters the actions once expanded', async () => {
    const user = userEvent.setup();
    renderRunStatus(`/run/${SANDBOX_RUN_ID}`);

    const tab = await screen.findByRole('button', { name: 'Show sandbox actions' });
    await waitFor(() =>
      expect(tab).toHaveTextContent(String(sandboxActionSchemas.action_schemas.length))
    );
    await user.click(tab);

    const toolbar = screen.getByRole('region', { name: 'Sandbox actions' });
    for (const schema of sandboxActionSchemas.action_schemas) {
      expect(
        within(toolbar).getByRole('button', { name: new RegExp(`^${schema.action_id}`) })
      ).toBeInTheDocument();
    }

    await user.type(within(toolbar).getByRole('textbox', { name: 'Filter actions' }), 'DER-CON');
    const visible = within(toolbar)
      .getAllByRole('button')
      .map((b) => b.textContent)
      .filter((t) => t?.includes('der-control'));
    // Alphabetical within their group, with no parameter counts
    expect(visible).toEqual([
      'cancel-active-der-controls',
      'create-der-control',
      'set-default-der-control',
    ]);
    expect(within(toolbar).queryByRole('button', { name: /^enable-steps/ })).toBeNull();

    await user.clear(within(toolbar).getByRole('textbox', { name: 'Filter actions' }));
    await user.type(within(toolbar).getByRole('textbox', { name: 'Filter actions' }), 'zzz');
    expect(within(toolbar).getByText('No matching actions.')).toBeInTheDocument();

    // Collapsing is remembered
    await user.click(within(toolbar).getByRole('button', { name: 'Hide sandbox actions' }));
    expect(screen.queryByRole('region', { name: 'Sandbox actions' })).not.toBeInTheDocument();
    expect(window.localStorage.getItem('cactus.sandboxToolbarExpanded')).toBe('false');
  });

  it('lists the actions under their groups, and pins actions to the top across runs', async () => {
    window.localStorage.setItem('cactus.sandboxToolbarExpanded', 'true');
    const user = userEvent.setup();
    const { unmount } = renderRunStatus(`/run/${SANDBOX_RUN_ID}`);

    const toolbar = await screen.findByRole('region', { name: 'Sandbox actions' });
    await within(toolbar).findByRole('button', { name: /^enable-steps/ });
    const groupNames = () =>
      within(toolbar)
        .getAllByRole('group')
        .map((g) => g.getAttribute('aria-label'));
    const actionsIn = (group: string) =>
      within(within(toolbar).getByRole('group', { name: group }))
        .getAllByRole('button')
        .map((b) => b.textContent)
        .filter((t) => t);
    expect(groupNames()).toEqual(['DERControl', 'Test Flow', 'Utility Server']);
    expect(actionsIn('DERControl')).toEqual([
      'cancel-active-der-controls',
      'create-der-control',
      'set-default-der-control',
    ]);

    // Pinning moves an action to the top; a group with nothing left loses its header
    await user.click(within(toolbar).getByRole('button', { name: 'Pin enable-steps' }));
    await user.click(within(toolbar).getByRole('button', { name: 'Pin create-der-control' }));
    expect(groupNames()).toEqual(['Pinned', 'DERControl', 'Utility Server']);
    expect(actionsIn('Pinned')).toEqual(['create-der-control', 'enable-steps']);
    expect(actionsIn('DERControl')).toEqual([
      'cancel-active-der-controls',
      'set-default-der-control',
    ]);
    expect(within(toolbar).getByRole('button', { name: 'Pin enable-steps' })).toHaveAttribute(
      'aria-pressed',
      'true'
    );

    // Pins are remembered for every run
    unmount();
    renderRunStatus(`/run/${SANDBOX_RUN_ID}`);
    const reloaded = await screen.findByRole('region', { name: 'Sandbox actions' });
    await within(reloaded).findByRole('button', { name: /^enable-steps/ });
    expect(
      within(within(reloaded).getByRole('group', { name: 'Pinned' }))
        .getAllByRole('button')
        .map((b) => b.textContent)
        .filter((t) => t)
    ).toEqual(['create-der-control', 'enable-steps']);

    // Unpinning returns it to its group
    await user.click(within(reloaded).getByRole('button', { name: 'Pin create-der-control' }));
    await user.click(within(reloaded).getByRole('button', { name: 'Pin enable-steps' }));
    expect(within(reloaded).queryByRole('group', { name: 'Pinned' })).toBeNull();
    expect(window.localStorage.getItem('cactus.sandboxPinnedActions')).toBe('[]');
  });

  it('lists mandatory parameters before optional ones, each alphabetical', async () => {
    window.localStorage.setItem('cactus.sandboxToolbarExpanded', 'true');
    const user = userEvent.setup();
    renderRunStatus(`/run/${SANDBOX_RUN_ID}`);

    const toolbar = await screen.findByRole('region', { name: 'Sandbox actions' });
    await user.click(await within(toolbar).findByRole('button', { name: /^create-der-control/ }));
    const form = await screen.findByRole('form', { name: 'Execute create-der-control' });
    const fieldOrder = ['duration_seconds', 'start', 'opModConnect', 'opModExpLimW', 'tag'];
    const fields = fieldOrder.map((name) => within(form).getByLabelText(name));
    for (let i = 1; i < fields.length; i++) {
      expect(
        fields[i - 1].compareDocumentPosition(fields[i]) & Node.DOCUMENT_POSITION_FOLLOWING
      ).toBeTruthy();
    }
    expect(within(form).getByText('Optional')).toBeInTheDocument();
  });

  it('builds a typed form from the schema, validates it, and executes the action', async () => {
    // Freeze "now" (only Date - user-event still needs real timers). Local time.
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date(2026, 5, 17, 10, 30, 45, 678));
    window.localStorage.setItem('cactus.sandboxToolbarExpanded', 'true');
    const sent: unknown[] = [];
    let statusFetches = 0;
    server.use(
      http.post('/api/runs/:runId/sandbox_action', async ({ request, params }) => {
        sent.push({ runId: params.runId, body: await request.json() });
        return new HttpResponse(null, { status: 204 });
      }),
      http.get('/api/run/:runId/status', () => {
        statusFetches += 1;
        return HttpResponse.json(runner);
      })
    );
    const user = userEvent.setup();
    renderRunStatus(`/run/${SANDBOX_RUN_ID}`);

    const toolbar = await screen.findByRole('region', { name: 'Sandbox actions' });
    await user.click(await within(toolbar).findByRole('button', { name: /^create-der-control/ }));
    const form = await screen.findByRole('form', { name: 'Execute create-der-control' });

    // One typed input per parameter - datetimes prefilled with now, durations with 300
    const start = within(form).getByLabelText('start');
    expect(start).toHaveAttribute('type', 'datetime-local');
    expect(dateTimeValue(start)).toBe('2026-06-17T10:30:45');
    expect(within(form).getByLabelText('duration_seconds')).toHaveAttribute('type', 'number');
    expect(within(form).getByLabelText('duration_seconds')).toHaveValue(300);
    expect(within(form).getByLabelText('opModExpLimW')).toHaveValue(null);
    expect(within(form).getByRole('combobox', { name: 'opModConnect' })).toHaveTextContent(
      '(not set)'
    );
    expect(within(form).getByLabelText('tag')).toHaveValue('');

    // +1 adds a minute and zeroes the seconds; Now resets to the current time
    await user.click(within(form).getByRole('button', { name: 'Add 1 minute to start' }));
    await user.click(within(form).getByRole('button', { name: 'Add 1 minute to start' }));
    expect(dateTimeValue(start)).toBe('2026-06-17T10:32:00');
    vi.setSystemTime(new Date(2026, 5, 17, 11, 0, 5, 999));
    await user.click(within(form).getByRole('button', { name: 'Set start to now' }));
    expect(dateTimeValue(start)).toBe('2026-06-17T11:00:05');
    await user.click(within(form).getByRole('button', { name: 'Add 1 minute to start' }));
    expect(dateTimeValue(start)).toBe('2026-06-17T11:01:00');

    // Missing mandatory values are still flagged, and nothing is sent
    await user.clear(within(form).getByLabelText('duration_seconds'));
    await user.click(within(form).getByRole('button', { name: 'Execute' }));
    expect(within(form).getAllByText('Required')).toHaveLength(1);
    expect(sent).toEqual([]);

    await user.type(within(form).getByLabelText('duration_seconds'), '120');
    await user.type(within(form).getByLabelText('tag'), 'DERC1');
    await user.click(within(form).getByRole('combobox', { name: 'opModConnect' }));
    await user.click(await screen.findByRole('option', { name: 'false' }));
    expect(within(form).queryByText('Required')).not.toBeInTheDocument();

    const fetchesBefore = statusFetches;
    await user.click(within(form).getByRole('button', { name: 'Execute' }));

    expect(await screen.findByRole('status')).toHaveTextContent('Executed create-der-control');
    const expectedBody = {
      action_id: 'create-der-control',
      parameters: {
        start: new Date(2026, 5, 17, 11, 1, 0).toISOString(),
        duration_seconds: 120,
        opModConnect: false,
        tag: 'DERC1',
      },
    };
    expect(sent).toEqual([{ runId: String(SANDBOX_RUN_ID), body: expectedBody }]);
    await waitFor(() =>
      expect(screen.queryByRole('form', { name: 'Execute create-der-control' })).toBeNull()
    );
    // The history is refreshed straight away rather than on the next poll
    await waitFor(() => expect(statusFetches).toBeGreaterThan(fetchesBefore));

    // Reopening (even after collapsing the toolbar) remembers the values for a quick re-execute
    await user.click(within(toolbar).getByRole('button', { name: 'Hide sandbox actions' }));
    await user.click(screen.getByRole('button', { name: 'Show sandbox actions' }));
    await user.click(
      await within(screen.getByRole('region', { name: 'Sandbox actions' })).findByRole('button', {
        name: /^create-der-control/,
      })
    );
    const reopened = await screen.findByRole('form', { name: 'Execute create-der-control' });
    expect(dateTimeValue(within(reopened).getByLabelText('start'))).toBe('2026-06-17T11:01:00');
    expect(within(reopened).getByLabelText('duration_seconds')).toHaveValue(120);
    expect(within(reopened).getByLabelText('tag')).toHaveValue('DERC1');
    await user.click(within(reopened).getByRole('button', { name: 'Execute' }));
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1]).toEqual({ runId: String(SANDBOX_RUN_ID), body: expectedBody });
  });

  it('remembers values when a form is closed without executing', async () => {
    window.localStorage.setItem('cactus.sandboxToolbarExpanded', 'true');
    const user = userEvent.setup();
    renderRunStatus(`/run/${SANDBOX_RUN_ID}`);

    const toolbar = await screen.findByRole('region', { name: 'Sandbox actions' });
    await user.click(await within(toolbar).findByRole('button', { name: /^set-comms-rate/ }));
    const form = await screen.findByRole('form', { name: 'Execute set-comms-rate' });
    await user.type(within(form).getByLabelText('dcap_poll_seconds'), '15');
    await user.click(within(form).getByRole('button', { name: 'Cancel' }));
    await waitFor(() =>
      expect(screen.queryByRole('form', { name: 'Execute set-comms-rate' })).toBeNull()
    );

    await user.click(within(toolbar).getByRole('button', { name: /^set-comms-rate/ }));
    const reopened = await screen.findByRole('form', { name: 'Execute set-comms-rate' });
    expect(within(reopened).getByLabelText('dcap_poll_seconds')).toHaveValue(15);
  });

  it('edits list parameters and keeps the form open with the error when execution fails', async () => {
    window.localStorage.setItem('cactus.sandboxToolbarExpanded', 'true');
    const sent: unknown[] = [];
    server.use(
      http.post('/api/runs/:runId/sandbox_action', async ({ request }) => {
        sent.push(await request.json());
        return HttpResponse.json({ error: "Unknown step 'NOPE'" }, { status: 400 });
      })
    );
    const user = userEvent.setup();
    renderRunStatus(`/run/${SANDBOX_RUN_ID}`);

    const toolbar = await screen.findByRole('region', { name: 'Sandbox actions' });
    await user.click(await within(toolbar).findByRole('button', { name: /^enable-steps/ }));
    const form = await screen.findByRole('form', { name: 'Execute enable-steps' });

    await user.click(within(form).getByRole('button', { name: 'Execute' }));
    expect(within(form).getByText('At least one value is required')).toBeInTheDocument();

    await user.click(within(form).getByRole('button', { name: 'Add steps value' }));
    await user.click(within(form).getByRole('button', { name: 'Add steps value' }));
    await user.click(within(form).getByRole('button', { name: 'Add steps value' }));
    await user.type(within(form).getByRole('textbox', { name: 'steps 1' }), 'STEP-A');
    await user.type(within(form).getByRole('textbox', { name: 'steps 2' }), 'DROPPED');
    await user.type(within(form).getByRole('textbox', { name: 'steps 3' }), 'NOPE');
    await user.click(within(form).getByRole('button', { name: 'Remove steps 2' }));

    await user.click(within(form).getByRole('button', { name: 'Execute' }));

    expect(await within(form).findByText("Unknown step 'NOPE'")).toBeInTheDocument();
    expect(sent).toEqual([
      { action_id: 'enable-steps', parameters: { steps: ['STEP-A', 'NOPE'] } },
    ]);
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  it('executes an action without parameters', async () => {
    window.localStorage.setItem('cactus.sandboxToolbarExpanded', 'true');
    const sent: unknown[] = [];
    server.use(
      http.post('/api/runs/:runId/sandbox_action', async ({ request }) => {
        sent.push(await request.json());
        return new HttpResponse(null, { status: 204 });
      })
    );
    const user = userEvent.setup();
    renderRunStatus(`/run/${SANDBOX_RUN_ID}`);

    const toolbar = await screen.findByRole('region', { name: 'Sandbox actions' });
    await user.click(
      await within(toolbar).findByRole('button', { name: /^cancel-active-der-controls/ })
    );
    const form = await screen.findByRole('form', { name: 'Execute cancel-active-der-controls' });
    expect(within(form).getByText('This action has no parameters.')).toBeInTheDocument();

    await user.click(within(form).getByRole('button', { name: 'Execute' }));

    expect(await screen.findByRole('status')).toHaveTextContent(
      'Executed cancel-active-der-controls'
    );
    expect(sent).toEqual([{ action_id: 'cancel-active-der-controls', parameters: {} }]);
  });

  it('pulses the collapsed toolbar tab until it is first opened', async () => {
    const user = userEvent.setup();
    const { unmount } = renderRunStatus(`/run/${SANDBOX_RUN_ID}`);

    const tab = await screen.findByRole('button', { name: 'Show sandbox actions' });
    expect(tab).toHaveAttribute('data-attention');

    await user.click(tab);
    await user.click(screen.getByRole('button', { name: 'Hide sandbox actions' }));
    expect(screen.getByRole('button', { name: 'Show sandbox actions' })).not.toHaveAttribute(
      'data-attention'
    );
    unmount();

    // ...and stays off on later visits
    renderRunStatus(`/run/${SANDBOX_RUN_ID}`);
    expect(await screen.findByRole('button', { name: 'Show sandbox actions' })).not.toHaveAttribute(
      'data-attention'
    );
  });

  it('re-runs an action from the history with the parameters it was executed with', async () => {
    const executedStart = new Date(2026, 5, 17, 10, 31, 0).toISOString();
    const executed = {
      action_id: 'create-der-control',
      parameters: { start: executedStart, duration_seconds: 60, opModConnect: true, tag: 'DERC9' },
    };
    const sent: unknown[] = [];
    server.use(
      http.get('/api/run/:runId/status', () =>
        HttpResponse.json({
          ...runner,
          manual_action_history: [
            { action: executed, executed_at: '2026-06-17T05:09:00+00:00', error: null },
          ],
        })
      ),
      http.post('/api/runs/:runId/sandbox_action', async ({ request }) => {
        sent.push(await request.json());
        return new HttpResponse(null, { status: 204 });
      })
    );
    const user = userEvent.setup();
    renderRunStatus(`/run/${SANDBOX_RUN_ID}`);

    // A filter that would hide the action - re-running clears it
    await user.click(await screen.findByRole('button', { name: 'Show sandbox actions' }));
    await user.type(screen.getByRole('textbox', { name: 'Filter actions' }), 'zzz');
    await user.click(screen.getByRole('button', { name: 'Hide sandbox actions' }));

    const history = await screen.findByRole('region', { name: 'Manual Action History' });
    const rerun = await within(history).findByRole('button', { name: 'Re-run create-der-control' });
    await waitFor(() => expect(rerun).toBeEnabled()); // once the available actions have loaded
    await user.click(rerun);

    // The toolbar expands and the action's form opens, filled with what was executed
    const toolbar = screen.getByRole('region', { name: 'Sandbox actions' });
    expect(within(toolbar).getByRole('textbox', { name: 'Filter actions' })).toHaveValue('');
    const form = await screen.findByRole('form', { name: 'Execute create-der-control' });
    expect(dateTimeValue(within(form).getByLabelText('start'))).toBe('2026-06-17T10:31:00');
    expect(within(form).getByLabelText('duration_seconds')).toHaveValue(60);
    expect(within(form).getByLabelText('opModExpLimW')).toHaveValue(null);
    expect(within(form).getByRole('combobox', { name: 'opModConnect' })).toHaveTextContent('true');
    expect(within(form).getByLabelText('tag')).toHaveValue('DERC9');

    await user.click(within(form).getByRole('button', { name: 'Execute' }));
    await waitFor(() => expect(sent).toEqual([executed]));
  });

  it('disables re-running actions that are no longer available', async () => {
    server.use(
      http.get('/api/run/:runId/status', () =>
        HttpResponse.json({
          ...runner,
          manual_action_history: [
            {
              action: { action_id: 'retired-action', parameters: {} },
              executed_at: '2026-06-17T05:09:00+00:00',
              error: null,
            },
          ],
        })
      )
    );
    renderRunStatus(`/run/${SANDBOX_RUN_ID}`);

    const history = await screen.findByRole('region', { name: 'Manual Action History' });
    const rerun = await within(history).findByRole('button', { name: 'Re-run retired-action' });
    // Wait for the schemas to load (the toolbar tab shows the action count) - still disabled
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Show sandbox actions' })).toHaveTextContent(
        String(sandboxActionSchemas.action_schemas.length)
      )
    );
    expect(rerun).toBeDisabled();
  });

  it('offers no re-run in the admin view', async () => {
    useShell(shellSandbox);
    renderRunStatus(`/admin/run/${SANDBOX_RUN_ID}`);

    const history = await screen.findByRole('region', { name: 'Manual Action History' });
    await within(history).findByText(historyEntry.action.action_id);
    expect(within(history).queryByRole('button', { name: /^Re-run/ })).toBeNull();
  });
});
