import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { afterEach, describe, expect, it, vi } from 'vitest';
import activeRunsFixture from '../fixtures/active_runs.json';
import procedureRunsFixture from '../fixtures/procedure_runs.json';
import { server } from './msw-server';
import { getLastRunGroupId, setLastRunGroupId } from '../src/utils/lastRunGroup';
import { renderApp } from './test-utils';

const emptyPage = {
  total_pages: 1,
  total_items: 0,
  page_size: 100,
  current_page: 1,
  prev_page: null,
  next_page: null,
  items: [],
};

describe('runs page', () => {
  it('shows active run banners under the run group header', async () => {
    renderApp('/group/1/runs');

    expect(await screen.findByRole('heading', { name: 'Runs for' })).toBeInTheDocument();
    expect(document.title).toBe('Runs - CACTUS');

    // Two run groups in the fixture -> the active group renders as a dropdown button
    expect(await screen.findByRole('button', { name: 'Battery Mk1' })).toBeInTheDocument();

    // One banner per active run, linking to the run status page with a delete control and
    // no lifecycle buttons
    for (const run of activeRunsFixture.items) {
      const banner = await screen.findByRole('status', { name: `Active run ${run.run_id}` });
      expect(within(banner).getByRole('link', { name: `Run ${run.run_id}` })).toHaveAttribute(
        'href',
        `/run/${run.run_id}`
      );
      expect(within(banner).getByText(/^Started /)).toBeInTheDocument();
      expect(
        within(banner).getByRole('button', { name: `Delete run ${run.run_id}` })
      ).toBeInTheDocument();
    }
    expect(screen.queryByRole('button', { name: 'Start' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Finalise' })).not.toBeInTheDocument();
    expect(screen.getByText('Select a test procedure to view its runs.')).toBeInTheDocument();

    // The compliance summary link goes to the React run group page
    expect(screen.getByRole('link', { name: /Compliance for/ })).toHaveAttribute(
      'href',
      '/group/1'
    );
  });

  it('switches run groups through the dropdown', async () => {
    const user = userEvent.setup();
    const { router } = renderApp('/group/1/runs');

    await user.click(await screen.findByRole('button', { name: 'Battery Mk1' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Battery Mk2' }));
    await waitFor(() => expect(router.state.location.pathname).toBe('/group/2/runs'));
  });

  it('lists procedures by category with run-count badges and loads runs on selection', async () => {
    const user = userEvent.setup();
    renderApp('/group/1/runs');

    // Category headers from the fixture (native <details>/<summary> accordion)
    const registration = await screen.findByText('Registration');
    expect(registration).toBeInTheDocument();

    // Category badge totals the runs beneath it (3 + 1 + 2), not the 7 procedures
    const registrationHeader = registration.closest('summary') as HTMLElement;
    expect(within(registrationHeader).getByText('6')).toBeInTheDocument();
    expect(within(registrationHeader).queryByText('7')).not.toBeInTheDocument();

    // ALL-01 has 3 runs, latest passing -> badge shows the count, alongside its description
    const all01 = await screen.findByRole('button', { name: /ALL-01/ });
    expect(within(all01).getByText('3')).toBeInTheDocument();
    expect(within(all01).getByText('Discovery with Out-of-Band Registration')).toBeInTheDocument();

    await user.click(all01);

    // Title becomes a link to the procedure page plus its description
    const titleLink = await screen.findByRole('link', { name: 'ALL-01' });
    expect(titleLink).toHaveAttribute('href', '/procedure/ALL-01');
    expect(screen.getByRole('button', { name: 'New Test Run' })).toBeInTheDocument();
    expect(screen.getByText('May take up to 30s to initialize')).toBeInTheDocument();

    // Runs from the procedure_runs fixture: finalised-with-artifacts gets Download,
    // initialised gets Start, and every row gets a Delete control in the user view
    const downloadButtons = await screen.findAllByRole('link', { name: 'Download' });
    expect(downloadButtons[0]).toHaveAttribute('href', '/run/120/artifact');
    expect(screen.getByRole('button', { name: 'Start' })).toBeInTheDocument();
    // (the active run banners carry their own Delete controls, so scope to the table)
    expect(
      within(screen.getByRole('table')).getAllByRole('button', { name: /Delete run/ })
    ).toHaveLength(procedureRunsFixture.items.length);

    // Run 120 carries a warning in the fixture -> amber badge with the count
    expect(screen.getByLabelText('1 warning')).toBeInTheDocument();
  });

  it('filters procedures by id or description text', async () => {
    const user = userEvent.setup();
    renderApp('/group/1/runs');

    const filter = await screen.findByRole('textbox', { name: 'Filter procedures' });
    expect(await screen.findByRole('button', { name: /ALL-01/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /ALL-02/ })).toBeInTheDocument();

    await user.type(filter, 'out-of-band');
    expect(screen.getByRole('button', { name: /ALL-01/ })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /ALL-02/ })).not.toBeInTheDocument();

    await user.clear(filter);
    await user.type(filter, 'all-02');
    expect(screen.getByRole('button', { name: /ALL-02/ })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /ALL-01/ })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Clear filter' }));
    expect(screen.getByRole('button', { name: /ALL-01/ })).toBeInTheDocument();
  });

  it('filters procedures by compliance class', async () => {
    const user = userEvent.setup();
    renderApp('/group/1/runs');

    expect(await screen.findByText('Showing ALL compliance classes')).toBeInTheDocument();

    // The filter dialog aria-hides the page behind it, so close it before asserting on the
    // procedure list (role queries skip elements hidden from the accessibility tree).
    await user.click(screen.getByRole('button', { name: 'Filter compliance classes' }));
    const modal = await screen.findByRole('dialog');
    await user.click(within(modal).getByRole('button', { name: 'Select NONE' }));
    await user.click(within(modal).getByRole('button', { name: 'Close' }));

    expect(await screen.findByText('Showing NO compliance classes')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /ALL-01/ })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Filter compliance classes' }));
    const modal2 = await screen.findByRole('dialog');
    await user.click(within(modal2).getByRole('button', { name: 'Select ALL' }));
    await user.click(within(modal2).getByRole('button', { name: 'Close' }));

    expect(await screen.findByText('Showing ALL compliance classes')).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: /ALL-01/ })).toBeInTheDocument();
  });

  it('disables run lifecycle controls in the admin view', async () => {
    const user = userEvent.setup();
    renderApp('/admin/group/1/runs');

    // Active run banners link to the admin run status page and offer no delete
    expect(await screen.findByRole('link', { name: 'Run 123' })).toHaveAttribute(
      'href',
      '/admin/run/123'
    );
    expect(screen.queryByRole('button', { name: /Delete run/ })).not.toBeInTheDocument();

    // Selecting a procedure: New Test Run is shown but disabled, Download uses the
    // admin artifact route
    await user.click(await screen.findByRole('button', { name: /ALL-01/ }));
    const downloadButtons = await screen.findAllByRole('link', { name: 'Download' });
    expect(downloadButtons[0]).toHaveAttribute('href', '/admin/run/120/artifact');
    expect(screen.getByRole('button', { name: 'Start' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'New Test Run' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Custom Test / Sandbox' })).toBeDisabled();
  });

  it('shows no banners when there are no active runs', async () => {
    server.use(http.get('/api/group/:id/active_runs', () => HttpResponse.json(emptyPage)));
    renderApp('/group/1/runs');

    expect(await screen.findByRole('button', { name: /ALL-01/ })).toBeInTheDocument();
    expect(screen.queryByRole('status', { name: /Active run/ })).not.toBeInTheDocument();
  });

  it('shows the empty state when a procedure has no runs', async () => {
    const user = userEvent.setup();
    server.use(
      http.get('/api/group/:id/procedure_runs/:procedureId', () => HttpResponse.json(emptyPage))
    );
    renderApp('/group/1/runs');

    await user.click(await screen.findByRole('button', { name: /ALL-01/ }));
    expect(await screen.findByText('No runs were returned.')).toBeInTheDocument();
  });

  it('shows error states for failed fetches', async () => {
    server.use(
      http.get('/api/group/:id/active_runs', () =>
        HttpResponse.json({ error: 'Unable to load active runs.' }, { status: 502 })
      ),
      http.get('/api/group/:id/procedure_summaries', () =>
        HttpResponse.json({ error: 'Unable to fetch test procedures.' }, { status: 502 })
      ),
      http.get('/api/run_groups', () =>
        HttpResponse.json({ error: 'Unable to fetch run groups.' }, { status: 502 })
      )
    );
    renderApp('/group/1/runs');

    expect(await screen.findByText('Unable to load active runs.')).toBeInTheDocument();
    expect(await screen.findByText('Unable to fetch test procedures.')).toBeInTheDocument();
    expect(await screen.findByText('Unable to fetch run groups.')).toBeInTheDocument();
  });

  it('deletes a run via the API', async () => {
    const user = userEvent.setup();
    let deletedRunId: number | null = null;
    server.use(
      http.delete('/api/runs/:runId', ({ params }) => {
        deletedRunId = Number(params.runId);
        return HttpResponse.json({ run_id: deletedRunId });
      })
    );
    renderApp('/group/1/runs');

    await user.click(await screen.findByRole('button', { name: 'Delete run 123' }));

    await waitFor(() => expect(deletedRunId).toBe(123));
  });

  it('shows the action error when a mutation fails', async () => {
    const user = userEvent.setup();
    server.use(
      http.delete('/api/runs/:runId', () =>
        HttpResponse.json({ error: 'Failed to delete run.' }, { status: 502 })
      )
    );
    renderApp('/group/1/runs');

    await user.click(await screen.findByRole('button', { name: 'Delete run 123' }));

    expect(await screen.findByText('Failed to delete run.')).toBeInTheDocument();
  });
});

describe('run start/initialise navigation', () => {
  it('navigates to the run status page after starting a run', async () => {
    const user = userEvent.setup();
    const { router } = renderApp('/group/1/runs');

    await user.click(await screen.findByRole('button', { name: /ALL-01/ }));
    await user.click(await screen.findByRole('button', { name: 'Start' }));

    await waitFor(() => expect(router.state.location.pathname).toBe('/run/110'));
  });

  it('navigates to the new run after initialising', async () => {
    const user = userEvent.setup();
    const { router } = renderApp('/group/1/runs');

    await user.click(await screen.findByRole('button', { name: /ALL-01/ }));
    await user.click(await screen.findByRole('button', { name: 'New Test Run' }));

    await waitFor(() => expect(router.state.location.pathname).toBe('/run/991'));
  });
});

describe('/runs redirect', () => {
  // The redirect itself (client-side navigate to the first group) can't run under
  // jsdom + MSW (undici Request interception clash) — covered by the Playwright spec.

  it('is linked from the NavBar', async () => {
    renderApp('/');

    expect(await screen.findByRole('link', { name: 'Runs' })).toHaveAttribute('href', '/runs');
  });

  it('shows an error when run groups cannot be fetched', async () => {
    server.use(
      http.get('/api/run_groups', () =>
        HttpResponse.json({ error: 'Unable to fetch run groups.' }, { status: 502 })
      )
    );
    renderApp('/runs');

    expect(await screen.findByText('Unable to fetch run groups.')).toBeInTheDocument();
  });
});

describe('last viewed run group', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it('records the run group the user views', async () => {
    renderApp('/group/2/runs');

    await waitFor(() => expect(getLastRunGroupId()).toBe(2));
  });

  it('does not record run groups viewed from the admin view', async () => {
    renderApp('/admin/group/2/runs');

    expect(await screen.findByRole('link', { name: 'Run 123' })).toBeInTheDocument();
    expect(getLastRunGroupId()).toBeNull();
  });

  it('round-trips through storage and ignores invalid values', () => {
    expect(getLastRunGroupId()).toBeNull();
    setLastRunGroupId(7);
    expect(getLastRunGroupId()).toBe(7);
    window.localStorage.setItem('cactus.lastRunGroupId', 'junk');
    expect(getLastRunGroupId()).toBeNull();
  });

  it('falls back quietly when storage is unavailable', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked');
    });

    expect(() => setLastRunGroupId(7)).not.toThrow();
    expect(getLastRunGroupId()).toBeNull();
  });
});
