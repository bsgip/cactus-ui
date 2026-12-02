import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import procedureYamlFixture from '../fixtures/procedure_yaml.json';
import { MINIMAL_SANDBOX_YAML } from '../src/pages/Runs/SandboxPopover';
import { server } from './msw-server';
import { renderApp } from './test-utils';

async function openPopover() {
  const user = userEvent.setup();
  const { router } = renderApp('/group/1/runs');
  await user.click(await screen.findByRole('button', { name: 'Custom Test / Sandbox' }));
  const dialog = await screen.findByRole('dialog', { name: 'Custom Test / Sandbox' });
  return { user, dialog, router };
}

const editor = () =>
  screen.getByRole<HTMLTextAreaElement>('textbox', { name: 'Test procedure YAML' });

describe('custom test / sandbox popover', () => {
  it('defaults to the minimal prefab definition', async () => {
    const { user, dialog } = await openPopover();

    expect(within(dialog).getByRole('combobox')).toHaveTextContent('None (minimal setup)');
    await user.click(within(dialog).getByRole('button', { name: 'Continue' }));

    expect(editor()).toHaveValue(MINIMAL_SANDBOX_YAML);
    const helpLink = within(dialog).getByRole('link', { name: 'Test definition help' });
    expect(helpLink).toHaveAttribute('href', 'https://github.com/bsgip/cactus-test-definitions');
    expect(helpLink).toHaveAttribute('target', '_blank');
    expect(
      within(dialog).getByRole('button', { name: 'Start Custom Test / Sandbox' })
    ).toBeEnabled();
  });

  it('loads an existing test procedure for modification', async () => {
    const { user, dialog } = await openPopover();

    await user.click(within(dialog).getByRole('combobox'));
    await user.click(await screen.findByRole('option', { name: 'ALL-02' }));
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    expect(await screen.findByRole('textbox', { name: 'Test procedure YAML' })).toHaveValue(
      procedureYamlFixture.yaml
    );
  });

  it('shows an error when the existing test cannot be loaded', async () => {
    server.use(
      http.get('/api/procedure/:testProcedureId', () =>
        HttpResponse.json({ error: 'nope' }, { status: 500 })
      )
    );
    const { user, dialog } = await openPopover();

    await user.click(within(dialog).getByRole('combobox'));
    await user.click(await screen.findByRole('option', { name: 'ALL-02' }));
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    expect(await within(dialog).findByRole('alert')).toBeInTheDocument();
    expect(screen.queryByRole('textbox', { name: 'Test procedure YAML' })).not.toBeInTheDocument();
  });

  it('uses an uploaded YAML file, and keeps edits across Back / reopen', async () => {
    const { user } = await openPopover();

    const file = new File(['Description: Uploaded\n'], 'my-test.yaml', { type: 'text/yaml' });
    await user.upload(screen.getByTestId('sandbox-yaml-upload'), file);
    expect(await screen.findByText('my-test.yaml')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(editor()).toHaveValue('Description: Uploaded\n');

    await user.type(editor(), 'Category: Custom');
    expect(editor()).toHaveValue('Description: Uploaded\nCategory: Custom');

    // Closing and reopening the popover keeps the edit step and its contents
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'Custom Test / Sandbox' }));
    expect(await screen.findByRole('textbox', { name: 'Test procedure YAML' })).toHaveValue(
      'Description: Uploaded\nCategory: Custom'
    );

    // Back returns to the source step with the upload still selected
    await user.click(screen.getByRole('button', { name: 'Back' }));
    expect(await screen.findByText('my-test.yaml')).toBeInTheDocument();
  });

  it('disables the existing test picker while a file is uploaded, until it is removed', async () => {
    const { user, dialog } = await openPopover();
    const picker = within(dialog).getByRole('combobox');
    await waitFor(() => expect(picker).toBeEnabled()); // Enabled once procedures load

    const file = new File(['Description: Uploaded\n'], 'my-test.yaml', { type: 'text/yaml' });
    await user.upload(screen.getByTestId('sandbox-yaml-upload'), file);
    expect(await within(dialog).findByText('my-test.yaml')).toBeInTheDocument();
    expect(picker).toBeDisabled();

    await user.click(within(dialog).getByRole('button', { name: 'Remove my-test.yaml' }));
    expect(within(dialog).queryByText('my-test.yaml')).not.toBeInTheDocument();
    expect(picker).toBeEnabled();

    // With the upload cleared, Continue falls back to the minimal prefab
    await user.click(within(dialog).getByRole('button', { name: 'Continue' }));
    expect(editor()).toHaveValue(MINIMAL_SANDBOX_YAML);
  });

  it('starts a sandbox run from the editor contents and opens its run status page', async () => {
    let requestBody: unknown = null;
    let requestUrl = '';
    server.use(
      http.post('/api/group/:runGroupId/runs', async ({ request }) => {
        requestUrl = new URL(request.url).pathname;
        requestBody = await request.json();
        return HttpResponse.json({ run_id: 777 });
      })
    );
    const { user, dialog, router } = await openPopover();

    await user.click(within(dialog).getByRole('button', { name: 'Continue' }));
    await user.type(editor(), '# edited');
    await user.click(within(dialog).getByRole('button', { name: 'Start Custom Test / Sandbox' }));

    await waitFor(() => expect(router.state.location.pathname).toBe('/run/777'));
    expect(requestUrl).toBe('/api/group/1/runs');
    expect(requestBody).toEqual({ sandbox_yaml: MINIMAL_SANDBOX_YAML + '# edited' });
  });

  it('disables Start and shows a spinner while the run is being created', async () => {
    let release!: () => void;
    const pending = new Promise<void>((resolve) => (release = resolve));
    server.use(
      http.post('/api/group/:runGroupId/runs', async () => {
        await pending;
        return HttpResponse.json({ run_id: 778 });
      })
    );
    const { user, dialog, router } = await openPopover();

    await user.click(within(dialog).getByRole('button', { name: 'Continue' }));
    const start = within(dialog).getByRole('button', { name: 'Start Custom Test / Sandbox' });
    await user.click(start);

    await waitFor(() => expect(start).toBeDisabled());
    expect(start).toHaveAttribute('data-disabled');
    expect(start.querySelector('.rt-Spinner')).not.toBeNull();
    expect(within(dialog).getByRole('button', { name: 'Back' })).toBeDisabled();

    release();
    await waitFor(() => expect(router.state.location.pathname).toBe('/run/778'));
  });

  it('shows the error when the sandbox run cannot be created, keeping the edits', async () => {
    server.use(
      http.post('/api/group/:runGroupId/runs', () =>
        HttpResponse.json({ error: 'Steps: field required' }, { status: 400 })
      )
    );
    const { user, dialog, router } = await openPopover();

    await user.click(within(dialog).getByRole('button', { name: 'Continue' }));
    await user.click(within(dialog).getByRole('button', { name: 'Start Custom Test / Sandbox' }));

    expect(await within(dialog).findByText('Steps: field required')).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/group/1/runs');
    expect(editor()).toHaveValue(MINIMAL_SANDBOX_YAML);
  });

  it('disables Start when the editor is empty', async () => {
    const { user, dialog } = await openPopover();

    await user.click(within(dialog).getByRole('button', { name: 'Continue' }));
    await user.clear(editor());

    expect(
      within(dialog).getByRole('button', { name: 'Start Custom Test / Sandbox' })
    ).toBeDisabled();
  });
});
