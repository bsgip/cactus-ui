import { Button, Flex, IconButton, Link, Popover, Select, Text } from '@radix-ui/themes';
import { IconFileUpload, IconFlask, IconHelp, IconTrash } from '@tabler/icons-react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useRef, useState, type ChangeEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { fetchProcedureYaml, fetchProcedures } from '../../api/procedures';
import { initSandboxRun } from '../../api/runs';
import { ErrorAlert } from '../../components/ErrorAlert';
import { YamlEditor } from '../../components/YamlEditor';

// Starting point when the user neither uploads a YAML nor picks an existing test. Kept valid
// against cactus-test-definitions (parse_test_procedure + validate_test_procedure).
export const MINIMAL_SANDBOX_YAML = `Description: Minimal Setup
Category: Custom
Classes: []

TargetVersions:
  - v1.2
  - v1.3
  - v1.3-beta/storage

Preconditions:
  init_actions:
    - type: set-comms-rate
      parameters:
        dcap_poll_seconds: 60
        edev_list_poll_seconds: 60
        fsa_list_poll_seconds: 60
        der_list_poll_seconds: 60
        derp_list_poll_seconds: 60
        mup_post_seconds: 60

Steps: {}
`;

// Radix Select can't use '' as an item value, so the "no existing test" option needs a sentinel.
const MINIMAL_OPTION = '__minimal__';

type Source =
  | { kind: 'minimal' }
  | { kind: 'existing'; testProcedureId: string }
  | { kind: 'upload'; fileName: string; yaml: string };

// Entry point for starting a custom test / sandbox run within the current run group.
// Step 1 picks the starting YAML (upload / existing test / minimal prefab), step 2 edits it.
// State lives here rather than in Popover.Content (which unmounts on close) so that closing the
// popover by accident doesn't throw away edits.
export function SandboxPopover({
  runGroupId,
  disabled,
}: {
  runGroupId: number;
  disabled: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [step, setStep] = useState<'source' | 'edit'>('source');
  const [source, setSource] = useState<Source>({ kind: 'minimal' });
  const [yaml, setYaml] = useState('');

  return (
    <Popover.Root open={open} onOpenChange={setOpen}>
      <Popover.Trigger>
        <Button variant="soft" disabled={disabled}>
          <IconFlask size={16} />
          Custom Test / Sandbox
        </Button>
      </Popover.Trigger>
      <Popover.Content
        size="3"
        width={step === 'source' ? '420px' : '820px'}
        maxWidth="95vw"
        aria-label="Custom Test / Sandbox"
      >
        {step === 'source' ? (
          <SourceStep
            source={source}
            onSourceChange={setSource}
            onContinue={(loadedYaml) => {
              setYaml(loadedYaml);
              setStep('edit');
            }}
          />
        ) : (
          <EditStep
            runGroupId={runGroupId}
            yaml={yaml}
            onYamlChange={setYaml}
            onBack={() => setStep('source')}
          />
        )}
      </Popover.Content>
    </Popover.Root>
  );
}

function SourceStep({
  source,
  onSourceChange,
  onContinue,
}: {
  source: Source;
  onSourceChange: (source: Source) => void;
  onContinue: (yaml: string) => void;
}) {
  const queryClient = useQueryClient();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);

  const proceduresQuery = useQuery({ queryKey: ['procedures'], queryFn: fetchProcedures });

  // Shares the ['procedure', id] cache with the procedure YAML page.
  const loadMutation = useMutation({
    mutationFn: async (current: Source): Promise<string> => {
      switch (current.kind) {
        case 'minimal':
          return MINIMAL_SANDBOX_YAML;
        case 'upload':
          return current.yaml;
        case 'existing': {
          const { testProcedureId } = current;
          const data = await queryClient.fetchQuery({
            queryKey: ['procedure', testProcedureId],
            queryFn: () => fetchProcedureYaml(testProcedureId),
          });
          return data.yaml;
        }
      }
    },
    onSuccess: onContinue,
  });

  const onFileChange = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = ''; // Allow re-selecting the same file after edits on disk
    if (!file) {
      return;
    }
    try {
      onSourceChange({ kind: 'upload', fileName: file.name, yaml: await file.text() });
      setUploadError(null);
    } catch {
      setUploadError(`Unable to read ${file.name}.`);
    }
  };

  const selectValue = source.kind === 'existing' ? source.testProcedureId : MINIMAL_OPTION;

  return (
    <Flex direction="column" align="center" gap="3">
      <Text size="3" weight="bold" style={{ alignSelf: 'start' }}>
        Custom Test / Sandbox
      </Text>

      <input
        ref={fileInputRef}
        type="file"
        accept=".yaml,.yml,text/yaml,application/yaml"
        hidden
        data-testid="sandbox-yaml-upload"
        onChange={(event) => void onFileChange(event)}
      />
      <Button size="3" onClick={() => fileInputRef.current?.click()}>
        <IconFileUpload size={18} />
        Upload custom YAML
      </Button>
      {source.kind === 'upload' && (
        <Flex align="center" gap="2">
          <Text size="2" color="gray">
            Selected: <b>{source.fileName}</b>
          </Text>
          <IconButton
            size="1"
            variant="ghost"
            color="red"
            aria-label={`Remove ${source.fileName}`}
            onClick={() => onSourceChange({ kind: 'minimal' })}
          >
            <IconTrash size={14} />
          </IconButton>
        </Flex>
      )}
      {uploadError && <ErrorAlert message={uploadError} />}

      <Text color="gray">or</Text>

      <Flex align="center" gap="3">
        <Text as="label" size="2" htmlFor="sandbox-existing-test">
          Modify existing
        </Text>
        <Select.Root
          value={selectValue}
          onValueChange={(value) =>
            onSourceChange(
              value === MINIMAL_OPTION
                ? { kind: 'minimal' }
                : { kind: 'existing', testProcedureId: value }
            )
          }
          // An uploaded file takes precedence - remove it to pick an existing test instead.
          disabled={proceduresQuery.isPending || source.kind === 'upload'}
        >
          <Select.Trigger id="sandbox-existing-test" style={{ minWidth: 200 }} />
          <Select.Content position="popper">
            <Select.Item value={MINIMAL_OPTION}>None (minimal setup)</Select.Item>
            {proceduresQuery.data && (
              <Select.Group>
                <Select.Separator />
                {proceduresQuery.data.procedures.map((p) => (
                  <Select.Item key={p.test_procedure_id} value={p.test_procedure_id}>
                    {p.test_procedure_id}
                  </Select.Item>
                ))}
              </Select.Group>
            )}
          </Select.Content>
        </Select.Root>
      </Flex>
      {proceduresQuery.error && <ErrorAlert message="Unable to fetch test procedures." />}
      {loadMutation.error && <ErrorAlert message={loadMutation.error.message} />}

      <Flex justify="end" style={{ alignSelf: 'stretch' }}>
        <Button onClick={() => loadMutation.mutate(source)} loading={loadMutation.isPending}>
          Continue
        </Button>
      </Flex>
    </Flex>
  );
}

function EditStep({
  runGroupId,
  yaml,
  onYamlChange,
  onBack,
}: {
  runGroupId: number;
  yaml: string;
  onYamlChange: (yaml: string) => void;
  onBack: () => void;
}) {
  const navigate = useNavigate();
  // As with "New Test Run": initialise, then hand over to the run status page for the new run.
  const initMutation = useMutation({
    mutationFn: () => initSandboxRun(runGroupId, yaml),
    onSuccess: ({ run_id }) => void navigate(`/run/${run_id}`),
  });

  return (
    <Flex direction="column" gap="3">
      <Flex justify="between" align="baseline">
        <Text size="3" weight="bold">
          Custom Test / Sandbox
        </Text>
        <Link
          size="2"
          href="https://github.com/bsgip/cactus-test-definitions"
          target="_blank"
          rel="noopener noreferrer"
        >
          <Flex as="span" align="center" gap="1">
            <IconHelp size={14} />
            Test definition help
          </Flex>
        </Link>
      </Flex>
      <YamlEditor label="Test procedure YAML" value={yaml} onChange={onYamlChange} />
      {initMutation.error && <ErrorAlert message={initMutation.error.message} />}
      <Flex justify="between" align="start">
        <Button variant="soft" color="gray" onClick={onBack} disabled={initMutation.isPending}>
          Back
        </Button>
        <Flex direction="column" align="end">
          {/* An explicit `disabled` overrides Radix's loading => disabled default, so include it */}
          <Button
            onClick={() => initMutation.mutate()}
            loading={initMutation.isPending}
            disabled={initMutation.isPending || !yaml.trim()}
          >
            Start Custom Test / Sandbox
          </Button>
          <Text as="div" size="1" color="gray" mt="1">
            May take up to 30s to initialize
          </Text>
        </Flex>
      </Flex>
    </Flex>
  );
}
