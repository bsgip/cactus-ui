/* eslint-disable */
/**
 * AUTO-GENERATED — DO NOT EDIT BY HAND.
 *
 * These types mirror the Python dataclasses that define the /api wire contract
 * (cactus_ui.api_models + cactus_schema runner/orchestrator schemas). Regenerate with:
 *   uv run python scripts/export_api_schema.py        # dataclasses -> schema.json
 *   (cd frontend && npm run generate:types)           # schema.json -> this file
 */

/**
 * Bin size for the whole `runs_per_week` chart - one consistent resolution, chosen by total span.
 */
export type RunsPerWeekGranularity = 'week' | 'fortnight' | 'month';
export type ClientInteractionType =
  | 'Runner Started'
  | 'Test Procedure Initialised'
  | 'Test Procedure Started'
  | 'Request Proxied'
  | 'TEST_PROCEDURE_FINALIZED';
/**
 * Per-test compliance state derived from its latest run (compliance page).
 */
export type ComplianceStatus = 'active' | 'failed' | 'success' | 'runless' | 'unknown';
export type RunStatusResponse = 'initialised' | 'started' | 'finalised' | 'provisioning' | 'skipped';
export type HTTPMethod = 'CONNECT' | 'DELETE' | 'GET' | 'HEAD' | 'OPTIONS' | 'PATCH' | 'POST' | 'PUT' | 'TRACE';
export type HTTPStatus =
  | 100
  | 101
  | 102
  | 103
  | 200
  | 201
  | 202
  | 203
  | 204
  | 205
  | 206
  | 207
  | 208
  | 226
  | 300
  | 301
  | 302
  | 303
  | 304
  | 305
  | 307
  | 308
  | 400
  | 401
  | 402
  | 403
  | 404
  | 405
  | 406
  | 407
  | 408
  | 409
  | 410
  | 411
  | 412
  | 413
  | 414
  | 415
  | 416
  | 417
  | 418
  | 421
  | 422
  | 423
  | 424
  | 425
  | 426
  | 428
  | 429
  | 431
  | 451
  | 500
  | 501
  | 502
  | 503
  | 504
  | 505
  | 506
  | 507
  | 508
  | 510
  | 511;
/**
 * The various "basic" types that can be set in YAML for a parameter - geared towards UX implementation
 */
export type ParameterType = 'string' | 'number' | 'boolean' | 'datetime';

export interface AdminComplianceRequestResponse {
  cactus_version: string;
  classes: string[];
  compliance_request_id: number;
  created_at: string;
  created_by: number;
  created_by_user: ComplianceRequestUser;
  csip_aus_version: string;
  der_brand: string;
  der_cec_listed_models: string;
  der_oem: string;
  der_series: string;
  der_unlisted_models: string;
  der_white_labelled_models: string;
  onsite_hardware_details: string;
  runs: number[];
  software_client_name: string;
  software_client_type: string;
  software_client_versions: string;
  status: number;
  updated_at: string;
  updated_by: number;
  updated_by_user: ComplianceRequestUser;
  witnessed_at: string;
}
export interface ComplianceRequestUser {
  issuer_id: string;
  subject_id: string;
  user_id: number;
  user_name: string | null;
}
/**
 * GET /api/admin/compliance/requests — all compliance requests, with submitter info.
 */
export interface AdminComplianceRequestsResponse {
  requests: AdminComplianceRequestResponse[];
}
/**
 * GET /api/admin/stats — the schema's AdminStatsResponse reshaped for the dashboard
 * (dict counters turned into ordered lists, `max_run_id` surfaced as `max_run_number`).
 */
export interface AdminStatsResponse {
  max_run_number: number;
  procedures: ProcedureStat[];
  runs_per_week: WeekBar[];
  runs_per_week_granularity: RunsPerWeekGranularity;
  total_failed: number;
  total_passed: number;
  total_run_groups: number;
  total_runs: number;
  total_users: number;
  user_leaderboard: UserLeaderboardEntry[];
  version_counts: {
    [k: string]: number;
  };
}
export interface ProcedureStat {
  classes: string[] | null;
  failed: number;
  latest_failed: number;
  latest_passed: number;
  passed: number;
  test_procedure_id: string;
  total_runs: number;
}
/**
 * One bar of the runs-per-week chart; month/year blanked when same as the previous bar.
 */
export interface WeekBar {
  count: number;
  month: string;
  year: string;
}
export interface UserLeaderboardEntry {
  name: string;
  run_count: number;
}
/**
 * One user with their run groups, plus a search blob the admin table filters on.
 */
export interface AdminUserResponse {
  matchable_description: string;
  name: string | null;
  run_groups: RunGroupResponse[];
  subject_id: string;
  user_id: number;
}
export interface RunGroupResponse {
  assigned_certificate_id: number | null;
  certificate_created_at: string | null;
  certificate_name: string | null;
  created_at: string;
  csip_aus_version: string;
  is_device_cert: boolean | null;
  is_static_uri: boolean;
  name: string;
  run_group_id: number;
  static_uri: string | null;
  total_runs: number;
}
/**
 * GET /api/admin/users.
 */
export interface AdminUsersResponse {
  users: AdminUserResponse[];
}
/**
 * Represents the various CSIP-Aus versions available for testing
 */
export interface CSIPAusVersionResponse {
  version: string;
}
export interface CertificateResponse {
  certificate_id: number;
  created_at: string;
  expires_at: string;
  generated_at: string;
  generation: number;
  is_device_cert: boolean;
  name: string;
  run_group_ids: number[];
}
export interface ClientInteraction {
  interaction_type: ClientInteractionType;
  timestamp: string;
}
export interface ComplianceClass {
  description: string;
  name: string;
}
export interface ComplianceClassEntry {
  class_details: ComplianceClass;
  class_name: string;
  compliant: boolean;
  per_run_status: PerRunStatus[];
}
export interface PerRunStatus {
  description: string;
  latest_run_id: number | null;
  status: ComplianceStatus;
  test_procedure_id: string;
}
/**
 * GET /api/compliance/form-data — everything the request wizard needs to render.
 *
 * Consolidates what the old template passed as several base64 blobs: the selectable CSIP-Aus
 * versions, every compliance class (with its description), the version→class→test-procedure
 * map used to filter classes and compute missing runs, the test procedures the user has a
 * successful run for, and those successful runs (for the per-procedure run selectors).
 */
export interface ComplianceFormDataResponse {
  completed_test_procedures: string[];
  compliance_classes: ComplianceClass[];
  csipaus_versions: string[];
  successful_runs: RunResponse[];
  tests_by_version_and_class: {
    [k: string]: {
      [k: string]: string[];
    };
  };
}
export interface RunResponse {
  all_criteria_met: boolean | null;
  certificate_id: number | null;
  classes: string[] | null;
  created_at: string;
  finalised_at: string | null;
  has_artifacts: boolean;
  immediate_start: boolean;
  is_device_cert: boolean;
  is_sandbox: boolean;
  playlist_execution_id: string | null;
  playlist_order: number | null;
  playlist_runs: PlaylistRunInfo[] | null;
  run_group_id: number | null;
  run_id: number;
  status: RunStatusResponse;
  test_procedure_id: string;
  test_url: string;
  warnings: WarningEntry[] | null;
}
/**
 * Summary info for a run within a playlist. Mirrors cactus_schema.orchestrator.PlaylistRunInfo.
 */
export interface PlaylistRunInfo {
  run_id: number;
  status: RunStatusResponse;
  test_procedure_id: string;
}
export interface WarningEntry {
  description: string;
  message: string;
  timestamp: string;
  type: string;
}
export interface ComplianceRequestResponse {
  cactus_version: string;
  classes: string[];
  compliance_request_id: number;
  created_at: string;
  created_by: number;
  csip_aus_version: string;
  der_brand: string;
  der_cec_listed_models: string;
  der_oem: string;
  der_series: string;
  der_unlisted_models: string;
  der_white_labelled_models: string;
  onsite_hardware_details: string;
  runs: number[];
  software_client_name: string;
  software_client_type: string;
  software_client_versions: string;
  status: number;
  updated_at: string;
  updated_by: number;
  witnessed_at: string;
}
/**
 * GET /api/compliance/requests — the user's compliance requests (pagination flattened).
 */
export interface ComplianceRequestsResponse {
  requests: ComplianceRequestResponse[];
}
/**
 * GET /api/group/<id>/compliance — compliance-by-class for the run group.
 */
export interface ComplianceResponse {
  compliance_by_class: ComplianceClassEntry[];
}
/**
 * GET /api/config — the user's config plus their run groups, certificates and selectable versions.
 *
 * Run groups reference (at most) one certificate via RunGroupResponse.assigned_certificate_id, and each certificate
 * lists the run groups it's assigned to via CertificateResponse.run_group_ids.
 */
export interface ConfigResponse {
  certificates: CertificateResponse[];
  config: UserConfig;
  csip_aus_versions: CSIPAusVersionResponse[];
  run_groups: RunGroupResponse[];
}
export interface UserConfig {
  pen: number | null;
  subscription_domain: string;
}
export interface CriteriaEntry {
  details: string;
  success: boolean | null;
  type: string;
}
/**
 * Snapshot of DERCapability for UI display
 */
export interface DERCapabilityInfo {
  der_type: string | null;
  doe_modes_supported: string[] | null;
  max_a: number | null;
  max_charge_rate_w: number | null;
  max_discharge_rate_w: number | null;
  max_va: number | null;
  max_var: number | null;
  max_var_neg: number | null;
  max_w: number | null;
  max_wh: number | null;
  modes_supported: string[] | null;
}
/**
 * Snapshot of DERSettings for UI display
 */
export interface DERSettingsInfo {
  doe_modes_enabled: string[] | null;
  grad_w: number | null;
  max_charge_rate_w: number | null;
  max_discharge_rate_w: number | null;
  max_va: number | null;
  max_var: number | null;
  max_var_neg: number | null;
  max_w: number | null;
  modes_enabled: string[] | null;
}
/**
 * Snapshot of current DER real-time status (from SiteDERStatus / sep2 DERStatus).
 * Bitmaps/enums resolved to strings.
 */
export interface DERStatusInfo {
  alarm_status: string[] | null;
  generator_connect_status: string[] | null;
  inverter_status: string | null;
  local_control_mode_status: string | null;
  manufacturer_status: string | null;
  operational_mode_status: string | null;
  state_of_charge_status: number | null;
  storage_connect_status: string[] | null;
  storage_mode_status: string | null;
}
export interface DataStreamPoint {
  offset: string;
  watts: number | null;
}
/**
 * A single record of a cactus-deploy release being deployed to this environment. Append only - a rollback
 * appends a new record with the older tag, so ordering is by created_at, not by release_tag.
 */
export interface DeployReleaseResponse {
  created_at: string;
  release_tag: string;
}
export interface EndDeviceMetadata {
  aggregator_id: number | null;
  der_capability: DERCapabilityInfo | null;
  der_settings: DERSettingsInfo | null;
  der_status: DERStatusInfo | null;
  device_category: number | null;
  doe_modes_enabled: number | null;
  edevid: number | null;
  lfdi: string | null;
  nmi: string | null;
  set_max_w: number | null;
  sfdi: number | null;
  timezone_id: string | null;
}
/**
 * One category's procedure run summaries, in definition order.
 */
export interface GroupedProcedures {
  category: string;
  slug: string;
  summaries: TestProcedureRunSummaryResponse[];
}
export interface TestProcedureRunSummaryResponse {
  category: string;
  classes: string[] | null;
  description: string;
  immediate_start: boolean;
  latest_all_criteria_met: boolean | null;
  latest_run_id: number | null;
  latest_run_status: number | null;
  latest_run_timestamp: string | null;
  run_count: number;
  test_procedure_id: string;
}
/**
 * A request to execute a named action with ID and with the specified parameters (see also
 * ActionSchema / ParameterSchema)
 */
export interface ManualAction {
  action_id: string;
  parameters: {
    [k: string]: unknown;
  };
}
/**
 * A log of an executed ManualAction
 */
export interface ManualActionLog {
  action: ManualAction;
  error: string | null;
  executed_at: string;
}
/**
 * A single available ManualAction (and its available Parameters by name) that can be executed
 */
export interface ManualActionSchema {
  action_id: string;
  parameter_schema: {
    [k: string]: ParameterSchema;
  };
}
/**
 * What kind of values can be used for an Action Parameter (and are they required)
 */
export interface ParameterSchema {
  is_list: boolean;
  is_mandatory: boolean;
  parameter_type: ParameterType;
}
/**
 * One playlist execution (active or completed), grouped from its runs.
 */
export interface PlaylistSession {
  created_at: string;
  first_run_id: number;
  is_active: boolean;
  playlist_execution_id: string;
  short_id: string;
  test_statuses: PlaylistTestStatus[];
}
/**
 * One run's status within a playlist session.
 */
export interface PlaylistTestStatus {
  all_criteria_met: boolean | null;
  has_artifacts: boolean;
  run_id: number;
  status: RunStatusResponse;
  test_procedure_id: string;
}
/**
 * One selectable test in the playlist builder.
 */
export interface PlaylistTest {
  classes: string[];
  description: string;
  id: string;
}
/**
 * GET /api/group/<id>/playlist_tests — tests by category plus compliance classes.
 */
export interface PlaylistTestsResponse {
  classes: ComplianceClass[];
  tests_by_category: {
    [k: string]: PlaylistTest[];
  };
}
export interface PreconditionCheckEntry {
  details: string;
  success: boolean;
  type: string;
}
/**
 * How many client test procedure files moved between two cactus-test-definitions versions.
 */
export interface ProcedureCounts {
  added: number;
  modified: number;
  removed: number;
  total: number | null;
}
/**
 * GET /api/group/<id>/procedure_summaries — summaries grouped by category plus the
 * compliance-class filter maps the runs table uses.
 */
export interface ProcedureSummariesResponse {
  classes: ComplianceClass[];
  classes_by_category: {
    [k: string]: string[];
  };
  classes_by_test: {
    [k: string]: string[];
  };
  grouped_procedures: GroupedProcedures[];
}
/**
 * GET /api/procedure/<id> — the raw YAML definition for one procedure.
 */
export interface ProcedureYamlResponse {
  test_procedure_id: string;
  yaml: string;
}
/**
 * GET /api/procedures — all test procedures (pagination flattened by the BFF).
 */
export interface ProceduresResponse {
  procedures: TestProcedureResponse[];
}
export interface TestProcedureResponse {
  category: string;
  classes: string[];
  description: string;
  target_versions: string[];
  test_procedure_id: string;
}
/**
 * Shared between orchestrator and runner - lives here to avoid a circular import.
 */
export interface ProceedResponse {
  handled: boolean;
}
/**
 * One cactus-deploy release: its release-notes.json asset, plus when it was deployed here (added by backend).
 */
export interface Release {
  components: ReleaseComponent[];
  deployed_at: string | null;
  html_url: string | null;
  previous_tag: string | null;
  published_at: string | null;
  tag: string;
  test_definitions: ReleaseTestDefinitions | null;
  warnings: string[];
}
/**
 * One deployed component's version at this release, and what changed if it moved.
 */
export interface ReleaseComponent {
  changed: boolean;
  changes: ReleaseChange[];
  current: string;
  name: string;
  notes: string[];
  previous: string | null;
  repo: string;
}
/**
 * One merged pull request, as listed in a component's auto-generated release notes.
 */
export interface ReleaseChange {
  pr: number;
  title: string;
  url: string;
}
/**
 * The test procedure version transition for a release, if it moved.
 */
export interface ReleaseTestDefinitions {
  changes: ReleaseChange[];
  current: string | null;
  notes: string[];
  previous: string | null;
  procedures: ProcedureCounts | null;
}
/**
 * GET /api/release-notes — recent releases joined to this environment's deploy history.
 */
export interface ReleaseNotesResponse {
  deploy_history: DeployReleaseResponse[];
  releases: Release[];
}
export interface RequestData {
  request: string | null;
  request_id: number;
  response: string | null;
}
export interface RequestEntry {
  body_xml_errors: string[];
  method: HTTPMethod;
  path: string;
  request_id: number;
  status: HTTPStatus;
  step_name: string;
  timestamp: string;
  url: string;
}
/**
 * The `{run_id}` envelope returned by run/playlist mutations (init/start/finalise/delete).
 */
export interface RunActionResponse {
  run_id: number;
}
/**
 * Run-status page shell: the run plus the few extras the orchestrator doesn't supply.
 *
 * `run` and `playlist_runs` are canonical `RunResponse`s (no reshaping/renaming) — the
 * frontend reads their fields directly and derives playlist order / active-run / next-run
 * itself. The remaining fields are things only the BFF knows or computes.
 */
export interface RunStatusShell {
  playlist_name: string | null;
  playlist_runs: RunResponse[] | null;
  run: RunResponse | null;
  run_is_live: boolean;
}
/**
 * Details on the test procedure that underpins a specific run
 */
export interface RunTestProcedureResponse {
  test_procedure_id: string;
  yaml_definition: string;
}
export interface RunnerStatus {
  criteria: CriteriaEntry[];
  csip_aus_version: string;
  end_device_metadata: EndDeviceMetadata | null;
  instructions: string[] | null;
  last_client_interaction: ClientInteraction;
  log_envoy: string;
  manual_action_history: ManualActionLog[];
  precondition_checks: PreconditionCheckEntry[];
  request_history: RequestEntry[];
  status_summary: string;
  step_status: {
    [k: string]: StepEventStatus;
  } | null;
  test_procedure_name: string;
  timeline: TimelineStatus | null;
  timestamp_finished: string | null;
  timestamp_initialise: string | null;
  timestamp_start: string | null;
  timestamp_status: string;
  warnings: WarningEntry[];
}
export interface StepEventStatus {
  completed_at: string | null;
  event_status: string | null;
  started_at: string | null;
}
export interface TimelineStatus {
  data_streams: TimelineDataStreamEntry[];
  lower_max_label: string | null;
  lower_max_w: number | null;
  now_offset: string;
  set_max_w: number | null;
  upper_max_label: string | null;
  upper_max_w: number | null;
}
export interface TimelineDataStreamEntry {
  dashed: boolean;
  data: DataStreamPoint[];
  label: string;
  stepped: boolean;
}
/**
 * GET /api/sandbox/action_schemas — every manual action (and its parameters) a sandbox run supports.
 */
export interface SandboxActionSchemasResponse {
  action_schemas: ManualActionSchema[];
}
/**
 * Session/global context for the SPA (GET /api/session).
 */
export interface SessionResponse {
  banner_message: string | null;
  hosted_images: string[];
  permissions: string[];
  support_email: string;
  username: string | null;
  version: string;
}
/**
 * POST /api/run/<id>/playlist — the full playlist, in order, after replacing the upcoming tail.
 */
export interface UpdatePlaylistResponse {
  playlist_runs: PlaylistRunInfo[];
}
