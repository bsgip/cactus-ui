"""Regenerates the checked-in MSW fixtures from cactus-test-definitions and the Flask
BFF's own serialisers, so the fixtures track shape changes in the same PR that makes
them. Session fixtures (session*.json) are hand-captured from a real login - see
README.md.

Run from the repo root:

    uv run python frontend/fixtures/generate.py
"""

import json
import os
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

# server.py reads these at import time; values are irrelevant for fixture generation
os.environ.setdefault("CACTUS_ORCHESTRATOR_BASEURL", "http://localhost:18080/")
os.environ.setdefault("CACTUS_ORCHESTRATOR_AUDIENCE", "fixture-generation")
os.environ.setdefault("CACTUS_PLATFORM_SUPPORT_EMAIL", "fixtures@example.com")
os.environ.setdefault("APP_SECRET_KEY", "fixture-generation")

import dataclasses  # noqa: E402

import cactus_schema.orchestrator as schema  # noqa: E402
import cactus_schema.runner.schema as runner_schema  # noqa: E402
from cactus_schema.orchestrator.compliance import fetch_compliance_classes  # noqa: E402
from cactus_test_definitions.client import get_all_test_procedures, get_yaml_contents  # noqa: E402

import cactus_ui.api_models as models  # noqa: E402
import cactus_ui.orchestrator as orchestrator  # noqa: E402
import cactus_ui.server as server  # noqa: E402

FIXTURES_DIR = Path(__file__).parent

# Synthetic run history overlaid on the real procedure list (everything else has no runs)
RUN_STATE = {
    "ALL-01": dict(
        run_count=3,
        latest_all_criteria_met=True,
        latest_run_status=3,
        latest_run_id=120,
        latest_run_timestamp="2026-06-10T03:15:00+00:00",
    ),
    "ALL-02": dict(
        run_count=1,
        latest_all_criteria_met=False,
        latest_run_status=3,
        latest_run_id=118,
        latest_run_timestamp="2026-06-09T23:40:00+00:00",
    ),
    "ALL-03": dict(
        run_count=2,
        latest_all_criteria_met=None,
        latest_run_status=2,
        latest_run_id=123,
        latest_run_timestamp="2026-06-11T01:05:00+00:00",
    ),
}

NO_RUNS = dict(
    run_count=0,
    latest_all_criteria_met=None,
    latest_run_status=None,
    latest_run_id=None,
    latest_run_timestamp=None,
)


def write(name: str, data: dict) -> None:
    with open(FIXTURES_DIR / name, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    print(f"wrote {name}")


def check_keys(label: str, data: dict, dc: type) -> None:
    """Guard hand-built fixtures against schema drift: the dict's keys must exactly match
    the dataclass field names (FastAPI serialises these dataclasses with their native
    snake_case field names, which is the wire format the UI consumes)."""
    expected = {f.name for f in dataclasses.fields(dc)}
    actual = set(data)
    if actual != expected:
        raise SystemExit(
            f"{label}: key drift vs {dc.__name__}: "
            f"missing={sorted(expected - actual)} unexpected={sorted(actual - expected)}"
        )


def check_runner_status(label: str, status: dict) -> None:
    """Validate a hand-built RunnerStatus fixture (and its key nested shapes) against the
    cactus_schema.runner.schema dataclasses."""
    r = runner_schema
    check_keys(label, status, r.RunnerStatus)
    check_keys(f"{label}.last_client_interaction", status["last_client_interaction"], r.ClientInteraction)
    for c in status["criteria"]:
        check_keys(f"{label}.criteria[]", c, r.CriteriaEntry)
    for c in status["precondition_checks"]:
        check_keys(f"{label}.precondition_checks[]", c, r.PreconditionCheckEntry)
    for entry in (status["step_status"] or {}).values():
        check_keys(f"{label}.step_status[]", entry, r.StepEventStatus)
    for req in status["request_history"]:
        check_keys(f"{label}.request_history[]", req, r.RequestEntry)
    if status["timeline"] is not None:
        check_keys(f"{label}.timeline", status["timeline"], r.TimelineStatus)
        for ds in status["timeline"]["data_streams"]:
            check_keys(f"{label}.timeline.data_streams[]", ds, r.TimelineDataStreamEntry)
            for point in ds["data"]:
                check_keys(f"{label}.timeline.data_streams[].data[]", point, r.DataStreamPoint)
    for log in status["manual_action_history"]:
        check_keys(f"{label}.manual_action_history[]", log, r.ManualActionLog)
        check_keys(f"{label}.manual_action_history[].action", log["action"], r.ManualAction)
    edm = status["end_device_metadata"]
    if edm is not None:
        check_keys(f"{label}.end_device_metadata", edm, r.EndDeviceMetadata)
        check_keys(f"{label}.der_capability", edm["der_capability"], r.DERCapabilityInfo)
        check_keys(f"{label}.der_settings", edm["der_settings"], r.DERSettingsInfo)
        check_keys(f"{label}.der_status", edm["der_status"], r.DERStatusInfo)


def single_page(items: list) -> dict:
    return server.paginated_json(
        schema.Pagination(
            total_pages=1,
            total_items=len(items),
            page_size=100,
            current_page=1,
            prev_page=None,
            next_page=None,
            items=items,
        )
    )


def run(
    run_id: int,
    test_procedure_id: str,
    status: schema.RunStatusResponse,
    all_criteria_met: bool | None,
    has_artifacts: bool,
    created_at: str,
    finalised_at: str | None = None,
    warnings: list[runner_schema.WarningEntry] | None = None,
) -> schema.RunResponse:
    return schema.RunResponse(
        run_id=run_id,
        test_procedure_id=test_procedure_id,
        test_url=f"https://cactus.example/run/{run_id}",
        status=status,
        all_criteria_met=all_criteria_met,
        created_at=created_at,
        finalised_at=finalised_at,
        is_device_cert=True,
        has_artifacts=has_artifacts,
        playlist_execution_id=None,
        playlist_order=None,
        playlist_runs=None,
        classes=["A", "G"],
        warnings=warnings,
    )


def run_group(
    run_group_id: int,
    name: str,
    csip_aus_version: str,
    *,
    created_at: str,
    is_static_uri: bool = False,
    static_uri: str | None = None,
    certificate: schema.CertificateResponse | None = None,
    total_runs: int = 0,
) -> schema.RunGroupResponse:
    """The certificate fields are derived from certificate (the assigned certificate) so they can't disagree"""
    return schema.RunGroupResponse(
        run_group_id=run_group_id,
        name=name,
        csip_aus_version=csip_aus_version,
        created_at=created_at,
        is_static_uri=is_static_uri,
        static_uri=static_uri,
        assigned_certificate_id=certificate.certificate_id if certificate else None,
        certificate_name=certificate.name if certificate else None,
        is_device_cert=certificate.is_device_cert if certificate else None,
        certificate_created_at=certificate.generated_at if certificate else None,
        total_runs=total_runs,
    )


def certificate(
    certificate_id: int,
    name: str,
    is_device_cert: bool,
    *,
    generated_at: str,
    expires_at: str,
    generation: int = 1,
    run_group_ids: list[int] | None = None,
) -> schema.CertificateResponse:
    return schema.CertificateResponse(
        certificate_id=certificate_id,
        name=name,
        is_device_cert=is_device_cert,
        created_at=generated_at,
        generated_at=generated_at,
        expires_at=expires_at,
        generation=generation,
        run_group_ids=run_group_ids or [],
    )


def admin_user(
    user_id: int, subject_id: str, name: str | None, run_groups: list[schema.RunGroupResponse]
) -> models.AdminUserResponse:
    # matchable_description via the same orchestrator helper /api/admin/users uses, so it can't drift
    user_dict = {"user_id": user_id, "name": name, "run_groups": [rg.to_dict() for rg in run_groups]}
    return models.AdminUserResponse(
        user_id=user_id,
        subject_id=subject_id,
        name=name,
        run_groups=run_groups,
        matchable_description=orchestrator.get_matchable_description(user_dict),
    )


def compliance_user(
    user_id: int, subject_id: str | None = None, issuer_id: str | None = None, user_name: str | None = None
) -> schema.ComplianceRequestUser:
    subject_id = f"subject_id_{user_id}" if subject_id is None else subject_id
    issuer_id = f"issuer_id_{user_id}" if issuer_id is None else issuer_id
    user_name = f"user{user_id}@cactus.com" if user_name is None else user_name
    return schema.ComplianceRequestUser(
        user_id=user_id,
        subject_id=subject_id,
        issuer_id=issuer_id,
        user_name=user_name,
    )


def compliance_request(id: int, user_id: int, status: int) -> schema.ComplianceRequestResponse:
    return schema.ComplianceRequestResponse(
        compliance_request_id=id,
        created_at=datetime.now(UTC),
        created_by=user_id,
        updated_at=datetime.now(UTC),
        updated_by=user_id,
        csip_aus_version="1.2",
        cactus_version="v1.0.0",
        witnessed_at=datetime.now(UTC),
        status=status,
        classes={"A"},
        runs={1},
        der_brand="brand",
        der_oem="oem",
        der_series="series",
        der_cec_listed_models="CLM1",
        der_unlisted_models="ULM1",
        der_white_labelled_models="WLM1",
        software_client_type="client type",
        software_client_name="provider_platform",
        software_client_versions="client versions",
        onsite_hardware_details="hardware details",
    )


def admin_compliance_request(id: int, user_id: int, status: int) -> schema.AdminComplianceRequestResponse:
    return schema.AdminComplianceRequestResponse(
        compliance_request_id=id,
        created_at=datetime.now(UTC),
        created_by=user_id,
        created_by_user=compliance_user(user_id=id),
        updated_at=datetime.now(UTC),
        updated_by=user_id,
        updated_by_user=compliance_user(user_id=id),
        csip_aus_version="1.2",
        cactus_version="v1.0.0",
        witnessed_at=datetime.now(UTC),
        status=status,
        classes={"A"},
        runs={1},
        der_brand="brand",
        der_oem="oem",
        der_series="series",
        der_cec_listed_models="CLM1",
        der_unlisted_models="ULM1",
        der_white_labelled_models="WLM1",
        software_client_type="client type",
        software_client_name="client providers",
        software_client_versions="client versions",
        onsite_hardware_details="hardware details",
    )


def main() -> None:
    # procedures.json - the real procedure definitions, as /api/procedures serves them
    procedures = [
        schema.TestProcedureResponse(
            test_procedure_id=tp_id,
            description=tp.description,
            category=tp.category,
            classes=tp.classes or [],
            target_versions=[v.value for v in tp.target_versions],
        )
        for tp_id, tp in get_all_test_procedures().items()
    ]
    write("procedures.json", models.ProceduresResponse(procedures=procedures).to_dict())

    # procedure_yaml.json - ALL-01's raw YAML, as /api/procedure/<id> serves it
    write(
        "procedure_yaml.json",
        models.ProcedureYamlResponse(test_procedure_id="ALL-01", yaml=get_yaml_contents("ALL-01")).to_dict(),
    )

    # procedure_summaries.json - real procedures + the synthetic run history above
    summaries = [
        schema.TestProcedureRunSummaryResponse(
            test_procedure_id=p.test_procedure_id,
            description=p.description,
            category=p.category,
            classes=p.classes,
            immediate_start=False,
            **RUN_STATE.get(p.test_procedure_id, NO_RUNS),
        )
        for p in procedures
    ]
    write("procedure_summaries.json", server.build_procedure_summaries(summaries).to_dict())

    # Certificates - one device cert (Mk1), one aggregator cert SHARED by Mk2 + Inverter X, and one unassigned spare
    cert_mk1 = certificate(
        11,
        "Battery Mk1 device",
        True,
        generated_at="2026-05-01T00:05:00+00:00",
        expires_at="2027-05-01T00:05:00+00:00",
        generation=2,
        run_group_ids=[1],
    )
    cert_org = certificate(
        12,
        "Organisation aggregator",
        False,
        generated_at="2026-06-01T00:05:00+00:00",
        expires_at="2027-06-01T00:05:00+00:00",
        run_group_ids=[2, 3],
    )
    cert_spare = certificate(
        13,
        "Spare device",
        True,
        generated_at="2026-06-15T00:05:00+00:00",
        expires_at="2027-06-15T00:05:00+00:00",
    )

    # run_groups.json - two groups so the group dropdown renders
    write(
        "run_groups.json",
        single_page(
            [
                run_group(
                    1,
                    "Battery Mk1",
                    "v1.2",
                    created_at="2026-05-01T00:00:00+00:00",
                    certificate=cert_mk1,
                    total_runs=6,
                ),
                run_group(
                    2,
                    "Battery Mk2",
                    "v1.3-beta/storage",
                    created_at="2026-06-01T00:00:00+00:00",
                    is_static_uri=True,
                    static_uri="https://cactus.example/static/2/dcap",
                    certificate=cert_org,
                    total_runs=0,
                ),
            ]
        ),
    )

    # procedure_runs.json - ALL-01 runs covering pass/fail/initialised/no-artifacts rows
    status = schema.RunStatusResponse
    write(
        "procedure_runs.json",
        single_page(
            [
                run(
                    120,
                    "ALL-01",
                    status.finalised,
                    True,
                    True,
                    "2026-06-10T03:15:00+00:00",
                    "2026-06-10T04:00:00+00:00",
                    warnings=[
                        runner_schema.WarningEntry(
                            type="der-settings.set-max-w-varied",
                            description="setMaxW changed during the test",
                            message="setMaxW was changed from 5000W to 4500W mid-test.",
                            timestamp=datetime.fromisoformat("2026-06-10T03:45:00+00:00"),
                        )
                    ],
                ),
                run(
                    117,
                    "ALL-01",
                    status.finalised,
                    False,
                    True,
                    "2026-06-09T22:10:00+00:00",
                    "2026-06-09T22:55:00+00:00",
                ),
                run(110, "ALL-01", status.initialised, None, False, "2026-06-08T10:30:00+00:00"),
                run(
                    104,
                    "ALL-01",
                    status.finalised,
                    None,
                    False,
                    "2026-06-07T08:00:00+00:00",
                    "2026-06-07T09:00:00+00:00",
                ),
            ]
        ),
    )

    # active_runs.json - one started + one initialised run
    write(
        "active_runs.json",
        single_page(
            [
                run(123, "ALL-03", status.started, None, False, "2026-06-11T01:05:00+00:00"),
                run(110, "ALL-01", status.initialised, None, False, "2026-06-08T10:30:00+00:00"),
            ]
        ),
    )

    # compliance.json - computed from the same summaries, as /api/group/<id>/compliance serves it
    write("compliance.json", server.build_compliance(summaries).to_dict())

    # compliance_requests.json
    write(
        "compliance_requests.json",
        single_page([compliance_request(id=1, user_id=1, status=1), compliance_request(id=2, user_id=1, status=2)]),
    )
    write(
        "admin_compliance_requests.json",
        single_page(
            [
                admin_compliance_request(id=1, user_id=1, status=1),
                admin_compliance_request(id=2, user_id=1, status=2),
                admin_compliance_request(id=3, user_id=2, status=1),
            ]
        ),
    )

    # playlist_tests.json - tests-by-category + classes, as /api/group/<id>/playlist_tests serves it
    all_classes: set[str] = set()
    for p in summaries:
        if p.classes:
            all_classes.update(p.classes)
    write(
        "playlist_tests.json",
        models.PlaylistTestsResponse(
            tests_by_category=server.build_playlist_tests_by_category(summaries),
            classes=list(fetch_compliance_classes(all_classes)),
        ).to_dict(),
    )

    # playlist_sessions.json - one active + one past session, as /api/group/<id>/playlist_sessions serves it
    def test_status(run_id: int, tp_id: str, st: str, met: bool | None, artifacts: bool) -> models.PlaylistTestStatus:
        return models.PlaylistTestStatus(
            test_procedure_id=tp_id,
            run_id=run_id,
            status=schema.RunStatusResponse(st),
            all_criteria_met=met,
            has_artifacts=artifacts,
        )

    sessions = [
        models.PlaylistSession(
            playlist_execution_id="active-exec-0001-aaaa",
            short_id="active-e",
            first_run_id=201,
            created_at="2026-06-12T02:00:00+00:00",
            test_statuses=[
                test_status(201, "ALL-01", "finalised", True, True),
                test_status(202, "ALL-02", "started", None, False),
                test_status(203, "ALL-03", "initialised", None, False),
            ],
            is_active=True,
        ),
        models.PlaylistSession(
            playlist_execution_id="past-exec-0002-bbbb",
            short_id="past-exe",
            first_run_id=150,
            created_at="2026-06-10T08:00:00+00:00",
            test_statuses=[
                test_status(150, "ALL-01", "finalised", True, True),
                test_status(151, "ALL-02", "finalised", False, True),
                test_status(152, "ALL-03", "skipped", None, False),
            ],
            is_active=False,
        ),
    ]
    write("playlist_sessions.json", [s.to_dict() for s in sessions])

    # config.json - user config + their run groups/certificates + selectable versions, as /api/config serves it
    write(
        "config.json",
        models.ConfigResponse(
            config=models.UserConfig(subscription_domain="my.example.com", pen=123456),
            run_groups=[
                run_group(
                    1,
                    "Battery Mk1",
                    "v1.2",
                    created_at="2026-05-01T00:00:00+00:00",
                    is_static_uri=True,
                    static_uri="https://reallyreallyreallylongtopleveldomainhere.com/dcap/static/1",
                    certificate=cert_mk1,
                    total_runs=6,
                ),
                run_group(
                    2,
                    "Battery Mk2",
                    "v1.3-beta/storage",
                    created_at="2026-06-01T00:00:00+00:00",
                    certificate=cert_org,
                    total_runs=0,
                ),
                run_group(
                    3,
                    "Inverter X",
                    "v1.2",
                    created_at="2026-06-10T00:00:00+00:00",
                    certificate=cert_org,
                    total_runs=2,
                ),
            ],
            certificates=[cert_mk1, cert_org, cert_spare],
            csip_aus_versions=[
                schema.CSIPAusVersionResponse(version="v1.2"),
                schema.CSIPAusVersionResponse(version="v1.3-beta/storage"),
            ],
        ).to_dict(),
    )

    # admin_users.json - two users (one with run groups, one without), as /api/admin/users serves it
    write(
        "admin_users.json",
        models.AdminUsersResponse(
            users=[
                admin_user(
                    1,
                    "auth0|abc123",
                    "Alice Example",
                    [
                        run_group(
                            10,
                            "Battery Mk1",
                            "1.0",
                            created_at="2024-01-15T10:00:00+00:00",
                            certificate=certificate(
                                5,
                                "Alice device",
                                True,
                                generated_at="2024-01-15T10:05:00+00:00",
                                expires_at="2025-01-15T10:05:00+00:00",
                                run_group_ids=[10],
                            ),
                            total_runs=12,
                        ),
                        run_group(
                            11,
                            "Battery Mk2",
                            "1.0",
                            created_at="2024-02-01T09:00:00+00:00",
                            total_runs=3,
                        ),
                    ],
                ),
                admin_user(2, "auth0|def456", None, []),
            ]
        ).to_dict(),
    )

    # --- Run status page (run_status.html port) fixtures ---------------------------------

    # run_status_runner.json - a rich "started" RunnerStatus exercising every live panel:
    # requests (incl. an XSD error + an Unmatched one), steps (resolved/active-proceed/
    # pending), criteria, precondition checks, timeline data, and full DER metadata.
    runner_started = {
        "timestamp_status": "2026-06-17T05:03:00+00:00",
        "timestamp_initialise": "2026-06-17T04:58:00+00:00",
        "timestamp_start": "2026-06-17T05:00:00+00:00",
        "status_summary": "Test in progress - 1 of 3 steps complete",
        "last_client_interaction": {
            "interaction_type": "Request Proxied",
            "timestamp": "2026-06-17T05:02:55+00:00",
        },
        "csip_aus_version": "v1.2",
        "log_envoy": (
            "2026-06-17 05:00:10 INFO envoy GET /edev -> 200\n"
            "2026-06-17 05:01:30 WARN envoy PUT /edev/1/ders/1/dercap -> 400 (schema invalid)\n"
            "2026-06-17 05:02:55 INFO envoy PUT /edev/1/ders/1/ders -> 204"
        ),
        "criteria": [
            {"success": True, "type": "response-contains-edev", "details": "EndDevice was registered"},
            {"success": False, "type": "der-settings-updated", "details": "Awaiting DERSettings update"},
        ],
        "precondition_checks": [
            {"success": True, "type": "edevice-registered", "details": "EndDevice 1 registered"},
            {"success": True, "type": "der-present", "details": "DER discovered on the EndDevice"},
        ],
        "warnings": [
            {
                "type": "der-settings.set-max-w-varied",
                "description": "setMaxW changed during the test",
                "message": (
                    "setMaxW was changed from 5000W to 4500W at 2026-06-17T05:01:40+00:00. "
                    "A best-practice client should not vary its DER settings mid-test."
                ),
                "timestamp": "2026-06-17T05:01:40+00:00",
            }
        ],
        "instructions": [
            "Ensure the device is powered on and connected to the utility server",
            "Confirm the inverter is exporting before proceeding",
        ],
        "test_procedure_name": "ALL-01",
        "step_status": {
            "GET-EDEV": {
                "started_at": "2026-06-17T05:00:05+00:00",
                "completed_at": "2026-06-17T05:00:20+00:00",
                "event_status": None,
            },
            "POST-DERSETTINGS": {
                "started_at": "2026-06-17T05:00:25+00:00",
                "completed_at": None,
                "event_status": "Waiting on signal to proceed",
            },
            "POST-DERSTATUS": {"started_at": None, "completed_at": None, "event_status": None},
        },
        "request_history": [
            {
                "url": "https://cactus.example/edev",
                "path": "/edev",
                "method": "GET",
                "status": 200,
                "timestamp": "2026-06-17T05:00:10+00:00",
                "step_name": "GET-EDEV",
                "body_xml_errors": [],
                "request_id": 1,
            },
            {
                "url": "https://cactus.example/edev/1/ders/1/dercap",
                "path": "/edev/1/ders/1/dercap",
                "method": "PUT",
                "status": 400,
                "timestamp": "2026-06-17T05:01:30+00:00",
                "step_name": "POST-DERSETTINGS",
                "body_xml_errors": ["Element 'rtgMaxW': This element is not expected. Expected is ( rtgMaxVA )."],
                "request_id": 2,
            },
            {
                "url": "https://cactus.example/edev/1/ders/1/ders",
                "path": "/edev/1/ders/1/ders",
                "method": "PUT",
                "status": 204,
                "timestamp": "2026-06-17T05:02:55+00:00",
                "step_name": "Unmatched",
                "body_xml_errors": [],
                "request_id": 3,
            },
        ],
        "timeline": {
            "data_streams": [
                {
                    "label": "Active Power",
                    "data": [
                        {"watts": 0, "offset": "0s"},
                        {"watts": 1500, "offset": "0m20s"},
                        {"watts": 3200, "offset": "0m40s"},
                        {"watts": 3200, "offset": "1m0s"},
                    ],
                    "stepped": False,
                    "dashed": False,
                },
                {
                    "label": "Limit",
                    "data": [{"watts": 5000, "offset": "0s"}, {"watts": 5000, "offset": "1m0s"}],
                    "stepped": True,
                    "dashed": True,
                },
            ],
            "set_max_w": 5000,
            "now_offset": "1m0s",
            "upper_max_w": 5000,
            "upper_max_label": "setMaxW",
            "lower_max_w": None,
            "lower_max_label": None,
        },
        "end_device_metadata": {
            "edevid": 1,
            "lfdi": "0x48BC3A2F9D14E7B6C0A1",
            "sfdi": 123456789,
            "nmi": "6123456789",
            "aggregator_id": None,
            "set_max_w": 5000,
            "doe_modes_enabled": 3,
            "device_category": 0,
            "timezone_id": "Australia/Brisbane",
            "der_capability": {
                "der_type": "COMBINED_PV_AND_STORAGE",
                "modes_supported": ["OP_MOD_FIXED_W", "OP_MOD_VOLT_VAR"],
                "max_w": 5000,
                "max_va": 5500,
                "max_var": 3000,
                "max_var_neg": 3000,
                "max_a": 22,
                "max_charge_rate_w": 5000,
                "max_discharge_rate_w": 5000,
                "max_wh": 13500,
                "doe_modes_supported": ["OP_MOD_EXPORT_LIMIT_W", "OP_MOD_IMPORT_LIMIT_W"],
            },
            "der_settings": {
                "modes_enabled": ["OP_MOD_FIXED_W"],
                "max_w": 5000,
                "max_va": 5500,
                "max_var": 3000,
                "max_var_neg": 3000,
                "max_charge_rate_w": 5000,
                "max_discharge_rate_w": 5000,
                "grad_w": 100,
                "doe_modes_enabled": ["OP_MOD_EXPORT_LIMIT_W"],
            },
            "der_status": {
                "alarm_status": [],
                "inverter_status": "NORMAL",
                "operational_mode_status": "GRID_FOLLOWING",
                "generator_connect_status": ["CONNECTED"],
                "storage_connect_status": ["CONNECTED"],
                "storage_mode_status": "CHARGING",
                "state_of_charge_status": 62,
                "local_control_mode_status": "REMOTE",
                "manufacturer_status": "OK",
            },
        },
        "timestamp_finished": None,
        "manual_action_history": [
            {
                "action": {"action_id": "set-max-w", "parameters": {"value": 4000}},
                "executed_at": "2026-06-17T05:01:00+00:00",
                "error": None,
            },
        ],
    }
    check_runner_status("run_status_runner.json", runner_started)
    write("run_status_runner.json", runner_started)

    # run_status_runner_initialised.json - the pre-start phase: instructions present, no
    # timestamp_start, no steps/timeline/device yet.
    runner_initialised = {
        "timestamp_status": "2026-06-17T04:59:00+00:00",
        "timestamp_initialise": "2026-06-17T04:58:00+00:00",
        "timestamp_start": None,
        "status_summary": "Awaiting start",
        "last_client_interaction": {
            "interaction_type": "Test Procedure Initialised",
            "timestamp": "2026-06-17T04:58:00+00:00",
        },
        "csip_aus_version": "v1.2",
        "log_envoy": "No logs recorded",
        "criteria": [],
        "precondition_checks": [
            {"success": True, "type": "edevice-registered", "details": "EndDevice 1 registered"},
        ],
        "warnings": [],
        "instructions": ["Ensure the device is powered on before starting the test"],
        "test_procedure_name": "ALL-01",
        "step_status": None,
        "request_history": [],
        "timeline": None,
        "end_device_metadata": None,
        "timestamp_finished": None,
        "manual_action_history": [],
    }
    check_runner_status("run_status_runner_initialised.json", runner_initialised)
    write("run_status_runner_initialised.json", runner_initialised)

    # run_status_shell*.json - the page shell (_build_run_status_shell output). `run` and
    # `playlist_runs` are canonical RunResponses; the frontend derives playlist order /
    # active-run / next-run itself (see runStatusModel.ts). One live standalone run, one
    # finalised, one live run inside a playlist.
    def shell_run(
        run_id: int,
        tp_id: str,
        st: schema.RunStatusResponse,
        all_criteria_met: bool | None,
        has_artifacts: bool,
        created_at: str,
        finalised_at: str | None = None,
        playlist_execution_id: str | None = None,
        playlist_order: int | None = None,
        playlist_runs: list[schema.PlaylistRunInfo] | None = None,
        warnings: list[runner_schema.WarningEntry] | None = None,
        immediate_start: bool = False,
    ) -> schema.RunResponse:
        return schema.RunResponse(
            run_id=run_id,
            test_procedure_id=tp_id,
            test_url=f"https://cactus.example/run/{run_id}",
            status=st,
            all_criteria_met=all_criteria_met,
            created_at=created_at,
            finalised_at=finalised_at,
            is_device_cert=False,
            has_artifacts=has_artifacts,
            playlist_execution_id=playlist_execution_id,
            playlist_order=playlist_order,
            playlist_runs=playlist_runs,
            classes=None,
            warnings=warnings,
            immediate_start=immediate_start,
        )

    st = schema.RunStatusResponse
    write(
        "run_status_shell.json",
        models.RunStatusShell(
            run=shell_run(123, "ALL-08", st.started, None, False, "2026-06-17T05:00:00+00:00"),
            run_is_live=True,
            playlist_name=None,
            playlist_runs=None,
        ).to_dict(),
    )
    # ALL-08 is not an immediate_start procedure, so the finalised view shows the Active
    # Power Chart. (Use an immediate_start id like ALL-01 to exercise the hidden case.)
    write(
        "run_status_shell_finalised.json",
        models.RunStatusShell(
            run=shell_run(
                120,
                "ALL-08",
                st.finalised,
                True,
                True,
                "2026-06-17T04:00:00+00:00",
                "2026-06-17T04:30:00+00:00",
                warnings=[
                    runner_schema.WarningEntry(
                        type="der-settings.set-max-w-varied",
                        description="setMaxW changed during the test",
                        message=(
                            "setMaxW was changed from 5000W to 4500W at 2026-06-17T04:15:00+00:00. "
                            "A best-practice client should not vary its DER settings mid-test."
                        ),
                        timestamp=datetime.fromisoformat("2026-06-17T04:15:00+00:00"),
                    )
                ],
            ),
            run_is_live=False,
            playlist_name=None,
            playlist_runs=None,
        ).to_dict(),
    )
    playlist_summary = [
        schema.PlaylistRunInfo(run_id=201, test_procedure_id="ALL-01", status=st.finalised),
        schema.PlaylistRunInfo(run_id=202, test_procedure_id="ALL-02", status=st.started),
        schema.PlaylistRunInfo(run_id=203, test_procedure_id="ALL-03", status=st.initialised),
    ]
    write(
        "run_status_shell_playlist.json",
        models.RunStatusShell(
            run=shell_run(
                202,
                "ALL-02",
                st.started,
                None,
                False,
                "2026-06-17T04:59:00+00:00",
                playlist_execution_id="smoke-exec-1",
                playlist_order=1,
                playlist_runs=playlist_summary,
                immediate_start=True,
            ),
            run_is_live=True,
            playlist_name="Smoke Test Playlist",
            playlist_runs=[
                shell_run(
                    201,
                    "ALL-01",
                    st.finalised,
                    True,
                    True,
                    "2026-06-17T04:58:00+00:00",
                    "2026-06-17T04:58:45+00:00",
                    playlist_execution_id="smoke-exec-1",
                    playlist_order=0,
                ),
                shell_run(
                    202,
                    "ALL-02",
                    st.started,
                    None,
                    False,
                    "2026-06-17T04:59:00+00:00",
                    playlist_execution_id="smoke-exec-1",
                    playlist_order=1,
                ),
                shell_run(
                    203,
                    "ALL-03",
                    st.initialised,
                    None,
                    False,
                    "2026-06-17T04:59:30+00:00",
                    playlist_execution_id="smoke-exec-1",
                    playlist_order=2,
                ),
            ],
        ).to_dict(),
    )

    # run_request_details.json - raw request/response for the request-details modal
    write(
        "run_request_details.json",
        {
            "request_id": 2,
            "request": (
                "PUT /edev/1/ders/1/dercap HTTP/1.1\nHost: cactus.example\n"
                "Content-Type: application/sep+xml\n\n"
                '<DERCapability xmlns="urn:ieee:std:2030.5:ns"><rtgMaxW value="5000"/></DERCapability>'
            ),
            "response": (
                "HTTP/1.1 400 Bad Request\nContent-Type: application/sep+xml\n\n"
                '<Error xmlns="urn:ieee:std:2030.5:ns"><message>Element rtgMaxW is not expected</message></Error>'
            ),
        },
    )


def prettier() -> None:
    """Match the repo's Prettier formatting so regeneration produces minimal diffs."""
    npx = shutil.which("npx")
    if npx is None:
        print("npx not found - run `npx prettier --write fixtures/*.json` from frontend/ yourself")
        return
    subprocess.run([npx, "prettier", "--write", "*.json"], cwd=FIXTURES_DIR, check=True)  # noqa: S603


if __name__ == "__main__":
    main()
    prettier()
