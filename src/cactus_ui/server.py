"""Python Flask WebApp Auth0 integration example"""

import io
import json
import logging
import logging.config
import os
import zipfile
from datetime import UTC, datetime
from functools import lru_cache
from http import HTTPStatus
from os import environ as env
from pathlib import Path
from urllib.parse import quote_plus, urlencode

import cactus_schema.orchestrator as schema
import cactus_schema.runner as runner_schema
from authlib.integrations.flask_client import OAuth
from cactus_schema.orchestrator.compliance import fetch_compliance_classes
from dotenv import find_dotenv, load_dotenv
from flask import (
    Flask,
    current_app,
    jsonify,
    redirect,
    request,
    send_file,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.wrappers.response import Response

import cactus_ui.orchestrator as orchestrator
import cactus_ui.release_notes as release_notes
from cactus_ui.api_models import (
    AdminComplianceRequestsResponse,
    AdminStatsResponse,
    AdminUserResponse,
    AdminUsersResponse,
    ComplianceRequestsResponse,
    ConfigResponse,
    PlaylistRunInfo,
    PlaylistSession,
    PlaylistTestsResponse,
    ProceduresResponse,
    ProcedureStat,
    ProcedureYamlResponse,
    RunActionResponse,
    RunsPerWeekGranularity,
    RunStatusResponse,
    RunStatusShell,
    SandboxActionSchemasResponse,
    SessionResponse,
    UpdatePlaylistResponse,
    UserConfig,
    UserLeaderboardEntry,
    WeekBar,
)
from cactus_ui.auth import (
    admin_role_required,
    api_admin_role_required,
    api_login_required,
    get_access_token,
    get_permissions,
    get_username_from_session,
    login_required,
)
from cactus_ui.presenters import (
    build_compliance,
    build_compliance_form_data,
    build_playlist_tests_by_category,
    build_procedure_summaries,
    build_release_notes,
    build_test_status,
    paginated_json,
)

# Setup logs
logconf_fp = "./logconf.json"
if os.path.exists(logconf_fp):
    with open(logconf_fp) as f:
        logging.config.dictConfig(json.load(f))
else:
    logging.basicConfig(level=logging.INFO)

logger = logging.getLogger(__name__)

# RunStatusResponse enum values used by RunResponse.status
_ACTIVE_RUN_STATUSES = frozenset(
    {schema.RunStatusResponse.initialised, schema.RunStatusResponse.started, schema.RunStatusResponse.provisioning}
)


ENV_FILE = find_dotenv()
if ENV_FILE:
    load_dotenv(ENV_FILE)

app = Flask(__name__)
app.secret_key = env.get("APP_SECRET_KEY")
if not (env.get("CACTUS_UI_LOCALDEV", "false").lower() == "true"):
    app.wsgi_app = ProxyFix(app.wsgi_app)


oauth = OAuth(app)
oauth.register(
    "auth0",
    client_id=env.get("AUTH0_CLIENT_ID"),
    client_secret=env.get("AUTH0_CLIENT_SECRET"),
    client_kwargs={
        "scope": "user:all openid profile email",
    },
    server_metadata_url=f"https://{env.get('AUTH0_DOMAIN')}/.well-known/openid-configuration",
)

# envvars
CACTUS_ORCHESTRATOR_AUDIENCE = env["CACTUS_ORCHESTRATOR_AUDIENCE"]
CACTUS_PLATFORM_SUPPORT_EMAIL = env["CACTUS_PLATFORM_SUPPORT_EMAIL"]
BANNER_MESSAGE = env.get("BANNER_MESSAGE")
LOGIN_BANNER_MESSAGE = env.get("LOGIN_BANNER_MESSAGE")
CACTUS_PLATFORM_VERSION: str | None = None  # This will be lazily populated via orchestrator

# Built React SPA (frontend/dist). Overridable for tests/deployments where dist lives elsewhere.
FRONTEND_DIST_DIR = Path(
    env.get("CACTUS_UI_FRONTEND_DIST", Path(__file__).resolve().parents[2] / "frontend" / "dist")
).resolve()


def download_playlist_artifacts(access_token: str, run_ids: list[int], download_name: str) -> Response | None:
    """Download artifacts for multiple runs as a single ZIP file.

    Returns a Flask send_file response if successful, None otherwise.
    """
    if not run_ids:
        return None

    artifact_data = orchestrator.fetch_multiple_run_artifacts(access_token, run_ids)
    if artifact_data is None:
        return None

    return send_file(
        io.BytesIO(artifact_data),
        as_attachment=True,
        download_name=download_name,
        mimetype="application/zip",
    )


# Controllers API
MISSING_OR_EXPIRED_CERT_MESSAGE = (
    "This run group has no certificate or its certificate has expired. "
    "Assign or regenerate a certificate on the Certificates page."
)


@app.route("/")
def login_or_home_page() -> Response:
    return send_file(FRONTEND_DIST_DIR / "index.html")


@app.route("/<path:spa_path>")
def spa_catch_all(spa_path: str) -> Response:
    """Serves built SPA assets, falling back to index.html for client-side routes.

    Only fires for paths not matched by any other route; /api paths must never serve HTML."""
    if spa_path.startswith("api/"):
        return Response(
            response=json.dumps({"error": "not found"}),
            status=HTTPStatus.NOT_FOUND,
            mimetype="application/json",
        )

    if (FRONTEND_DIST_DIR / spa_path).is_file():
        return send_from_directory(FRONTEND_DIST_DIR, spa_path)

    return send_file(FRONTEND_DIST_DIR / "index.html")


@app.route("/api/session", methods=["GET"])
def api_session() -> Response | tuple[Response, int]:
    """Session/global context for the SPA (replaces the Jinja context processor).

    Returns 401 with the login banner message when not logged in - the SPA shows the login screen."""
    access_token = get_access_token()
    if access_token is None:
        return (
            jsonify({"error": "unauthenticated", "login_banner_message": LOGIN_BANNER_MESSAGE}),
            HTTPStatus.UNAUTHORIZED,
        )

    version: str | None = None
    global CACTUS_PLATFORM_VERSION
    if CACTUS_PLATFORM_VERSION is None:
        releases = orchestrator.fetch_deploy_releases(access_token)
        if releases:
            version = releases[0].release_tag
    else:
        version = CACTUS_PLATFORM_VERSION

    return jsonify(
        SessionResponse(
            username=get_username_from_session(),
            permissions=get_permissions() or [],
            version="release-" + (version or "???"),
            support_email=CACTUS_PLATFORM_SUPPORT_EMAIL,
            banner_message=BANNER_MESSAGE,
            hosted_images=[f"/{path}" for path in get_hosted_images()],
        ).to_dict()
    )


# One consistent granularity for the whole chart (never mixed) keeps bar width and label
# spacing uniform; re-binning coarser as history grows keeps the bar count bounded.
_WEEKLY_MAX_SPAN_WEEKS = 52
_FORTNIGHTLY_MAX_SPAN_WEEKS = 130

_WeekEntry = tuple[datetime | None, str, int]


def _parse_week_entries(runs_per_week: dict[str, int]) -> list[_WeekEntry]:
    entries: list[_WeekEntry] = []
    for week_str, count in sorted(runs_per_week.items()):
        try:
            yr_s, wk_s = week_str.split("-W")
            dt = datetime.strptime(f"{yr_s}-W{int(wk_s):02d}-1", "%G-W%V-%u")
        except (ValueError, AttributeError):
            dt = None
        entries.append((dt, week_str, count))
    return entries


def _chart_granularity(entries: list[_WeekEntry]) -> RunsPerWeekGranularity:
    dated = [dt for dt, _, _ in entries if dt is not None]
    if not dated:
        return RunsPerWeekGranularity.week
    span_weeks = (max(dated) - min(dated)).days // 7
    if span_weeks <= _WEEKLY_MAX_SPAN_WEEKS:
        return RunsPerWeekGranularity.week
    if span_weeks <= _FORTNIGHTLY_MAX_SPAN_WEEKS:
        return RunsPerWeekGranularity.fortnight
    return RunsPerWeekGranularity.month


def _bucket_key(dt: datetime | None, week_str: str, granularity: RunsPerWeekGranularity) -> tuple:
    if dt is None:
        return ("raw", week_str)
    if granularity == RunsPerWeekGranularity.week:
        return ("week", week_str)
    if granularity == RunsPerWeekGranularity.fortnight:
        iso = dt.isocalendar()
        return ("fortnight", iso.year, iso.week // 2)
    return ("month", dt.year, dt.month)


def _week_bar_from_bucket(
    bucket_entries: list[_WeekEntry], last_month_key: str | None, last_year: str | None
) -> tuple[WeekBar, str, str]:
    total_count = sum(count for _, _, count in bucket_entries)
    label_dt = bucket_entries[0][0]
    if label_dt is not None:
        month_key, month_display, year_display = (
            label_dt.strftime("%b %Y"),
            label_dt.strftime("%b"),
            label_dt.strftime("%Y"),
        )
    else:
        month_key = month_display = bucket_entries[0][1]
        year_display = ""
    bar = WeekBar(
        month=month_display if month_key != last_month_key else "",
        year=year_display if year_display != last_year else "",
        count=total_count,
    )
    return bar, month_key, year_display


def _bucket_runs_per_week(runs_per_week: dict[str, int]) -> tuple[list[WeekBar], RunsPerWeekGranularity]:
    entries = _parse_week_entries(runs_per_week)
    granularity = _chart_granularity(entries)

    buckets: dict[tuple, list[_WeekEntry]] = {}
    bucket_order: list[tuple] = []
    for dt, week_str, count in entries:
        key = _bucket_key(dt, week_str, granularity)
        if key not in buckets:
            buckets[key] = []
            bucket_order.append(key)
        buckets[key].append((dt, week_str, count))

    week_bars: list[WeekBar] = []
    last_month_key: str | None = None
    last_year: str | None = None
    for key in bucket_order:
        bar, last_month_key, last_year = _week_bar_from_bucket(buckets[key], last_month_key, last_year)
        week_bars.append(bar)
    return week_bars, granularity


@app.route("/api/admin/stats", methods=["GET"])
@api_login_required
@api_admin_role_required
def api_admin_stats(access_token: str) -> Response | tuple[Response, int]:
    stats = orchestrator.admin_fetch_stats(access_token)
    if stats is None:
        return jsonify({"error": "Failed to retrieve stats."}), HTTPStatus.BAD_GATEWAY

    user_leaderboard = [
        UserLeaderboardEntry(name=name, run_count=count)
        for name, count in sorted(stats.runs_per_user.items(), key=lambda x: x[1], reverse=True)
    ]

    week_bars, week_bars_granularity = _bucket_runs_per_week(stats.runs_per_week)

    procedures = [
        ProcedureStat.from_dict(p) for p in sorted(stats.procedures, key=lambda p: p.get("total_runs", 0), reverse=True)
    ]

    return jsonify(
        AdminStatsResponse(
            total_users=stats.total_users,
            total_run_groups=stats.total_run_groups,
            total_runs=stats.total_runs,
            total_passed=stats.total_passed,
            total_failed=stats.total_failed,
            max_run_number=stats.max_run_id,
            version_counts=stats.version_counts,
            user_leaderboard=user_leaderboard,
            procedures=procedures,
            runs_per_week=week_bars,
            runs_per_week_granularity=week_bars_granularity,
        ).to_dict()
    )


def _parse_video_start(raw: str | None) -> float | None:
    """Parse a video timestamp string ('SS', 'M:SS', 'MM:SS', 'H:MM:SS') to seconds.

    Returns None if the input is absent, empty, or cannot be parsed — callers treat
    None as "no offset" and generate the chart with the default test-relative axis.
    """
    if not raw:
        return None
    parts = raw.strip().split(":")
    try:
        nums = [float(p) for p in parts]
    except ValueError:
        return None
    if len(nums) == 1:
        return nums[0]
    if len(nums) == 2:
        return nums[0] * 60 + nums[1]
    if len(nums) == 3:
        return nums[0] * 3600 + nums[1] * 60 + nums[2]
    return None


@app.route("/admin/run/<int:run_id>/html_report", methods=["GET"])
@login_required
@admin_role_required
def admin_run_html_report_page(access_token: str, run_id: int) -> str | Response:
    video_start = _parse_video_start(request.args.get("video_start"))
    html, error_detail = orchestrator.admin_fetch_run_power_limit_chart(
        access_token, run_id, video_start_seconds=video_start
    )
    if html is None:
        message = error_detail or "Failed to generate HTML report."
        return Response(response=message, status=HTTPStatus.BAD_GATEWAY)
    return Response(html, mimetype="text/html")


def fetch_all_test_procedures(access_token: str) -> list[schema.TestProcedureResponse] | None:
    """Request every page of test procedures. Returns None on any failure."""
    all_procedures: list[schema.TestProcedureResponse] = []
    page = 1

    while True:
        procedure_pages = orchestrator.fetch_procedures(access_token, page)
        if procedure_pages is None:
            return None

        all_procedures.extend(procedure_pages.items)

        if procedure_pages.next_page is None:
            break

        page = procedure_pages.next_page

    return all_procedures


@app.route("/api/procedures", methods=["GET"])
@api_login_required
def api_procedures(access_token: str) -> Response | tuple[Response, int]:
    """Get all test procedures, handling pagination."""
    all_procedures = fetch_all_test_procedures(access_token)
    if all_procedures is None:
        return jsonify({"error": "Failed to retrieve procedures."}), HTTPStatus.BAD_GATEWAY

    return jsonify(ProceduresResponse(procedures=all_procedures).to_dict())


# ----------------------------------------------------------------------------------
#  Compliance requests
# ----------------------------------------------------------------------------------

# The mutable compliance-request fields shared by create/update (everything except status,
# classes, runs and witnessed_at, which need their own coercion).
_COMPLIANCE_TEXT_FIELDS = (
    "csip_aus_version",
    "cactus_version",
    "der_brand",
    "der_oem",
    "der_series",
    "der_cec_listed_models",
    "der_unlisted_models",
    "der_white_labelled_models",
    "software_client_type",
    "software_client_name",
    "software_client_versions",
    "onsite_hardware_details",
)

# Status keywords the admin review endpoint accepts (the only transitions the admin UI drives).
_ADMIN_STATUS_BY_NAME = {
    "under_review": orchestrator.ComplianceRequestStatus.UNDER_REVIEW,
    "pushed_back": orchestrator.ComplianceRequestStatus.PUSHED_BACK,
}


def _parse_witnessed_at(value: str) -> datetime:
    """Parse the wizard's witness-testing date (ISO date or datetime) into a UTC datetime."""
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _compliance_update_from_body(
    body: dict, status: orchestrator.ComplianceRequestStatus
) -> schema.ComplianceRequestUpdateRequest:
    """Build a partial update request from a JSON body. Only keys present in the body are
    sent (omitted fields stay None → unchanged), plus the status the endpoint enforces."""
    kwargs: dict = {"status": int(status)}
    for field in _COMPLIANCE_TEXT_FIELDS:
        if field in body:
            kwargs[field] = body[field]
    if "classes" in body:
        kwargs["classes"] = set(body["classes"])
    if "runs" in body:
        kwargs["runs"] = {int(r) for r in body["runs"]}
    if "witnessed_at" in body:
        kwargs["witnessed_at"] = _parse_witnessed_at(body["witnessed_at"])
    return schema.ComplianceRequestUpdateRequest(**kwargs)


@app.route("/api/compliance/requests", methods=["GET"])
@api_login_required
def api_compliance_requests(access_token: str) -> Response | tuple[Response, int]:
    """The current user's compliance requests (page 1)."""
    paged = orchestrator.fetch_compliance_requests(access_token, 1)
    if paged is None:
        return jsonify({"error": "Failed to fetch compliance requests."}), HTTPStatus.BAD_GATEWAY

    return jsonify(ComplianceRequestsResponse(requests=paged.items).to_dict())


@app.route("/api/admin/compliance/requests", methods=["GET"])
@api_login_required
@api_admin_role_required
def api_admin_compliance_requests(access_token: str) -> Response | tuple[Response, int]:
    """All compliance requests, with submitter info (admin only, page 1)."""
    paged = orchestrator.admin_fetch_compliance_requests(access_token, 1)
    if paged is None:
        return jsonify({"error": "Failed to fetch compliance requests."}), HTTPStatus.BAD_GATEWAY

    return jsonify(AdminComplianceRequestsResponse(requests=paged.items).to_dict())


@app.route("/api/compliance/requests/<int:compliance_request_id>", methods=["GET"])
@api_login_required
def api_compliance_request(access_token: str, compliance_request_id: int) -> Response | tuple[Response, int]:
    """A single compliance request (used to prefill the wizard on direct navigation)."""
    compliance_request = orchestrator.fetch_compliance_request(access_token, compliance_request_id)
    if compliance_request is None:
        return jsonify({"error": "Failed to fetch compliance request."}), HTTPStatus.BAD_GATEWAY

    return jsonify(compliance_request.to_dict())


@app.route("/api/compliance/form-data", methods=["GET"])
@api_login_required
def api_compliance_form_data(access_token: str) -> Response | tuple[Response, int]:
    """Everything the compliance-request wizard needs (versions, classes, test map, runs)."""
    test_procedures = fetch_all_test_procedures(access_token)
    if test_procedures is None:
        return jsonify({"error": "Failed to fetch test procedures."}), HTTPStatus.BAD_GATEWAY

    successful_runs = orchestrator.fetch_ordered_successful_runs(access_token) or []
    return jsonify(build_compliance_form_data(test_procedures, successful_runs).to_dict())


@app.route("/api/compliance/requests", methods=["POST"])
@api_login_required
def api_create_compliance_request(access_token: str) -> Response | tuple[Response, int]:
    """Create a new compliance request (status defaults to submitted in the orchestrator)."""
    body = request.get_json(silent=True) or {}
    try:
        witnessed_at = _parse_witnessed_at(body["witnessed_at"])
        result = orchestrator.create_compliance_request(
            access_token=access_token,
            witnessed_at=witnessed_at,
            classes=set(body.get("classes", [])),
            runs={int(r) for r in body.get("runs", [])},
            **{field: body.get(field, "") for field in _COMPLIANCE_TEXT_FIELDS},
        )
    except (KeyError, TypeError, ValueError) as exc:
        return jsonify({"error": f"Invalid compliance request: {exc}"}), HTTPStatus.BAD_REQUEST
    if result is None:
        return jsonify({"error": "Failed to create compliance request."}), HTTPStatus.BAD_GATEWAY

    return jsonify(result.to_dict()), HTTPStatus.CREATED


@app.route("/api/compliance/requests/<int:compliance_request_id>", methods=["PUT"])
@api_login_required
def api_update_compliance_request(access_token: str, compliance_request_id: int) -> Response | tuple[Response, int]:
    """User edit of their own request - resubmits it (status -> submitted)."""
    body = request.get_json(silent=True) or {}
    try:
        update = _compliance_update_from_body(body, orchestrator.ComplianceRequestStatus.SUBMITTED)
    except (TypeError, ValueError) as exc:
        return jsonify({"error": f"Invalid compliance request: {exc}"}), HTTPStatus.BAD_REQUEST
    result = orchestrator.update_compliance_request(access_token, compliance_request_id, update)
    if result is None:
        return jsonify({"error": "Failed to update compliance request."}), HTTPStatus.BAD_GATEWAY

    return jsonify(result.to_dict())


@app.route("/api/admin/compliance/requests/<int:compliance_request_id>", methods=["PUT"])
@api_login_required
@api_admin_role_required
def api_admin_update_compliance_request(
    access_token: str, compliance_request_id: int
) -> Response | tuple[Response, int]:
    """Admin review update. `status` ('under_review' to open for editing, 'pushed_back' to return
    to the user) is required; other fields are optional partial edits."""
    body = request.get_json(silent=True) or {}
    status = _ADMIN_STATUS_BY_NAME.get(body.get("status", ""))
    if status is None:
        return jsonify({"error": "A valid status (under_review|pushed_back) is required."}), HTTPStatus.BAD_REQUEST
    try:
        update = _compliance_update_from_body(body, status)
    except (TypeError, ValueError) as exc:
        return jsonify({"error": f"Invalid compliance request: {exc}"}), HTTPStatus.BAD_REQUEST
    result = orchestrator.admin_update_compliance_request(access_token, compliance_request_id, update)
    if result is None:
        return jsonify({"error": "Failed to update compliance request."}), HTTPStatus.BAD_GATEWAY

    return jsonify(result.to_dict())


@app.route("/api/compliance/requests/<int:compliance_request_id>", methods=["DELETE"])
@api_login_required
def api_delete_compliance_request(access_token: str, compliance_request_id: int) -> Response | tuple[Response, int]:
    if not orchestrator.delete_compliance_request(access_token, compliance_request_id):
        return jsonify({"error": "Failed to delete compliance request."}), HTTPStatus.BAD_GATEWAY
    return jsonify({})


@app.route("/api/admin/compliance/requests/<int:compliance_request_id>", methods=["DELETE"])
@api_login_required
@api_admin_role_required
def api_admin_delete_compliance_request(
    access_token: str, compliance_request_id: int
) -> Response | tuple[Response, int]:
    if not orchestrator.admin_delete_compliance_request(access_token, compliance_request_id):
        return jsonify({"error": "Failed to delete compliance request."}), HTTPStatus.BAD_GATEWAY
    return jsonify({})


@app.route("/compliance/requests/<int:compliance_request_id>/artifact", methods=["GET"])
@login_required
def compliance_request_artifact_download(access_token: str, compliance_request_id: int) -> Response:
    """Browser-native compliance report PDF download (plain link; session cookie auth)."""
    report, download_name = orchestrator.fetch_compliance_artifact_for_compliance_request(
        access_token, compliance_request_id
    )
    if report is None:
        return Response(
            response="Failed to retrieve compliance report.", status=HTTPStatus.BAD_GATEWAY, mimetype="text/plain"
        )  # noqa: E501

    return send_file(io.BytesIO(report), as_attachment=True, download_name=download_name, mimetype="application/pdf")


@app.route("/admin/compliance/requests/<int:compliance_request_id>/artifact", methods=["GET"])
@login_required
@admin_role_required
def admin_compliance_request_artifact_download(access_token: str, compliance_request_id: int) -> Response:
    """Browser-native compliance report PDF download for the admin view."""
    report, download_name = orchestrator.admin_fetch_compliance_artifact_for_compliance_request(
        access_token, compliance_request_id
    )
    if report is None:
        return Response(
            response="Failed to retrieve compliance report.", status=HTTPStatus.BAD_GATEWAY, mimetype="text/plain"
        )  # noqa: E501

    return send_file(io.BytesIO(report), as_attachment=True, download_name=download_name, mimetype="application/pdf")


@app.route("/admin/compliance/requests/<int:compliance_request_id>/finalise", methods=["POST"])
@login_required
@admin_role_required
def admin_compliance_request_finalise(access_token: str, compliance_request_id: int) -> Response:
    """Finalise a compliance request and return the generated report PDF (admin only)."""
    report, download_name = orchestrator.admin_finalise_compliance_request(access_token, compliance_request_id)
    if report is None:
        return Response(
            response="Failed to finalise the compliance request.", status=HTTPStatus.BAD_GATEWAY, mimetype="text/plain"
        )  # noqa: E501

    return send_file(io.BytesIO(report), as_attachment=True, download_name=download_name, mimetype="application/pdf")


@app.route("/api/procedure/<test_procedure_id>", methods=["GET"])
@api_login_required
def api_procedure_yaml(access_token: str, test_procedure_id: str) -> Response | tuple[Response, int]:
    """Get the raw YAML definition for a single test procedure."""
    yaml = orchestrator.fetch_procedure_yaml(access_token, test_procedure_id)
    if yaml is None:
        return jsonify({"error": f"Failed to fetch YAML for test '{test_procedure_id}'."}), HTTPStatus.BAD_GATEWAY

    return jsonify(ProcedureYamlResponse(test_procedure_id=test_procedure_id, yaml=yaml).to_dict())


@app.route("/api/run_groups", methods=["GET"])
@api_login_required
def api_run_groups(access_token: str) -> Response | tuple[Response, int]:
    """Run groups for the current user (page 1 - matches the old template's dropdown source)."""
    run_groups = orchestrator.fetch_run_groups(access_token, 1)
    if run_groups is None:
        return jsonify({"error": "Unable to fetch run groups."}), HTTPStatus.BAD_GATEWAY

    return jsonify(paginated_json(run_groups))


@app.route("/api/admin/users", methods=["GET"])
@api_login_required
@api_admin_role_required
def api_admin_users(access_token: str) -> Response | tuple[Response, int]:
    """All users with their run groups."""
    users = orchestrator.admin_fetch_users(access_token)
    if users is None:
        return jsonify({"error": "Unable to fetch users."}), HTTPStatus.BAD_GATEWAY

    users_list = []
    for user in users:
        matchable_description = orchestrator.get_matchable_description(user.to_dict())
        users_list.append(
            AdminUserResponse(
                user_id=user.user_id,
                subject_id=user.subject_id,
                name=user.name,
                run_groups=user.run_groups,
                matchable_description=matchable_description,
            )
        )

    return jsonify(AdminUsersResponse(users=users_list).to_dict())


@app.route("/api/admin/run_groups", methods=["GET"])
@api_login_required
@api_admin_role_required
def api_admin_run_groups(access_token: str) -> Response | tuple[Response, int]:
    """Run groups belonging to the user that owns ?run_group_id (admins can't be identified by token alone)."""
    run_group_id = request.args.get("run_group_id", type=int)
    if run_group_id is None:
        return jsonify({"error": "run_group_id is required."}), HTTPStatus.BAD_REQUEST

    run_groups = orchestrator.admin_fetch_run_groups(access_token, run_group_id, 1)
    if run_groups is None:
        return jsonify({"error": "Unable to fetch run groups."}), HTTPStatus.BAD_GATEWAY

    return jsonify(paginated_json(run_groups))


@app.route("/api/group/<int:run_group_id>/procedure_summaries", methods=["GET"])
@api_login_required
def api_group_procedure_summaries(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    procedures = orchestrator.fetch_group_procedure_run_summaries(access_token, run_group_id)
    if procedures is None:
        return jsonify({"error": "Unable to fetch test procedures."}), HTTPStatus.BAD_GATEWAY

    return jsonify(build_procedure_summaries(procedures).to_dict())


@app.route("/api/admin/group/<int:run_group_id>/procedure_summaries", methods=["GET"])
@api_login_required
@api_admin_role_required
def api_admin_group_procedure_summaries(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    procedures = orchestrator.admin_fetch_group_procedure_run_summaries(
        access_token=access_token, run_group_id=run_group_id
    )
    if procedures is None:
        return jsonify({"error": "Unable to fetch test procedures."}), HTTPStatus.BAD_GATEWAY

    return jsonify(build_procedure_summaries(procedures).to_dict())


@app.route("/api/group/<int:run_group_id>/compliance", methods=["GET"])
@api_login_required
def api_group_compliance(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    procedures = orchestrator.fetch_group_procedure_run_summaries(access_token, run_group_id)
    if procedures is None:
        return jsonify({"error": "Unable to fetch test procedures."}), HTTPStatus.BAD_GATEWAY
    return jsonify(build_compliance(procedures).to_dict())


@app.route("/api/admin/group/<int:run_group_id>/compliance", methods=["GET"])
@api_login_required
@api_admin_role_required
def api_admin_group_compliance(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    procedures = orchestrator.admin_fetch_group_procedure_run_summaries(
        access_token=access_token, run_group_id=run_group_id
    )
    if procedures is None:
        return jsonify({"error": "Unable to fetch test procedures."}), HTTPStatus.BAD_GATEWAY
    return jsonify(build_compliance(procedures).to_dict())


@app.route("/admin/group/<int:run_group_id>/compliance_pdf", methods=["GET"])
@login_required
@admin_role_required
def admin_compliance_pdf(access_token: str, run_group_id: int) -> Response:
    """Browser-native compliance PDF download for the admin view."""
    compliance_report = orchestrator.admin_fetch_run_group_artifact(access_token, run_group_id)
    if compliance_report is None:
        return Response(
            response="There was an error generating the compliance report.",
            status=HTTPStatus.BAD_GATEWAY,
            mimetype="text/plain",
        )
    return send_file(
        io.BytesIO(compliance_report),
        as_attachment=True,
        download_name=f"{run_group_id}_compliance.pdf",
        mimetype="application/pdf",
    )


@app.route("/api/group/<int:run_group_id>/procedure_runs/<test_procedure_id>", methods=["GET"])
@api_login_required
def api_group_procedure_runs(
    access_token: str, run_group_id: int, test_procedure_id: str
) -> Response | tuple[Response, int]:
    runs_page = orchestrator.fetch_group_runs_for_procedure(access_token, run_group_id, test_procedure_id)
    if runs_page is None:
        return jsonify({"error": f"Unable to fetch runs for {test_procedure_id}."}), HTTPStatus.BAD_GATEWAY

    return jsonify(paginated_json(runs_page))


@app.route("/api/admin/group/<int:run_group_id>/procedure_runs/<test_procedure_id>", methods=["GET"])
@api_login_required
@api_admin_role_required
def api_admin_group_procedure_runs(
    access_token: str, run_group_id: int, test_procedure_id: str
) -> Response | tuple[Response, int]:
    runs_page = orchestrator.admin_fetch_group_runs_for_procedure(access_token, run_group_id, test_procedure_id)
    if runs_page is None:
        return jsonify({"error": f"Unable to fetch runs for {test_procedure_id}."}), HTTPStatus.BAD_GATEWAY

    return jsonify(paginated_json(runs_page))


@app.route("/api/group/<int:run_group_id>/active_runs", methods=["GET"])
@api_login_required
def api_group_active_runs(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    runs_page = orchestrator.fetch_runs_for_group(access_token, run_group_id, 1, False)
    if runs_page is None:
        return jsonify({"error": "Unable to load active runs."}), HTTPStatus.BAD_GATEWAY

    return jsonify(paginated_json(runs_page))


@app.route("/api/admin/group/<int:run_group_id>/active_runs", methods=["GET"])
@api_login_required
@api_admin_role_required
def api_admin_group_active_runs(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    runs_page = orchestrator.admin_fetch_runs_for_group(access_token, run_group_id, 1, False)
    if runs_page is None:
        return jsonify({"error": "Unable to load active runs."}), HTTPStatus.BAD_GATEWAY

    return jsonify(paginated_json(runs_page))


def _init_run_failure_response(
    init_result: orchestrator.InitRunResult,
    unknown_error: str = "Failed to trigger a new run due to an unknown error.",
) -> tuple[Response, int]:
    """Maps a failed (run / playlist / sandbox run) initialisation into an /api error response. unknown_error is used
    when the orchestrator gave no explanation for the failure."""
    if init_result.failure_type == orchestrator.InitialiseRunFailureType.EXPIRED_CERT:
        return jsonify({"error": MISSING_OR_EXPIRED_CERT_MESSAGE}), HTTPStatus.CONFLICT
    elif init_result.failure_type == orchestrator.InitialiseRunFailureType.EXISTING_STATIC_INSTANCE:
        return (
            jsonify({"error": "You cannot start a second test run while your DeviceCapability URI is set to static."}),
            HTTPStatus.CONFLICT,
        )
    elif init_result.error_detail:
        # The orchestrator rejected the request and explained why (eg: an invalid sandbox test definition)
        return jsonify({"error": init_result.error_detail}), HTTPStatus.BAD_REQUEST
    else:
        return jsonify({"error": unknown_error}), HTTPStatus.BAD_GATEWAY


@app.route("/api/group/<int:run_group_id>/runs", methods=["POST"])
@api_login_required
def api_init_run(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    """Initialise a new test run (the precondition phase) for either a test procedure (test_procedure_id) or a custom
    test procedure definition (sandbox_yaml - creates a sandbox run)."""
    body = request.get_json(silent=True) or {}
    test_procedure_id = body.get("test_procedure_id")
    sandbox_yaml = body.get("sandbox_yaml")

    if sandbox_yaml is not None:
        if test_procedure_id:
            return (
                jsonify({"error": "Specify either a test procedure or a custom test definition - not both."}),
                HTTPStatus.BAD_REQUEST,
            )
        if not isinstance(sandbox_yaml, str) or not sandbox_yaml.strip():
            return jsonify({"error": "The custom test definition is empty."}), HTTPStatus.BAD_REQUEST
        init_result = orchestrator.init_sandbox_run(access_token, run_group_id, sandbox_yaml)
    elif test_procedure_id:
        init_result = orchestrator.init_run(access_token, run_group_id, test_procedure_id)
    else:
        return jsonify({"error": "No test procedure selected."}), HTTPStatus.BAD_REQUEST

    if init_result.response is not None:
        return jsonify(RunActionResponse(run_id=init_result.response.run_id).to_dict())
    return _init_run_failure_response(init_result)


@app.route("/api/runs/<int:run_id>/start", methods=["POST"])
@api_login_required
def api_start_run(access_token: str, run_id: int) -> Response | tuple[Response, int]:
    start_result = orchestrator.start_run(access_token, str(run_id))
    if not start_result.success:
        error = "Failed to start the test run." if start_result.error_message is None else start_result.error_message
        return jsonify({"error": error}), HTTPStatus.BAD_GATEWAY

    return jsonify(RunActionResponse(run_id=run_id).to_dict())


@app.route("/api/runs/<int:run_id>/finalise", methods=["POST"])
@api_login_required
def api_finalise_run(access_token: str, run_id: int) -> Response | tuple[Response, int]:
    if not orchestrator.finalise_run(access_token, str(run_id)):
        return jsonify({"error": "Failed to finalise the run."}), HTTPStatus.BAD_GATEWAY

    return jsonify(RunActionResponse(run_id=run_id).to_dict())


@app.route("/api/runs/<int:run_id>", methods=["DELETE"])
@api_login_required
def api_delete_run(access_token: str, run_id: int) -> Response | tuple[Response, int]:
    if not orchestrator.delete_individual_run(access_token, str(run_id)):
        return jsonify({"error": "Failed to delete run."}), HTTPStatus.BAD_GATEWAY

    return jsonify(RunActionResponse(run_id=run_id).to_dict())


@app.route("/api/group/<int:run_group_id>/playlist_tests", methods=["GET"])
@api_login_required
def api_playlist_tests(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    """Returns tests-by-category and compliance classes for the playlist builder."""
    procedures = orchestrator.fetch_group_procedure_run_summaries(access_token, run_group_id)
    if procedures is None:
        return jsonify({"error": "Unable to fetch test procedures."}), HTTPStatus.BAD_GATEWAY

    all_classes: set[str] = set()
    for p in procedures:
        if p.classes:
            all_classes.update(p.classes)

    return jsonify(
        PlaylistTestsResponse(
            tests_by_category=build_playlist_tests_by_category(procedures),
            classes=list(fetch_compliance_classes(all_classes)),
        ).to_dict()
    )


@app.route("/api/group/<int:run_group_id>/playlist", methods=["POST"])
@api_login_required
def api_init_playlist(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    """Initialise a playlist of test runs. Also persists active_playlist in the Flask session for run_status.html."""
    body = request.get_json(silent=True) or {}
    procedures = body.get("procedures")
    if not procedures or not isinstance(procedures, list):
        return jsonify({"error": "No tests selected."}), HTTPStatus.BAD_REQUEST

    init_result = orchestrator.init_playlist(access_token, run_group_id, procedures)
    if init_result.response is not None:
        if init_result.response.playlist_execution_id and init_result.response.playlist_runs:
            session["active_playlist"] = {
                "execution_id": init_result.response.playlist_execution_id,
                "name": "Custom Playlist",
                "started_at": datetime.now(UTC).isoformat(),
                "runs": [
                    {"run_id": r.run_id, "test_procedure_id": r.test_procedure_id}
                    for r in init_result.response.playlist_runs
                ],
            }
        return jsonify(RunActionResponse(run_id=init_result.response.run_id).to_dict())
    return _init_run_failure_response(init_result, "Failed to trigger playlist due to an unknown error.")


@app.route("/api/group/<int:run_group_id>/playlist_sessions", methods=["GET"])
@api_login_required
def api_playlist_sessions(access_token: str, run_group_id: int) -> Response:
    """Fetch all playlist sessions (active and completed) grouped by execution ID."""
    all_runs_page = orchestrator.fetch_runs_for_group(access_token, run_group_id, 1, None)
    if all_runs_page is None:
        return jsonify([])

    active_statuses = {"initialised", "started", "provisioning"}

    playlist_executions: dict[str, list[schema.RunResponse]] = {}
    for run in all_runs_page.items:
        if run.playlist_execution_id:
            playlist_executions.setdefault(run.playlist_execution_id, []).append(run)

    result: list[PlaylistSession] = []
    for exec_id, runs in playlist_executions.items():
        runs_sorted = sorted(runs, key=lambda r: r.playlist_order or 0)
        if not runs_sorted:
            continue
        first_run = runs_sorted[0]
        is_active = any(
            (r.status.value if hasattr(r.status, "value") else str(r.status)) in active_statuses for r in runs_sorted
        )
        result.append(
            PlaylistSession(
                playlist_execution_id=exec_id,
                short_id=exec_id[:8],
                first_run_id=first_run.run_id,
                created_at=first_run.created_at.isoformat(),
                test_statuses=[build_test_status(r) for r in runs_sorted],
                is_active=is_active,
            )
        )

    result.sort(key=lambda x: x.created_at, reverse=True)
    result.sort(key=lambda x: not x.is_active)

    return jsonify([s.to_dict() for s in result])


@app.route("/api/runs/<int:run_id>/finalise_playlist", methods=["POST"])
@api_login_required
def api_finalise_playlist(access_token: str, run_id: int) -> Response:
    """Finalise a playlist early: finalises current test and marks remaining as skipped."""
    orchestrator.finalise_playlist(access_token, str(run_id))
    return jsonify(RunActionResponse(run_id=run_id).to_dict())


@app.route("/api/run/<int:run_id>/playlist", methods=["POST"])
@api_login_required
def api_update_playlist(access_token: str, run_id: int) -> Response | tuple[Response, int]:
    """Replace the upcoming (not-yet-run) tail of run_id's playlist. Active/completed runs are untouched.

    409 (with `{"error": ..., "conflict": true}`) means the playlist advanced since the caller last
    fetched it — the frontend should refetch and let the user retry.
    """
    body = request.get_json(silent=True) or {}
    test_procedure_ids = body.get("test_procedure_ids")
    expected_active_run_id = body.get("expected_active_run_id")
    if not isinstance(test_procedure_ids, list) or not isinstance(expected_active_run_id, int):
        return jsonify({"error": "test_procedure_ids and expected_active_run_id are required."}), HTTPStatus.BAD_REQUEST

    result = orchestrator.update_playlist(access_token, str(run_id), test_procedure_ids, expected_active_run_id)
    if result.conflict:
        return jsonify({"error": result.error_message, "conflict": True}), HTTPStatus.CONFLICT
    if result.response is None:
        return jsonify({"error": result.error_message}), HTTPStatus.BAD_GATEWAY

    return jsonify(
        UpdatePlaylistResponse(
            playlist_runs=[
                PlaylistRunInfo(
                    run_id=r.run_id, test_procedure_id=r.test_procedure_id, status=RunStatusResponse(r.status.value)
                )
                for r in result.response.playlist_runs
            ]
        ).to_dict()
    )


@app.route("/api/release-notes", methods=["GET"])
@api_login_required
def api_release_notes(access_token: str) -> Response:
    """Recent cactus-deploy releases, joined to this environment's deploy history.

    GitHub being unreachable yields no releases (the page shows empty).
    Orchestrator failure loses the deploy timestamps but still can render the page.
    """
    releases = release_notes.fetch_releases()
    deploy_releases = orchestrator.fetch_deploy_releases(access_token)
    return jsonify(build_release_notes(releases, deploy_releases or []).to_dict())


@app.route("/api/config", methods=["GET"])
@api_login_required
def api_config(access_token: str) -> Response | tuple[Response, int]:
    config = orchestrator.fetch_config(access_token)
    run_groups = orchestrator.fetch_run_groups(access_token, 1)
    certificates = orchestrator.fetch_certificates(access_token)
    csip_aus_versions = orchestrator.fetch_csip_aus_versions(access_token, 1)
    if config is None or run_groups is None or certificates is None or csip_aus_versions is None:
        return jsonify({"error": "Unable to communicate with test server."}), HTTPStatus.BAD_GATEWAY
    return jsonify(
        ConfigResponse(
            config=UserConfig(
                subscription_domain=config.subscription_domain,
                pen=None if config.pen == 0 else config.pen,
            ),
            run_groups=list(run_groups.items),
            certificates=certificates,
            csip_aus_versions=list(csip_aus_versions.items),
        ).to_dict()
    )


@app.route("/api/config/pen", methods=["POST"])
@api_login_required
def api_config_pen(access_token: str) -> Response | tuple[Response, int]:
    body = request.get_json(silent=True) or {}
    try:
        pen = int(body.get("pen", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "Failed to parse PEN"}), HTTPStatus.BAD_REQUEST
    if not orchestrator.update_config(access_token, pen=pen):
        return jsonify({"error": "Failed to update PEN"}), HTTPStatus.BAD_GATEWAY
    return jsonify({})


@app.route("/api/config/domain", methods=["POST"])
@api_login_required
def api_config_domain(access_token: str) -> Response | tuple[Response, int]:
    body = request.get_json(silent=True) or {}
    domain = body.get("subscription_domain") or ""
    if not orchestrator.update_config(access_token, subscription_domain=domain):
        return jsonify({"error": "Failed to update subscription domain"}), HTTPStatus.BAD_GATEWAY
    return jsonify({})


@app.route("/api/run_groups", methods=["POST"])
@api_login_required
def api_create_run_group(access_token: str) -> Response | tuple[Response, int]:
    body = request.get_json(silent=True) or {}
    version = body.get("csip_aus_version")
    if not version:
        return jsonify({"error": "csip_aus_version is required."}), HTTPStatus.BAD_REQUEST
    result = orchestrator.create_run_group(access_token, version)
    if result is None:
        return jsonify({"error": "Failed to create run group"}), HTTPStatus.BAD_GATEWAY
    return jsonify(result.to_dict()), HTTPStatus.CREATED


@app.route("/api/run_groups/<int:run_group_id>", methods=["PATCH"])
@api_login_required
def api_update_run_group(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    body = request.get_json(silent=True) or {}
    name = body.get("name")
    if not name:
        return jsonify({"error": "name is required."}), HTTPStatus.BAD_REQUEST
    result = orchestrator.update_run_group(access_token, run_group_id, name=name)
    if result is None:
        return jsonify({"error": "Failed to update run group"}), HTTPStatus.BAD_GATEWAY
    return jsonify(result.to_dict())


@app.route("/api/run_groups/<int:run_group_id>", methods=["DELETE"])
@api_login_required
def api_delete_run_group(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    if not orchestrator.delete_run_group(access_token, run_group_id):
        return jsonify({"error": "Failed to delete run group"}), HTTPStatus.BAD_GATEWAY
    return jsonify({})


@app.route("/run/<int:run_id>/artifact", methods=["GET"])
@login_required
def run_artifact_download(access_token: str, run_id: int) -> Response:
    """Browser-native artifact ZIP download (plain link; session cookie auth)."""
    artifact_data, download_name = orchestrator.fetch_run_artifact(access_token, str(run_id))
    if artifact_data is None:
        return Response(response="Failed to retrieve artifacts.", status=HTTPStatus.BAD_GATEWAY, mimetype="text/plain")

    return send_file(
        io.BytesIO(artifact_data),
        as_attachment=True,
        download_name=download_name,
        mimetype="application/zip",
    )


@app.route("/admin/run/<int:run_id>/artifact", methods=["GET"])
@login_required
@admin_role_required
def admin_run_artifact_download(access_token: str, run_id: int) -> Response:
    """Browser-native artifact ZIP download for the admin view."""
    artifact_data, download_name = orchestrator.admin_fetch_run_artifact(access_token, str(run_id))
    if artifact_data is None:
        return Response(response="Failed to retrieve artifacts.", status=HTTPStatus.BAD_GATEWAY, mimetype="text/plain")

    return send_file(
        io.BytesIO(artifact_data),
        as_attachment=True,
        download_name=download_name,
        mimetype="application/zip",
    )


@app.route("/admin/run/<int:run_id>/regenerate_artifact", methods=["GET"])
@login_required
@admin_role_required
def admin_regenerate_run_artifact_download(access_token: str, run_id: int) -> Response:
    """Browser-native artifact ZIP download for the admin view - forces the report to re-generate."""
    artifact_data, download_name = orchestrator.admin_regenerate_and_fetch_run_artifact(access_token, str(run_id))
    if artifact_data is None:
        return Response(response="Failed to retrieve artifacts.", status=HTTPStatus.BAD_GATEWAY, mimetype="text/plain")

    return send_file(
        io.BytesIO(artifact_data),
        as_attachment=True,
        download_name=download_name,
        mimetype="application/zip",
    )


def send_zip_file(filename: str, files: dict[str, bytes | None]) -> Response:
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, mode="w") as zip_archive:
        for name, data in files.items():
            if data:
                zip_archive.writestr(zinfo_or_arcname=name, data=data)
    zip_buffer.seek(0)

    mimetype = "application/zip"
    return send_file(zip_buffer, as_attachment=True, download_name=filename, mimetype=mimetype)


@app.route("/config/ca_cert", methods=["GET"])
@login_required
def config_ca_cert(access_token: str) -> Response:
    # The orchestrator now returns a ZIP bundle (SERCA trust anchor + utility-server chain), not a
    # single PEM, so the OEM webhook can trust the utility server when it POSTs notifications out.
    download_bytes = orchestrator.download_certificate_authority_cert(access_token)
    if download_bytes is None:
        return Response(
            response="Failed to retrieve utility server certificates.",
            status=HTTPStatus.BAD_GATEWAY,
            mimetype="text/plain",
        )
    return send_file(
        io.BytesIO(download_bytes),
        as_attachment=True,
        download_name="utility-server-certificates.zip",
        mimetype="application/zip",
    )


# Header listing (comma separated) the run groups that a newly created certificate could NOT be assigned to. The
# certificate ZIP is still returned in this case - it's the only opportunity to obtain the private key.
HEADER_UNASSIGNED_RUN_GROUPS = "X-Cactus-Unassigned-Run-Groups"


def send_certificate_file(result: orchestrator.CertificateFileResult, mimetype: str) -> Response:
    if result.content is None or result.file_name is None:
        return Response(
            response=result.error_message or "Certificate operation failed.",
            status=HTTPStatus.BAD_GATEWAY,
            mimetype="text/plain",
        )
    return send_file(io.BytesIO(result.content), mimetype, True, download_name=result.file_name)


@app.route("/config/certificates", methods=["POST"])
@login_required
def config_create_certificate(access_token: str) -> Response:
    """Generates a new certificate (returned as a ZIP download) and optionally assigns it to run groups.

    JSON body: {"name": str, "type": "device" | "aggregator", "run_group_ids": list[int] (optional)}"""
    body = request.get_json(silent=True) or {}
    name = str(body.get("name") or "").strip()
    cert_type = body.get("type")
    raw_run_group_ids = body.get("run_group_ids") or []
    if not name:
        return Response(
            response="A certificate name is required.", status=HTTPStatus.BAD_REQUEST, mimetype="text/plain"
        )
    if cert_type not in ("device", "aggregator"):
        return Response(
            response="Certificate type must be 'device' or 'aggregator'.",
            status=HTTPStatus.BAD_REQUEST,
            mimetype="text/plain",
        )
    try:
        run_group_ids = [int(rg_id) for rg_id in raw_run_group_ids]
    except (TypeError, ValueError):
        return Response(response="Invalid run group IDs.", status=HTTPStatus.BAD_REQUEST, mimetype="text/plain")

    result = orchestrator.create_certificate(access_token, name, cert_type == "device")
    response = send_certificate_file(result, "application/zip")
    if result.content is None:
        return response

    unassigned_ids = [
        rg_id
        for rg_id in run_group_ids
        if result.certificate_id is None
        or orchestrator.assign_run_group_certificate(access_token, rg_id, result.certificate_id) is None
    ]
    if unassigned_ids:
        response.headers[HEADER_UNASSIGNED_RUN_GROUPS] = ",".join(str(rg_id) for rg_id in unassigned_ids)
    return response


@app.route("/config/certificates/<int:certificate_id>", methods=["GET"])
@login_required
def config_download_certificate(access_token: str, certificate_id: int) -> Response:
    # Deliberately NOT application/x-x509-user-cert: Firefox routes that legacy type into its
    # certificate-install machinery instead of the download path (surfaces as NS_BINDING_ABORTED).
    return send_certificate_file(
        orchestrator.download_certificate(access_token, certificate_id), "application/x-pem-file"
    )


@app.route("/config/certificates/<int:certificate_id>/regenerate", methods=["POST"])
@login_required
def config_regenerate_certificate(access_token: str, certificate_id: int) -> Response:
    return send_certificate_file(orchestrator.regenerate_certificate(access_token, certificate_id), "application/zip")


@app.route("/api/certificates/<int:certificate_id>", methods=["DELETE"])
@api_login_required
def api_delete_certificate(access_token: str, certificate_id: int) -> Response | tuple[Response, int]:
    result = orchestrator.delete_certificate(access_token, certificate_id)
    if not result.success:
        return jsonify({"error": result.error_message}), HTTPStatus.BAD_GATEWAY
    return jsonify({})


@app.route("/api/run_groups/<int:run_group_id>/certificate", methods=["PUT"])
@api_login_required
def api_assign_run_group_certificate(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    body = request.get_json(silent=True) or {}
    try:
        certificate_id = int(body["certificate_id"])
    except (KeyError, TypeError, ValueError):
        return jsonify({"error": "certificate_id is required."}), HTTPStatus.BAD_REQUEST
    result = orchestrator.assign_run_group_certificate(access_token, run_group_id, certificate_id)
    if result is None:
        return jsonify({"error": "Failed to assign certificate"}), HTTPStatus.BAD_GATEWAY
    return jsonify(result.to_dict())


@app.route("/api/run_groups/<int:run_group_id>/certificate", methods=["DELETE"])
@api_login_required
def api_unassign_run_group_certificate(access_token: str, run_group_id: int) -> Response | tuple[Response, int]:
    result = orchestrator.unassign_run_group_certificate(access_token, run_group_id)
    if result is None:
        return jsonify({"error": "Failed to unassign certificate"}), HTTPStatus.BAD_GATEWAY
    return jsonify(result.to_dict())


@app.route("/playlist/artifacts", methods=["GET"])
@login_required
def playlist_artifacts_download(access_token: str) -> Response:
    """Browser-native ZIP download for all artifacts in a playlist (plain link; session cookie auth)."""
    run_ids_raw = request.args.get("run_ids", "")
    try:
        run_ids = [int(rid) for rid in run_ids_raw.split(",") if rid]
    except ValueError:
        return Response(response="Invalid run IDs.", status=HTTPStatus.BAD_REQUEST, mimetype="text/plain")

    if not run_ids:
        return Response(response="No run IDs specified.", status=HTTPStatus.BAD_REQUEST, mimetype="text/plain")

    download_name = f"playlist_{run_ids[0]}_artifacts.zip"
    response = download_playlist_artifacts(access_token, run_ids, download_name)
    if response is None:
        return Response(response="Failed to retrieve artifacts.", status=HTTPStatus.BAD_GATEWAY, mimetype="text/plain")
    return response


def _fetch_playlist_runs(
    access_token: str, run_response: schema.RunResponse | None, admin: bool = False
) -> tuple[str | None, list[schema.RunResponse] | None]:
    """Fetch the full RunResponse for every run in this run's playlist.

    This is the one join the orchestrator doesn't do for us: RunResponse.playlist_runs only
    carries summaries (no all_criteria_met / has_artifacts), so the page needs each run's full
    detail. Returns (playlist_name, runs); the frontend derives ordering/active/next from the
    authoritative summary list and looks these up by run_id, so a failed fetch just degrades
    that run's detail rather than breaking the playlist. Returns (None, None) for non-playlist
    runs.
    """
    if run_response is None or not run_response.playlist_runs:
        return None, None

    fetch_run = orchestrator.admin_fetch_individual_run if admin else orchestrator.fetch_individual_run
    playlist_name = session.get("active_playlist", {}).get("name", "Playlist")

    runs: list[schema.RunResponse] = []
    for r in run_response.playlist_runs:
        full_run = fetch_run(access_token, str(r.run_id))
        if full_run is not None:
            runs.append(full_run)

    return playlist_name, runs


@app.route("/run/<int:run_id>/html_report", methods=["GET"])
@login_required
def run_html_report_page(access_token: str, run_id: int) -> str | Response:
    video_start = _parse_video_start(request.args.get("video_start"))
    html, error_detail = orchestrator.fetch_run_power_limit_chart(access_token, run_id, video_start_seconds=video_start)
    if html is None:
        message = error_detail or "Failed to generate HTML report."
        return Response(response=message, status=HTTPStatus.BAD_GATEWAY)
    return Response(html, mimetype="text/html")


# Run status page (React) JSON endpoints. The page shell (metadata + playlist context)
# is one endpoint; the polled RunnerStatus, request details, and proceed are separate.
def _build_run_status_shell(access_token: str, run_id: str, admin: bool) -> RunStatusShell:
    """Assemble the run status page shell: run metadata + playlist context.

    Mirrors the non-status context the old run_status.html template received. The polled
    RunnerStatus is fetched separately by /api/run/<id>/status; there is no base64 blob.
    """
    fetch_status = orchestrator.admin_fetch_run_status if admin else orchestrator.fetch_run_status
    fetch_run = orchestrator.admin_fetch_individual_run if admin else orchestrator.fetch_individual_run

    status = fetch_status(access_token=access_token, run_id=run_id)
    run_response = fetch_run(access_token, run_id)

    run_is_live = status is not None or (run_response is not None and run_response.status in _ACTIVE_RUN_STATUSES)

    playlist_name, playlist_runs = _fetch_playlist_runs(access_token, run_response, admin=admin)

    return RunStatusShell(
        run=run_response,
        run_is_live=run_is_live,
        playlist_name=playlist_name,
        playlist_runs=playlist_runs,
    )


@app.route("/api/run/<int:run_id>", methods=["GET"])
@api_login_required
def api_run_status(access_token: str, run_id: str) -> Response:
    return jsonify(_build_run_status_shell(access_token, run_id, admin=False).to_dict())


@app.route("/api/admin/run/<int:run_id>", methods=["GET"])
@api_login_required
@api_admin_role_required
def api_admin_run_status(access_token: str, run_id: str) -> Response:
    return jsonify(_build_run_status_shell(access_token, run_id, admin=True).to_dict())


@app.route("/api/run/<int:run_id>/status", methods=["GET"])
@api_login_required
def api_run_status_json(access_token: str, run_id: str) -> Response | tuple[Response, int]:
    status = orchestrator.fetch_run_status(access_token=access_token, run_id=run_id)
    if status is None:
        return jsonify({"error": "Run status unavailable. The test runner has likely terminated."}), HTTPStatus.GONE
    return Response(response=status, status=HTTPStatus.OK, mimetype="application/json")


@app.route("/api/admin/run/<int:run_id>/status", methods=["GET"])
@api_login_required
@api_admin_role_required
def api_admin_run_status_json(access_token: str, run_id: str) -> Response | tuple[Response, int]:
    status = orchestrator.admin_fetch_run_status(access_token=access_token, run_id=run_id)
    if status is None:
        return jsonify({"error": "Run status unavailable. The test runner has likely terminated."}), HTTPStatus.GONE
    return Response(response=status, status=HTTPStatus.OK, mimetype="application/json")


@app.route("/api/run/<int:run_id>/requests/<int:request_id>", methods=["GET"])
@api_login_required
def api_run_request_details(access_token: str, run_id: str, request_id: int) -> Response | tuple[Response, int]:
    """Raw request/response for the request-details modal. Shared by user and admin views."""
    request_data = orchestrator.fetch_request_details(access_token=access_token, request_id=request_id, run_id=run_id)
    if request_data is None:
        return jsonify({"error": "Request details not found"}), HTTPStatus.NOT_FOUND
    return Response(response=request_data, status=HTTPStatus.OK, mimetype="application/json")


@app.route("/api/sandbox/action_schemas", methods=["GET"])
@api_login_required
def api_sandbox_action_schemas(access_token: str) -> Response | tuple[Response, int]:
    """The manual actions (and their parameter schemas) that can be executed against a sandbox run."""
    action_schemas = orchestrator.fetch_sandbox_action_schemas(access_token)
    if action_schemas is None:
        return jsonify({"error": "Unable to fetch the available sandbox actions."}), HTTPStatus.BAD_GATEWAY
    return jsonify(SandboxActionSchemasResponse(action_schemas=action_schemas).to_dict())


@app.route("/api/runs/<int:run_id>/sandbox_action", methods=["POST"])
@api_login_required
def api_send_sandbox_action(access_token: str, run_id: int) -> Response | tuple[Response, int]:
    """Executes a manual action ({action_id, parameters} - a ManualAction) against a sandbox run."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Expected a JSON object body."}), HTTPStatus.BAD_REQUEST
    action_id = body.get("action_id")
    parameters = body.get("parameters", {})
    if not isinstance(action_id, str) or not action_id:
        return jsonify({"error": "No action selected."}), HTTPStatus.BAD_REQUEST
    if not isinstance(parameters, dict):
        return jsonify({"error": "Action parameters must be an object."}), HTTPStatus.BAD_REQUEST

    result = orchestrator.send_sandbox_action(
        access_token, str(run_id), runner_schema.ManualAction(action_id=action_id, parameters=parameters)
    )
    if not result.success:
        return jsonify({"error": result.error_message}), HTTPStatus.BAD_REQUEST
    return Response(status=HTTPStatus.NO_CONTENT)


@app.route("/api/runs/<int:run_id>/proceed", methods=["POST"])
@api_login_required
def api_send_proceed(access_token: str, run_id: str) -> Response | tuple[Response, int]:
    proceed_response = orchestrator.send_proceed(access_token=access_token, run_id=run_id)
    if proceed_response is None:
        return jsonify({"error": "Failed to proceed to next step"}), HTTPStatus.BAD_GATEWAY
    return Response(response=proceed_response.to_json(), status=HTTPStatus.OK, mimetype="application/json")


@app.route("/api/admin/runs/<int:run_id>/proceed", methods=["POST"])
@api_login_required
@api_admin_role_required
def api_admin_send_proceed(access_token: str, run_id: str) -> Response | tuple[Response, int]:
    proceed_response = orchestrator.admin_send_proceed(access_token=access_token, run_id=run_id)
    if proceed_response is None:
        return jsonify({"error": "Failed to proceed to next step"}), HTTPStatus.BAD_GATEWAY
    return Response(response=proceed_response.to_json(), status=HTTPStatus.OK, mimetype="application/json")


@app.route("/callback", methods=["GET", "POST"])
def callback() -> Response:
    token = oauth.auth0.authorize_access_token()
    session["user"] = token
    access_token = get_access_token()

    # Try update the user's username on successful login
    if access_token and "userinfo" in token and "name" in token["userinfo"]:
        user_name = token["userinfo"]["name"]
        try:
            success = orchestrator.update_username(access_token=access_token, user_name=user_name)
            if not success:
                logger.error(f"Failed to update username '{user_name}'.")
        except Exception as e:
            logger.error(f"Exception trying to update username '{user_name}'", exc_info=e)
    else:
        logger.error("Unable to update username. User info or access token missing from token.")

    return redirect("/")


@app.route("/login")
def login() -> str:
    return oauth.auth0.authorize_redirect(
        redirect_uri=url_for("callback", _external=True),
        audience=CACTUS_ORCHESTRATOR_AUDIENCE,
    )


@app.route("/logout")
@login_required
def logout(access_token: str) -> Response:
    session.clear()
    return redirect(
        "https://"
        + env["AUTH0_DOMAIN"]
        + "/v2/logout?"
        + urlencode(
            {
                "returnTo": url_for("login_or_home_page", _external=True),
                "client_id": env["AUTH0_CLIENT_ID"],
            },
            quote_via=quote_plus,
        )
    )


@lru_cache(maxsize=1)
def get_hosted_images() -> list[str]:
    root_path = Path(current_app.root_path)
    static_base_path = Path(current_app.static_folder) / "base"  # type: ignore
    return [str(f.relative_to(root_path)) for f in static_base_path.glob("*.webp")]


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(env.get("PORT", 3000)),
        debug=True,  # noqa: S201  # nosec B201 - not for deployment
    )
