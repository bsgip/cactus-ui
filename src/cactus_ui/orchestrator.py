import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum, auto
from http import HTTPStatus
from os import environ as env
from typing import Any

import cactus_schema.orchestrator as orchestrator
import cactus_schema.runner as runner
import requests
from dotenv import find_dotenv, load_dotenv

logger = logging.getLogger(__name__)

ENV_FILE = find_dotenv()
if ENV_FILE:
    load_dotenv(ENV_FILE)

# envvars
CACTUS_ORCHESTRATOR_BASEURL = env["CACTUS_ORCHESTRATOR_BASEURL"]
CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT = int(env.get("CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT", "30"))
CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_LONG = int(env.get("CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_LONG", "120"))
CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_SPAWN = int(env.get("CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_SPAWN", "120"))


# Duplicated from cactus-orchestrator/models.py
class ComplianceRequestStatus(IntEnum):
    """Encodes the status of a compliance request

    submitted    - client has created the request
                   admin has ability to open the request (see under_review)
                   client has ability to edit request
    under_review - once an admin opens a previously submitted request its status changes to 'under review'
                   admin has ability to edit the request
                   client can no longer edit the request
    pushed_back  - admin has pushed the request back to the client (changes needed)
                   admin can no longer edit the request
                   client has ability to edit the request
    finalised    - the compliance request is finalised (a compliance record gets created)
                   neither admin nor client can modify the request
    """

    SUBMITTED = auto()
    UNDER_REVIEW = auto()
    PUSHED_BACK = auto()
    FINALISED = auto()


@dataclass
class StartResult:
    success: bool
    error_message: str | None


@dataclass
class UpdatePlaylistResult:
    response: orchestrator.UpdatePlaylistResponse | None  # Set on success
    conflict: bool  # True if the orchestrator returned 409 (playlist advanced since expected_active_run_id)
    error_message: str | None


def handle_pagination[T](paginated_json: dict, item_parser: Callable[[dict], T]) -> orchestrator.Pagination[T]:
    """Parses an orchestrator Pagination response, using item_parser to parse each of the items.

    Keys are accessed directly (no defaults) so that a schema mismatch fails loudly rather than silently
    collapsing every list to a single page."""
    return orchestrator.Pagination(
        total_pages=paginated_json["total_pages"],
        total_items=paginated_json["total_items"],
        page_size=paginated_json["page_size"],
        current_page=paginated_json["current_page"],
        prev_page=paginated_json["prev_page"],
        next_page=paginated_json["next_page"],
        items=[item_parser(i) for i in paginated_json["items"]],
    )


class InitialiseRunFailureType(IntEnum):
    NO_FAILURE = auto()
    UNKNOWN_FAILURE = auto()  # Failed for some sort of undetermined reason
    EXPIRED_CERT = auto()  # User certs have expired
    EXISTING_STATIC_INSTANCE = (
        auto()
    )  # User is expecting a static URI but one is already allocated (shut it down first)


@dataclass
class InitRunResult:
    response: orchestrator.InitRunResponse | None  # The parsed response (or None for failure)
    failure_type: InitialiseRunFailureType
    # For an UNKNOWN_FAILURE where the orchestrator rejected the request (4xx) - its explanation (if any)
    error_detail: str | None = None


def generate_headers(access_token: str) -> dict[str, Any]:
    return {"Authorization": "Bearer " + access_token}


def _determine_run_failure_type(response: requests.Response | None) -> InitialiseRunFailureType:
    """Determine the failure type from a response when initializing a run or playlist."""
    if response is None or not is_success_response(response):
        if response is not None:
            if response.status_code == HTTPStatus.EXPECTATION_FAILED:
                return InitialiseRunFailureType.EXPIRED_CERT
            elif response.status_code == HTTPStatus.CONFLICT:
                return InitialiseRunFailureType.EXISTING_STATIC_INSTANCE
        return InitialiseRunFailureType.UNKNOWN_FAILURE
    return InitialiseRunFailureType.NO_FAILURE


def safe_request(
    method: str,
    url: str,
    headers: dict,
    timeout: int,
    json: Any | None = None,  # noqa: ANN401
) -> requests.Response | None:
    """Unified method for making requests that ensures they log / handle exceptions"""
    if json is not None:
        headers = {**headers, "Content-Type": "application/json"}
    try:
        response = requests.request(method=method, url=url, headers=headers, timeout=timeout, json=json)
        logger.info(f"{method} {url} {json} returned HTTP {response}")
        return response
    except Exception as exc:
        logger.error(f"Exception requesting {method} {url}", exc_info=exc)
        return None


def is_success_response(response: requests.Response) -> bool:
    return response.status_code >= 200 and response.status_code < 300


def generate_uri(path: str) -> str:
    """Generates a URI pointing to path at the orchestrator base url"""
    if len(path) == 0:
        return CACTUS_ORCHESTRATOR_BASEURL
    elif path[0] == "/":
        return CACTUS_ORCHESTRATOR_BASEURL.rstrip("/") + path
    else:
        return CACTUS_ORCHESTRATOR_BASEURL.rstrip("/") + "/" + path


def file_name_safe(v: str) -> str:
    return re.sub(r"[^A-Za-z0-9_\-]", "_", v)


def generate_run_artifact_file_name(response: requests.Response, run_id: str) -> str:
    raw_run_id = response.headers.get(orchestrator.HEADER_RUN_ID, run_id)
    user = response.headers.get(orchestrator.HEADER_USER_NAME, "")
    test_id = response.headers.get(orchestrator.HEADER_TEST_ID, "")
    group_name = response.headers.get(orchestrator.HEADER_GROUP_NAME, "")
    return file_name_safe(f"{raw_run_id}_{test_id}_{user}_{group_name}_artifacts") + ".zip"


def fetch_procedures(
    access_token: str, page: int
) -> orchestrator.Pagination[orchestrator.TestProcedureResponse] | None:
    """Fetch the list of test procedures for the dropdown"""
    uri = generate_uri(orchestrator.uri.ProcedureList + f"?page={page}")
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return handle_pagination(response.json(), lambda i: orchestrator.TestProcedureResponse.from_dict(i))


def fetch_config(access_token: str) -> orchestrator.UserConfigurationResponse | None:
    """Fetch the current config"""
    uri = generate_uri(orchestrator.uri.Config)
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    parsed_body = orchestrator.UserConfigurationResponse.from_json(response.text)
    if isinstance(parsed_body, list):
        return parsed_body[0]
    else:
        return parsed_body


def fetch_deploy_releases(access_token: str) -> list[orchestrator.DeployReleaseResponse] | None:
    """Fetch the recorded deploy history, most recent first"""
    uri = generate_uri(orchestrator.uri.DeployReleaseList)

    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    parsed_body = orchestrator.DeployReleaseResponse.from_json(response.text)
    if not isinstance(parsed_body, list):
        return [parsed_body]
    else:
        return parsed_body


def update_config(
    access_token: str,
    subscription_domain: str | None = None,
    pen: int | None = None,
) -> bool:
    """Update the current config"""
    uri = generate_uri(orchestrator.uri.Config)

    response = safe_request(
        "POST",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
        json=orchestrator.UserConfigurationRequest(subscription_domain=subscription_domain, pen=pen).to_dict(),
    )
    return response is None or is_success_response(response)


def update_username(
    access_token: str,
    user_name: str,
) -> bool:
    uri = generate_uri(orchestrator.uri.User)
    response = safe_request(
        "PATCH",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
        json={"user_name": user_name},
    )
    return response is None or is_success_response(response)


def download_certificate_authority_cert(access_token: str) -> bytes | None:
    """Downloads the utility-server certificate bundle (SERCA trust anchor + utility-server chain) -
    returns the raw ZIP bytes"""
    uri = generate_uri(orchestrator.uri.CertificateAuthority)
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return response.content


def try_read_file_name(response: requests.Response, default_val: str) -> str:
    content_disposition = response.headers.get("Content-Disposition", None)
    if content_disposition and "filename=" in content_disposition:
        return content_disposition.split("filename=")[1]
    else:
        return default_val


@dataclass
class CertificateFileResult:
    """The result of a certificate operation that returns a file (PEM or ZIP bundle)"""

    content: bytes | None  # Set on success
    file_name: str | None  # Set on success
    certificate_id: int | None  # The certificate that was acted upon (set on success)
    error_message: str | None  # Set on failure - will contain the orchestrator error detail (if available)


@dataclass
class ActionResult:
    success: bool
    error_message: str | None  # Set on failure - will contain the orchestrator error detail (if available)


def try_read_error_detail(response: requests.Response | None, default_val: str) -> str:
    """Extracts the FastAPI "detail" error message from an orchestrator error response (falling back to default_val)"""
    if response is None:
        return default_val
    try:
        detail = response.json().get("detail")
    except Exception:
        return default_val
    return detail if isinstance(detail, str) and detail else default_val


def _parse_certificate_id(location: str | None) -> int | None:
    """Parses the certificate ID from a Location header of the form /certificate/{certificate_id}"""
    if not location:
        return None
    try:
        return int(location.rstrip("/").rsplit("/", 1)[-1])
    except ValueError:
        return None


def _certificate_file_result(
    response: requests.Response | None, default_file_name: str, default_error: str, certificate_id: int | None = None
) -> CertificateFileResult:
    if response is None or not is_success_response(response):
        return CertificateFileResult(None, None, None, try_read_error_detail(response, default_error))
    if certificate_id is None:
        certificate_id = _parse_certificate_id(response.headers.get("Location"))
    return CertificateFileResult(
        content=response.content,
        file_name=try_read_file_name(response, default_file_name),
        certificate_id=certificate_id,
        error_message=None,
    )


def fetch_certificates(access_token: str) -> list[orchestrator.CertificateResponse] | None:
    """Fetches all certificates for the current user (users are only expected to have a handful)"""
    certificates: list[orchestrator.CertificateResponse] = []
    page: int | None = 1
    while page is not None:
        uri = generate_uri(orchestrator.uri.CertificateList + f"?page={page}&size=100")
        response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
        if response is None or not is_success_response(response):
            return None
        parsed = handle_pagination(response.json(), lambda c: orchestrator.CertificateResponse.from_dict(c))
        certificates.extend(parsed.items)
        page = parsed.next_page
    return certificates


def create_certificate(access_token: str, name: str, is_device_cert: bool) -> CertificateFileResult:
    """Generates a brand new (unassigned) certificate - returns a ZIP stream with all the data (including the private
    key, which can't be retrieved again), an appropriate file name and the new certificate's ID"""
    uri = generate_uri(orchestrator.uri.CertificateList)
    response = safe_request(
        "POST",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
        json=orchestrator.CertificateRequest(name=name, is_device_cert=is_device_cert).to_dict(),
    )
    return _certificate_file_result(response, "certificate.zip", "Failed to generate certificate.")


def download_certificate(access_token: str, certificate_id: int) -> CertificateFileResult:
    """Downloads the certificate (plus CA chain) as PEM bytes AND an appropriate file name"""
    uri = generate_uri(orchestrator.uri.Certificate.format(certificate_id=certificate_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    return _certificate_file_result(response, "client.pem", "Failed to retrieve certificate.", certificate_id)


def regenerate_certificate(access_token: str, certificate_id: int) -> CertificateFileResult:
    """Regenerates an existing certificate (affecting every run group it's assigned to) - returns a ZIP stream with all
    the data and an appropriate file name"""
    uri = generate_uri(orchestrator.uri.Certificate.format(certificate_id=certificate_id))
    response = safe_request("PUT", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    return _certificate_file_result(response, "certificate.zip", "Failed to regenerate certificate.", certificate_id)


def delete_certificate(access_token: str, certificate_id: int) -> ActionResult:
    """Deletes a certificate (unassigning it from any run groups). Will fail if it's in use by active runs."""
    uri = generate_uri(orchestrator.uri.Certificate.format(certificate_id=certificate_id))
    response = safe_request("DELETE", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return ActionResult(False, try_read_error_detail(response, "Failed to delete certificate."))
    return ActionResult(True, None)


def _parse_run_group_response(response: requests.Response | None) -> orchestrator.RunGroupResponse | None:
    if response is None or not is_success_response(response):
        return None
    body_data = orchestrator.RunGroupResponse.from_json(response.text)
    return body_data[0] if isinstance(body_data, list) else body_data


def assign_run_group_certificate(
    access_token: str, run_group_id: int, certificate_id: int
) -> orchestrator.RunGroupResponse | None:
    """Assigns an existing certificate to run_group_id - returns the updated RunGroup"""
    uri = generate_uri(orchestrator.uri.RunGroupCertificate.format(run_group_id=run_group_id))
    response = safe_request(
        "PUT",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
        json=orchestrator.RunGroupCertificateAssignRequest(certificate_id=certificate_id).to_dict(),
    )
    return _parse_run_group_response(response)


def unassign_run_group_certificate(access_token: str, run_group_id: int) -> orchestrator.RunGroupResponse | None:
    """Removes any certificate assignment from run_group_id - returns the updated RunGroup"""
    uri = generate_uri(orchestrator.uri.RunGroupCertificate.format(run_group_id=run_group_id))
    response = safe_request("DELETE", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    return _parse_run_group_response(response)


def _read_client_error_detail(response: requests.Response | None) -> str | None:
    """For a 4xx response - the orchestrator's explanation of why the request was rejected (FastAPI JSON "detail" or a
    plaintext body). None for anything else (5xx bodies are not shown to users)."""
    if response is None or not (400 <= response.status_code < 500):
        return None
    detail = try_read_error_detail(response, "")
    if detail:
        return detail
    content_type = response.headers.get("Content-Type", "")
    if content_type.startswith("text/plain") and response.text:
        return response.text.strip() or None
    return None


def _init_run_group_runs(access_token: str, run_group_id: int, request_body: dict[str, Any]) -> InitRunResult:
    """POSTs request_body (an InitRunRequest) to create new run(s) underneath run_group_id - the common
    implementation behind init_run / init_playlist / init_sandbox_run."""
    uri = generate_uri(orchestrator.uri.RunGroupRunList.format(run_group_id=run_group_id))
    response = safe_request(
        "POST",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_SPAWN,
        json=request_body,
    )

    failure_type = _determine_run_failure_type(response)
    if failure_type == InitialiseRunFailureType.NO_FAILURE and response is not None:
        return InitRunResult(
            response=orchestrator.InitRunResponse.from_dict(response.json()), failure_type=failure_type
        )

    # Expired certs / static URI conflicts have their own (UI specific) messaging
    error_detail = (
        _read_client_error_detail(response) if failure_type == InitialiseRunFailureType.UNKNOWN_FAILURE else None
    )
    return InitRunResult(response=None, failure_type=failure_type, error_detail=error_detail)


def init_run(access_token: str, run_group_id: int, test_procedure_id: str) -> InitRunResult:
    """Creates a new test run underneath run_group_id, initialised with the specified test_procedure_id"""
    return _init_run_group_runs(
        access_token, run_group_id, orchestrator.InitRunRequest(test_procedure_id=test_procedure_id).to_dict()
    )


def init_playlist(
    access_token: str, run_group_id: int, test_procedure_ids: list[str], start_index: int = 0
) -> InitRunResult:
    """Creates a playlist of test runs underneath run_group_id, optionally starting from a specific index"""
    request_body: dict[str, Any] = orchestrator.InitRunRequest(test_procedure_ids=test_procedure_ids).to_dict()
    if start_index > 0:
        request_body["start_index"] = start_index
    return _init_run_group_runs(access_token, run_group_id, request_body)


def init_sandbox_run(access_token: str, run_group_id: int, sandbox_yaml: str) -> InitRunResult:
    """Creates a new sandbox test run underneath run_group_id, using the (user supplied) test procedure sandbox_yaml.
    Sandbox runs aren't valid for compliance but support sandbox (manual) actions."""
    return _init_run_group_runs(
        access_token, run_group_id, orchestrator.InitRunRequest(sandbox_yaml=sandbox_yaml).to_dict()
    )


def start_run(access_token: str, run_id: str) -> StartResult:
    """Given an already initialised run - move it to the "started" state"""
    uri = generate_uri(orchestrator.uri.Run.format(run_id=run_id))
    response = safe_request("POST", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)

    if response is None:
        return StartResult(success=False, error_message="Internal server error. Try again later.")

    if is_success_response(response):
        return StartResult(success=True, error_message=None)
    elif response.status_code == HTTPStatus.PRECONDITION_FAILED:
        try:
            error_data = response.json()
            return StartResult(success=False, error_message=error_data["detail"])
        except Exception as exc:
            logger.error("Unable to parse error response", exc_info=exc)
            return StartResult(
                success=False, error_message="Unexpected response. One or more preconditions are not met."
            )
    else:
        return StartResult(success=False, error_message="Unexpected error when attempting to start the run.")


def finalise_run(access_token: str, run_id: str) -> bool:
    """Finalise a run. Returns True on success, False on error."""
    uri = generate_uri(orchestrator.uri.RunFinalise.format(run_id=run_id))
    response = safe_request("POST", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    return response is not None and is_success_response(response)


def finalise_playlist(access_token: str, run_id: str) -> bytes | None:
    """Finalise a playlist early. Finalizes current test and marks remaining as skipped."""
    uri = generate_uri(orchestrator.uri.RunPlaylistFinalise.format(run_id=run_id))
    response = safe_request("POST", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    if response.status_code == HTTPStatus.NO_CONTENT:
        return None

    return response.content


def update_playlist(
    access_token: str, run_id: str, test_procedure_ids: list[str], expected_active_run_id: int
) -> UpdatePlaylistResult:
    """Replace the upcoming (not-yet-run) tail of an executing playlist. Active/completed runs are untouched."""
    uri = generate_uri(orchestrator.uri.RunPlaylistUpdate.format(run_id=run_id))
    response = safe_request(
        "POST",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
        json={"test_procedure_ids": test_procedure_ids, "expected_active_run_id": expected_active_run_id},
    )
    if response is None:
        return UpdatePlaylistResult(
            response=None, conflict=False, error_message="Internal server error. Try again later."
        )
    if response.status_code == HTTPStatus.CONFLICT:
        return UpdatePlaylistResult(
            response=None, conflict=True, error_message="Playlist has advanced. Refresh and try again."
        )
    if not is_success_response(response):
        return UpdatePlaylistResult(
            response=None, conflict=False, error_message="Unexpected error updating the playlist."
        )
    return UpdatePlaylistResult(
        response=orchestrator.UpdatePlaylistResponse.from_dict(response.json()), conflict=False, error_message=None
    )


def fetch_run_artifact(access_token: str, run_id: str) -> tuple[bytes | None, str]:
    """Given an already started run - finalise it and return the resulting ZIP file bytes / file name"""
    uri = generate_uri(orchestrator.uri.RunArtifact.format(run_id=run_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return (None, "")

    return (response.content, generate_run_artifact_file_name(response, run_id))


def fetch_run_power_limit_chart(
    access_token: str, run_id: int, video_start_seconds: float | None = None
) -> tuple[str | None, str | None]:
    """Fetch the power limit HTML chart for a run. Returns (html, error_detail)."""
    uri = generate_uri(orchestrator.uri.RunPowerLimitChart.format(run_id=run_id))
    if video_start_seconds is not None:
        uri = f"{uri}?video_start_seconds={video_start_seconds}"
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_LONG)
    if response is None:
        return (None, None)
    if not is_success_response(response):
        try:
            detail = response.json().get("detail", None)
        except Exception:
            detail = None
        return (None, detail)
    return (response.text, None)


def fetch_multiple_run_artifacts(access_token: str, run_ids: list[int]) -> bytes | None:
    """Fetch artifacts for multiple runs as a single ZIP file"""
    uri = generate_uri("/run/artifact/multiple")
    response = safe_request(
        "POST",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
        json={"run_ids": run_ids},
    )
    if response is None or not is_success_response(response):
        return None
    return response.content


def fetch_runs_for_group(
    access_token: str, run_group_id: int, page: int, finalised: bool | None
) -> orchestrator.Pagination[orchestrator.RunResponse] | None:
    """Fetches runs for a page"""
    uri = generate_uri(orchestrator.uri.RunGroupRunList.format(run_group_id=run_group_id) + f"?page={page}")
    if finalised is not None:
        uri = uri + f"&finalised={finalised}"

    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return handle_pagination(response.json(), lambda r: orchestrator.RunResponse.from_dict(r))


def fetch_individual_run(access_token: str, run_id: str) -> orchestrator.RunResponse | None:
    """Fetches runs for a page"""
    uri = generate_uri(orchestrator.uri.Run.format(run_id=run_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    parsed_body = orchestrator.RunResponse.from_json(response.text)
    if isinstance(parsed_body, list):
        return parsed_body[0]
    else:
        return parsed_body


def delete_individual_run(access_token: str, run_id: str) -> bool:
    """Deletes a single run (cleaning up any existing resources)"""
    uri = generate_uri(orchestrator.uri.Run.format(run_id=run_id))
    response = safe_request("DELETE", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return False

    return True


def fetch_run_status(access_token: str, run_id: str) -> str | None:
    """Given an already started run - fetch the status as a raw JSON string"""
    uri = generate_uri(orchestrator.uri.RunStatus.format(run_id=run_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return response.text


def fetch_procedure_yaml(access_token: str, test_procedure_id: str) -> str | None:
    """Given a test procedure ID - fetch the test procedure ID as a raw yaml string"""

    uri = generate_uri(orchestrator.uri.Procedure.format(test_procedure_id=test_procedure_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return response.text


def fetch_group_runs_for_procedure(
    access_token: str, run_group_id: int, test_procedure_id: str
) -> orchestrator.Pagination[orchestrator.RunResponse] | None:
    """Given a test procedure ID - fetch the runs  (under a run group)"""

    uri = generate_uri(
        orchestrator.uri.ProcedureRunGroupRunsList.format(
            run_group_id=run_group_id, test_procedure_id=test_procedure_id
        )
    )
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return handle_pagination(response.json(), lambda r: orchestrator.RunResponse.from_dict(r))


def fetch_group_procedure_run_summaries(
    access_token: str, run_group_id: int
) -> list[orchestrator.TestProcedureRunSummaryResponse] | None:
    """Fetch all test procedures and their associated run summaries (under a run group)"""

    uri = generate_uri(orchestrator.uri.ProcedureRunGroupList.format(run_group_id=run_group_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    parsed_body = orchestrator.TestProcedureRunSummaryResponse.from_json(response.text)
    if not isinstance(parsed_body, list):
        return [parsed_body]
    else:
        return parsed_body


def fetch_csip_aus_versions(
    access_token: str, page: int
) -> orchestrator.Pagination[orchestrator.CSIPAusVersionResponse] | None:
    """Fetches available csip-aus versions for a page"""
    uri = generate_uri(orchestrator.uri.VersionList + f"?page={page}")

    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return handle_pagination(
        response.json(),
        lambda v: orchestrator.CSIPAusVersionResponse(
            version=v["version"],
        ),
    )


def fetch_run_groups(access_token: str, page: int) -> orchestrator.Pagination[orchestrator.RunGroupResponse] | None:
    """Fetches available run groups for the current user"""
    uri = generate_uri(orchestrator.uri.RunGroupList + f"?page={page}")

    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return handle_pagination(response.json(), lambda r: orchestrator.RunGroupResponse.from_dict(r))


def fetch_request_details(access_token: str, request_id: int, run_id: str) -> str | None:
    """Fetch raw request/response data for a specific request."""
    uri = generate_uri(orchestrator.uri.RunRequest.format(run_id=run_id, request_id=request_id))

    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)

    if response is None or not is_success_response(response):
        return None

    return response.text


def create_run_group(access_token: str, csip_aus_version: str) -> orchestrator.RunGroupResponse | None:
    """Creates a new run group with the specified csip aus version - returns the created"""
    uri = generate_uri(orchestrator.uri.RunGroupList)
    response = safe_request(
        "POST",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
        json=orchestrator.RunGroupRequest(csip_aus_version=csip_aus_version, is_static_uri=True).to_dict(),
    )
    if response is None or not is_success_response(response):
        return None

    body_data = orchestrator.RunGroupResponse.from_json(response.text)
    if isinstance(body_data, list):
        return body_data[0]
    else:
        return body_data


def update_run_group(
    access_token: str,
    run_group_id: int,
    name: str | None = None,
) -> orchestrator.RunGroupResponse | None:
    """updates an existing run group with the specified id - returns the updated version of the RunGroup"""
    uri = generate_uri(orchestrator.uri.RunGroup.format(run_group_id=run_group_id))
    response = safe_request(
        "PUT",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
        json=orchestrator.RunGroupUpdateRequest(name=name, is_static_uri=None).to_dict(),
    )
    if response is None or not is_success_response(response):
        return None

    body_data = orchestrator.RunGroupResponse.from_json(response.text)
    if isinstance(body_data, list):
        return body_data[0]
    else:
        return body_data


def delete_run_group(access_token: str, run_group_id: int) -> bool:
    """updates an existing run group with the specified id - returns the updated version of the RunGroup"""
    uri = generate_uri(orchestrator.uri.RunGroup.format(run_group_id=run_group_id))
    response = safe_request(
        "DELETE",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
    )
    if response is None or not is_success_response(response):
        return False

    return True


def send_proceed(access_token: str, run_id: str) -> orchestrator.ProceedResponse | None:
    uri = generate_uri(orchestrator.uri.RunProceed.format(run_id=run_id))
    response = safe_request(
        "GET",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
    )
    if response is None or not is_success_response(response):
        return None

    body_data = orchestrator.ProceedResponse.from_json(response.text)
    if isinstance(body_data, list):
        return body_data[0]
    else:
        return body_data


def admin_send_proceed(access_token: str, run_id: str) -> orchestrator.ProceedResponse | None:
    uri = generate_uri(orchestrator.uri.AdminRunProceed.format(run_id=run_id))
    response = safe_request(
        "GET",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
    )
    if response is None or not is_success_response(response):
        return None

    body_data = orchestrator.ProceedResponse.from_json(response.text)
    if isinstance(body_data, list):
        return body_data[0]
    else:
        return body_data


def fetch_run_test_procedure(access_token: str, run_id: str) -> orchestrator.RunTestProcedureResponse | None:
    """Fetches the test procedure (id + raw YAML definition) that underpins the specified run"""
    uri = generate_uri(orchestrator.uri.RunTestProcedure.format(run_id=run_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    body_data = orchestrator.RunTestProcedureResponse.from_json(response.text)
    if isinstance(body_data, list):
        return body_data[0]
    return body_data


# ----------------------------------------------------------------------------------
#
#  Sandbox functions
#
# ----------------------------------------------------------------------------------


def fetch_sandbox_action_schemas(access_token: str) -> list[runner.ManualActionSchema] | None:
    """Fetches the list of all manual actions (and their parameter schemas) that can be sent to a sandbox run"""
    uri = generate_uri(orchestrator.uri.SandboxActionSchema)
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    body_data = runner.ManualActionSchema.from_json(response.text)
    if not isinstance(body_data, list):
        return [body_data]
    return body_data


def _manual_action_to_json(action: runner.ManualAction) -> dict[str, Any]:
    """Serialises a ManualAction for the (FastAPI) orchestrator. The runner schema uses a plain JSONWizard whose
    to_dict() camelCases field names - the orchestrator expects snake_case. to_dict() is still used so that parameter
    values (eg datetimes) are encoded consistently."""
    dumped = action.to_dict()
    return {"action_id": action.action_id, "parameters": dumped["parameters"]}


def send_sandbox_action(access_token: str, run_id: str, action: runner.ManualAction) -> ActionResult:
    """Executes a manual action against the (sandbox) run. On failure, error_message will contain the orchestrator's
    plaintext error (if available)"""
    uri = generate_uri(orchestrator.uri.SandboxActionList.format(run_id=run_id))
    response = safe_request(
        "POST",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
        json=_manual_action_to_json(action),
    )
    if response is None:
        return ActionResult(False, "Internal server error. Try again later.")
    if not is_success_response(response):
        error_text = response.text.strip() if response.text else ""
        return ActionResult(False, error_text or "Failed to execute sandbox action.")
    return ActionResult(True, None)


# ----------------------------------------------------------------------------------
#
#  Compliance request functions
#
# ----------------------------------------------------------------------------------


def fetch_ordered_successful_runs(access_token: str) -> list[orchestrator.RunResponse] | None:
    """Returns all the successful runs for the user.

    Successful = all_criteria_met AND finalised
    Runs are sorted by `finalised_at` time.
    """
    uri = generate_uri(orchestrator.uri.RunList + "?passed=true")
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    parsed_body = orchestrator.RunResponse.from_json(response.text)
    if not isinstance(parsed_body, list):
        return [parsed_body]
    return parsed_body


def fetch_compliance_requests(
    access_token: str, page: int
) -> orchestrator.Pagination[orchestrator.ComplianceRequestResponse] | None:
    """Fetch all compliance requests for the user."""
    uri = generate_uri(orchestrator.uri.ComplianceRequestList + f"?page={page}")
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return handle_pagination(response.json(), lambda r: orchestrator.ComplianceRequestResponse.from_dict(r))


def fetch_compliance_request(
    access_token: str, compliance_request_id: int
) -> orchestrator.ComplianceRequestResponse | None:
    """Fetch a single compliance request by id."""
    uri = generate_uri(orchestrator.uri.ComplianceRequest.format(compliance_request_id=compliance_request_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    parsed_body = orchestrator.ComplianceRequestResponse.from_json(response.text)
    if isinstance(parsed_body, list):
        return parsed_body[0]
    return parsed_body


def create_compliance_request(
    access_token: str,
    csip_aus_version: str,
    cactus_version: str,
    witnessed_at: datetime,
    classes: set[str],
    runs: set[int],
    der_brand: str,
    der_oem: str,
    der_series: str,
    der_cec_listed_models: str,
    der_unlisted_models: str,
    der_white_labelled_models: str,
    software_client_type: str,
    software_client_name: str,
    software_client_versions: str,
    onsite_hardware_details: str,
) -> orchestrator.ComplianceRequestResponse | None:
    """Creates a new compliance request - returns the created request."""
    uri = generate_uri(orchestrator.uri.ComplianceRequestList)
    response = safe_request(
        "POST",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
        json=orchestrator.ComplianceRequestRequest(
            csip_aus_version=csip_aus_version,
            cactus_version=cactus_version,
            witnessed_at=witnessed_at,
            classes=classes,
            runs=runs,
            der_brand=der_brand,
            der_oem=der_oem,
            der_series=der_series,
            der_cec_listed_models=der_cec_listed_models,
            der_unlisted_models=der_unlisted_models,
            der_white_labelled_models=der_white_labelled_models,
            software_client_type=software_client_type,
            software_client_name=software_client_name,
            software_client_versions=software_client_versions,
            onsite_hardware_details=onsite_hardware_details,
        ).to_dict(),
    )
    if response is None or not is_success_response(response):
        return None

    body_data = orchestrator.ComplianceRequestResponse.from_json(response.text)
    if isinstance(body_data, list):
        return body_data[0]
    return body_data


def update_compliance_request(
    access_token: str, compliance_request_id: int, body: orchestrator.ComplianceRequestUpdateRequest
) -> orchestrator.ComplianceRequestResponse | None:
    uri = generate_uri(orchestrator.uri.ComplianceRequest.format(compliance_request_id=compliance_request_id))
    response = safe_request(
        "PUT",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
        json=body.to_dict(),
    )
    if response is None or not is_success_response(response):
        return None

    body_data = orchestrator.ComplianceRequestResponse.from_json(response.text)
    if isinstance(body_data, list):
        return body_data[0]
    return body_data


def delete_compliance_request(access_token: str, compliance_request_id: int) -> bool:
    uri = generate_uri(orchestrator.uri.ComplianceRequest.format(compliance_request_id=compliance_request_id))
    response = safe_request("DELETE", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    return response is not None and is_success_response(response)


def fetch_compliance_artifact_for_compliance_request(
    access_token: str, compliance_request_id: int
) -> tuple[bytes | None, str | None]:
    uri = generate_uri(orchestrator.uri.ComplianceRequestArtifact.format(compliance_request_id=compliance_request_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None, None

    return (response.content, try_read_file_name(response, f"ComplianceReport_RequestID_{compliance_request_id}.pdf"))


# ----------------------------------------------------------------------------------
#
#  Admin only functions
#
# ----------------------------------------------------------------------------------


def get_matchable_description(u: dict) -> str:
    """Convert a user into a string that can be matched against a search term

    | characters are used to separate fields to prevent matching across fields.
    """
    matchable_description = f"{u['user_id']}"
    if u["name"]:
        matchable_description += f"|{u['name']}"
    for rg in u["run_groups"]:
        matchable_description += f"|{rg['run_group_id']}|{rg['name']}"
    return matchable_description


def admin_fetch_stats(access_token: str) -> orchestrator.AdminStatsResponse | None:
    """Fetch aggregated platform stats (admin only)"""
    uri = generate_uri(orchestrator.uri.AdminStats)
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return orchestrator.AdminStatsResponse.from_dict(response.json())


def admin_fetch_users(access_token: str) -> list[orchestrator.UserWithRunGroupsResponse] | None:
    """Fetch the list of all users (admin only)"""
    uri = generate_uri(orchestrator.uri.AdminUsersList)

    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    parsed_body = orchestrator.UserWithRunGroupsResponse.from_json(response.text)
    if not isinstance(parsed_body, list):
        return [parsed_body]
    else:
        return parsed_body


def admin_fetch_run_groups(
    access_token: str, run_group_id: int, page: int
) -> orchestrator.Pagination[orchestrator.RunGroupResponse] | None:
    """Fetches available run groups for the user with run_group_id (admin only)

    Since this is for the admin user we can't identify the user using the access token.
    """
    uri = generate_uri(orchestrator.uri.AdminRunGroupList + f"?run_group_id={run_group_id}&page={page}")

    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return handle_pagination(response.json(), lambda r: orchestrator.RunGroupResponse.from_dict(r))


def admin_fetch_group_procedure_run_summaries(
    access_token: str, run_group_id: int
) -> list[orchestrator.TestProcedureRunSummaryResponse] | None:
    """Fetch all test procedures and their associated run summaries (under a run group)"""

    uri = generate_uri(orchestrator.uri.AdminRunGroupProceduresList.format(run_group_id=run_group_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    parsed_body = orchestrator.TestProcedureRunSummaryResponse.from_json(response.text)
    if not isinstance(parsed_body, list):
        return [parsed_body]
    else:
        return parsed_body


def admin_fetch_run_artifact(access_token: str, run_id: str) -> tuple[bytes | None, str]:
    """Given a finalised run - return the resulting ZIP file bytes and ZIP file name"""
    uri = generate_uri(orchestrator.uri.AdminRunArtifact.format(run_id=run_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return (None, "")

    return (response.content, generate_run_artifact_file_name(response, run_id))


def admin_regenerate_and_fetch_run_artifact(access_token: str, run_id: str) -> tuple[bytes | None, str]:
    """Given a finalised run - trigger a (re)generation of the report and return the resulting ZIP file bytes and ZIP
    file name."""
    uri = generate_uri(orchestrator.uri.AdminRunRegenerateReport.format(run_id=run_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return (None, "")

    return (response.content, generate_run_artifact_file_name(response, run_id))


def admin_fetch_run_power_limit_chart(
    access_token: str, run_id: int, video_start_seconds: float | None = None
) -> tuple[str | None, str | None]:
    """Admin: fetch the power limit HTML chart for a run. Returns (html, error_detail)."""
    uri = generate_uri(orchestrator.uri.AdminRunPowerLimitChart.format(run_id=run_id))
    if video_start_seconds is not None:
        uri = f"{uri}?video_start_seconds={video_start_seconds}"
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_LONG)
    if response is None:
        return (None, None)
    if not is_success_response(response):
        try:
            detail = response.json().get("detail", None)
        except Exception:
            detail = None
        return (None, detail)
    return (response.text, None)


def admin_fetch_run_group_artifact(access_token: str, run_group_id: int) -> bytes | None:
    """Generates a compliance report for the specified run_group_id. Returns the resulting ZIP file bytes"""
    uri = generate_uri(orchestrator.uri.AdminRunGroupCompliance.format(run_group_id=run_group_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return response.content


def admin_fetch_group_runs_for_procedure(
    access_token: str, run_group_id: int, test_procedure_id: str
) -> orchestrator.Pagination[orchestrator.RunResponse] | None:
    """Given a test procedure ID - fetch the runs  (under a run group)"""

    uri = generate_uri(
        orchestrator.uri.AdminRunGroupProcedureRunList.format(
            run_group_id=run_group_id, test_procedure_id=test_procedure_id
        )
    )
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return handle_pagination(response.json(), lambda r: orchestrator.RunResponse.from_dict(r))


def admin_fetch_runs_for_group(
    access_token: str, run_group_id: int, page: int, finalised: bool | None
) -> orchestrator.Pagination[orchestrator.RunResponse] | None:
    """Fetches runs for a page"""
    uri = generate_uri(orchestrator.uri.AdminRunGroupRunList.format(run_group_id=run_group_id) + f"?page={page}")
    if finalised is not None:
        uri = uri + f"&finalised={finalised}"

    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return handle_pagination(response.json(), lambda r: orchestrator.RunResponse.from_dict(r))


def admin_fetch_run_status(access_token: str, run_id: str) -> str | None:
    """Given an already started run - fetch the status as a raw JSON string"""
    uri = generate_uri(orchestrator.uri.AdminRunStatus.format(run_id=run_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return response.text


def admin_fetch_individual_run(access_token: str, run_id: str) -> orchestrator.RunResponse | None:
    """Fetches runs for a page"""
    uri = generate_uri(orchestrator.uri.AdminRun.format(run_id=run_id))
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    parsed_body = orchestrator.RunResponse.from_json(response.text)
    if isinstance(parsed_body, list):
        return parsed_body[0]
    else:
        return parsed_body


def admin_fetch_compliance_requests(
    access_token: str, page: int
) -> orchestrator.Pagination[orchestrator.AdminComplianceRequestResponse] | None:
    """Fetch all compliance requests (admin only)."""
    uri = generate_uri(orchestrator.uri.AdminComplianceRequestList + f"?page={page}")
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None

    return handle_pagination(response.json(), lambda r: orchestrator.AdminComplianceRequestResponse.from_dict(r))


def admin_update_compliance_request(
    access_token: str, compliance_request_id: int, body: orchestrator.ComplianceRequestUpdateRequest
) -> orchestrator.ComplianceRequestResponse | None:
    uri = generate_uri(orchestrator.uri.AdminComplianceRequest.format(compliance_request_id=compliance_request_id))
    response = safe_request(
        "PUT",
        uri,
        generate_headers(access_token),
        CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT,
        json=body.to_dict(),
    )
    if response is None or not is_success_response(response):
        return None

    body_data = orchestrator.ComplianceRequestResponse.from_json(response.text)
    if isinstance(body_data, list):
        return body_data[0]
    return body_data


def admin_delete_compliance_request(access_token: str, compliance_request_id: int) -> bool:
    uri = generate_uri(orchestrator.uri.AdminComplianceRequest.format(compliance_request_id=compliance_request_id))
    response = safe_request("DELETE", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    return response is not None and is_success_response(response)


def admin_fetch_compliance_artifact_for_compliance_request(
    access_token: str, compliance_request_id: int
) -> tuple[bytes | None, str | None]:
    uri = generate_uri(
        orchestrator.uri.AdminComplianceRequestArtifact.format(compliance_request_id=compliance_request_id)
    )
    response = safe_request("GET", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None, None

    return (response.content, try_read_file_name(response, f"ComplianceReport_RequestID_{compliance_request_id}.pdf"))


def admin_finalise_compliance_request(access_token: str, compliance_request_id: int) -> tuple[bytes | None, str | None]:
    uri = generate_uri(
        orchestrator.uri.AdminComplianceRequestArtifact.format(compliance_request_id=compliance_request_id)
    )
    response = safe_request("POST", uri, generate_headers(access_token), CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_DEFAULT)
    if response is None or not is_success_response(response):
        return None, None

    return (response.content, try_read_file_name(response, f"ComplianceReport_RequestID_{compliance_request_id}.pdf"))
