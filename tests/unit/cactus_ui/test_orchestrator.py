import json
from datetime import UTC, datetime
from pathlib import Path

import cactus_schema.orchestrator as orchestrator
import cactus_schema.runner as runner
import pytest
from assertical.fake.generator import generate_class_instance
from cactus_schema.orchestrator import CertificateResponse, RunGroupResponse

import cactus_ui.orchestrator as ui_orchestrator
from cactus_ui.orchestrator import file_name_safe, handle_pagination

FIXTURES_DIR = Path(__file__).resolve().parents[3] / "frontend" / "fixtures"


@pytest.mark.parametrize(
    "input, expected", [("", ""), ("hello-VALID_123", "hello-VALID_123"), ("abc 123@DEF./com", "abc_123_DEF__com")]
)
def test_file_name_safe(input: str, expected: str):
    assert file_name_safe(input) == expected


@pytest.mark.parametrize(
    "total_pages, current_page, prev_page, next_page",
    [(1, 1, None, None), (3, 2, 1, 3), (3, 3, 2, None)],
)
def test_handle_pagination(total_pages: int, current_page: int, prev_page: int | None, next_page: int | None):
    paginated_json = {
        "total_pages": total_pages,
        "total_items": 25,
        "page_size": 10,
        "current_page": current_page,
        "prev_page": prev_page,
        "next_page": next_page,
        "items": [{"version": "v1.2"}, {"version": "v1.3"}],
    }

    result = handle_pagination(paginated_json, lambda i: orchestrator.CSIPAusVersionResponse.from_dict(i))

    assert isinstance(result, orchestrator.Pagination)
    assert result.total_pages == total_pages
    assert result.total_items == 25
    assert result.page_size == 10
    assert result.current_page == current_page
    assert result.prev_page == prev_page
    assert result.next_page == next_page
    assert [i.version for i in result.items] == ["v1.2", "v1.3"]
    assert all(isinstance(i, orchestrator.CSIPAusVersionResponse) for i in result.items)


def test_handle_pagination_fixture():
    """A recorded Pagination[RunResponse] payload parses into fully typed items"""
    paginated_json = json.loads((FIXTURES_DIR / "procedure_runs.json").read_text())

    result = handle_pagination(paginated_json, lambda r: orchestrator.RunResponse.from_dict(r))

    assert result.total_items == paginated_json["total_items"]
    assert len(result.items) == len(paginated_json["items"])
    assert all(isinstance(i, orchestrator.RunResponse) for i in result.items)


def test_handle_pagination_legacy_schema_fails_loudly():
    """The old fastapi-pagination shape (pages/page/size/total) must not silently parse as a single page"""
    legacy_json = {"items": [], "total": 25, "page": 2, "size": 10, "pages": 3}
    with pytest.raises(KeyError):
        handle_pagination(legacy_json, lambda i: i)


class FakeResponse:
    def __init__(self, status_code: int, json_body=None, headers: dict | None = None, content: bytes = b""):
        self.status_code = status_code
        self._json_body = json_body
        self.headers = headers or {}
        self.content = content
        self.text = json.dumps(json_body) if json_body is not None else ""

    def json(self):
        if self._json_body is None:
            raise ValueError("No JSON")
        return self._json_body


@pytest.mark.parametrize(
    "location, expected",
    [("/certificate/12", 12), ("http://host/certificate/3/", 3), (None, None), ("", None), ("/certificate/abc", None)],
)
def test_parse_certificate_id(location, expected):
    assert ui_orchestrator._parse_certificate_id(location) == expected


@pytest.mark.parametrize(
    "response, expected",
    [
        (None, "default"),
        (FakeResponse(409, {"detail": "In use"}), "In use"),
        (FakeResponse(422, {"detail": [{"msg": "bad"}]}), "default"),  # FastAPI validation errors aren't strings
        (FakeResponse(500), "default"),
    ],
)
def test_try_read_error_detail(response, expected):
    assert ui_orchestrator.try_read_error_detail(response, "default") == expected


def test_fetch_certificates_follows_pagination(monkeypatch):
    certs = [generate_class_instance(CertificateResponse, seed=i) for i in range(3)]

    def page(items, current_page, next_page):
        return {
            "total_pages": 2,
            "total_items": 3,
            "page_size": 2,
            "current_page": current_page,
            "prev_page": None,
            "next_page": next_page,
            "items": [c.to_dict() for c in items],
        }

    urls = []
    responses = [FakeResponse(200, page(certs[:2], 1, 2)), FakeResponse(200, page(certs[2:], 2, None))]
    monkeypatch.setattr(
        ui_orchestrator, "safe_request", lambda method, url, *a, **kw: urls.append(url) or responses.pop(0)
    )

    assert ui_orchestrator.fetch_certificates("token") == certs
    assert [u.split("?")[1] for u in urls] == ["page=1&size=100", "page=2&size=100"]

    monkeypatch.setattr(ui_orchestrator, "safe_request", lambda *a, **kw: FakeResponse(500))
    assert ui_orchestrator.fetch_certificates("token") is None


def test_create_certificate(monkeypatch):
    calls = []
    monkeypatch.setattr(
        ui_orchestrator,
        "safe_request",
        lambda method, url, headers, timeout, json=None: (
            calls.append((method, url, json))
            or FakeResponse(
                201,
                headers={"Location": "/certificate/7", "Content-Disposition": "attachment; filename=x-Device-1.zip"},
                content=b"zip",
            )
        ),
    )
    result = ui_orchestrator.create_certificate("token", "x", True)
    assert result == ui_orchestrator.CertificateFileResult(b"zip", "x-Device-1.zip", 7, None)
    assert calls[0][0] == "POST" and calls[0][1].endswith("/certificate")
    assert calls[0][2] == {"name": "x", "is_device_cert": True}

    monkeypatch.setattr(ui_orchestrator, "safe_request", lambda *a, **kw: FakeResponse(400, {"detail": "Need domain"}))
    assert ui_orchestrator.create_certificate("token", "x", False) == ui_orchestrator.CertificateFileResult(
        None, None, None, "Need domain"
    )


def test_delete_certificate(monkeypatch):
    monkeypatch.setattr(ui_orchestrator, "safe_request", lambda *a, **kw: FakeResponse(204))
    assert ui_orchestrator.delete_certificate("token", 1) == ui_orchestrator.ActionResult(True, None)

    monkeypatch.setattr(ui_orchestrator, "safe_request", lambda *a, **kw: FakeResponse(409, {"detail": "Active runs"}))
    assert ui_orchestrator.delete_certificate("token", 1) == ui_orchestrator.ActionResult(False, "Active runs")

    monkeypatch.setattr(ui_orchestrator, "safe_request", lambda *a, **kw: None)
    assert ui_orchestrator.delete_certificate("token", 1) == ui_orchestrator.ActionResult(
        False, "Failed to delete certificate."
    )


@pytest.mark.parametrize("assign", [True, False])
def test_assign_unassign_run_group_certificate(monkeypatch, assign: bool):
    rg = generate_class_instance(RunGroupResponse, seed=1)
    calls = []
    monkeypatch.setattr(
        ui_orchestrator,
        "safe_request",
        lambda method, url, headers, timeout, json=None: (
            calls.append((method, url, json)) or FakeResponse(200, rg.to_dict())
        ),
    )
    if assign:
        assert ui_orchestrator.assign_run_group_certificate("token", 4, 9) == rg
        assert calls == [("PUT", ui_orchestrator.generate_uri("/run_group/4/certificate"), {"certificate_id": 9})]
    else:
        assert ui_orchestrator.unassign_run_group_certificate("token", 4) == rg
        assert calls == [("DELETE", ui_orchestrator.generate_uri("/run_group/4/certificate"), None)]

    monkeypatch.setattr(ui_orchestrator, "safe_request", lambda *a, **kw: FakeResponse(404))
    if assign:
        assert ui_orchestrator.assign_run_group_certificate("token", 4, 9) is None
    else:
        assert ui_orchestrator.unassign_run_group_certificate("token", 4) is None


def test_fetch_run_test_procedure(monkeypatch):
    calls = []
    body = {"test_procedure_id": "ALL-01", "yaml_definition": "Description: abc\n"}
    monkeypatch.setattr(
        ui_orchestrator,
        "safe_request",
        lambda method, url, headers, timeout, json=None: calls.append((method, url)) or FakeResponse(200, body),
    )
    assert ui_orchestrator.fetch_run_test_procedure("token", "12") == orchestrator.RunTestProcedureResponse(
        test_procedure_id="ALL-01", yaml_definition="Description: abc\n"
    )
    assert calls == [("GET", ui_orchestrator.generate_uri("/run/12/test_procedure"))]

    monkeypatch.setattr(ui_orchestrator, "safe_request", lambda *a, **kw: FakeResponse(404))
    assert ui_orchestrator.fetch_run_test_procedure("token", "12") is None

    monkeypatch.setattr(ui_orchestrator, "safe_request", lambda *a, **kw: None)
    assert ui_orchestrator.fetch_run_test_procedure("token", "12") is None


def test_fetch_sandbox_action_schemas(monkeypatch):
    calls = []
    body = [
        {
            "action_id": "set-limit",
            "parameter_schema": {
                "value": {"parameter_type": "number", "is_mandatory": True, "is_list": False},
                "at": {"parameter_type": "datetime", "is_mandatory": False, "is_list": True},
            },
        },
        {"action_id": "no-params", "parameter_schema": {}},
    ]
    monkeypatch.setattr(
        ui_orchestrator,
        "safe_request",
        lambda method, url, headers, timeout, json=None: calls.append((method, url)) or FakeResponse(200, body),
    )
    result = ui_orchestrator.fetch_sandbox_action_schemas("token")
    assert calls == [("GET", ui_orchestrator.generate_uri("/sandbox/action_schema"))]
    assert result is not None
    assert [r.action_id for r in result] == ["set-limit", "no-params"]
    assert result[0].parameter_schema["value"] == runner.ParameterSchema(
        parameter_type=runner.ParameterType.Number, is_mandatory=True, is_list=False
    )
    assert result[0].parameter_schema["at"].parameter_type == runner.ParameterType.DateTime
    assert result[1].parameter_schema == {}

    monkeypatch.setattr(ui_orchestrator, "safe_request", lambda *a, **kw: FakeResponse(200, []))
    assert ui_orchestrator.fetch_sandbox_action_schemas("token") == []

    monkeypatch.setattr(ui_orchestrator, "safe_request", lambda *a, **kw: FakeResponse(500))
    assert ui_orchestrator.fetch_sandbox_action_schemas("token") is None


def test_send_sandbox_action(monkeypatch):
    calls = []
    action = runner.ManualAction(
        action_id="set-limit",
        parameters={"value": 1.5, "flags": [True, False], "at": datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)},
    )
    monkeypatch.setattr(
        ui_orchestrator,
        "safe_request",
        lambda method, url, headers, timeout, json=None: calls.append((method, url, json)) or FakeResponse(204),
    )
    assert ui_orchestrator.send_sandbox_action("token", "7", action) == ui_orchestrator.ActionResult(True, None)
    assert calls == [
        (
            "POST",
            ui_orchestrator.generate_uri("/sandbox/run/7/action"),
            {
                "action_id": "set-limit",
                "parameters": {"value": 1.5, "flags": [True, False], "at": "2026-01-02T03:04:05Z"},
            },
        )
    ]


class FakeTextResponse(FakeResponse):
    def __init__(self, status_code: int, text: str):
        super().__init__(status_code)
        self.text = text


@pytest.mark.parametrize(
    "response, expected_error",
    [
        (FakeTextResponse(400, "Unknown action 'abc'"), "Unknown action 'abc'"),
        (FakeTextResponse(409, "  Run is not a sandbox run\n"), "Run is not a sandbox run"),
        (FakeTextResponse(500, ""), "Failed to execute sandbox action."),
        (None, "Internal server error. Try again later."),
    ],
)
def test_send_sandbox_action_error(monkeypatch, response, expected_error):
    monkeypatch.setattr(ui_orchestrator, "safe_request", lambda *a, **kw: response)
    assert ui_orchestrator.send_sandbox_action(
        "token", "7", runner.ManualAction(action_id="a", parameters={})
    ) == ui_orchestrator.ActionResult(False, expected_error)


# Each of the init functions -> the request body they must send (to POST /run_group/{id}/run)
INIT_CALLS = [
    (lambda: ui_orchestrator.init_run("token", 4, "ALL-01"), {"test_procedure_id": "ALL-01"}),
    (
        lambda: ui_orchestrator.init_playlist("token", 4, ["ALL-01", "ALL-02"]),
        {"test_procedure_ids": ["ALL-01", "ALL-02"]},
    ),
    (
        lambda: ui_orchestrator.init_playlist("token", 4, ["ALL-01", "ALL-02"], start_index=1),
        {"test_procedure_ids": ["ALL-01", "ALL-02"], "start_index": 1},
    ),
    (
        lambda: ui_orchestrator.init_sandbox_run("token", 4, "Description: abc\n"),
        # Only sandbox_yaml may be set for a sandbox run
        {
            "test_procedure_id": None,
            "test_procedure_ids": None,
            "start_index": None,
            "sandbox_yaml": "Description: abc\n",
        },
    ),
]


@pytest.mark.parametrize("init_call, expected_body", INIT_CALLS)
def test_init_runs_success(monkeypatch, init_call, expected_body):
    calls = []
    body = generate_class_instance(orchestrator.InitRunResponse, seed=3, run_id=88).to_dict()
    monkeypatch.setattr(
        ui_orchestrator,
        "safe_request",
        lambda method, url, headers, timeout, json=None: (
            calls.append((method, url, timeout, json)) or FakeResponse(201, body)
        ),
    )

    result = init_call()

    assert result == ui_orchestrator.InitRunResult(
        response=orchestrator.InitRunResponse.from_dict(body),
        failure_type=ui_orchestrator.InitialiseRunFailureType.NO_FAILURE,
        error_detail=None,
    )

    # We should have a single call - the body should be equivalent (when parsed into a InitRunRequest)
    assert len(calls) == 1
    assert calls[0][0:3] == (
        "POST",
        ui_orchestrator.generate_uri("/run_group/4/run"),
        ui_orchestrator.CACTUS_ORCHESTRATOR_REQUEST_TIMEOUT_SPAWN,
    )
    assert orchestrator.InitRunRequest.from_dict(calls[0][3]) == orchestrator.InitRunRequest.from_dict(expected_body)


class FakePlainTextResponse(FakeResponse):
    def __init__(self, status_code: int, text: str):
        super().__init__(status_code, headers={"Content-Type": "text/plain; charset=utf-8"})
        self.text = text


@pytest.mark.parametrize(
    "response, failure_type, error_detail",
    [
        (
            FakeResponse(400, {"detail": "Steps: missing"}),
            ui_orchestrator.InitialiseRunFailureType.UNKNOWN_FAILURE,
            "Steps: missing",
        ),
        (
            FakePlainTextResponse(422, " Bad YAML \n"),
            ui_orchestrator.InitialiseRunFailureType.UNKNOWN_FAILURE,
            "Bad YAML",
        ),
        (FakeResponse(400), ui_orchestrator.InitialiseRunFailureType.UNKNOWN_FAILURE, None),
        (FakePlainTextResponse(500, "Traceback ..."), ui_orchestrator.InitialiseRunFailureType.UNKNOWN_FAILURE, None),
        (None, ui_orchestrator.InitialiseRunFailureType.UNKNOWN_FAILURE, None),
        (FakeResponse(417, {"detail": "x"}), ui_orchestrator.InitialiseRunFailureType.EXPIRED_CERT, None),
        (FakeResponse(409, {"detail": "x"}), ui_orchestrator.InitialiseRunFailureType.EXISTING_STATIC_INSTANCE, None),
    ],
)
@pytest.mark.parametrize("init_call", [c for c, _ in INIT_CALLS])
def test_init_runs_failures(monkeypatch, init_call, response, failure_type, error_detail):
    """Every init function reports failures (and the orchestrator's explanation of a 4xx) the same way"""
    monkeypatch.setattr(ui_orchestrator, "safe_request", lambda *a, **kw: response)

    result = init_call()

    assert result == ui_orchestrator.InitRunResult(response=None, failure_type=failure_type, error_detail=error_detail)
