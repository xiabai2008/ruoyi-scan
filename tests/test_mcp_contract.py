"""v2.9 第二批「工具契约」单测：显式注解 / output_schema / 错误负载 / 参数说明 / token 预算。"""

from __future__ import annotations

import json

import pytest

from core.storage import Storage
from lib import mcp_tools

TASK_ID = "mcp-contract-task"
ALLOWED = "http://127.0.0.1:18080/"

ROWS = [
    {
        "kind": "info",
        "name": "任意文件读取",
        "status": "UNKNOWN",
        "severity": "high",
        "url": "http://127.0.0.1:18080/common/download",
        "evidence": "未登录被拒",
        "unknown_reason": "auth_wall",
        "extra": {},
    },
    {
        "kind": "vuln",
        "name": "Swagger 未授权",
        "status": "CONFIRMED",
        "severity": "high",
        "url": "http://127.0.0.1:18080/v3/api-docs",
        "evidence": "返回接口列表",
        "fix": "关闭未授权访问",
        "extra": {},
    },
]

EXPECTED_ANNOTATIONS = {
    "list_plugins": (True, False, True, False),
    "get_capabilities": (True, False, True, False),
    "list_tasks": (True, False, True, False),
    "list_reports": (True, False, True, False),
    "get_task": (True, False, True, False),
    "get_results": (True, False, True, False),
    "get_report": (True, False, True, False),
    "get_ai_analysis": (True, False, True, False),
    "plan_rescan": (True, False, True, False),
    "fingerprint": (True, False, True, True),
    "probe": (True, False, True, True),
    "submit_scan": (False, False, False, True),
}


class _FakeOrchestrator:
    def __init__(self) -> None:
        self.requests = []

    def submit(self, request):
        self.requests.append(request)
        return "contract-new-task-1"


def _seed(tmp_path, *, with_ai: bool = True) -> Storage:
    store = Storage(str(tmp_path / "tasks.db"))
    store.save_task(
        TASK_ID,
        {
            "task_id": TASK_ID,
            "status": "done",
            "target": ALLOWED,
            "mode": "p",
            "started_at": 1.0,
            "finished_at": 2.0,
            "duration": 1.0,
            "request_count": 9,
            "result_count": 2,
            "confirmed_count": 1,
            "unknown_count": 1,
            "safe_count": 0,
        },
    )
    store.save_results(TASK_ID, [dict(row) for row in ROWS])
    if with_ai:
        store.save_ai_analysis(
            TASK_ID,
            "report",
            {
                "schema_version": "ai_envelope_v1",
                "feature": "report",
                "task_id": TASK_ID,
                "status": "ready",
                "enabled": True,
                "model": "mock-model",
                "prompt_version": "report-v2.0.0",
                "sections": [{"type": "narrative", "markdown": "mock"}],
                "disclaimer": "AI 建议，仅供参考；不构成三态判定。",
            },
        )
    return store


@pytest.fixture
def ctx(tmp_path):
    store = _seed(tmp_path)
    return mcp_tools.ToolContext(
        storage=store,
        orchestrator=_FakeOrchestrator(),
        allow_scan=True,
        allow_targets=(ALLOWED,),
    )


# ── 显式注解与参数说明 ───────────────────────────────────────────────────────


def test_annotations_are_explicit_and_consistent():
    assert {spec.name for spec in mcp_tools.TOOL_SPECS} == set(EXPECTED_ANNOTATIONS)
    for spec in mcp_tools.TOOL_SPECS:
        expected = EXPECTED_ANNOTATIONS[spec.name]
        annotations = spec.annotations
        assert (
            annotations.read_only_hint,
            annotations.destructive_hint,
            annotations.idempotent_hint,
            annotations.open_world_hint,
        ) == expected, spec.name
        assert annotations.to_dict() == {
            "readOnlyHint": expected[0],
            "destructiveHint": expected[1],
            "idempotentHint": expected[2],
            "openWorldHint": expected[3],
        }
        assert annotations.read_only_hint is spec.read_only


def test_parameter_description_coverage_100_percent():
    for spec in mcp_tools.TOOL_SPECS:
        assert spec.title.strip() and spec.description.strip(), spec.name
        properties = spec.input_schema.get("properties") or {}
        for key, rule in properties.items():
            description = rule.get("description")
            assert isinstance(description, str) and description.strip(), "%s.%s 缺少参数描述" % (spec.name, key)
            assert rule.get("type") in ("string", "integer", "boolean"), "%s.%s 缺少参数类型" % (spec.name, key)
        for required in spec.input_schema.get("required") or []:
            assert required in properties, "%s 的必填参数 %s 未声明" % (spec.name, required)
        assert spec.output_schema.get("type") == "object" and spec.output_schema.get("properties"), spec.name


def test_dynamic_tool_specs_keep_contract_fields(ctx):
    specs = {spec.name: spec for spec in mcp_tools.tool_specs(ctx)}
    assert "当前状态：已开启" in specs["submit_scan"].description
    original = mcp_tools.TOOL_SPECS_BY_NAME["submit_scan"]
    assert specs["submit_scan"].annotations == original.annotations
    assert specs["submit_scan"].output_schema == original.output_schema


# ── 全部工具的真实输出过 output_schema 校验 ────────────────────────────────────


def _real_outputs(ctx, monkeypatch):
    import core.fingerprint as fp_mod
    import core.http as http_mod
    import core.session as session_mod

    class _Session:
        def __init__(self, timeout=8):
            self.timeout = timeout

        def close(self):
            pass

    class _Fp:
        cms = "ruoyi"
        version = "4.8.0"
        confidence = 0.97
        matched = ["title", "logo"]

    monkeypatch.setattr(session_mod, "SessionManager", lambda timeout=8: _Session(timeout))
    monkeypatch.setattr(fp_mod, "detect_cms", lambda target, session: _Fp())
    monkeypatch.setattr(fp_mod, "detect_waf", lambda target, session: {"waf": "none", "display": "未识别"})
    monkeypatch.setattr(http_mod, "preflight", lambda target, timeout=5.0: (True, "http", "OK"))

    calls = [
        ("list_plugins", {}),
        ("get_capabilities", {}),
        ("list_tasks", {}),
        ("list_reports", {}),
        ("get_task", {"task_id": TASK_ID}),
        ("get_results", {"task_id": TASK_ID}),
        ("get_report", {"task_id": TASK_ID}),
        ("get_ai_analysis", {"task_id": TASK_ID, "feature": "report"}),
        ("plan_rescan", {"task_id": TASK_ID}),
        ("fingerprint", {"target": ALLOWED, "timeout": 2}),
        ("probe", {"target": ALLOWED, "timeout": 2}),
        ("submit_scan", {"target": ALLOWED, "mode": "p"}),
    ]
    return {name: mcp_tools.call_tool(ctx, name, arguments) for name, arguments in calls}


def test_all_real_tool_outputs_pass_output_schema(ctx, monkeypatch, tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    outputs = _real_outputs(ctx, monkeypatch)
    assert set(outputs) == {spec.name for spec in mcp_tools.TOOL_SPECS}
    for spec in mcp_tools.TOOL_SPECS:
        jsonschema.validate(instance=outputs[spec.name], schema=spec.output_schema)

    # get_ai_analysis 的 disabled 形状（缺记录时字段更少）也必须通过 schema
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir(parents=True, exist_ok=True)
    empty_store = _seed(tmp_path=empty_dir, with_ai=False)
    empty_ctx = mcp_tools.ToolContext(storage=empty_store)
    disabled = mcp_tools.call_tool(empty_ctx, "get_ai_analysis", {"task_id": TASK_ID})
    assert disabled["status"] == "disabled" and disabled["analysis"] is None
    jsonschema.validate(instance=disabled, schema=mcp_tools.TOOL_SPECS_BY_NAME["get_ai_analysis"].output_schema)


# ── 错误负载固定只含 code / message / hint ───────────────────────────────────


def _assert_error_payload(exc: mcp_tools.ToolError) -> dict:
    payload = exc.to_payload()
    assert set(payload) == {"error"}
    error = payload["error"]
    assert set(error) == {"code", "message", "hint"}
    for key in ("code", "message", "hint"):
        assert isinstance(error[key], str) and error[key].strip(), key
    return error


def test_error_payload_contains_only_code_message_hint(ctx, monkeypatch):
    cases = [
        (ctx, "no_such_tool", {}),
        (ctx, "get_task", {}),
        (ctx, "get_task", {"task_id": TASK_ID, "status": "done"}),
        (ctx, "get_task", {"task_id": 123}),
        (ctx, "get_task", {"task_id": "ghost-task"}),
        (ctx, "submit_scan", {"target": ALLOWED, "mode": "zzz"}),
        (ctx, "probe", {"target": ALLOWED, "timeout": 99}),
        (ctx, "probe", {"target": "ftp://example.com/"}),
        (ctx, "fingerprint", {"target": "http://user:pass@127.0.0.1:18080/"}),
    ]
    for context, name, arguments in cases:
        with pytest.raises(mcp_tools.ToolError) as excinfo:
            mcp_tools.call_tool(context, name, arguments)
        _assert_error_payload(excinfo.value)

    # 凭据值不得出现在任何错误字段
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "submit_scan", {"target": ALLOWED, "api_key": "sk-contract-secret"})
    error = _assert_error_payload(excinfo.value)
    assert error["code"] == "credentials_not_accepted"
    assert "sk-contract-secret" not in json.dumps(error, ensure_ascii=False)

    # 非对象参数
    with pytest.raises(mcp_tools.ToolError) as excinfo:
        mcp_tools.call_tool(ctx, "list_tasks", ["bad"])
    _assert_error_payload(excinfo.value)

    # 默认关闭 / 白名单外 / 编排器不可用
    for context, expected_code in (
        (mcp_tools.ToolContext(storage=ctx.storage), "scan_disabled"),
        (
            mcp_tools.ToolContext(
                storage=ctx.storage, allow_scan=True, allow_targets=(), orchestrator=_FakeOrchestrator()
            ),
            "target_not_allowed",
        ),
        (
            mcp_tools.ToolContext(storage=ctx.storage, allow_scan=True, allow_targets=(ALLOWED,), orchestrator=None),
            "scan_unavailable",
        ),
    ):
        with pytest.raises(mcp_tools.ToolError) as excinfo2:
            mcp_tools.call_tool(context, "submit_scan", {"target": ALLOWED})
        error = _assert_error_payload(excinfo2.value)
        assert error["code"] == expected_code

    # 内部异常细节（路径 / 堆栈）不得外泄
    import core.fingerprint as fp_mod
    import core.session as session_mod

    class _Session:
        def close(self):
            pass

    monkeypatch.setattr(session_mod, "SessionManager", lambda timeout=8: _Session())

    def _boom(target, session):
        raise RuntimeError("internal path C:/secret/config.yml Traceback")

    monkeypatch.setattr(fp_mod, "detect_cms", _boom)
    with pytest.raises(mcp_tools.ToolError) as excinfo3:
        mcp_tools.call_tool(ctx, "fingerprint", {"target": ALLOWED})
    error = _assert_error_payload(excinfo3.value)
    assert error["code"] == "probe_failed"
    joined = json.dumps(error, ensure_ascii=False)
    assert "C:/secret" not in joined and "Traceback" not in joined


# ── 工具声明 token 预算 ──────────────────────────────────────────────────────


def test_tool_declaration_token_budget():
    used = mcp_tools.estimate_tool_declaration_tokens()
    assert used > 0
    assert used <= mcp_tools.TOOL_DECLARATION_TOKEN_BUDGET, "工具声明 token 超预算：%d > %d" % (
        used,
        mcp_tools.TOOL_DECLARATION_TOKEN_BUDGET,
    )
    assert mcp_tools.TOOL_DECLARATION_TOKEN_BUDGET <= 6000
