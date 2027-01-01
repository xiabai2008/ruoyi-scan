# v2.6 WP-I：AI 独立路由（状态 / 侧车读取 / 触发 / 模式开关 / 预检 / 回退）

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from api.deps import get_registry, get_storage
from config.ai_settings import PROFILE_NAMES
from core.storage import Storage
from core.task_registry import TaskRegistry

router = APIRouter(tags=["AI 辅助（可选）"])

_PREFLIGHT_FEATURE = "ai_mode_preflight"
_PREFLIGHT_PROMPT = "你是连通性检查助手，请只回复 OK。"


def _lazy_bootstrap() -> Any:
    from lib import ai_bootstrap

    return ai_bootstrap


def _require_admin(request: Request) -> Optional[JSONResponse]:
    scope = getattr(request.state, "api_scope", None)
    if scope is not None and scope != "admin":
        return JSONResponse(status_code=403, content={"detail": "权限不足：需要 admin 权限"})
    return None


def _valid_http_url(url: str) -> bool:
    """只接受 http/https 且带主机名的端点（与引擎侧同口径，不在此处 import lib.ai_*）。"""
    try:
        parts = urlsplit(str(url or "").strip())
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)


def _reject_key_fields(body: Any) -> Optional[JSONResponse]:
    if isinstance(body, dict):
        for secret_key in ("api_key", "apikey", "key", "secret", "token"):
            if secret_key in body:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_request",
                        "detail": "API 不接收 Key；请用环境变量或 ~/.ruoyi-scan/ai.key",
                    },
                )
    return None


def _map_preflight_reason(raw: str) -> str:
    if raw in ("disabled_by_kill_switch", "kill_switch"):
        return "kill_switch"
    if raw in ("not_configured", "missing_key", "invalid_config"):
        return "not_configured"
    if raw in ("auth_error", "model_not_found", "network_error", "timeout", "http_error", "invalid_config"):
        return "connectivity_failed"
    if raw == "budget_exhausted":
        return "budget_exhausted"
    if raw in ("refused", "invalid_output", "empty_output", "internal_error"):
        return "preflight_failed"
    return raw or "preflight_failed"


def _last_preflight(storage: Optional[Storage]) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[float]]:
    if storage is None:
        return None, None, None
    try:
        rows = storage.list_ai_audit(feature=_PREFLIGHT_FEATURE, limit=1)
    except Exception:  # noqa: BLE001
        return None, None, None
    if not rows:
        return None, None, None
    row = rows[0]
    ts = row.get("ts")
    if row.get("status") == "ok" and not row.get("error"):
        return row, None, ts
    reason = str(row.get("error") or "preflight_failed")
    return row, reason, ts


def _record_preflight(
    storage: Optional[Storage],
    *,
    ok: bool,
    reason: str = "",
    model: str = "",
    profile: str = "",
    provider: str = "",
    latency_ms: int = 0,
    task_id: str = "",
) -> None:
    if storage is None:
        return
    try:
        storage.save_ai_audit(
            {
                "ts": time.time(),
                "task_id": task_id,
                "feature": _PREFLIGHT_FEATURE,
                "provider": provider,
                "profile": profile,
                "model": model,
                "prompt_version": "preflight-v1.0.0",
                "data_level": "redacted",
                "input_tokens": 0,
                "output_tokens": 0,
                "latency_ms": latency_ms,
                "cache_hit": False,
                "error": "" if ok else reason,
                "refusal": False,
                "fallback": not ok,
                "status": "ok" if ok else "degraded",
                "http_status": None,
                "attempts": 1,
            }
        )
    except Exception:  # noqa: BLE001
        pass


def _build_status(storage: Optional[Storage]) -> Dict[str, Any]:
    """构造 /api/ai/status 响应；零配置不加载网关、不联网、不报错。"""
    base = _lazy_bootstrap().status_summary()
    last_row, fail_reason, last_ts = _last_preflight(storage)
    kill = bool(base.get("hard_disabled"))
    features = dict(base.get("features") or {})
    reason = base.get("reason")
    if kill:
        state = "off"
        reason = "disabled_by_kill_switch"
    elif not base.get("enabled") or not features.get("orchestrator"):
        state = "off"
    elif not base.get("configured"):
        state = "on_degraded"
        reason = base.get("reason") or "not_configured"
    elif fail_reason:
        state = "on_degraded"
        reason = fail_reason
    else:
        state = "on"
        reason = None
    orchestrator = {
        "state": state,
        "intent": bool(features.get("orchestrator")),
        "enabled": bool(base.get("enabled")),
        "configured": bool(base.get("configured")),
        "effective_mode": "pipeline",  # M1：编排循环（WP-J）未纳入本阶段；开关仅控制 AI 增强意图/预检
        "reason": reason,
        "last_check": last_ts,
        "last_check_ok": bool(last_row and last_row.get("status") == "ok" and not fail_reason),
        "model": base.get("model", ""),
        "tool_calling": None,
        "budget": {
            "budget_tokens": base.get("budget_tokens", 0),
            "max_calls": base.get("max_calls", 0),
            "timeout_sec": base.get("timeout_sec", 0),
        },
        "steps": None,
    }
    out = dict(base)
    out["reason"] = reason if reason is not None else base.get("reason")
    out["orchestrator"] = orchestrator
    return out


@router.get("/ai/status", summary="AI 可选能力状态（不联网）")
def get_ai_status(request: Request, storage: Storage = Depends(get_storage)) -> Dict[str, Any]:
    return _build_status(storage)


@router.post("/ai/mode", summary="切换 AI 增强模式意图（不接收 Key）")
def post_ai_mode(request: Request, body: dict, storage: Storage = Depends(get_storage)):
    guard = _require_admin(request)
    if guard is not None:
        return guard
    if not isinstance(body, dict):
        return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": "body 必须为 JSON 对象"})
    for secret_key in ("api_key", "apikey", "key", "secret", "token"):
        if secret_key in body:
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_request", "detail": "API 不接收 Key；请用环境变量或 ~/.ruoyi-scan/ai.key"},
            )
    enabled = body.get("enabled")
    orchestrator = body.get("orchestrator")
    if enabled is not None and not isinstance(enabled, bool):
        return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": "enabled 必须为 bool"})
    if orchestrator is not None and not isinstance(orchestrator, bool):
        return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": "orchestrator 必须为 bool"})
    if enabled is None and orchestrator is None:
        return JSONResponse(
            status_code=400, content={"error": "invalid_request", "detail": "需要 enabled 或 orchestrator"}
        )
    from lib.ai_config import resolve_ai_config, update_user_config_fields

    cfg = resolve_ai_config(None)
    if cfg.hard_disabled:
        return JSONResponse(
            status_code=409,
            content={
                "error": "ai_disabled",
                "hint": "AI 被 kill switch 强制关闭（--ai-disabled / RUOYI_AI_DISABLED=1）",
            },
        )
    updates: Dict[str, Any] = {}
    feature_updates: Dict[str, bool] = {}
    if enabled is not None:
        updates["enabled"] = enabled
        if enabled and orchestrator is None:
            feature_updates["orchestrator"] = True
        if enabled is False:
            feature_updates["orchestrator"] = False
    if orchestrator is not None:
        feature_updates["orchestrator"] = orchestrator
        if orchestrator and enabled is None:
            updates["enabled"] = True
    try:
        update_user_config_fields(updates, features=feature_updates or None)
    except OSError:
        return JSONResponse(status_code=500, content={"error": "write_failed", "detail": "写入用户配置失败"})
    return _build_status(storage)


_CREDENTIAL_FIELD_NAMES = ("api_key", "apikey", "key", "secret", "token")


def _reject_credential_fields(body: Any) -> Optional[JSONResponse]:
    """递归拒绝任何看起来像凭据的字段（Key 只经环境变量或本机密钥文件）。"""
    if isinstance(body, dict):
        for name, value in body.items():
            if str(name).lower() in _CREDENTIAL_FIELD_NAMES:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_request",
                        "detail": "API 不接收 Key；请用环境变量或 ~/.ruoyi-scan/ai.key",
                    },
                )
            if _reject_credential_fields(value) is not None:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_request",
                        "detail": "API 不接收 Key；请用环境变量或 ~/.ruoyi-scan/ai.key",
                    },
                )
    elif isinstance(body, list):
        for item in body:
            if _reject_credential_fields(item) is not None:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_request",
                        "detail": "API 不接收 Key；请用环境变量或 ~/.ruoyi-scan/ai.key",
                    },
                )
    return None


def _provider_payload() -> Dict[str, Any]:
    """供应商目录（纯数据，不含任何凭据）。"""
    from config.ai_providers import API_FORMATS as _API_FORMATS
    from config.ai_providers import provider_catalog

    return {"providers": provider_catalog(), "api_formats": list(_API_FORMATS)}


@router.get("/ai/providers", summary="AI 供应商目录（引擎真实支持的协议与端点）")
def get_ai_providers() -> Dict[str, Any]:
    return _provider_payload()


def _safe_key_file(raw: Any) -> Tuple[Optional[str], Optional[str]]:
    """校验密钥文件路径：只允许 ~/.ruoyi-scan 目录下的文件。返回 (路径, 错误说明)。"""
    if raw is None:
        return "~/.ruoyi-scan/ai.key", None
    text = str(raw).strip()
    if not text:
        return "~/.ruoyi-scan/ai.key", None
    candidate = Path(text).expanduser()
    try:
        candidate = candidate.resolve()
    except OSError:
        return None, "密钥文件路径无法解析"
    root = (Path.home() / ".ruoyi-scan").resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return None, "密钥文件必须位于 ~/.ruoyi-scan 目录内"
    return text, None


@router.post("/ai/config", summary="写入 AI 非密配置（供应商/端点/模型/协议；不接收 Key）")
def post_ai_config(request: Request, body: dict, storage: Storage = Depends(get_storage)):
    """桌面端「一键开启枚依助手」用的写配置入口。

    - 只写非密字段（provider / base_url / model / api_format / 档位）；
    - Key 由桌面端本地写入 ~/.ruoyi-scan/ai.key，本接口只登记**文件引用**；
    - 配置每次请求现读引擎（resolve_ai_config），因此不需要重启引擎进程。
    """
    guard = _require_admin(request)
    if guard is not None:
        return guard
    if not isinstance(body, dict):
        return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": "body 必须为 JSON 对象"})
    cred_guard = _reject_credential_fields(body)
    if cred_guard is not None:
        return cred_guard

    from config.ai_providers import API_FORMATS as _API_FORMATS
    from config.ai_providers import get_provider

    base_url = str(body.get("base_url") or "").strip().rstrip("/")
    if not base_url:
        return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": "缺少 base_url"})
    if not _valid_http_url(base_url):
        return JSONResponse(
            status_code=400, content={"error": "invalid_request", "detail": "base_url 必须是 http/https 地址"}
        )
    model = str(body.get("model") or "").strip()
    if not model:
        return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": "缺少 model"})

    provider_id = str(body.get("provider") or "").strip()
    provider_meta = get_provider(provider_id) if provider_id else {}
    api_format = str(body.get("api_format") or provider_meta.get("api_format") or "openai").strip().lower()
    if api_format not in _API_FORMATS:
        return JSONResponse(
            status_code=400,
            content={
                "error": "invalid_request",
                "detail": "api_format 仅支持 %s" % "/".join(_API_FORMATS),
            },
        )
    profile = str(body.get("profile") or provider_meta.get("profile") or "fast").strip()
    if profile not in PROFILE_NAMES:
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_request", "detail": "profile 必须是 %s 之一" % "/".join(PROFILE_NAMES)},
        )
    key_file, key_err = _safe_key_file(body.get("api_key_file"))
    if key_err:
        return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": key_err})

    enabled = body.get("enabled")
    if enabled is None:
        enabled = True
    if not isinstance(enabled, bool):
        return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": "enabled 必须为 bool"})
    orchestrator = body.get("orchestrator")
    if orchestrator is None:
        orchestrator = bool(enabled)
    if not isinstance(orchestrator, bool):
        return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": "orchestrator 必须为 bool"})

    from lib.ai_config import resolve_ai_config, update_user_config_fields, update_user_profile_fields

    cfg = resolve_ai_config(None)
    if cfg.hard_disabled:
        return JSONResponse(
            status_code=409,
            content={
                "error": "ai_disabled",
                "hint": "AI 被 kill switch 强制关闭（--ai-disabled / RUOYI_AI_DISABLED=1）",
            },
        )
    try:
        update_user_profile_fields(
            profile,
            {
                "base_url": base_url,
                "model": model,
                "provider": provider_id or "openai-compatible",
                "api_format": api_format,
                "api_key_file": key_file,
            },
        )
        update_user_config_fields(
            {"enabled": bool(enabled)},
            features={"orchestrator": bool(orchestrator)},
        )
    except OSError:
        return JSONResponse(status_code=500, content={"error": "write_failed", "detail": "写入用户配置失败"})
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": str(exc)})
    # 非密配置保存成功后清掉上次的运行时失败标记：用户更新配置后立即重新评估，
    # 下次模型调用成功也会自动清除。纯内存标记操作，不发起模型请求。
    agent_rt = getattr(request.app.state, "agent_runtime", None)
    reset_err = getattr(agent_rt, "reset_runtime_error", None)
    if callable(reset_err):
        reset_err()
    return _build_status(storage)


def _disabled_response(runtime: Any, feature: str) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={
            "error": "ai_disabled",
            "hint": "AI 未启用或未配置完成（可选）；可运行 --ai-setup 启用",
            "reason": runtime.reason,
        },
    )


def _make_runtime(feature: str, storage: Storage, *, explicit: bool = False, task_id: str = "") -> Any:
    bootstrap = _lazy_bootstrap()
    runtime = bootstrap.resolve_runtime(None, feature=feature, explicit=explicit)
    runtime.audit_callback = storage.save_ai_audit
    return runtime


def _load_task_results(storage: Storage, task_id: str) -> List[Dict[str, Any]]:
    try:
        results = storage.get_results(task_id)
    except Exception:  # noqa: BLE001
        results = []
    return results if isinstance(results, list) else []


def _triage_api(task_id: str, storage: Storage, *, force: bool = False) -> Any:
    from lib.ai_triage import execute_triage

    runtime = _make_runtime("triage", storage, explicit=False, task_id=task_id)
    if runtime.status != "ready":
        return _disabled_response(runtime, "triage")
    if not force:
        cached = storage.get_ai_analysis(task_id, "triage")
        if isinstance(cached, dict):
            return cached
    raw_results = [r for r in _load_task_results(storage, task_id) if isinstance(r, dict)]
    _report, envelope, _errors, _version = execute_triage(raw_results, runtime, task_id=task_id)
    storage.save_ai_analysis(task_id, "triage", envelope)
    return envelope


def _report_api(task_id: str, storage: Storage, lang: str = "zh", *, force: bool = False) -> Any:
    from lib import ai_report

    runtime = _make_runtime("report", storage, explicit=False, task_id=task_id)
    if runtime.status != "ready":
        return _disabled_response(runtime, "report")
    normalized_lang = "en" if str(lang).lower() == "en" else "zh"
    if not force:
        cached = storage.get_ai_analysis(task_id, "report")
        if isinstance(cached, dict):
            sections = cached.get("sections") or []
            if sections and isinstance(sections[0], dict) and sections[0].get("lang") == normalized_lang:
                return cached
    raw_results = _load_task_results(storage, task_id)
    task = storage.get_task(task_id) or {}
    dist = {"high": 0, "medium": 0, "low": 0, "total": 0}
    for r in raw_results:
        if not isinstance(r, dict) or r.get("status") != "CONFIRMED":
            continue
        sev = str(r.get("severity", "low")).lower()
        if sev in ("high", "medium", "low"):
            dist[sev] += 1
        dist["total"] += 1
    report_dict = {
        "target": str(task.get("target", "") or ""),
        "scan_time": str(task.get("started_at", "") or ""),
        "duration_sec": task.get("duration", 0),
        "request_count": task.get("request_count", 0),
        "mode": str(task.get("mode", "") or ""),
        "meta": task.get("meta") if isinstance(task.get("meta"), dict) else {},
        "fingerprint": task.get("fingerprint") if isinstance(task.get("fingerprint"), dict) else {},
        "version_matrix": task.get("version_matrix") if isinstance(task.get("version_matrix"), list) else [],
        "blocked": task.get("blocked") if isinstance(task.get("blocked"), dict) else {},
        "waf": task.get("waf") if isinstance(task.get("waf"), dict) else {},
        "coverage": task.get("coverage") if isinstance(task.get("coverage"), dict) else {},
        "risk_distribution": dist,
        "vuln_count": dist["total"],
        "results": raw_results,
    }
    _analysis, envelope, _structured = ai_report._generate_report_v2(
        report_dict, normalized_lang, runtime, task_id=task_id
    )
    storage.save_ai_analysis(task_id, "report", envelope)
    return envelope


@router.post("/scan/{task_id}/ai/analysis", summary="触发 AI 侧车分析（triage/report）")
def post_ai_analysis(
    task_id: str,
    request: Request,
    body: Optional[dict] = None,
    storage: Storage = Depends(get_storage),
):
    guard = _reject_key_fields(body)
    if guard is not None:
        return guard
    payload = body if isinstance(body, dict) else {}
    feature = str(payload.get("feature") or "triage").lower()
    force = bool(payload.get("force", False))
    if feature in ("triage", "unknown_triage"):
        return _triage_api(task_id, storage, force=force)
    if feature == "report":
        return _report_api(task_id, storage, lang=str(payload.get("lang") or "zh"), force=force)
    return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": "feature 仅支持 triage/report"})


@router.post("/scan/{task_id}/ai/analyze", summary="触发 AI 报告解读（WP-C：lang/force，缓存优先）")
def post_ai_analyze(
    task_id: str,
    request: Request,
    body: Optional[dict] = None,
    storage: Storage = Depends(get_storage),
):
    guard = _reject_key_fields(body)
    if guard is not None:
        return guard
    payload = body if isinstance(body, dict) else {}
    feature = str(payload.get("feature") or "report").lower()
    force = bool(payload.get("force", False))
    if feature == "triage":
        return _triage_api(task_id, storage, force=force)
    if feature != "report":
        return JSONResponse(
            status_code=400, content={"error": "invalid_request", "detail": "feature 仅支持 triage/report"}
        )
    return _report_api(task_id, storage, lang=str(payload.get("lang") or "zh"), force=force)


@router.post("/scan/{task_id}/ai/triage", summary="触发 AI UNKNOWN 分流（独立侧车）")
def post_ai_triage(
    task_id: str, request: Request, body: Optional[dict] = None, storage: Storage = Depends(get_storage)
):
    guard = _reject_key_fields(body)
    if guard is not None:
        return guard
    return _triage_api(task_id, storage)


@router.post("/scan/{task_id}/ai/report", summary="触发 AI 报告解读（独立侧车）")
def post_ai_report(
    task_id: str,
    request: Request,
    body: Optional[dict] = None,
    storage: Storage = Depends(get_storage),
):
    guard = _reject_key_fields(body)
    if guard is not None:
        return guard
    lang = "zh"
    force = False
    if isinstance(body, dict):
        lang = str(body.get("lang") or "zh")
        force = bool(body.get("force", False))
    return _report_api(task_id, storage, lang=lang, force=force)


@router.post("/scan/{task_id}/ai/export", summary="导出独立增强版 HTML（不覆盖基础报告）")
def post_ai_export(
    task_id: str,
    request: Request,
    body: Optional[dict] = None,
    storage: Storage = Depends(get_storage),
    registry: TaskRegistry = Depends(get_registry),
):
    guard = _reject_key_fields(body)
    if guard is not None:
        return guard
    from api.routes.report import _find_report_file
    from lib import ai_render

    envelope = storage.get_ai_analysis(task_id, "report")
    if not isinstance(envelope, dict):
        return JSONResponse(
            status_code=409,
            content={"error": "ai_analysis_missing", "hint": "请先触发 AI 报告解读（POST /api/scan/{id}/ai/analyze）"},
        )
    base_path = ""
    try:
        base_path = _find_report_file(task_id, "html", registry)
    except Exception:  # noqa: BLE001
        base_path = ""
    stem = "report"
    written = ""
    base_html = ""
    if base_path:
        p = Path(base_path)
        stem = p.stem
        try:
            base_html = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            base_html = ""
        written = ai_render.export_enhanced_html(str(p.parent), envelope, stem=stem)
    html = ai_render.render_enhanced_html(base_html, envelope)
    if written:
        try:
            html = Path(written).read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
    return {
        "task_id": task_id,
        "filename": "%s.ai.html" % stem,
        "html": html,
        "written_path": written,
        "base_report_untouched": True,
    }


@router.get("/scan/{task_id}/ai/analysis", summary="读取 AI 侧车信封（未启用返回 disabled 信封）")
def get_ai_analysis(
    task_id: str,
    request: Request,
    storage: Storage = Depends(get_storage),
) -> Dict[str, Any]:
    feature = str(request.query_params.get("feature") or "").strip()
    stored = None
    try:
        stored = storage.get_ai_analysis(task_id, feature or None)
    except Exception:  # noqa: BLE001
        stored = None
    if isinstance(stored, dict):
        return stored
    from lib import ai_render

    runtime = _make_runtime(feature or "analysis", storage, explicit=False, task_id=task_id)
    # 未启用/未配置但未显式请求分析：统一返回同构 disabled 信封（§13.2）
    if runtime.status == "ready":
        status, reason = "disabled", "not_requested"
    elif runtime.reason == "disabled_by_kill_switch":
        status, reason = "disabled", "disabled_by_kill_switch"
    else:
        status, reason = "disabled", "disabled_by_config"
    return ai_render.envelope_from_runtime(
        runtime,
        feature=feature or "analysis",
        task_id=task_id,
        prompt_version="",
        status=status,
        reason=reason,
    )


@router.post("/ai/preflight", summary="AI 连通性预检（极小 prompt）")
def post_ai_preflight(storage: Storage = Depends(get_storage)) -> Dict[str, Any]:
    bootstrap = _lazy_bootstrap()
    runtime = bootstrap.resolve_runtime(None, feature="orchestrator", explicit=True)
    cfg = runtime.config
    if cfg.hard_disabled:
        _record_preflight(
            storage, ok=False, reason="kill_switch", model=cfg.model, profile=cfg.profile, provider=cfg.provider
        )
        return {
            "ok": False,
            "reason": "kill_switch",
            "detail": "disabled_by_kill_switch",
            "status": _build_status(storage),
        }
    if runtime.status != "ready":
        reason = _map_preflight_reason(str(runtime.reason or "not_configured"))
        _record_preflight(storage, ok=False, reason=reason, model=cfg.model, profile=cfg.profile, provider=cfg.provider)
        return {"ok": False, "reason": reason, "detail": runtime.reason, "status": _build_status(storage)}
    runtime.audit_callback = storage.save_ai_audit
    gateway = runtime.make_gateway(task_id="")
    if gateway is None:
        _record_preflight(
            storage, ok=False, reason="preflight_failed", model=cfg.model, profile=cfg.profile, provider=cfg.provider
        )
        return {
            "ok": False,
            "reason": "preflight_failed",
            "detail": "missing_dependency",
            "status": _build_status(storage),
        }
    prompt = _PREFLIGHT_PROMPT
    try:
        prompts = bootstrap.load_ai_module("prompts")
        if prompts is not None:
            tmpl = prompts.try_load_prompt("preflight")
            if tmpl is not None:
                prompt = tmpl.text
    except Exception:  # noqa: BLE001
        pass
    result = gateway.complete(
        [{"role": "user", "content": prompt}],
        feature="preflight",
        prompt_version="preflight-v1.0.0",
        max_tokens=256,
        deadline_sec=min(max(cfg.deadline_sec or 30.0, 30.0), 60.0),
    )
    if result.ok and result.content.strip():
        _record_preflight(
            storage,
            ok=True,
            model=cfg.model,
            profile=cfg.profile,
            provider=cfg.provider,
            latency_ms=result.latency_ms,
        )
        return {
            "ok": True,
            "latency_ms": result.latency_ms,
            "model": cfg.model,
            "status": _build_status(storage),
        }
    raw_error = result.error if not result.ok else "empty_output"
    mapped = _map_preflight_reason(raw_error or "preflight_failed")
    _record_preflight(
        storage,
        ok=False,
        reason=mapped,
        model=cfg.model,
        profile=cfg.profile,
        provider=cfg.provider,
        latency_ms=result.latency_ms,
    )
    return {"ok": False, "reason": mapped, "detail": raw_error, "status": _build_status(storage)}


@router.post("/scan/{task_id}/ai/fallback", summary="切回传统流水线（关闭本次 AI 调度）")
def post_ai_fallback(task_id: str, storage: Storage = Depends(get_storage)):
    bootstrap = _lazy_bootstrap()
    runtime = bootstrap.resolve_runtime(None, feature="orchestrator", explicit=False)
    if runtime.status == "disabled" and runtime.reason in (
        "disabled_by_kill_switch",
        "disabled_by_config",
        "feature_disabled",
    ):
        return JSONResponse(
            status_code=409,
            content={"error": "ai_disabled", "hint": "AI 未启用；扫描默认走传统流水线"},
        )
    if runtime.status == "not_configured":
        return JSONResponse(
            status_code=409,
            content={"error": "ai_disabled", "hint": "AI 未配置完成（可选）；扫描默认走传统流水线"},
        )
    try:
        storage.save_ai_audit(
            {
                "ts": time.time(),
                "task_id": task_id,
                "feature": "ai_mode_fallback",
                "provider": runtime.config.provider,
                "profile": runtime.config.profile,
                "model": runtime.config.model,
                "prompt_version": "",
                "data_level": runtime.config.data_level,
                "input_tokens": 0,
                "output_tokens": 0,
                "latency_ms": 0,
                "cache_hit": False,
                "error": "user_fallback",
                "refusal": False,
                "fallback": True,
                "status": "fallback",
                "http_status": None,
                "attempts": 0,
            }
        )
    except Exception:  # noqa: BLE001
        pass
    return {
        "task_id": task_id,
        "effective_mode": "pipeline",
        "fallback": True,
        "reason": "user_fallback",
        "kept_results": True,
        "remaining_candidates": 0,
    }


__all__ = ["router"]
