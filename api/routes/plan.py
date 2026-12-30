"""v2.8：UNKNOWN 复扫规划 Web API（计划生成 + 落库读回）。

设计边界（与 CLI 共用同一套规则层）
===================================
- **排序与插件集合只由确定性规划器决定**：本模块不复制排序逻辑，直接复用
  `lib/rescan_planner.build_rescan_plan`；AI 说明由 `lib/ai_planner.execute_rescan_plan`
  附加（AI 只写 summary / 每步 rationale，改不了顺序、插件、参数、预期收益）。
- **AI 可选且默认关闭**：请求体不传 `with_ai` 时不触碰任何 AI 模块（零配置等价、
  0 次模型调用）。显式传 `with_ai=true` 但 AI 未配置/关闭/失败时，返回的仍是
  确定性计划，只是把 AI 状态标在 `ai` 字段里——不报错、不空计划。
- **落库**：确定性计划写 `rescan_plans` 表；AI 说明写既有 `ai_analyses` 侧车表
  （feature=rescan_plan），两者分离，读回时各自取回。
- **来源**：任务（读持久化 findings）或已有报告 JSON 文件（限定在当前工作目录内，
  拒绝路径穿越）。
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from api.deps import get_storage
from core.storage import Storage

router = APIRouter(tags=["复扫规划"])

PLAN_FEATURE = "rescan_plan"


def _reject_key_fields(body: Any) -> Optional[JSONResponse]:
    """与 AI 路由同一口径：API 不接收 Key。"""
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


def _resolve_report_path(raw: str) -> str:
    """把报告路径限制在工作目录内（拒绝 ../ 穿越与绝对路径逃逸）。"""
    path = str(raw or "").strip()
    if not path:
        raise HTTPException(status_code=400, detail="report_path 不能为空")
    if not path.lower().endswith(".json"):
        raise HTTPException(status_code=400, detail="report_path 必须是 .json 报告文件")
    base = os.path.realpath(os.getcwd())
    full = os.path.realpath(os.path.join(base, path))
    if full != base and not full.startswith(base + os.sep):
        raise HTTPException(status_code=400, detail="report_path 必须位于当前工作目录内")
    if not os.path.isfile(full):
        raise HTTPException(status_code=404, detail="报告文件不存在: %s" % path)
    return full


def _rows_from_report(path: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """读报告 JSON → (结果行, 来源元信息)。"""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="报告 JSON 解析失败: %s" % exc) from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="报告 JSON 顶层必须是对象")
    rows = data.get("results")
    rows = [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    meta = {
        "target": str(data.get("target", "") or ""),
        "mode": str(data.get("mode", "") or ""),
        "coverage": data.get("coverage") if isinstance(data.get("coverage"), dict) else None,
        "request_count": int(data.get("request_count", 0) or 0),
    }
    return rows, meta


def _rows_from_task(storage: Storage, task_id: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """读持久化任务结果 → (结果行, 来源元信息)。"""
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在: %s" % task_id)
    rows = storage.get_results(task_id)
    rows = [r for r in rows if isinstance(r, dict)]
    meta = {
        "target": str(task.get("target", "") or ""),
        "mode": str(task.get("mode", "") or ""),
        "coverage": task.get("coverage") if isinstance(task.get("coverage"), dict) else None,
        "request_count": int(task.get("request_count", 0) or 0),
    }
    return rows, meta


def _build_plan(
    rows: List[Dict[str, Any]],
    meta: Dict[str, Any],
    *,
    source: str,
    source_kind: str,
    with_ai: bool,
    task_id: str,
    storage: Optional[Storage],
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]], Dict[str, Any]]:
    """生成复扫计划（确定性优先，AI 说明可选）。

    返回 (plan, ai_envelope, ai_info)：
    - plan 永远是完整可用的确定性计划（AI 不可用时顺序与规则完全一致）；
    - ai_envelope 仅在 AI 参与时存在（供落库/读回）；
    - ai_info 描述 AI 状态，供前端标注「仅供参考」。
    """
    kwargs: Dict[str, Any] = {
        "target": meta.get("target", ""),
        "mode": meta.get("mode", ""),
        "source": source,
        "source_kind": source_kind,
        "coverage": meta.get("coverage"),
        "request_count": int(meta.get("request_count", 0) or 0),
    }

    if not with_ai:
        from lib import rescan_planner

        plan = rescan_planner.build_rescan_plan(rows, **kwargs)
        return (
            plan,
            None,
            {
                "enabled": False,
                "status": "disabled",
                "reason": "not_requested",
                "advisory": "确定性规则排序（未调用大模型）",
            },
        )

    # AI 路径：懒加载（api/ 层不得顶层 import lib.ai_*，见 scripts/check_ai_contract.py）
    from lib import ai_bootstrap

    planner_mod = ai_bootstrap.load_ai_module("planner")
    if planner_mod is None:
        from lib import rescan_planner

        plan = rescan_planner.build_rescan_plan(rows, **kwargs)
        return (
            plan,
            None,
            {
                "enabled": False,
                "status": "unavailable",
                "reason": "missing_dependency",
                "advisory": "确定性规则排序（未调用大模型）",
            },
        )

    # explicit=False：与既有 AI 路由同一口径——AI 只在用户全局启用且该功能开关打开时参与
    # （kill switch 仍然永远胜出）。AI 未启用/未配置时这里只得到降级状态，计划照常生成。
    runtime = ai_bootstrap.resolve_runtime(None, feature=PLAN_FEATURE, explicit=False)
    if storage is not None:
        try:
            runtime.audit_callback = storage.save_ai_audit
        except Exception:  # noqa: BLE001 - 审计写入失败不得影响计划生成
            pass

    plan, envelope, errors, _version = planner_mod.execute_rescan_plan(
        rows,
        runtime,
        task_id=task_id,
        **kwargs,
    )
    status = str(envelope.get("status") or "disabled")
    reason = envelope.get("reason")
    return (
        plan,
        envelope,
        {
            "enabled": bool(envelope.get("enabled")),
            "status": status,
            "reason": str(reason) if reason else "",
            "advisory": str(plan.get("advisory") or ""),
            "errors": list(errors or []),
            "model": str(envelope.get("model") or ""),
            "prompt_version": str(envelope.get("prompt_version") or ""),
            "disclaimer": str(envelope.get("disclaimer") or ""),
        },
    )


@router.post("/plan/rescan", summary="生成 UNKNOWN 复扫计划（确定性排序，AI 说明可选）")
def post_plan_rescan(
    request: Request,
    body: Optional[dict] = None,
    storage: Storage = Depends(get_storage),
):
    """对已有任务或报告生成复扫计划，并写入存储层。

    body: {"task_id": "...", "report_path": "reports/x.json", "with_ai": true}
    - task_id 与 report_path 至少给一个；
    - with_ai 默认 false（不触碰 AI 模块）；true 时 AI 不可用也返回确定性计划。
    """
    guard = _reject_key_fields(body)
    if guard is not None:
        return guard
    payload = body if isinstance(body, dict) else {}
    task_id = str(payload.get("task_id") or "").strip()
    report_path = str(payload.get("report_path") or "").strip()
    if not task_id and not report_path:
        raise HTTPException(status_code=400, detail="需要 task_id 或 report_path")
    with_ai = bool(payload.get("with_ai", False))

    if task_id:
        rows, meta = _rows_from_task(storage, task_id)
        source, source_kind = task_id, "task"
    else:
        full = _resolve_report_path(report_path)
        rows, meta = _rows_from_report(full)
        task_id = ""
        source, source_kind = report_path, "report"

    plan, envelope, ai_info = _build_plan(
        rows,
        meta,
        source=source,
        source_kind=source_kind,
        with_ai=with_ai,
        task_id=task_id,
        storage=storage,
    )

    # 落库：确定性计划进 rescan_plans；AI 说明进既有 ai_analyses 侧车表
    report_hash = str(plan.get("report_hash") or "")
    try:
        storage.save_rescan_plan(task_id, plan, source=source, report_hash=report_hash, envelope=envelope)
    except Exception:  # noqa: BLE001 - 落库失败不阻断计划返回
        pass
    if envelope is not None and task_id:
        try:
            storage.save_ai_analysis(task_id, PLAN_FEATURE, envelope)
        except Exception:  # noqa: BLE001
            pass

    return {
        "task_id": task_id,
        "source": source,
        "source_kind": source_kind,
        "plan": plan,
        "ai": ai_info,
        "generated_at": time.time(),
    }


@router.get("/plan/rescan", summary="读取已落库的复扫计划（按 task_id + 来源）")
def list_plan_rescan(
    request: Request,
    storage: Storage = Depends(get_storage),
):
    """读回落库计划。

    查询参数：
    - task_id：任务来源时给；
    - source：来源标识（任务来源=task_id，报告来源=报告相对路径）。
    """
    task_id = str(request.query_params.get("task_id") or "").strip()
    source = str(request.query_params.get("source") or "").strip()
    if not task_id and not source:
        raise HTTPException(status_code=400, detail="需要 task_id 或 source")
    return _read_plan(storage, task_id, source)


@router.get("/plan/rescan/{task_id}", summary="读取已落库的复扫计划（计划 + AI 说明）")
def get_plan_rescan(
    task_id: str,
    request: Request,
    storage: Storage = Depends(get_storage),
):
    """读回落库计划；AI 说明取自 ai_analyses 侧车（feature=rescan_plan）。"""
    source = str(request.query_params.get("source") or "").strip()
    return _read_plan(storage, task_id, source)


def _read_plan(storage: Storage, task_id: str, source: str) -> Dict[str, Any]:
    """读回落库计划 + AI 说明（任务来源读侧车表，报告来源读计划行自带信封）。"""
    stored = storage.get_rescan_plan(task_id, source)
    if not stored:
        raise HTTPException(status_code=404, detail="尚未生成该来源的复扫计划")
    plan = stored.get("plan") if isinstance(stored.get("plan"), dict) else {}
    # 任务来源：AI 说明读既有 ai_analyses 侧车（沿用 AI 侧车约定）；
    # 报告来源：无 task_id，AI 说明随计划存在 rescan_plans.envelope_json 里。
    envelope = storage.get_ai_analysis(task_id, PLAN_FEATURE) if task_id else None
    if not isinstance(envelope, dict):
        envelope = stored.get("envelope") if isinstance(stored.get("envelope"), dict) else None
    ai_info: Dict[str, Any] = {
        "enabled": False,
        "status": "disabled",
        "reason": "no_ai_explanation",
        "advisory": str(plan.get("advisory") or ""),
    }
    if isinstance(envelope, dict):
        ai_info = {
            "enabled": bool(envelope.get("enabled")),
            "status": str(envelope.get("status") or "disabled"),
            "reason": str(envelope.get("reason") or ""),
            "advisory": str(plan.get("advisory") or ""),
            "model": str(envelope.get("model") or ""),
            "prompt_version": str(envelope.get("prompt_version") or ""),
            "disclaimer": str(envelope.get("disclaimer") or ""),
            "ai_summary": str(plan.get("ai_summary") or ""),
        }
    return {
        "task_id": task_id,
        "source": stored.get("source", ""),
        "report_hash": stored.get("report_hash", ""),
        "created_at": stored.get("created_at"),
        "plan": plan,
        "ai": ai_info,
    }


__all__ = ["PLAN_FEATURE", "router"]
