"""WP-I 懒加载边界：只有用户显式进入 AI 分支/路由时才导入 lib.ai_* 重模块。

设计要点（§13.6）：
- main/cli/api/core 的模块顶层不得 import lib.ai_*；
- 缺可选包 / ImportError 被本模块捕获为 `unavailable`（reason=missing_dependency），
  主流程完全可用且无 traceback；
- 未启用 / 未配置 / kill switch 时不加载 gateway 等重模块，不发起任何请求。
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional

from lib.ai_config import AIConfig, resolve_ai_config

_AI_MODULE_NAMES = (
    "bootstrap",
    "config",
    "feedback",
    "gateway",
    "guard",
    "schemas",
    "prompts",
    "render",
    "setup",
    "triage",
    "report",
    "planner",
    "generator",
    "validate",
)


def load_ai_module(short_name: str) -> Any:
    """延迟导入 lib.ai_<name>；ImportError/加载失败返回 None（调用方走 unavailable 回退）。"""
    full_name = short_name if short_name.startswith("lib.") else "lib.ai_%s" % short_name
    try:
        return importlib.import_module(full_name)
    except ImportError:
        return None
    except Exception:  # noqa: BLE001 - 可选模块加载失败不得拖垮主流程
        return None


def load_gateway_module() -> Any:
    return load_ai_module("gateway")


@dataclass
class AIRuntime:
    """一次 AI 功能请求的运行时上下文（不发起网络，不泄露 Key）。"""

    config: AIConfig
    feature: str
    status: str  # disabled / not_configured / unavailable / ready
    reason: Optional[str]
    enabled: bool
    explicit: bool
    gateway_cls: Any = None
    warnings: List[str] = field(default_factory=list)
    audit_callback: Any = None

    @property
    def can_call_llm(self) -> bool:
        return self.status == "ready" and self.gateway_cls is not None

    def make_gateway(self, *, task_id: str = "") -> Any:
        """返回绑定了统一配置/预算/审计的 AIGateway；不可用时返回 None。"""
        if not self.can_call_llm:
            return None
        try:
            gateway = self.gateway_cls.from_config(self.config, task_id=task_id, feature=self.feature)
            if self.audit_callback is not None:
                gateway.audit_callback = self.audit_callback
            return gateway
        except Exception:  # noqa: BLE001
            return None


def resolve_runtime(
    cli_args: Any = None,
    feature: str = "",
    *,
    explicit: Optional[bool] = None,
    environ: Optional[Mapping[str, str]] = None,
    cwd: Optional[str] = None,
    home: Optional[str] = None,
    load_gateway: bool = True,
) -> AIRuntime:
    """解析配置并决定功能状态；仅在允许调用 LLM 时才尝试加载网关模块。"""
    cfg = resolve_ai_config(cli_args, environ, cwd=cwd, home=home)
    requested = bool(explicit) if explicit is not None else False
    cfg.explicit_request = requested
    allowed, reason = cfg.feature_allowed(feature or None, explicit=requested)
    if not allowed:
        status = _status_for_reason(reason)
        return AIRuntime(
            config=cfg,
            feature=feature,
            status=status,
            reason=reason,
            enabled=False if status == "disabled" else bool(cfg.enabled),
            explicit=requested,
            warnings=list(cfg.warnings),
        )
    gateway_cls = None
    if load_gateway:
        gateway_mod = load_gateway_module()
        if gateway_mod is None:
            return AIRuntime(
                config=cfg,
                feature=feature,
                status="unavailable",
                reason="missing_dependency",
                enabled=bool(cfg.enabled or requested),
                explicit=requested,
                warnings=list(cfg.warnings),
            )
        gateway_cls = getattr(gateway_mod, "AIGateway", None)
        if gateway_cls is None:
            return AIRuntime(
                config=cfg,
                feature=feature,
                status="unavailable",
                reason="missing_dependency",
                enabled=bool(cfg.enabled or requested),
                explicit=requested,
                warnings=list(cfg.warnings),
            )
    return AIRuntime(
        config=cfg,
        feature=feature,
        status="ready",
        reason=None,
        enabled=bool(cfg.enabled or requested),
        explicit=requested,
        gateway_cls=gateway_cls,
        warnings=list(cfg.warnings),
    )


def _status_for_reason(reason: str) -> str:
    if reason in ("disabled_by_kill_switch", "disabled_by_config", "feature_disabled"):
        return "disabled"
    if reason in ("not_configured", "missing_key", "invalid_config"):
        return "not_configured"
    return "disabled"


def explicit_ai_requested(args: Any) -> bool:
    """CLI 是否显式请求了 AI 功能（不导入任何 AI 重模块）。"""
    if args is None:
        return False
    for name in ("ai_triage", "ai_triage_llm", "ai_embed", "ai_rescan_plan", "with_ai_plan", "plan_step"):
        if getattr(args, name, False):
            return True
    if getattr(args, "ai_report", None):
        return True
    if getattr(args, "ai", None):
        return True
    return False


def status_summary(cli_args: Any = None, environ: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """非敏感状态摘要（供 /api/ai/status 与桌面端使用，不加载网关/不联网）。"""
    cfg = resolve_ai_config(cli_args, environ)
    summary = cfg.provider_summary()
    summary["triage_llm_enabled"] = bool(cfg.features.get("triage_llm", False))
    summary["status"] = (
        "disabled"
        if cfg.hard_disabled or (not cfg.enabled and not cfg.configured)
        else ("not_configured" if not cfg.configured else ("ready" if cfg.enabled else "disabled"))
    )
    if cfg.hard_disabled:
        summary["status"] = "disabled"
        summary["reason"] = "disabled_by_kill_switch"
    return summary


__all__ = [
    "AIRuntime",
    "explicit_ai_requested",
    "load_ai_module",
    "load_gateway_module",
    "resolve_runtime",
    "status_summary",
]
