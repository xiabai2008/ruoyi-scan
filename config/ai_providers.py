"""AI 供应商目录（纯数据，禁止在此导入任何 lib.ai_* 模块）。

为什么单独成文件
================
- 桌面端「一键开启枚依助手」面板与 CLI `--preset` 共用这一份清单，
  保证「界面能选的厂商」与「引擎真实支持的协议 / 端点」永远一致。
- 只登记**引擎真实实现**的两种协议：
    - `openai`：OpenAI 兼容 `POST {base_url}/chat/completions`
    - `anthropic`：Anthropic Messages `POST {base_url}/v1/messages`
  引擎没有实现的协议（如 Ollama 原生 `/api/chat`）不出现，
  避免给出「选了却用不了」的选项。
- 端点出处写在每个条目的 `source` 字段里，便于复核与后续更新。
- 纯数据：不读取 Key、不联网、不写盘。
"""

from __future__ import annotations

from typing import Any, Dict, List

# 引擎支持的协议格式（与 lib/ai_gateway.py 的分支一一对应）
API_FORMAT_OPENAI = "openai"
API_FORMAT_ANTHROPIC = "anthropic"
API_FORMATS = (API_FORMAT_OPENAI, API_FORMAT_ANTHROPIC)

# 分组顺序（桌面端下拉框按此顺序展示）
PROVIDER_GROUPS = (
    "国内厂商",
    "国际厂商",
    "本地 / 自建",
    "自定义",
)

# 供应商目录：id -> 目录项
#   label         界面展示名
#   group         分组（见 PROVIDER_GROUPS）
#   api_format    协议：openai / anthropic
#   base_url      API 基址（OpenAI 兼容补 /chat/completions；Anthropic 补 /v1/messages）
#   default_model 默认模型
#   models        常用模型（仅列已核实的；为空表示需手填接入点/模型 ID）
#   needs_key     是否需要 Key
#   profile       写入哪个配置档位（local/fast/strong，见 config.ai_settings.PROFILE_NAMES）
#   provider      落进 profile.provider 的厂商标识（仅用于审计与展示）
#   hint          界面提示
#   source        端点出处
PROVIDERS: Dict[str, Dict[str, Any]] = {
    # ── 国内厂商 ──────────────────────────────────────────────────
    "deepseek": {
        "label": "DeepSeek 官方 API",
        "group": "国内厂商",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "https://api.deepseek.com/v1",
        "default_model": "deepseek-chat",
        "models": ["deepseek-chat", "deepseek-reasoner"],
        "needs_key": True,
        "profile": "fast",
        "provider": "deepseek",
        "hint": "深度求索官方开放平台，OpenAI 兼容；deepseek-reasoner 为推理型模型。",
        "source": "https://api-docs.deepseek.com/zh-cn/",
    },
    "kimi": {
        "label": "Kimi / 月之暗面（国内）",
        "group": "国内厂商",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "https://api.moonshot.cn/v1",
        "default_model": "kimi-k2-turbo-preview",
        "models": ["kimi-k2-turbo-preview", "kimi-k2-0905-preview"],
        "needs_key": True,
        "profile": "fast",
        "provider": "moonshot",
        "hint": "Kimi 开放平台中国站，OpenAI 兼容；模型名以控制台为准。",
        "source": "https://platform.moonshot.cn/docs/api/overview",
    },
    "kimi-international": {
        "label": "Kimi / 月之暗面（国际）",
        "group": "国际厂商",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "https://api.moonshot.ai/v1",
        "default_model": "kimi-k2-turbo-preview",
        "models": ["kimi-k2-turbo-preview", "kimi-k2-0905-preview"],
        "needs_key": True,
        "profile": "fast",
        "provider": "moonshot",
        "hint": "Kimi 开放平台国际站，OpenAI 兼容。",
        "source": "https://platform.moonshot.ai/docs",
    },
    "kimi-code": {
        "label": "Kimi Code（Anthropic 兼容）",
        "group": "国内厂商",
        "api_format": API_FORMAT_ANTHROPIC,
        "base_url": "https://api.moonshot.cn/anthropic",
        "default_model": "kimi-k2-turbo-preview",
        "models": ["kimi-k2-turbo-preview", "kimi-k2-0905-preview"],
        "needs_key": True,
        "profile": "fast",
        "provider": "moonshot-anthropic",
        "hint": "Kimi 的 Anthropic Messages 兼容入口（Claude Code 一类工具用），引擎按 Anthropic 协议发请求。",
        "source": "https://platform.moonshot.cn/docs/api/overview",
    },
    "zhipu": {
        "label": "智谱 BigModel API（OpenAI 兼容）",
        "group": "国内厂商",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "default_model": "glm-4.6",
        "models": ["glm-4.6"],
        "needs_key": True,
        "profile": "fast",
        "provider": "zhipu",
        "hint": "智谱开放平台通用 API，OpenAI 兼容；模型列表以控制台为准。",
        "source": "https://open.bigmodel.cn/dev/api",
    },
    "zhipu-coding": {
        "label": "智谱 BigModel Coding Plan（Anthropic 兼容）",
        "group": "国内厂商",
        "api_format": API_FORMAT_ANTHROPIC,
        "base_url": "https://open.bigmodel.cn/api/anthropic",
        "default_model": "glm-4.6",
        "models": ["glm-4.6"],
        "needs_key": True,
        "profile": "fast",
        "provider": "zhipu-anthropic",
        "hint": "智谱 Coding Plan 套餐入口（ANTHROPIC_BASE_URL 形态），引擎按 Anthropic 协议发请求。",
        "source": "https://open.bigmodel.cn/dev/anthropic",
    },
    "zai": {
        "label": "Z.ai 国际 API（OpenAI 兼容）",
        "group": "国际厂商",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "https://api.z.ai/api/paas/v4",
        "default_model": "glm-4.6",
        "models": ["glm-4.6"],
        "needs_key": True,
        "profile": "fast",
        "provider": "zai",
        "hint": "智谱 Z.ai 国际站，OpenAI 兼容。",
        "source": "https://docs.z.ai",
    },
    "zai-coding": {
        "label": "Z.ai Coding Plan（Anthropic 兼容）",
        "group": "国际厂商",
        "api_format": API_FORMAT_ANTHROPIC,
        "base_url": "https://api.z.ai/api/anthropic",
        "default_model": "glm-4.6",
        "models": ["glm-4.6"],
        "needs_key": True,
        "profile": "fast",
        "provider": "zai-anthropic",
        "hint": "Z.ai Coding Plan 套餐入口（ANTHROPIC_BASE_URL 形态），引擎按 Anthropic 协议发请求。",
        "source": "https://docs.z.ai",
    },
    "minimax": {
        "label": "MiniMax 国内（OpenAI 兼容）",
        "group": "国内厂商",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "https://api.minimaxi.com/v1",
        "default_model": "MiniMax-M2",
        "models": ["MiniMax-M2", "MiniMax-M2.1"],
        "needs_key": True,
        "profile": "fast",
        "provider": "minimax",
        "hint": "MiniMax 开放平台中国站，OpenAI 兼容。",
        "source": "https://platform.minimaxi.com/document",
    },
    "minimax-international": {
        "label": "MiniMax 国际（OpenAI 兼容）",
        "group": "国际厂商",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "https://api.minimax.io/v1",
        "default_model": "MiniMax-M2",
        "models": ["MiniMax-M2", "MiniMax-M2.1"],
        "needs_key": True,
        "profile": "fast",
        "provider": "minimax",
        "hint": "MiniMax 开放平台海外站，OpenAI 兼容。",
        "source": "https://platform.minimax.io/document",
    },
    "minimax-anthropic": {
        "label": "MiniMax M Plan（Anthropic 兼容）",
        "group": "国内厂商",
        "api_format": API_FORMAT_ANTHROPIC,
        "base_url": "https://api.minimaxi.com/anthropic",
        "default_model": "MiniMax-M2",
        "models": ["MiniMax-M2", "MiniMax-M2.1"],
        "needs_key": True,
        "profile": "fast",
        "provider": "minimax-anthropic",
        "hint": "MiniMax 的 Anthropic Messages 兼容入口（api_base 形态），引擎按 Anthropic 协议发请求。",
        "source": "https://github.com/MiniMax-AI/Mini-Agent",
    },
    "dashscope": {
        "label": "阿里云百炼（国内，OpenAI 兼容）",
        "group": "国内厂商",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "default_model": "qwen-plus",
        "models": ["qwen-plus", "qwen-max", "qwen3-max"],
        "needs_key": True,
        "profile": "fast",
        "provider": "dashscope",
        "hint": "阿里云百炼北京地域，OpenAI 兼容模式。",
        "source": "https://help.aliyun.com/zh/model-studio/compatibility-of-openai-with-dashscope",
    },
    "dashscope-intl": {
        "label": "阿里云百炼（国际，OpenAI 兼容）",
        "group": "国际厂商",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        "default_model": "qwen-plus",
        "models": ["qwen-plus", "qwen-max", "qwen3-max"],
        "needs_key": True,
        "profile": "fast",
        "provider": "dashscope",
        "hint": "阿里云百炼新加坡地域，OpenAI 兼容模式。",
        "source": "https://help.aliyun.com/zh/model-studio/compatibility-of-openai-with-dashscope",
    },
    "volcengine": {
        "label": "火山方舟（豆包）",
        "group": "国内厂商",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "https://ark.cn-beijing.volces.com/api/v3",
        "default_model": "doubao-1-5-pro-32k-250115",
        "models": ["doubao-1-5-pro-32k-250115"],
        "needs_key": True,
        "profile": "fast",
        "provider": "volcengine",
        "hint": "模型 ID 以控制台创建的接入点（ep-…）或模型列表为准，可手填覆盖。",
        "source": "https://api.volcengine.com/api-explorer/",
    },
    "hunyuan": {
        "label": "腾讯混元（TokenHub）",
        "group": "国内厂商",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "https://api.hunyuan.cloud.tencent.com/v1",
        "default_model": "hunyuan-turbos-latest",
        "models": ["hunyuan-turbos-latest", "hunyuan-turbo"],
        "needs_key": True,
        "profile": "fast",
        "provider": "hunyuan",
        "hint": "混元正在迁移到 TokenHub；新购请以 TokenHub 的接入点与模型名为准。",
        "source": "https://cloud.tencent.com/document/product/1207/116755",
    },
    # ── 国际厂商 ──────────────────────────────────────────────────
    "openai": {
        "label": "OpenAI 官方 API",
        "group": "国际厂商",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4.1",
        "models": ["gpt-4.1", "gpt-4o", "gpt-4o-mini"],
        "needs_key": True,
        "profile": "fast",
        "provider": "openai",
        "hint": "OpenAI 官方 Chat Completions，OpenAI 兼容。",
        "source": "https://platform.openai.com/docs/api-reference/chat",
    },
    "anthropic": {
        "label": "Anthropic 官方 API",
        "group": "国际厂商",
        "api_format": API_FORMAT_ANTHROPIC,
        "base_url": "https://api.anthropic.com",
        "default_model": "claude-sonnet-4-5",
        "models": ["claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"],
        "needs_key": True,
        "profile": "fast",
        "provider": "anthropic",
        "hint": "Anthropic Messages 原生协议（/v1/messages），引擎按 Anthropic 协议发请求。",
        "source": "https://docs.anthropic.com/en/api/messages",
    },
    # ── 本地 / 自建 ───────────────────────────────────────────────
    "ollama": {
        "label": "本地 Ollama",
        "group": "本地 / 自建",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "http://127.0.0.1:11434/v1",
        "default_model": "qwen2.5:7b",
        "models": ["qwen2.5:7b"],
        "needs_key": False,
        "profile": "local",
        "provider": "ollama",
        "hint": "本地回环端点，无需 Key；引擎默认放宽超时并关闭思考预算。",
        "source": "https://github.com/ollama/ollama/blob/main/docs/openai.md",
    },
    "lmstudio": {
        "label": "本地 LM Studio",
        "group": "本地 / 自建",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "http://127.0.0.1:1234/v1",
        "default_model": "",
        "models": [],
        "needs_key": False,
        "profile": "local",
        "provider": "lmstudio",
        "hint": "本地回环端点，无需 Key；模型名需手填（LM Studio 本地服务器里显示的模型 ID）。",
        "source": "https://lmstudio.ai/docs/app/api/endpoints/openai",
    },
    # ── 自定义 ────────────────────────────────────────────────────
    "custom": {
        "label": "创建自定义供应商",
        "group": "自定义",
        "api_format": API_FORMAT_OPENAI,
        "base_url": "",
        "default_model": "",
        "models": [],
        "needs_key": True,
        "profile": "fast",
        "provider": "custom",
        "hint": "自填 Base URL、API 格式与模型名；仅支持引擎已实现的两种协议。",
        "source": "",
    },
}


def provider_catalog() -> List[Dict[str, Any]]:
    """返回按分组顺序排列的供应商目录副本（供 API / 桌面端消费）。"""
    out: List[Dict[str, Any]] = []
    for group in PROVIDER_GROUPS:
        for pid, item in PROVIDERS.items():
            if item.get("group") != group:
                continue
            entry: Dict[str, Any] = {"id": pid}
            entry.update({k: v for k, v in item.items() if k != "id"})
            entry["models"] = list(item.get("models") or [])
            out.append(entry)
    return out


def get_provider(pid: str) -> Dict[str, Any]:
    """按 id 取供应商条目；未知 id 返回空字典（调用方自行处理）。"""
    item = PROVIDERS.get(str(pid or ""))
    if not item:
        return {}
    out: Dict[str, Any] = {"id": str(pid)}
    out.update({k: v for k, v in item.items() if k != "id"})
    out["models"] = list(item.get("models") or [])
    return out


__all__ = [
    "API_FORMAT_ANTHROPIC",
    "API_FORMAT_OPENAI",
    "API_FORMATS",
    "PROVIDERS",
    "PROVIDER_GROUPS",
    "get_provider",
    "provider_catalog",
]
