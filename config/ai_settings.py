"""AI 增强层默认常量（纯数据，禁止在此导入任何 lib.ai_* 模块）。

为什么单独成文件
================
- 内置默认值是三层配置的最终回退（§13.3.1）：不落盘、不联网、不读环境变量。
- 零配置默认关闭：enabled=False、features 全 False、data_level=redacted。
- 不在这里读取 Key 或发起请求；密钥由 lib/ai_config 按优先级解析。
"""

from __future__ import annotations

SCHEMA_VERSION = 1

# 内置默认（零配置用户的唯一依据）
DEFAULT_ENABLED = False
DEFAULT_PROFILE = "local"
DEFAULT_DATA_LEVEL = "redacted"
DEFAULT_BUDGET_TOKENS = 60000
DEFAULT_MAX_CALLS = 20
DEFAULT_TIMEOUT_SEC = 60.0
DEFAULT_CONNECT_TIMEOUT_SEC = 5.0
# 单次模型调用的总预算：20s 对本地思考型模型 / 长输出云端模型过于激进（实测 deepseek-reasoner
# 已逼近 20s），v2.6.1 起默认放宽到 120s；预设仍可按端点单独声明。
DEFAULT_DEADLINE_SEC = 120.0
# 推理型模型（如 qwen3.5 / qwen3 thinking）可选关闭或降低思考预算；空字符串=不传该参数
DEFAULT_REASONING_EFFORT = ""
REASONING_EFFORTS = ("none", "minimal", "low", "medium", "high")

# 功能白名单：默认全部关闭；--ai-setup 启用时只打开 triage/report/rescan_plan
# triage_llm：LLM 分流细分显式开关（默认 False = 仅确定性规则映射，不调用模型）
FEATURE_KEYS = (
    "triage",
    "triage_llm",
    "report",
    "rescan_plan",
    "plugin_factory",
    "probe_hypothesis",
    "orchestrator",
)

DEFAULT_FEATURES = {key: False for key in FEATURE_KEYS}

# --ai-setup 启用时写入的功能默认值（triage_llm 保守默认关闭）
SETUP_DEFAULT_FEATURES = {
    "triage": True,
    "triage_llm": False,
    "report": True,
    "rescan_plan": True,
    "plugin_factory": False,
    "probe_hypothesis": False,
    "orchestrator": False,
}

PROFILE_NAMES = ("local", "fast", "strong")

# 预设端点（--ai-setup --preset ...）：只给出默认 base_url / 模型建议
PRESETS = {
    "ollama": {
        "base_url": "http://127.0.0.1:11434/v1",
        "default_model": "qwen2.5:7b",
        "needs_key": False,
        "profile": "local",
        # 思考型本地模型（qwen3.5/qwen3 等）默认会耗时较长或空 content：预设关闭思考并放宽超时
        "reasoning_effort": "none",
        "timeout_sec": 120.0,
        "deadline_sec": 120.0,
        "hint": "本地思考型模型（如 qwen3.5/qwen3）已默认 reasoning_effort=none、timeout/deadline=120s；可按需调整",
    },
    "lmstudio": {
        "base_url": "http://127.0.0.1:1234/v1",
        "default_model": "",
        "needs_key": False,
        "profile": "local",
        # 与 ollama 预设对齐：本地思考型模型默认关闭思考并放宽超时/总预算
        "reasoning_effort": "none",
        "timeout_sec": 120.0,
        "deadline_sec": 120.0,
        "hint": "本地思考型模型已默认 reasoning_effort=none、timeout/deadline=120s；可按需调整",
    },
    "vllm": {
        "base_url": "",
        "default_model": "",
        "needs_key": False,
        "profile": "local",
        # 自建/内网 vLLM 常跑思考型模型：同样默认关闭思考并放宽超时/总预算
        "reasoning_effort": "none",
        "timeout_sec": 120.0,
        "deadline_sec": 120.0,
        "hint": "本地思考型模型已默认 reasoning_effort=none、timeout/deadline=120s；可按需调整",
    },
    "openai-compatible": {
        "base_url": "",
        "default_model": "",
        "needs_key": True,
        "profile": "fast",
        # 不写 reasoning_effort：部分云端兼容端点会拒绝未知字段；仅放宽超时/总预算
        "timeout_sec": 120.0,
        "deadline_sec": 120.0,
        "hint": "已默认 timeout/deadline=120s 以适配思考型/长输出模型；思考型模型可另设 reasoning_effort=none",
    },
}

# 数据分级
DATA_LEVELS = ("metadata", "redacted", "full")

# 免责声明（所有 AIEnvelope 统一携带；必须包含「AI 建议，仅供参考」）
DISCLAIMER = "AI 建议，仅供参考；不构成三态判定。最终结论以三态引擎与人工复核为准。"

# 未配置时显式 AI 请求的唯一一行普通提示（非警告）
NOT_CONFIGURED_HINT = "AI 未启用，已使用规则/模板模式（需要 AI 可运行 --ai-setup）"
