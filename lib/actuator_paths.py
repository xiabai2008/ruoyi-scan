# Actuator 基准前缀候选：根路径探测失败时的兜底
#
# 背景（N1–N8 靶场审计 2026-12-07，N2-04）：
#   邕州市不动产登记中心的网关只把 `/api/portal/**` 暴露到前台，actuator 被
#   误配成 `/api/portal/actuator/**` → system actuator（StripPrefix=2）。
#   实测 `GET /api/portal/actuator/env` 返回 200 + 18KB propertySources，
#   而 `GET /actuator/env` 是 404。所有 spring 插件此前只拼 `{target}/actuator`，
#   于是这条真实暴露被系统性漏报（"不存在 Spring Boot Actuator 未授权访问"）。
#
# 这与 2025-10 R7 的 `/prod-api` 前缀问题是同一类：**后端不挂在站点根**。
# core.basepath.detect_api_base 用若依验证码接口做判据，只能识别若依自家前缀；
# actuator 属于 Spring 侧能力，需要自己的一套候选。
#
# 候选顺序刻意「先根后深」：绝大多数站点 actuator 就在根，先探根可让正常站点
# 一次命中、不额外发请求；只有根失败才逐级尝试更长的前缀，控制额外流量。
# 长度上限 3 段，避免把 `/api/portal/system/manage` 这类深路径全排列放大成几百次请求。
from typing import Iterator
from urllib.parse import urlparse

# 常见网关/前端反代前缀（按命中概率降序）
_COMMON_PREFIXES = (
    "",
    "/api",
    "/portal",
    "/api/portal",
    "/prod-api",
    "/jeecg-boot",
    "/admin-api",
    "/app-api",
    "/service",
    "/gateway",
)

# 含已知前缀关键词时优先尝试的父级前缀（从 URL 反推，最多 3 段）
_HINT_WORDS = ("api", "portal", "gateway", "service", "prod", "admin", "app", "system")


def _derived_from_url(target: str) -> Iterator[str]:
    """从目标自身 URL 路径反推前缀候选

    传入 `http://host/api/portal/` 时产出 `/api/portal`、`/api`。
    站点根（无路径）不产出，避免与 `""` 重复。
    """
    path = (urlparse(target).path or "").strip("/")
    if not path:
        return
    segments = [seg for seg in path.split("/") if seg]
    for length in range(len(segments), 0, -1):
        candidate = "/" + "/".join(segments[:length])
        yield candidate


def actuator_prefixes(target: str = "") -> list:
    """返回去重后的 actuator 基准前缀候选（首项恒为根路径 ""）

    Args:
        target: 目标 URL；其自带路径也会被反推为候选，便于 `-u http://host/portal/` 场景

    Returns:
        前缀列表，元素形如 `""`、`"/api/portal"`；顺序稳定、无重复。
    """
    ordered: list = []
    seen = set()

    def push(value: str) -> None:
        if value in seen:
            return
        seen.add(value)
        ordered.append(value)

    # 1) 目标的显式路径优先：用户既然把路径写进 -u，说明那是后端根
    for candidate in _derived_from_url(target):
        push(candidate)
    # 2) 常规前缀
    for candidate in _COMMON_PREFIXES:
        push(candidate)
    # 3) 目标路径里带 API 关键词时，把「路径 + 关键词段」再补一层
    #    （覆盖 /portal/api、/web/api 这类前后顺序相反的部署）
    for candidate in _derived_from_url(target):
        segs = candidate.strip("/").split("/")
        for word in _HINT_WORDS:
            if word not in segs:
                continue
            for suffix in ("", "/" + word):
                push(candidate + suffix)
    return ordered


def join_prefix(base: str, prefix: str, path: str) -> str:
    """把 base + prefix + path 拼成完整 URL

    Args:
        base: 站点根 URL（可带路径）
        prefix: 前缀候选（""、"/api/portal"）
        path: 以 / 开头的端点路径（如 "/actuator/env"）

    Returns:
        拼接后的绝对 URL
    """
    root = base.rstrip("/")
    if prefix:
        root = root + "/" + prefix.strip("/")
    return root + path
