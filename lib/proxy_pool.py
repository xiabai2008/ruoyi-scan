# D13 代理池：多代理轮换 + 健康检查 + 自动剔除
#
# 设计目标：
#   1. 从文件加载代理列表（每行一个 URL，如 http://user:pass@host:port）
#   2. 轮换策略：round-robin / random / least-fail
#   3. 健康检查：连续 3 次失败自动剔除，每 5 分钟重试一次
#   4. 与 SessionManager 集成：每请求轮换代理
#   5. 向后兼容：单 --proxy 仍可用
#
# 用法：
#   pool = ProxyPool(['http://1.1.1.1:8080', 'http://2.2.2.2:8080'])
#   proxy = pool.get()  # 获取下一个可用代理
#   pool.record_result(proxy, success=True)  # 记录结果
import random
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from common.logger import get_logger

logger = get_logger(__name__)


def _mask_url_credentials(url: str) -> str:
    """统计/日志输出前抹除 URL 内嵌凭据（scheme://user:pass@host → scheme://***@host）"""
    try:
        parsed = urlparse(url)
        if parsed.username or parsed.password:
            host = parsed.hostname or ""
            port = f":{parsed.port}" if parsed.port else ""
            return f"{parsed.scheme}://***@{host}{port}"
    except ValueError:
        # 畸形 URL（如非法端口）无法解析：不猜测，原样返回交给调用方处理
        pass
    return url


@dataclass
class ProxyStats:
    """代理统计数据"""

    url: str
    success_count: int = 0
    fail_count: int = 0
    consecutive_fails: int = 0
    last_used: float = 0.0
    last_check: float = 0.0
    disabled: bool = False

    @property
    def total(self) -> int:
        return self.success_count + self.fail_count

    @property
    def fail_rate(self) -> float:
        # total 为 0 时直接返回 0，避免除零异常
        return self.fail_count / self.total if self.total > 0 else 0.0


class ProxyPool:
    """代理池管理器（线程安全）

    用法：
        pool = ProxyPool(['http://1.1.1.1:8080', 'http://2.2.2.2:8080'],
                         strategy='round-robin')
        proxy = pool.get()
        try:
            resp = requests.get(url, proxies={'http': proxy, 'https': proxy})
            pool.record_result(proxy, success=True)
        except Exception:
            pool.record_result(proxy, success=False)
    """

    # 剔除阈值：连续失败次数
    DISABLE_THRESHOLD = 3
    # 重试间隔：被剔除的代理多久后重试（秒）
    RECHECK_INTERVAL = 300  # 5 分钟

    def __init__(self, proxies: Optional[List[str]] = None, strategy: str = "round-robin"):
        """初始化代理池

        Args:
            proxies: 代理 URL 列表
            strategy: 轮换策略 round-robin / random / least-fail
        """
        self._lock = threading.Lock()
        self._strategy = strategy
        self._round_robin_idx = 0
        self._stats: Dict[str, ProxyStats] = {}
        if proxies:
            for url in proxies:
                self._stats[url] = ProxyStats(url=url)

    @classmethod
    def from_file(cls, file_path: str, strategy: str = "round-robin") -> "ProxyPool":
        """从文件加载代理列表

        文件格式：每行一个代理 URL，# 开头为注释

        Args:
            file_path: 文件路径
            strategy: 轮换策略

        Returns:
            ProxyPool 实例
        """
        proxies = []
        try:
            with open(file_path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        proxies.append(line)
        except (OSError, UnicodeDecodeError):
            # 文件缺失、权限不足、是目录或编码错误都统一降级为空代理列表
            logger.debug("代理文件读取失败，使用空代理列表", exc_info=True)
        return cls(proxies, strategy)

    def add(self, proxy_url: str) -> None:
        """添加代理"""
        with self._lock:
            if proxy_url not in self._stats:
                self._stats[proxy_url] = ProxyStats(url=proxy_url)

    def get(self) -> Optional[str]:
        """获取下一个可用代理

        Returns:
            代理 URL，无可用代理返回 None
        """
        with self._lock:
            # 自动重试被剔除的代理（超过 RECHECK_INTERVAL）
            now = time.time()
            for stats in self._stats.values():
                if stats.disabled and (now - stats.last_check) > self.RECHECK_INTERVAL:
                    stats.disabled = False
                    stats.consecutive_fails = 0

            # 筛选可用代理
            available = [s for s in self._stats.values() if not s.disabled]
            if not available:
                return None

            if self._strategy == "random":
                chosen = random.choice(available)
                chosen.last_used = now
                return chosen.url
            elif self._strategy == "least-fail":
                # 失败率优先；同失败率时按（成功次数少 → 最近未使用）打破平局，
                # 避免第一个未使用/刚恢复的代理被持续饿死
                chosen = min(available, key=lambda s: (s.fail_rate, s.success_count, s.last_used))
                chosen.last_used = now
                return chosen.url
            else:  # round-robin（默认）
                # 取模保证轮询索引不越界（可用代理数会因剔除/重试而动态变化）
                idx = self._round_robin_idx % len(available)
                self._round_robin_idx += 1
                proxy = available[idx]
                proxy.last_used = now
                return proxy.url

    def record_result(self, proxy_url: str, success: bool) -> None:
        """记录代理使用结果

        Args:
            proxy_url: 代理 URL
            success: 是否成功
        """
        with self._lock:
            if proxy_url not in self._stats:
                self._stats[proxy_url] = ProxyStats(url=proxy_url)

            stats = self._stats[proxy_url]
            if success:
                stats.success_count += 1
                stats.consecutive_fails = 0
                # 迟到的成功上报（如并发请求在剔除后返回成功）应使代理恢复可用，
                # 否则会留下 disabled=True 且 consecutive_fails=0 的不一致状态
                stats.disabled = False
            else:
                stats.fail_count += 1
                stats.consecutive_fails += 1
                # 连续失败超过阈值，自动剔除；last_check 记录"剔除时刻"，
                # 后续失败上报不再刷新，避免无限推迟 get() 的复检时间
                if stats.consecutive_fails >= self.DISABLE_THRESHOLD:
                    stats.disabled = True
                    stats.last_check = time.time()

    def get_stats(self) -> List[Dict[str, Any]]:
        """获取所有代理统计"""
        with self._lock:
            return [
                {
                    "url": _mask_url_credentials(s.url),
                    "success": s.success_count,
                    "fail": s.fail_count,
                    "fail_rate": round(s.fail_rate, 2),
                    "disabled": s.disabled,
                    "consecutive_fails": s.consecutive_fails,
                }
                for s in self._stats.values()
            ]

    def healthy_count(self) -> int:
        """可用代理数"""
        with self._lock:
            return sum(1 for s in self._stats.values() if not s.disabled)

    def total_count(self) -> int:
        """总代理数"""
        with self._lock:
            return len(self._stats)

    def remove_disabled(self) -> None:
        """清除所有被剔除的代理"""
        with self._lock:
            # 先收集再删除，避免在遍历字典的过程中修改字典
            disabled = [url for url, s in self._stats.items() if s.disabled]
            for url in disabled:
                del self._stats[url]
