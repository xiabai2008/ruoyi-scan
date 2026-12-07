# 备份文件扫描 — 常见备份/交换/IDE 文件后缀拼接探测
from common.logger import get_logger
from common.models import SEVERITY_MEDIUM, STATUS_CONFIRMED, STATUS_SAFE, ScanResult
from core.http import join_url
from lib.soft404 import Soft404Baseline
from plugins.base import PluginBase

logger = get_logger(__name__)


class BackupScanPlugin(PluginBase):
    """探测常见备份文件、交换文件、系统残留文件是否可被外网访问"""

    name = "备份文件泄露"
    cve = "N/A"
    severity = SEVERITY_MEDIUM
    # F9：备份/交换文件丢在 web 根，不在 API 前缀下，探测基准必须留在站点根，不能跟随 API 前缀
    path_scope = "root"
    # D12：CVSS v3.1 + 合规映射
    cvss_vector = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
    compliance = "等保2.0:8.1.4;OWASP:A05:2021"
    category = "vuln"
    description = "目标服务器上存在可访问的备份文件（.bak/.swp/.DS_Store 等），可能泄露源码或配置"
    fix = "禁止 Web 服务器对外提供备份/交换/系统文件的访问，或在部署时清理此类文件"
    fix_detail = (
        "【配置加固·nginx】拒绝备份/交换/系统文件后缀访问：\n"
        "  location ~ \\.(bak|back|swp|swo|swn|save|old|orig|tar|tar\\.gz|zip|rar|7z|DS_Store)$ { deny all; return 404; }\n"
        "  location ~ /\\~$ { deny all; }   # 编辑器交换文件 trailing ~\n"
        '【配置加固·Apache】<FilesMatch "\\.(bak|swp|swo|old|orig|zip|tar\\.gz|DS_Store)$"> Require all denied </FilesMatch>\n'
        "【部署清理】CI/CD 打包脚本在构建产物中清理：\n"
        '  find . -name "*.bak" -o -name "*.swp" -o -name ".DS_Store" | xargs rm -f\n'
        '  rsync -avz --exclude="*.bak" --exclude="*.swp" --exclude=".DS_Store" src/ dest/\n'
        "【代码修复】禁止将 .sql/.tar.gz 备份文件放至 Web 可访问目录；macOS 开发机关闭 .DS_Store 生成\n"
        "【WAF 规则】拦截 .bak/.swp/.old/.orig/.tar.gz/.zip/.DS_Store/~ 等后缀请求\n"
        "【合规】OWASP A05:2021 安全配置错误；等保 2.0 8.1.4 访问控制"
    )
    reproduce = (
        "# 1. 探测常见备份文件后缀：\n"
        'curl -i "http://target/index.bak"\n'
        'curl -i "http://target/index.php.bak"\n'
        'curl -i "http://target/config.old"\n'
        'curl -i "http://target/web.zip"\n'
        'curl -i "http://target/backup.tar.gz" -o backup.tar.gz\n'
        "\n"
        "# 2. 探测编辑器交换文件与系统残留：\n"
        'curl -i "http://target/.index.php.swp" -o .index.php.swp\n'
        'curl -i "http://target/index.php~"\n'
        'curl -i "http://target/.DS_Store"\n'
        "\n"
        "# 预期响应（漏洞存在）：HTTP/1.1 200，Content-Type: application/octet-stream\n"
        "# 下载后可直接查看源码：cat .index.php.swp | strings | head\n"
        "\n"
        "# 3. .DS_Store 解析（泄露同目录文件名清单）：\n"
        'python ds_store_exp.py "http://target/.DS_Store"'
    )

    # 常见备份 / 交换 / 系统残留后缀（.swp 曾重复登记：重复项会让同一 URL 被请求两次、
    # 命中时同一路径进入 found 两次，虚增报告计数）
    _BACKUP_SUFFIXES = [
        ".bak",
        ".back",
        ".swp",
        ".save",
        ".old",
        ".orig",
        ".tar.gz",
        ".zip",
        ".DS_Store",
        "~",
        ".swo",
        ".swn",
    ]

    # I3：备份文件常驻的子目录（末尾带 /）
    _BACKUP_DIRS = ["/backup/", "/bak/", "/db/", "/data/", "/sql/", "/dump/", "/legacy/backup/"]

    # I3：子目录里的真实业务备份文件名（配置、库导出、报表导出）
    _BACKUP_FILENAMES = [
        "application.yml.bak",
        "application.yml",
        "application.properties.bak",
        "application-dev.yml",
        "db.sql",
        "backup.sql",
        "ry_20210915.sql",
        "ry.sql",
        "data.sql",
        "report_2021.csv",
        "export.csv",
        "config.zip",
        "web.zip",
        "www.zip",
    ]

    def verify(self, target, session) -> ScanResult:
        """探测常见备份/交换/系统残留文件后缀是否可被外网访问

        判定说明：先探测软 404 基线（随机不存在路径）。若站点存在兜底路由
        （任意路径均返回 2xx + 有内容，典型于 SPA 前端），则仅凭状态码判定存在性
        会把整站误报成「65 个备份文件泄露」，此时必须要求响应内容与兜底页不同。

        @param target: 目标站点 URL
        @param session: 已配置的 HTTP 会话
        @return: STATUS_CONFIRMED（发现可访问的备份文件）或 STATUS_SAFE
        """
        found = []
        baseline = Soft404Baseline.probe(target, session)

        def probe_path(path):
            """请求单个候选路径，命中则记入 found（异常只留痕不中断）"""
            url = join_url(target, path)
            try:
                resp = session.get(url)
            except Exception:
                # 单路径请求异常（超时/连接拒绝）跳过，但必须留痕：
                # 静默吞掉会让「请求失败」与「目标返回 404」在日志中不可区分
                logger.debug("备份文件探测请求失败: %s", url, exc_info=True)
                return
            try:
                # 存在性判定交给基线：无兜底路由时等价于「2xx + 非空」，
                # 有兜底路由时额外要求响应内容与兜底页不同
                if baseline.looks_like_real_file(resp):
                    found.append(path)
            except Exception:
                # 基线判定自身出错（非常规异常）单独记录，不影响其余组合的探测
                logger.debug("备份文件基线判定异常: %s", path, exc_info=True)

        # 探测根路径的几个常见配置文件名组合
        base_names = ["index", "config", ".env", "web", "app"]
        for base in base_names:
            for suf in self._BACKUP_SUFFIXES:
                # 后缀直接衔接文件名（/index.bak、/.env.bak 形态）；点号开头与否
                # 对拼接结果无影响（历史遗留的恒真条件表达式已简化）
                probe_path(f"/{base}{suf}")

        # I3（N1–N8 审计 2026-12-07）：旧实现只拼「根目录 + 常见文件名 + 后缀」，
        # 真实事故里备份几乎都放在 /backup/、/db/、/data/ 等子目录，且文件名是
        # application.yml.bak / ry_20210915.sql / report_2021.csv 这类业务名。
        # N3（/backup/application.yml.bak）、N7（/legacy/backup/report_2021.csv）、
        # N8（/backup/ 目录列表）三处真阳性全部因此被判 SAFE —— 错误的 SAFE
        # 比 UNKNOWN 更危险，必须补上子目录 × 业务文件名的组合。
        for prefix in self._BACKUP_DIRS:
            for name in self._BACKUP_FILENAMES:
                probe_path(f"{prefix}{name}")
        if found:
            return ScanResult(
                kind=self.category,
                name=self.name,
                severity=self.severity,
                status=STATUS_CONFIRMED,
                url=target,
                evidence=(f"发现 {len(found)} 个可访问备份文件: {', '.join(found[:5])}；{baseline.describe()}"),
                extra={"paths": found, "baseline": baseline.describe()},
                fix=self.fix,
            )
        return ScanResult(
            kind=self.category,
            name=self.name,
            severity=self.severity,
            status=STATUS_SAFE,
            url=target,
            evidence=f"未发现可访问的备份/交换文件；{baseline.describe()}",
        )
