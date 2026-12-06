# -*- coding: utf-8 -*-
"""RuoYi 注册功能开放检测（CVE-2026-132286 前置条件，只读）

CVE-2026-132286 的批量赋值需要注册功能已开启。本插件只判断“注册是否开启”：
向 /register 提交**空用户名/空密码**的无效请求——关闭时返回“没有开启注册功能”，
开启时进入字段校验/验证码校验，不会创建账号；据此标记前置条件成立，真正的
deptId/userId/createBy 批量赋值仍需隔离环境人工复核（见 docs/manual-review-cves.md）。

安全边界
========
不提交合法密码、不创建用户、不写任何数据；只根据错误文案分流 SAFE / CONFIRMED / UNKNOWN。
"""

from __future__ import annotations

from common.models import STATUS_CONFIRMED, STATUS_SAFE, STATUS_UNKNOWN, ScanResult, UnknownReason
from core.http import join_url
from lib.colors import no, ok
from lib.output import emit
from plugins.base import PluginBase

REGISTER_PATH = "/register"
PREFIXES = ("", "/prod-api")
DISABLED_HINTS = ("没有开启注册功能", "未开启注册", "注册功能已关闭", "register is disabled")
ENABLED_HINTS = ("验证码", "captcha", "密码", "用户名", "不能为空", "长度", "校验")
LOGIN_MARKERS = ("formlogin", "登录若依系统", "login form")


class RuoyiRegisterPreconditionPlugin(PluginBase):
    name = "RuoYi 注册功能开放（批量赋值前置条件）"
    cve = "CVE-2026-132286"
    cve_published = "2026-11-19"
    source = "NVD"
    severity = "low"
    category = "vuln"
    affected_versions = "<=4.8.3"
    description = (
        "RuoYi <=4.8.3 若开启自助注册，注册端点存在 deptId/status/userId/createBy 批量赋值风险；"
        "本插件只读判定注册功能是否开放（前置条件），不创建账号、不验证批量赋值"
    )
    fix = "如无需自助注册，关闭 sys.account.registerUser；如需开启，升级到带 RegisterBody 白名单的版本"
    fix_detail = (
        "【配置】除非业务确需自助注册，否则设置 sys.account.registerUser=false\n"
        "【代码修复】注册参数改用 RegisterBody 白名单 DTO；在 @InitBinder 中 setAllowedFields\n"
        "【人工复核】批量赋值需在隔离环境实际注册测试账号并查库，见 docs/manual-review-cves.md\n"
        "【合规】OWASP A01:2021 失效的访问控制；等保 2.0 8.1.3"
    )
    reproduce = (
        "# 只提交空用户名/空密码，判断注册功能是否开启（不会创建账号）：\n"
        'curl -i -X POST "http://target/register" \\\n'
        '  --data "depId=100&deptId=100&status=0&userId=999&createBy=admin"\n'
        "# 关闭：响应含“当前系统没有开启注册功能”\n"
        "# 开启：进入验证码/字段校验错误（前置条件成立，批量赋值需人工复核）"
    )
    vuln_type = "config"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
    compliance = "等保2.0:8.1.3;OWASP:A01:2021"

    def verify(self, target, session):
        last_url = join_url(target, REGISTER_PATH)
        saw_response = False
        for prefix in PREFIXES:
            url = join_url(target, f"{prefix}{REGISTER_PATH}")
            last_url = url
            try:
                # 空用户名/空密码 + 批量赋值字段；不提供合法密码，不会创建账号
                resp = session.post(
                    url,
                    data="deptId=100&status=0&userId=999&createBy=admin",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
            except Exception:
                continue
            saw_response = True
            if getattr(resp, "status_code", 0) == 404:
                continue
            text = (resp.text or "").lower()
            # 登录页/错误页不是注册结果：避免把“验证码”占位符或 “error” 当开放证据
            if any(m in text for m in LOGIN_MARKERS) or getattr(resp, "status_code", 0) >= 500:
                emit(no("RuoYi 注册功能开放：响应是登录/错误页，判 UNKNOWN"))
                return ScanResult(
                    kind="info",
                    name=self.name,
                    status=STATUS_UNKNOWN,
                    url=url,
                    evidence="注册接口返回登录页或 5xx 错误页，无法判定注册是否开启",
                    unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
                )
            if any(h in text for h in DISABLED_HINTS):
                emit(no("不存在 RuoYi 注册功能开放"))
                return ScanResult(
                    kind="info",
                    name=self.name,
                    status=STATUS_SAFE,
                    url=url,
                    evidence="注册接口返回“未开启注册功能”，批量赋值前置条件不成立",
                )
            if "注册" in text and any(h in text for h in ENABLED_HINTS):
                emit(ok("存在 RuoYi 注册功能开放（批量赋值前置条件）"))
                return ScanResult(
                    kind="info",
                    name=self.name,
                    severity=self.severity,
                    status=STATUS_CONFIRMED,
                    url=url,
                    evidence=(
                        "注册接口已开启并进入验证码/字段校验（未提交合法密码，未创建账号）；"
                        "CVE-2026-132286 批量赋值需隔离环境人工复核"
                    ),
                    fix=self.fix,
                    extra={"vuln_type": "config", "plugin_name": "ruoyi_register_precondition"},
                )
            # 200 + 成功/未知结构：不能证明前置条件，也不能判安全
            emit(no("RuoYi 注册功能开放：响应形态不明确，判 UNKNOWN"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=url,
                evidence=f"注册接口响应无法区分开启/关闭（HTTP {resp.status_code}）：{(resp.text or '')[:160]}",
                unknown_reason=UnknownReason.INSUFFICIENT_EVIDENCE.value,
            )

        if saw_response:
            emit(no("RuoYi 注册功能开放（端点不存在）"))
            return ScanResult(
                kind="info",
                name=self.name,
                status=STATUS_UNKNOWN,
                url=last_url,
                evidence="候选 /register 路径均返回 404，端点不存在或已禁用",
                unknown_reason=UnknownReason.ENDPOINT_ABSENT.value,
            )
        return ScanResult(
            kind="info",
            name=self.name,
            status=STATUS_UNKNOWN,
            url=last_url,
            evidence="注册接口请求失败（网络异常），无法判定",
            unknown_reason=UnknownReason.UNREACHABLE.value,
        )
