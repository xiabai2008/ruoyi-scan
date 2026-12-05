/**
 * v2.1 A4：「带条件重扫」的参数翻译。
 *
 * 这一层是纯函数，但它是「报告建议 → 扫描参数」的唯一转换点，错了用户就会
 * 用一个看似合理、实则无效的参数重扫一遍（例如把占位符 `user:pass` 当凭据）。
 */
import { describe, expect, it } from "vitest";
import { presetFromNextActionFlag } from "../src/services/nextAction";

describe("presetFromNextActionFlag", () => {
  it("空 flag 只带目标", () => {
    expect(presetFromNextActionFlag("", "http://h:8080/")).toEqual({ target: "http://h:8080/" });
    expect(presetFromNextActionFlag(undefined, "http://h:8080/")).toEqual({ target: "http://h:8080/" });
  });

  it("--auth-login 只标记需要账号，绝不预填占位口令", () => {
    const p = presetFromNextActionFlag("--auth-login user:pass", "http://h/");
    expect(p.needAuthLogin).toBe(true);
    // 关键断言：口令字段必须为空 —— 把占位符当凭据提交会换回一个假的 failed
    expect(p).not.toHaveProperty("authLogin");
    expect(p).not.toHaveProperty("auth_cookie");
  });

  it("--surface-account 标记需要低权账号", () => {
    expect(presetFromNextActionFlag("--surface-account user:pass", "http://h/").needSurfaceAccount).toBe(true);
  });

  it("解析时间预算与超时数值", () => {
    const p = presetFromNextActionFlag("--auth-login user:pass 或 --time-budget 600", "http://h/");
    expect(p.timeBudget).toBe(600);
    expect(presetFromNextActionFlag("--proxy 或 --timeout 30", "http://h/").timeout).toBe(30);
  });

  it("--bypass-waf 直接强制开启", () => {
    expect(presetFromNextActionFlag("--bypass-waf", "http://h/").bypassWaf).toBe("on");
  });

  it("--oast 标记需要手工配置（弹窗暂无该输入）", () => {
    expect(presetFromNextActionFlag("--oast --oast-host <可达地址>", "http://h/").needOast).toBe(true);
  });

  it("保留原文理由，便于用户判断该不该带这些条件", () => {
    const p = presetFromNextActionFlag("--time-budget 900", "http://h/");
    expect(p.reason).toContain("--time-budget 900");
  });

  it("无法识别的 flag 只保留理由，不瞎填参数", () => {
    const p = presetFromNextActionFlag("--something-new", "http://h/");
    expect(p.needAuthLogin).toBeUndefined();
    expect(p.timeBudget).toBeUndefined();
    expect(p.reason).toContain("--something-new");
  });
});
