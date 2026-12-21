import { useState } from "react";
import { hasCve, sevToUi, type ScanResultItem } from "../services/backend";
import { AiTriagePanel } from "./AiTriagePanel";
import { Icon } from "./icons";
import { Drawer, FmtTag, Sec, Sev, Stamp, copyText } from "./pop";
import { hostOf } from "../views/util";
import { useApp } from "../state/AppCtx";
import { presetFromNextActionFlag } from "../services/nextAction";

/** 结果的触发 URL → 站点根（重扫目标是站点，不是某一条路径）。 */
export function siteRootOf(url: string): string {
  try {
    const u = new URL(url);
    return u.origin + "/";
  } catch {
    return "";
  }
}

/**
 * 结果详情抽屉：安全工具的证据比名称重要。
 * 展示判定依据 / 复现命令 / 触发路径 / 修复建议 / 评级合规 / 原始 extra，并支持一键复制。
 */
export function ResultDetail({
  item,
  onClose,
  taskId = "",
}: {
  item: ScanResultItem;
  onClose: () => void;
  taskId?: string;
}) {
  const [copied, setCopied] = useState("");
  const { openDialog } = useApp();

  const copy = async (label: string, text: string) => {
    if (!(await copyText(text))) return;
    setCopied(label);
    window.setTimeout(() => setCopied(""), 1500);
  };

  const extraText =
    item.extra && Object.keys(item.extra).length > 0 ? JSON.stringify(item.extra, null, 2) : "";
  const compliance = item.compliance && Object.keys(item.compliance).length > 0 ? item.compliance : null;

  return (
    <Drawer
      title={item.name || "（未命名结果）"}
      onClose={onClose}
      meta={
        <>
          <Stamp v={item.status} zh />
          <Sev s={sevToUi(item.severity)} />
          {hasCve(item.cve) ? <FmtTag t={item.cve as string} /> : null}
          {item.cvss_score ? <FmtTag t={"CVSS " + item.cvss_score.toFixed(1)} /> : null}
          {item.kind ? <FmtTag t={item.kind} /> : null}
        </>
      }
    >
      {item.status === "UNKNOWN" ? (
        <div className="note" data-testid="unknown-next-action">
          <Icon n="question" s={16} />
          <b>为什么是待定：</b>
          {item.next_action ? item.next_action : "响应里没有拿到可复现的证据，需要人工复核。"}
          {item.next_action_flag ? (
            <span className="mono" style={{ marginLeft: 8 }}>
              {item.next_action_flag}
            </span>
          ) : null}
          {item.unknown_reason ? (
            <span className="muted" style={{ marginLeft: 8 }}>
              （原因码 {item.unknown_reason}）
            </span>
          ) : null}
          {siteRootOf(item.url) ? (
            <div style={{ marginTop: 8 }}>
              <button
                type="button"
                className="tbtn"
                data-testid="retry-with-conditions"
                onClick={() => {
                  // 关掉抽屉再开弹窗：抽屉是覆盖层，两者同时开会互相遮罩
                  onClose();
                  openDialog(presetFromNextActionFlag(item.next_action_flag, siteRootOf(item.url)));
                }}
              >
                <Icon n="play" s={13} />
                带条件重扫
              </button>
              <span className="muted" style={{ marginLeft: 8 }}>
                用建议参数预填新建扫描，凭据需你补填
              </span>
            </div>
          ) : null}
        </div>
      ) : null}

      {item.status === "UNKNOWN" && taskId ? <AiTriagePanel taskId={taskId} item={item} /> : null}

      {/* 小标题是 uppercase 样式：这里只放 host（大小写无关），完整路径在下面的「触发路径」里原样给出 */}
      <Sec title="判定依据" right={item.url ? <span className="mono">{hostOf(item.url)}</span> : undefined}>
        {item.evidence ? <pre className="code">{item.evidence}</pre> : <p className="muted">该插件未提供判定依据</p>}
      </Sec>

      <Sec
        title="复现命令"
        right={
          item.reproduce ? (
            <button type="button" className="tbtn" onClick={() => copy("repro", item.reproduce as string)}>
              <Icon n="copy" s={13} />
              {copied === "repro" ? "已复制" : "复制"}
            </button>
          ) : undefined
        }
      >
        {item.reproduce ? <pre className="code">{item.reproduce}</pre> : <p className="muted">该插件未提供复现命令</p>}
      </Sec>

      <Sec title="触发路径">
        <pre className="code">{item.url || "—"}</pre>
      </Sec>

      {item.fix || item.fix_detail ? (
        <Sec title="修复建议">
          {item.fix ? <p>{item.fix}</p> : null}
          {item.fix_detail ? <pre className="code">{item.fix_detail}</pre> : null}
        </Sec>
      ) : null}

      {item.cvss_vector || compliance ? (
        <Sec title="评级与合规">
          <dl className="kv">
            {item.cvss_vector ? (
              <>
                <dt>CVSS 向量</dt>
                <dd>{item.cvss_vector}</dd>
              </>
            ) : null}
            {compliance
              ? Object.entries(compliance).map(([k, v]) => (
                  <div key={k} style={{ display: "contents" }}>
                    <dt>{k}</dt>
                    <dd>{v}</dd>
                  </div>
                ))
              : null}
          </dl>
        </Sec>
      ) : null}

      <Sec
        title="原始附加字段"
        right={
          extraText ? (
            <button type="button" className="tbtn" onClick={() => copy("extra", extraText)}>
              <Icon n="copy" s={13} />
              {copied === "extra" ? "已复制" : "复制 JSON"}
            </button>
          ) : undefined
        }
      >
        {extraText ? <pre className="code">{extraText}</pre> : <p className="muted">无附加字段</p>}
      </Sec>
    </Drawer>
  );
}
