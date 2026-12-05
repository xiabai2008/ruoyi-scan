/**
 * 资产管理：按目标聚合任务历史（后端没有独立资产表，资产 = 扫过的目标）。
 * 「扫描」带着目标预填打开新建扫描弹窗；「查看」跳到该目标最近一次任务的现场。
 */
import { useMemo, useState } from "react";
import { Icon } from "../components/icons";
import { Banner, CmdButton, ConfBar, PageHead, Panel, SearchBox, StatusPill, TdEmpty, Tri } from "../components/pop";
import { useApp } from "../state/AppCtx";
import { fingerprintText, fmtDateTime, hostOf, shortTarget, wafText } from "./util";

interface AssetRow {
  target: string;
  scans: number;
  lastScanAt: number;
  lastStatus: string;
  cms: string;
  version: string;
  conf: number;
  waf: string;
  lastTaskId: string;
  c: number;
  s: number;
  u: number;
}

export function Assets() {
  const { tasks, online, setView, selectTask, openDialog, setCmdOpen } = useApp();
  const [query, setQuery] = useState("");

  const assets = useMemo<AssetRow[]>(() => {
    const map = new Map<string, AssetRow>();
    for (const t of tasks) {
      const key = t.target.replace(/\/+$/, "");
      const cms = fingerprintText(t);
      const version = t.fingerprint?.version || "";
      const conf = t.fingerprint?.confidence ?? 0;
      const waf = wafText(t.waf);
      const prev = map.get(key);
      if (!prev) {
        map.set(key, {
          target: key,
          scans: 1,
          lastScanAt: t.started_at,
          lastStatus: t.status,
          cms,
          version,
          conf,
          waf,
          lastTaskId: t.task_id,
          c: t.confirmed_count || 0,
          s: t.safe_count || 0,
          u: t.unknown_count || 0,
        });
        continue;
      }
      prev.scans += 1;
      prev.c += t.confirmed_count || 0;
      prev.s += t.safe_count || 0;
      prev.u += t.unknown_count || 0;
      if (t.started_at > prev.lastScanAt) {
        prev.lastScanAt = t.started_at;
        prev.lastStatus = t.status;
        prev.lastTaskId = t.task_id;
        // 指纹以最近一次「已完成」扫描为准：运行中 / 排队中的新任务还没识别时保留旧值，
        // 已完成但没有指纹说明目标已变化 → 清空，避免把陈旧指纹挂在最新扫描上
        const inFlight = t.status === "running" || t.status === "pending";
        if (!inFlight || cms) {
          prev.cms = cms;
          prev.version = version;
          prev.conf = conf;
        }
        if (!inFlight || waf) prev.waf = waf;
      }
    }
    return [...map.values()].sort((a, b) => b.lastScanAt - a.lastScanAt);
  }, [tasks]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return assets;
    return assets.filter((a) => (a.target + " " + a.cms + " " + a.waf).toLowerCase().includes(q));
  }, [assets, query]);

  const kpis = useMemo(() => {
    const hosts = new Set(assets.map((a) => hostOf(a.target))).size;
    const identified = assets.filter((a) => a.cms).length;
    const confirmed = assets.reduce((sum, a) => sum + a.c, 0);
    const old = assets.filter((a) => a.version && parseFloat(a.version) < 4.7);
    return { hosts, identified, confirmed, old };
  }, [assets]);

  return (
    <>
      <PageHead
        eyebrow="ASSETS · 资产管理"
        title={<>资产<mark>管理</mark></>}
        sub={
          online
            ? assets.length + " 个目标 · " + kpis.identified + " 个已识别指纹 · 从扫描历史聚合"
            : "引擎离线 —— 资产由任务历史聚合，先恢复连接"
        }
      >
        <CmdButton onClick={() => setCmdOpen(true)} />
      </PageHead>

      {kpis.old.length > 0 ? (
        <Banner title={kpis.old.length + " 个目标版本较早"}>
          这些目标识别出的框架版本低于 4.7：{kpis.old.map((a) => shortTarget(a.target)).join("、")}。旧版本可能存在已知漏洞，建议优先升级。
        </Banner>
      ) : null}

      <Panel
        title="目标清单"
        en="TARGETS"
        right={
          <SearchBox
            value={query}
            onChange={setQuery}
            placeholder="过滤目标、指纹、WAF…"
            ariaLabel="过滤目标"
            id="asset-q"
          />
        }
        flush
      >
        <div className="tbl-wrap">
          <table className="tbl">
            <thead>
              <tr>
                <th>目标</th>
                <th>指纹</th>
                <th>WAF</th>
                <th>置信度</th>
                <th>任务</th>
                <th>判定 命中 / 安全 / 待定</th>
                <th>最近扫描</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {visible.length === 0 ? (
                <TdEmpty
                  colSpan={8}
                  title={assets.length === 0 ? "还没有资产" : "没有匹配的目标"}
                  text={assets.length === 0 ? "完成一次扫描后，目标会自动出现在这里" : "换个关键词再试"}
                />
              ) : (
                visible.map((a) => (
                  <tr key={a.target}>
                    <td>
                      <div className="name mono">{a.target}</div>
                    </td>
                    <td className="nw">{a.cms || <span className="muted">未识别</span>}</td>
                    <td className="nw">{a.waf || <span className="muted">—</span>}</td>
                    <td>{a.conf ? <ConfBar v={a.conf} /> : <span className="muted">—</span>}</td>
                    <td className="num">{a.scans}</td>
                    <td>
                      <Tri c={a.c} s={a.s} u={a.u} />
                    </td>
                    <td className="num muted">
                      {fmtDateTime(a.lastScanAt)}
                      <div style={{ marginTop: 4 }}>
                        <StatusPill status={a.lastStatus} />
                      </div>
                    </td>
                    <td>
                      <div className="acts">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => openDialog({ target: a.target })}
                          disabled={!online}
                        >
                          扫描
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            selectTask(a.lastTaskId);
                            setView("livescan");
                          }}
                        >
                          查看
                          <Icon n="chev" s={14} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}
