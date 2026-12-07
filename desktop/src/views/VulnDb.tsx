/**
 * 漏洞库：POC 插件清单（来自 /api/plugins），支持分类 / 严重度筛选与关键词过滤；
 * 点一行开插件抽屉，也可以把当前筛选结果带进新建扫描。
 */
import { useEffect, useMemo, useState } from "react";
import { Icon } from "../components/icons";
import { PluginDrawer } from "../components/CommandPalette";
import { CmdButton, PageHead, Panel, SearchBox, Sev, TdEmpty } from "../components/pop";
import { useApp } from "../state/AppCtx";
import { api, hasCve, sevToUi, type PluginMeta } from "../services/backend";

const SEV_ORDER: Record<string, number> = { high: 0, medium: 1, low: 2 };

/** p.category 的中文标签（后端 category: brute/recon/vuln/ruoyi/spring/common…） */
const CATEGORY_LABEL: Record<string, string> = {
  brute: "爆破",
  recon: "信息收集",
  vuln: "漏洞利用",
};

const SEV_FILTERS: { key: "all" | "high" | "medium" | "low"; label: string }[] = [
  { key: "all", label: "全部" },
  { key: "high", label: "高危" },
  { key: "medium", label: "中危" },
  { key: "low", label: "低危" },
];

export function VulnDb() {
  const { online, openDialog, setCmdOpen } = useApp();
  const [plugins, setPlugins] = useState<PluginMeta[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [cat, setCat] = useState("all");
  const [sev, setSev] = useState<"all" | "high" | "medium" | "low">("all");
  const [detail, setDetail] = useState<PluginMeta | null>(null);

  useEffect(() => {
    if (!online) return;
    let cancelled = false;
    setLoading(true);
    api.listPlugins()
      .then((list) => {
        if (cancelled) return;
        setPlugins(
          [...list].sort(
            (a, b) => (SEV_ORDER[a.severity] ?? 3) - (SEV_ORDER[b.severity] ?? 3) || a.name.localeCompare(b.name),
          ),
        );
        setError("");
      })
      .catch((e) => {
        if (cancelled) return;
        setPlugins([]);
        setError(e instanceof Error ? e.message : String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [online]);

  const counts = useMemo(
    () => ({
      all: plugins.length,
      high: plugins.filter((p) => p.severity === "high").length,
      medium: plugins.filter((p) => p.severity === "medium").length,
      low: plugins.filter((p) => p.severity === "low").length,
      cve: plugins.filter((p) => hasCve(p.cve)).length,
      waf: plugins.filter((p) => p.supports_waf_bypass).length,
    }),
    [plugins],
  );

  // 分类胶囊的计数按「其余筛选条件下还剩多少」重算（分面计数）：
  // 只看全量插件会让「高危」下显示「漏洞利用 54」，点进去却只有 32 行。
  const facets = useMemo(() => {
    const q = query.trim().toLowerCase();
    const base = plugins.filter((p) => {
      if (sev !== "all" && p.severity !== sev) return false;
      if (!q) return true;
      return [p.name, p.description, p.cve, p.vuln_type, p.category, p.affected_versions]
        .some((f) => (f || "").toLowerCase().includes(q));
    });
    const tally = new Map<string, number>();
    for (const p of base) tally.set(p.category, (tally.get(p.category) || 0) + 1);
    return { all: base.length, cats: [...tally.entries()].sort((a, b) => b[1] - a[1]) };
  }, [plugins, query, sev]);

  const filtersActive = query.trim() !== "" || cat !== "all" || sev !== "all";

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return plugins.filter((p) => {
      if (cat !== "all" && p.category !== cat) return false;
      if (sev !== "all" && p.severity !== sev) return false;
      if (!q) return true;
      return [p.name, p.description, p.cve, p.vuln_type, p.category, p.affected_versions]
        .some((f) => (f || "").toLowerCase().includes(q));
    });
  }, [plugins, query, cat, sev]);

  return (
    <>
      <PageHead
        eyebrow="POC · 漏洞库"
        title={<>漏洞<mark>库</mark></>}
        sub={
          online
            ? "共 " + counts.all + " 个插件 · 含 " + counts.cve + " 个 CVE · " + counts.waf + " 个可绕 WAF · 点一行看检测方式"
            : "引擎离线 —— 连接后端后加载插件库"
        }
      >
        <CmdButton onClick={() => setCmdOpen(true)} />
      </PageHead>

      <div className="stats c4">
        <div className="stat">
          <em>HIGH</em>
          <b>{counts.high}</b>
          <span>高危插件</span>
        </div>
        <div className="stat">
          <em>MED</em>
          <b>{counts.medium}</b>
          <span>中危插件</span>
        </div>
        <div className="stat">
          <em>LOW</em>
          <b>{counts.low}</b>
          <span>低危插件</span>
        </div>
        <div className="stat">
          <em>CVE</em>
          <b>{counts.cve}</b>
          <span>带 CVE 编号</span>
        </div>
      </div>

      <Panel
        className="mt"
        title="插件清单"
        en="PLUGINS"
        right={
          <SearchBox
            value={query}
            onChange={setQuery}
            placeholder="过滤插件名、CVE、类型…"
            ariaLabel="过滤插件"
            id="vdb-q"
          />
        }
        flush
      >
        <div className="pn-b">
          <div className="chips">
            <button type="button" className="chip" aria-pressed={cat === "all"} onClick={() => setCat("all")}>
              全部<small>{facets.all}</small>
            </button>
            {facets.cats.map(([key, n]) => (
              <button key={key} type="button" className="chip" aria-pressed={cat === key} onClick={() => setCat(key)}>
                {CATEGORY_LABEL[key] || key}
                <small>{n}</small>
              </button>
            ))}
            <span className="grow" />
            {filtersActive ? (
              <button
                type="button"
                className="tbtn"
                onClick={() => {
                  setQuery("");
                  setCat("all");
                  setSev("all");
                }}
                title="清空关键词、分类与严重度筛选"
              >
                清除筛选
              </button>
            ) : null}
            <div className="seg" role="group" aria-label="严重度">
              {SEV_FILTERS.map((f) => (
                <button key={f.key} type="button" aria-pressed={sev === f.key} onClick={() => setSev(f.key)}>
                  {f.label}
                </button>
              ))}
            </div>
            <button
              type="button"
              className="tbtn"
              onClick={() => openDialog({ plugins: filtered.map((p) => p.name) })}
              disabled={filtered.length === 0}
              title={filtered.length === 0 ? "当前筛选没有插件" : "把当前筛选的 " + filtered.length + " 个插件带进新建扫描"}
            >
              用筛选结果扫描
              <Icon n="chev" s={14} />
            </button>
          </div>
        </div>
        <div className="tbl-wrap">
          <table className="tbl">
            <thead>
              <tr>
                <th>插件</th>
                <th>严重度</th>
                <th>分类</th>
                <th>类型</th>
                <th>CVE / CNVD</th>
                <th>影响版本</th>
                <th>WAF</th>
              </tr>
            </thead>
            <tbody>
              {!online ? (
                <TdEmpty colSpan={7} title="引擎离线" text="连接后端后加载插件库" />
              ) : loading ? (
                <TdEmpty colSpan={7} title="加载中" text="正在读取插件元数据…" />
              ) : error ? (
                <TdEmpty colSpan={7} title="插件库加载失败" text={error} />
              ) : filtered.length === 0 ? (
                <TdEmpty colSpan={7} title="没有匹配的插件" text="换个关键词，或清掉筛选再试" />
              ) : (
                filtered.map((p) => (
                  <tr
                    key={p.name}
                    data-act="plugin"
                    tabIndex={0}
                    onClick={() => setDetail(p)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setDetail(p);
                      }
                    }}
                  >
                    <td>
                      <div className="name">{p.name}</div>
                      {/* v2.4.0：描述在表格里单行省略（.url 有 ellipsis），
                          但原先没有 title，长描述被裁切后用户无从查看完整内容。
                          加上 title 让悬停可见全文，不改变行高。 */}
                      <div className="url" title={p.description || ""}>
                        {p.description || "—"}
                      </div>
                    </td>
                    <td>
                      <Sev s={sevToUi(p.severity)} />
                    </td>
                    <td className="nw">{CATEGORY_LABEL[p.category] || p.category}</td>
                    <td className="nw">{p.vuln_type || <span className="muted">—</span>}</td>
                    <td className="mono">{hasCve(p.cve) ? p.cve : <span className="muted">—</span>}</td>
                    <td className="mono">{p.affected_versions || <span className="muted">—</span>}</td>
                    <td className="nw">
                      {p.supports_waf_bypass ? (
                        <span className="status">
                          <i style={{ background: "var(--pink)" }} />
                          可绕 WAF
                        </span>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      {detail ? <PluginDrawer p={detail} onClose={() => setDetail(null)} /> : null}
    </>
  );
}
