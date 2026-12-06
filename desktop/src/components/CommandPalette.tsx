/**
 * 命令面板（Ctrl K）：跳转页面、新建扫描、切换主题 / 音效、搜索任务与插件。
 * 插件抽屉也在这里开（从面板或漏洞库点进来都走同一个抽屉）。
 */
import { useEffect, useMemo, useState } from "react";
import { Icon, type IconName } from "./icons";
import { Drawer, FmtTag, Sec, Sev } from "./pop";
import { NAV } from "../data/mock";
import { hasCve, sevToUi, api, MODE_LABEL, type PluginMeta, type ScanMode } from "../services/backend";
import { useApp } from "../state/AppCtx";
import { usePersona } from "../state/PersonaCtx";
import { playThemeTick } from "../state/personalize";
import { toast } from "../state/toast";
import { useFocusTrap } from "./pop";

interface Item {
  ic: IconName;
  t: string;
  s: string;
  run: () => void;
}

const LIMIT = 12;

export function CommandPalette() {
  const { cmdOpen, setCmdOpen, setView, openDialog, tasks, online, selectTask, theme, setTheme } = useApp();
  const { operator, setOperator } = usePersona();
  const [q, setQ] = useState("");
  const [i, setI] = useState(0);
  const [plugins, setPlugins] = useState<PluginMeta[]>([]);
  const [picked, setPicked] = useState<PluginMeta | null>(null);
  const ref = useFocusTrap(() => setCmdOpen(false));

  // 打开时拉一次插件（在线才有）；关掉面板后下次打开复用
  useEffect(() => {
    if (!cmdOpen || !online || plugins.length > 0) return;
    let alive = true;
    api
      .listPlugins()
      .then((list) => {
        if (alive) setPlugins(list);
      })
      .catch(() => {
        /* 离线或接口失败：面板只留页面与任务 */
      });
    return () => {
      alive = false;
    };
  }, [cmdOpen, online, plugins.length]);

  useEffect(() => {
    if (cmdOpen) {
      setQ("");
      setI(0);
    }
  }, [cmdOpen]);

  const close = () => setCmdOpen(false);

  const items = useMemo<Item[]>(() => {
    const out: Item[] = NAV.map((n) => ({
      ic: n.icon,
      t: "前往 " + n.label,
      s: "Alt " + n.num,
      run: () => setView(n.id),
    }));
    out.push({ ic: "plus", t: "新建扫描", s: "Ctrl N", run: () => openDialog() });
    out.push({
      ic: "bolt",
      t: "切换日间 / 夜间主题",
      s: "",
      run: () => {
        const next = theme === "darkneon" ? "bluewhite" : "darkneon";
        setTheme(next);
        playThemeTick();
        toast("主题", next === "darkneon" ? "墨色霓虹（夜间）" : "描边波普（日间）");
      },
    });
    out.push({
      ic: operator.sound ? "mute" : "sound",
      t: operator.sound ? "关闭操作员音效" : "开启操作员音效",
      s: "",
      run: () => {
        setOperator({ ...operator, sound: !operator.sound });
        toast("音效", operator.sound ? "已关闭" : "已开启");
      },
    });
    for (const t of tasks) {
      out.push({
        ic: "target",
        t: "任务 #" + t.task_id.slice(0, 8) + " · " + t.target.replace(/^https?:\/\//, ""),
        s: MODE_LABEL[t.mode as ScanMode]?.split(" ")[0] ?? t.mode,
        run: () => {
          selectTask(t.task_id);
          setView("livescan");
        },
      });
    }
    for (const p of plugins) {
      out.push({ ic: "vulndb", t: p.name, s: p.severity.toUpperCase() + " · " + p.category, run: () => setPicked(p) });
    }
    return out;
  }, [setView, openDialog, theme, setTheme, operator, setOperator, tasks, selectTask, plugins]);

  const filtered = useMemo(() => {
    const k = q.trim().toLowerCase();
    const list = k ? items.filter((it) => (it.t + " " + it.s).toLowerCase().includes(k)) : items;
    return list.slice(0, LIMIT);
  }, [items, q]);

  if (!cmdOpen && !picked) return null;

  const run = (it: Item | undefined) => {
    if (!it) return;
    close();
    it.run();
  };

  const onKey = (e: React.KeyboardEvent) => {
    const n = filtered.length;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (n) setI((cur) => (cur + (e.key === "ArrowDown" ? 1 : -1) + n) % n);
    } else if (e.key === "Enter") {
      e.preventDefault();
      run(filtered[i]);
    }
  };

  return (
    <>
      {cmdOpen ? (
        <div className="backdrop" onMouseDown={(e) => e.target === e.currentTarget && close()}>
          <div className="cmd" role="dialog" aria-modal="true" aria-label="命令面板" ref={ref}>
            <input
              id="cmd-q"
              value={q}
              onChange={(e) => {
                setQ(e.target.value);
                setI(0);
              }}
              onKeyDown={onKey}
              placeholder="跳转页面、搜索插件或任务…"
              autoComplete="off"
              spellCheck={false}
              aria-label="命令"
              role="combobox"
              aria-expanded
              aria-controls="cmd-list"
              aria-autocomplete="list"
              aria-activedescendant={filtered.length ? "cmd-opt-" + i : undefined}
            />
            <ul role="listbox" id="cmd-list">
              {filtered.length ? (
                filtered.map((it, idx) => (
                  <li
                    key={it.t + "|" + it.s}
                    id={"cmd-opt-" + idx}
                    role="option"
                    aria-selected={idx === i}
                    onMouseEnter={() => setI(idx)}
                    onClick={() => run(it)}
                  >
                    <Icon n={it.ic} s={16} />
                    <b>{it.t}</b>
                    <span>{it.s}</span>
                  </li>
                ))
              ) : (
                <li className="none">没有匹配的结果</li>
              )}
            </ul>
          </div>
        </div>
      ) : null}
      {picked ? <PluginDrawer p={picked} onClose={() => setPicked(null)} /> : null}
    </>
  );
}

/** 插件抽屉：检测方式、影响版本、CVE，以及「用漏洞检测模式扫一次」 */
export function PluginDrawer({ p, onClose }: { p: PluginMeta; onClose: () => void }) {
  const { openDialog } = useApp();
  return (
    <Drawer
      title={p.name}
      onClose={onClose}
      meta={
        <>
          <Sev s={sevToUi(p.severity)} />
          <FmtTag t={p.category} />
          {p.vuln_type ? <FmtTag t={p.vuln_type} /> : null}
          {hasCve(p.cve) ? <FmtTag t={p.cve} /> : null}
        </>
      }
    >
      {p.description ? (
        <Sec title="检测方式">
          <p>{p.description}</p>
        </Sec>
      ) : null}
      <Sec title="其他信息">
        <dl className="kv">
          <dt>严重度</dt>
          <dd>{p.severity}</dd>
          <dt>分类</dt>
          <dd>
            {p.category}
            {p.vuln_type ? " · " + p.vuln_type : ""}
          </dd>
          <dt>CVE / CNVD</dt>
          <dd>{hasCve(p.cve) ? p.cve : "—"}</dd>
          <dt>影响版本</dt>
          <dd>{p.affected_versions || "不限"}</dd>
          <dt>WAF 绕过</dt>
          <dd>{p.supports_waf_bypass ? "插件自带 WAF 绕过" : "无"}</dd>
        </dl>
      </Sec>
      <div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => {
            onClose();
            openDialog({ plugins: [p.name], mode: "p" });
          }}
        >
          <Icon n="play" s={16} />
          用漏洞检测模式扫一次
        </button>
      </div>
    </Drawer>
  );
}
