import { Icon } from "./icons";
import { NAV } from "../data/mock";
import { useApp } from "../state/AppCtx";
import { MOODS, useMei } from "../state/mei";
import { operatorAvatarSrc, usePersona } from "../state/PersonaCtx";
import { OPERATORS } from "../persona";
import { playThemeTick } from "../state/personalize";
import { toast } from "../state/toast";

export function Sidebar() {
  const { view, setView, online, engine, tasks, apiBase, theme, setTheme, setCmdOpen } = useApp();
  const { operator, setOperator } = usePersona();
  const mei = useMei();
  const running = tasks.filter((t) => t.status === "running").length;
  const queued = tasks.filter((t) => t.status === "pending").length;
  const activeCount = running + queued;

  const host = (apiBase || "http://127.0.0.1:8123").replace(/^https?:\/\//, "");
  const engineLine = !online ? "离线" : running > 0 ? running + " 运行中" : queued > 0 ? queued + " 排队" : "空闲";
  // 离线时只说离线，不接口头禅（否则会出现「引擎离线…回眸一笑，扫描开跑！」）
  const statusLine = MOODS[mei.mood].st + " · " + (online ? operator.greet || "引擎在线，随时开工" : "先到设置页检查后端");
  // 侧栏徽标跟随操作员：预设按序号（OP-01…OP-11），自定义头像标 CUSTOM，未知 id 兜底 OP-01
  const opIndex = OPERATORS.findIndex((o) => o.id === operator.id);
  const opTag = opIndex >= 0 ? "OP-" + String(opIndex + 1).padStart(2, "0") : operator.id === "custom" ? "CUSTOM" : "OP-01";

  const toggleTheme = () => {
    const next = theme === "darkneon" ? "bluewhite" : "darkneon";
    setTheme(next);
    playThemeTick();
    toast("主题", next === "darkneon" ? "墨色霓虹（夜间）" : "描边波普（日间）");
  };

  const toggleSound = () => {
    setOperator({ ...operator, sound: !operator.sound });
    if (!operator.sound) playThemeTick();
    toast("音效", operator.sound ? "已关闭" : "已开启");
  };

  return (
    <aside className="side">
      <div className="brand">
        <span className="logo">
          <Icon n="bolt" s={20} />
        </span>
        <div>
          <b>Ruoyi-Scan</b>
          <small>
            <span className="mono">{engine ? "v" + engine.version : "v—"}</span> · {online ? "ONLINE" : "OFFLINE"}
          </small>
        </div>
      </div>

      <div className="opcard">
        <img src={operatorAvatarSrc(operator)} alt={operator.callsign} />
        <div>
          <div className="nm">
            {operator.callsign}
            <span className="tag">{opTag}</span>
          </div>
          <div className="st">{statusLine}</div>
        </div>
      </div>

      <nav className="nav" aria-label="主导航">
        {NAV.map((item) => (
          <button
            key={item.id}
            type="button"
            aria-current={item.id === view ? "page" : undefined}
            onClick={() => setView(item.id)}
            title={item.label + "（Alt " + item.num + "）"}
          >
            <Icon n={item.icon} s={18} />
            <span>{item.label}</span>
            {item.id === "livescan" && activeCount > 0 ? <span className="dot" /> : null}
          </button>
        ))}
      </nav>

      <div className="side-foot">
        <div className="eng" data-off={online ? "0" : "1"}>
          <i />
          <span>引擎 {host}</span>
          <em>{engineLine}</em>
        </div>
        <div className="tools">
          <button
            type="button"
            aria-label="切换日间或夜间主题"
            title="切换日间 / 夜间"
            aria-pressed={theme === "darkneon"}
            onClick={toggleTheme}
          >
            <Icon n={theme === "darkneon" ? "sun" : "moon"} s={16} />
          </button>
          <button type="button" aria-label="音效开关" title="音效开关" aria-pressed={!!operator.sound} onClick={toggleSound}>
            <Icon n={operator.sound ? "sound" : "mute"} s={16} />
          </button>
          <button type="button" aria-label="命令面板" title="命令面板 Ctrl K" onClick={() => setCmdOpen(true)}>
            <Icon n="cmd" s={16} />
          </button>
        </div>
      </div>
    </aside>
  );
}
