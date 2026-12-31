/**
 * v2.8 桌面端一键配置：AI 供应商配置面板（设置页 →「AI 辅助（可选）」）。
 *
 * 设计约束（与仓库既有红线一致）：
 * - 厂商清单来自引擎 /api/ai/providers（唯一事实源是 config/ai_providers.py），
 *   界面里能选的厂商 = 引擎真实支持的协议/端点，不会出现「选了却用不了」；
 * - API Key 只写本机密钥文件 ~/.ruoyi-scan/ai.key（0600），不经过 HTTP 请求体、
 *   不写 localStorage、不进日志/报告；输入框只在内存里暂存，用完即清；
 * - 只写配置与开关，不碰判定逻辑：AI 只做解释和建议，三态由引擎决定；
 * - 开启枚依助手 ≠ 允许它发起扫描：发起扫描的授权开关保持默认关闭（文案里说清）。
 */
import { useEffect, useMemo, useState } from "react";
import { Icon } from "./icons";
import { api, type AiProviderEntry } from "../services/backend";
import { aiReasonLabel, publishAiStatus, useAiStatus } from "../state/aiMode";
import { aiKeyInfo, clearAiKey, writeAiKey } from "../services/secureKey";

const CUSTOM_ID = "custom";
const CUSTOM_MODEL = "__custom_model__";
const FORMAT_LABEL: Record<string, string> = {
  openai: "OpenAI 兼容（/chat/completions）",
  anthropic: "Anthropic Messages（/v1/messages）",
};

export function AiProviderSetup() {
  const { status, refresh } = useAiStatus();
  const [providers, setProviders] = useState<AiProviderEntry[]>([]);
  const [providerId, setProviderId] = useState<string>("");
  const [apiFormat, setApiFormat] = useState<string>("openai");
  const [baseUrl, setBaseUrl] = useState<string>("");
  const [model, setModel] = useState<string>("");
  const [modelIsCustom, setModelIsCustom] = useState<boolean>(false);
  const [apiKey, setApiKey] = useState<string>("");
  const [showKey, setShowKey] = useState<boolean>(false);
  const [busy, setBusy] = useState<boolean>(false);
  const [msg, setMsg] = useState<string>("");
  const [keyPath, setKeyPath] = useState<string>("");
  const [keySaved, setKeySaved] = useState<boolean>(false);
  const [confirmClear, setConfirmClear] = useState<boolean>(false);

  const selected = useMemo(
    () => providers.find((p) => p.id === providerId) ?? null,
    [providers, providerId],
  );

  useEffect(() => {
    let alive = true;
    void api
      .aiProviders()
      .then((res) => {
        if (!alive) return;
        setProviders(res.providers ?? []);
        const first = (res.providers ?? [])[0];
        if (first) {
          setProviderId(first.id);
          setApiFormat(first.api_format);
          setBaseUrl(first.base_url);
          setModel(first.default_model);
          setModelIsCustom(!first.default_model);
        }
      })
      .catch(() => {
        /* 引擎离线时保持面板可用，不弹红错 */
      });
    void aiKeyInfo().then((info) => {
      if (!alive || !info) return;
      setKeyPath(info.path);
      setKeySaved(info.exists);
    });
    return () => {
      alive = false;
    };
  }, []);

  const pickProvider = (id: string) => {
    setProviderId(id);
    setConfirmClear(false);
    const item = providers.find((p) => p.id === id);
    if (!item) return;
    setApiFormat(item.api_format);
    setBaseUrl(item.base_url);
    setModel(item.default_model);
    setModelIsCustom(!item.default_model);
  };

  const groups = useMemo(() => {
    const map = new Map<string, AiProviderEntry[]>();
    for (const item of providers) {
      const list = map.get(item.group) ?? [];
      list.push(item);
      map.set(item.group, list);
    }
    return [...map.entries()];
  }, [providers]);

  const modelOptions = selected?.models ?? [];

  const enable = async () => {
    const trimmedUrl = baseUrl.trim();
    const trimmedModel = model.trim();
    if (!trimmedUrl) {
      setMsg("请先填写 Base URL");
      return;
    }
    if (!trimmedModel) {
      setMsg("请先填写模型名");
      return;
    }
    setBusy(true);
    setMsg("");
    try {
      // 1) Key 先落到本机密钥文件（不经 HTTP 请求体）
      if (apiKey.trim()) {
        const info = await writeAiKey(apiKey.trim());
        setKeyPath(info.path);
        setKeySaved(info.exists);
        setApiKey(""); // 用完即弃：不留在表单里
      }
      // 2) 非密配置（供应商/端点/模型/协议）交给引擎写
      const next = await api.aiSetConfig({
        provider: providerId === CUSTOM_ID ? "" : providerId,
        base_url: trimmedUrl,
        model: trimmedModel,
        api_format: apiFormat,
        profile: selected?.profile ?? "fast",
        enabled: true,
        orchestrator: true,
      });
      publishAiStatus(next);
      // 3) 连通性检查（失败也只是降级，不影响扫描主流程）
      const pf = await api.aiPreflight();
      if (pf.status) publishAiStatus(pf.status);
      else await refresh();
      setMsg(
        pf.ok
          ? "枚依助手已开启，配置立即生效（无需重启引擎）"
          : `配置已写入，但连通性检查未通过：${aiReasonLabel(pf.reason ?? "")}`,
      );
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const disable = async () => {
    setBusy(true);
    setMsg("");
    try {
      const next = await api.aiSetMode({ enabled: false, orchestrator: false });
      publishAiStatus(next);
      setMsg("枚依助手已停用（配置保留，可随时重新开启）");
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const doClearKey = async () => {
    setBusy(true);
    setMsg("");
    try {
      const info = await clearAiKey();
      setKeyPath(info.path);
      setKeySaved(info.exists);
      setConfirmClear(false);
      setMsg("已清除本机已保存的 API Key 文件");
      await refresh();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const needsKey = selected?.needs_key ?? true;

  return (
    <div className="mt" data-testid="ai-provider-setup">
      <div className="field">
        <label htmlFor="ai-provider">供应商</label>
        <select
          id="ai-provider"
          className="select"
          data-testid="ai-provider-select"
          value={providerId}
          onChange={(e) => pickProvider(e.target.value)}
        >
          {groups.length === 0 ? <option value="">加载中…</option> : null}
          {groups.map(([group, items]) => (
            <optgroup key={group} label={group}>
              {items.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </optgroup>
          ))}
        </select>
      </div>

      <div className="field">
        <label htmlFor="ai-format">API 格式</label>
        <select
          id="ai-format"
          className="select"
          data-testid="ai-format-select"
          value={apiFormat}
          onChange={(e) => setApiFormat(e.target.value)}
        >
          {Object.entries(FORMAT_LABEL).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </div>

      <div className="field">
        <label htmlFor="ai-base-url">Base URL</label>
        <input
          id="ai-base-url"
          className="input"
          data-testid="ai-base-url"
          value={baseUrl}
          placeholder="https://api.deepseek.com/v1"
          onChange={(e) => setBaseUrl(e.target.value)}
        />
      </div>

      <div className="field">
        <label htmlFor="ai-model">模型</label>
        {modelOptions.length > 0 && !modelIsCustom ? (
          <select
            id="ai-model"
            className="select"
            data-testid="ai-model-select"
            value={model || CUSTOM_MODEL}
            onChange={(e) => {
              if (e.target.value === CUSTOM_MODEL) {
                setModelIsCustom(true);
                return;
              }
              setModel(e.target.value);
            }}
          >
            {modelOptions.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
            <option value={CUSTOM_MODEL}>手填模型名…</option>
          </select>
        ) : (
          <input
            id="ai-model"
            className="input"
            data-testid="ai-model-input"
            value={model}
            placeholder="模型名，例如 deepseek-chat"
            onChange={(e) => {
              setModel(e.target.value);
              setModelIsCustom(true);
            }}
          />
        )}
        {modelIsCustom && modelOptions.length > 0 ? (
          <button type="button" className="btn btn-sm mt" onClick={() => setModelIsCustom(false)}>
            回到常用模型
          </button>
        ) : null}
      </div>

      {needsKey ? (
        <div className="field">
          <label htmlFor="ai-api-key">API Key</label>
          <div className="inline">
            <input
              id="ai-api-key"
              className="input"
              data-testid="ai-api-key"
              type={showKey ? "text" : "password"}
              value={apiKey}
              autoComplete="off"
              placeholder={keySaved ? "已保存到本机密钥文件（可留空）" : "粘贴厂商 API Key"}
              onChange={(e) => setApiKey(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-sm"
              data-testid="ai-key-toggle"
              onClick={() => setShowKey((v) => !v)}
            >
              <Icon n="eye" s={14} />
              {showKey ? "隐藏" : "显示"}
            </button>
          </div>
          <p className="hint">
            Key 只写入本机密钥文件 {keyPath || "~/.ruoyi-scan/ai.key"}（权限 0600），不经过 HTTP 请求体、不写浏览器存储。
          </p>
        </div>
      ) : null}

      {selected?.hint ? <p className="note mt">{selected.hint}</p> : null}
      {selected?.source ? (
        <p className="hint mt">
          端点出处：{selected.source}
        </p>
      ) : null}

      {msg ? (
        <p className="note mt" data-testid="ai-provider-msg">
          {msg}
        </p>
      ) : null}

      <div className="inline wrap mt">
        <button
          type="button"
          className="btn btn-sm btn-primary"
          data-testid="ai-enable"
          onClick={() => void enable()}
          disabled={busy}
        >
          <Icon n="bolt" s={14} />
          {busy ? "处理中…" : "一键开启枚依助手"}
        </button>
        <button
          type="button"
          className="btn btn-sm"
          data-testid="ai-disable"
          onClick={() => void disable()}
          disabled={busy}
        >
          停用
        </button>
        {!confirmClear ? (
          <button
            type="button"
            className="btn btn-sm"
            data-testid="ai-clear-key"
            onClick={() => setConfirmClear(true)}
            disabled={busy}
          >
            <Icon n="trash" s={14} />
            清除已保存 Key
          </button>
        ) : (
          <>
            <span className="note" data-testid="ai-clear-confirm-hint">
              将删除本机密钥文件 {keyPath || "~/.ruoyi-scan/ai.key"}，删除后需重新输入 Key 才能调用模型。
            </span>
            <button
              type="button"
              className="btn btn-sm btn-danger"
              data-testid="ai-clear-key-confirm"
              onClick={() => void doClearKey()}
              disabled={busy}
            >
              确认删除
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setConfirmClear(false)} disabled={busy}>
              取消
            </button>
          </>
        )}
      </div>

      <p className="hint mt">
        开启枚依助手只是「允许 AI 做解释和建议」，不等于允许它发起扫描：发起扫描仍需在启动参数里显式打开
        <code> --agent-allow-scan </code>并配置目标白名单，默认关闭。
        {status?.configured ? " 当前已配置模型端点。" : " 当前尚未配置模型端点。"}
      </p>
    </div>
  );
}
