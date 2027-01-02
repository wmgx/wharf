import { useCallback, useEffect, useMemo, useState } from "react";
import { CheckIcon, RotateCcwIcon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { AnchorSettingsLayout, FORM_SECTION, type AnchorSection } from "@/components/AnchorSettingsLayout";
import { AppSelect } from "@/components/AppSelect";
import { ErrorNote, SectionTitle } from "@/components/common";
import { Field, Line, monoInput } from "@/components/fields";
import { Panel, SaveBar } from "@/components/kit";
import { StatusBadge } from "@/components/StatusBits";
import {
  CONFIG_TITLE,
  DIGEST_HOUR_OPTIONS,
  KNOWN_CONFIG_KEYS,
  RETENTION_SPECS,
  TIMEZONE_PRESETS,
  buildConfigDraft,
  planConfigChanges,
  type SystemConfigDraft,
} from "@/lib/systemConfig";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { providers as egressProviders } from "@/pages/network/egress-providers";
import { useStatus } from "@/status";
import type { ConfigItemView, EgressView, EventWebhookView } from "@/types";
import {
  WebhookPanel,
  PrometheusPanel,
  WebhookSheet,
  WebhookDialog,
  type WebhookDraft,
} from "./SettingsPanels";

function ConfigLabel({
  item,
  fallback,
}: {
  item?: ConfigItemView;
  fallback: string;
}) {
  const title = item ? (CONFIG_TITLE[item.key] ?? item.description) : fallback;
  return (
    <span className="inline-flex items-center gap-2">
      <span>{title}</span>
      {item?.customized && !item.readonly && (
        <Badge variant="secondary" className="h-4 px-1.5 text-[10px] font-normal">
          已自定义
        </Badge>
      )}
    </span>
  );
}

export function SettingsTab({ onGoCore }: { onGoCore: () => void }) {
  const { status } = useStatus();
  const { data: configItems, error: cfgError, refresh: refreshCfg } = usePoll<ConfigItemView[]>("/api/config", 30000);
  const { data: egressData } = usePoll<EgressView>("/api/egress", 30000);
  const { data: hooks, error: hookError, refresh: refreshHooks } = usePoll<EventWebhookView[]>("/api/events/webhooks", 30000);

  const items = useMemo(() => configItems ?? [], [configItems]);
  const byKey = useMemo(() => {
    const map = new Map<string, ConfigItemView>();
    for (const item of items) map.set(item.key, item);
    return map;
  }, [items]);

  const baseDraft = useMemo(() => buildConfigDraft(items), [items]);
  const [draft, setDraft] = useState<SystemConfigDraft | null>(null);
  const [coreTzCustom, setCoreTzCustom] = useState(false);
  const [defTzCustom, setDefTzCustom] = useState(false);
  const [savingAll, setSavingAll] = useState(false);
  const [resettingKey, setResettingKey] = useState<string | null>(null);

  const activeDraft = draft ?? baseDraft;
  const updateDraft = (fn: (prev: SystemConfigDraft) => SystemConfigDraft) => {
    setDraft((prev) => fn(prev ?? baseDraft));
  };

  const plan = useMemo(() => planConfigChanges(items, activeDraft), [items, activeDraft]);

  const extraItems = useMemo(
    () => items.filter((c) => !c.readonly && !KNOWN_CONFIG_KEYS.has(c.key)),
    [items],
  );

  // Prometheus 指标文本预览
  const [promText, setPromText] = useState<string>("");
  const [promLoading, setPromLoading] = useState(false);

  const loadProm = useCallback(async () => {
    setPromLoading(true);
    try {
      const r = await fetch("/api/metrics/prometheus");
      if (r.ok) setPromText(await r.text());
    } catch {
      // ignore
    } finally {
      setPromLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadProm();
  }, [loadProm]);

  const saveAll = async () => {
    if (plan.error || plan.mutations.length === 0) return;
    setSavingAll(true);
    let saved = 0;
    try {
      for (const m of plan.mutations) {
        const path = `/api/config/${encodeURIComponent(m.key)}`;
        if (m.op === "delete") await api.del(path);
        else await api.put(path, m.value);
        saved += 1;
      }
      toast.success(`已保存 ${saved} 项系统设置`);
      setDraft(null);
      setCoreTzCustom(false);
      setDefTzCustom(false);
      refreshCfg();
    } catch (e) {
      toast.error("保存配置失败", { description: (e as Error).message });
      if (saved > 0) refreshCfg();
    } finally {
      setSavingAll(false);
    }
  };

  const resetKey = async (key: string) => {
    setResettingKey(key);
    try {
      const updated = await api.del<ConfigItemView>(`/api/config/${encodeURIComponent(key)}`);
      toast.success(`已恢复 ${CONFIG_TITLE[key] ?? key} 默认值`);
      setDraft((prev) => {
        if (!prev) return null;
        const fresh = buildConfigDraft(items.map((x) => (x.key === key ? updated : x)));
        if (key === "core.timezone") return { ...prev, timezone: fresh.timezone };
        if (key === "egress.api_via") return { ...prev, egressVia: fresh.egressVia };
        if (key === "oidc.email") return { ...prev, oidcEmail: fresh.oidcEmail };
        if (key === "protection.hosts") return { ...prev, protectionHosts: fresh.protectionHosts };
        if (key === "defaults.global") return { ...prev, defaults: fresh.defaults };
        if (key === "alerts.include_logs") return { ...prev, alertsIncludeLogs: fresh.alertsIncludeLogs };
        if (key === "alerts.digest_hour") return { ...prev, alertsDigestHour: fresh.alertsDigestHour };
        if (key === "core.heartbeat_url") return { ...prev, heartbeatUrl: fresh.heartbeatUrl };
        if (key === "core.deadman_url") return { ...prev, deadmanUrlInput: "", deadmanUrlClear: false };
        if (key === "core.deadman_interval_mins") return { ...prev, deadmanIntervalMins: fresh.deadmanIntervalMins };
        if (key in prev.retention) {
          const rk = key as keyof SystemConfigDraft["retention"];
          return { ...prev, retention: { ...prev.retention, [rk]: fresh.retention[rk] } };
        }
        return { ...prev, extra: { ...prev.extra, [key]: fresh.extra[key] ?? "" } };
      });
      if (key === "core.timezone") setCoreTzCustom(false);
      if (key === "defaults.global") setDefTzCustom(false);
      refreshCfg();
    } catch (e) {
      toast.error("恢复默认失败", { description: (e as Error).message });
    } finally {
      setResettingKey(null);
    }
  };

  const resetBtn = (key: string) => {
    const item = byKey.get(key);
    if (!item?.customized || item.readonly) return null;
    return (
      <Button
        type="button"
        variant="ghost"
        size="icon-xs"
        title="恢复默认"
        aria-label={`恢复默认 ${key}`}
        disabled={resettingKey === key || savingAll}
        onClick={() => void resetKey(key)}
      >
        <RotateCcwIcon className="size-3.5 text-muted-foreground" />
      </Button>
    );
  };

  // 可选出口节点与服务器列表
  const egressNodes = useMemo(
    () => (status ? egressProviders(status, egressData) : []),
    [status, egressData],
  );
  const egressOptions = useMemo(() => {
    const opts = [
      { value: "__direct__", label: "宿主机直连" },
      ...egressNodes.map((n) => ({
        value: n.id,
        label: n.online === undefined ? `${n.name}（外部代理）` : n.name,
      })),
    ];
    if (activeDraft.egressVia && !egressNodes.some((n) => n.id === activeDraft.egressVia)) {
      opts.push({ value: activeDraft.egressVia, label: activeDraft.egressVia });
    }
    return opts;
  }, [egressNodes, activeDraft.egressVia]);

  const protectionCandidates = useMemo(() => {
    const names = (status?.servers ?? []).map((s) => s.name);
    for (const h of activeDraft.protectionHosts) {
      if (!names.includes(h)) names.push(h);
    }
    return names;
  }, [status?.servers, activeDraft.protectionHosts]);

  const toggleProtectionHost = (host: string) => {
    updateDraft((prev) => {
      const exists = prev.protectionHosts.includes(host);
      return {
        ...prev,
        protectionHosts: exists
          ? prev.protectionHosts.filter((x) => x !== host)
          : [...prev.protectionHosts, host],
      };
    });
  };

  const isCoreTzPreset = TIMEZONE_PRESETS.includes(activeDraft.timezone);
  const showCoreTzCustom = coreTzCustom || !isCoreTzPreset;

  const defTz = activeDraft.defaults.timezone;
  const isDefTzPreset =
    defTz === "" || defTz === "default" || defTz === "off" || TIMEZONE_PRESETS.includes(defTz);
  const showDefTzCustom = defTzCustom || !isDefTzPreset;

  const sections = useMemo<AnchorSection[]>(
    () => [
      { id: "sys-sec-base", label: "基础与接入", dirty: plan.dirtySections.includes("base") },
      { id: "sys-sec-defaults", label: "新建服务默认值", dirty: plan.dirtySections.includes("defaults") },
      { id: "sys-sec-alerts", label: "告警与心跳", dirty: plan.dirtySections.includes("alerts") },
      { id: "sys-sec-retention", label: "数据保留", dirty: plan.dirtySections.includes("retention") },
      ...(extraItems.length > 0
        ? [{ id: "sys-sec-extra", label: "其他配置", dirty: plan.dirtySections.includes("extra") }]
        : []),
      { id: "sys-sec-webhooks", label: "事件推送" },
      { id: "sys-sec-prom", label: "指标预览" },
    ],
    [plan.dirtySections, extraItems.length],
  );

  // 事件推送 Webhook
  const [hookModal, setHookModal] = useState<WebhookDraft | null>(null);
  const [hookBusy, setHookBusy] = useState(false);
  const [selectedHook, setSelectedHook] = useState<EventWebhookView | null>(null);

  const saveHook = async () => {
    if (!hookModal) return;
    const name = hookModal.name.trim();
    if (!name || !hookModal.url.trim()) {
      toast.error("名称与目标地址不能为空");
      return;
    }
    setHookBusy(true);
    try {
      await api.post("/api/events/webhooks", {
        name,
        url: hookModal.url.trim(),
        kinds: hookModal.kinds.split(",").map((x) => x.trim()).filter(Boolean),
        secret: hookModal.secret.trim() || undefined,
        enabled: hookModal.enabled,
      });
      toast.success("已保存 Webhook");
      setHookModal(null);
      refreshHooks();
    } catch (e) {
      toast.error("保存失败", { description: (e as Error).message });
    } finally {
      setHookBusy(false);
    }
  };

  const removeHook = async (name: string) => {
    try {
      await api.del(`/api/events/webhooks/${encodeURIComponent(name)}`);
      toast.success(`已删除 ${name}`);
      refreshHooks();
    } catch (e) {
      toast.error("删除失败", { description: (e as Error).message });
    }
  };

  const testHook = async (name: string) => {
    try {
      await api.post("/api/webhooks/test", { name });
      toast.success(`已发送测试事件到 ${name}`);
    } catch (e) {
      toast.error("测试失败", { description: (e as Error).message });
    }
  };

  const defaultsItem = byKey.get("defaults.global");
  const deadmanItem = byKey.get("core.deadman_url");
  const backupTarget = byKey.get("core_backup.to")?.value;

  return (
    <div className="space-y-4">
      <ErrorNote error={cfgError} />
      <AnchorSettingsLayout sections={sections}>
        {/* 1. 基础与接入 */}
        <section id="sys-sec-base" className={FORM_SECTION}>
          <SectionTitle>基础与接入</SectionTitle>
          <Panel className="divide-y text-body">
            <Line label={<ConfigLabel item={byKey.get("core.timezone")} fallback="控制面时区" />}>
              <div className="flex flex-wrap items-center gap-2">
                <AppSelect
                  id="cfg-core-timezone"
                  ariaLabel="控制面时区"
                  className="w-48"
                  value={showCoreTzCustom ? "__custom__" : activeDraft.timezone}
                  onValueChange={(v) => {
                    if (v === "__custom__") {
                      setCoreTzCustom(true);
                      return;
                    }
                    setCoreTzCustom(false);
                    updateDraft((p) => ({ ...p, timezone: v }));
                  }}
                  options={[
                    ...TIMEZONE_PRESETS.map((tz) => ({ value: tz, label: tz })),
                    { value: "__custom__", label: "自定义偏移" },
                  ]}
                />
                {showCoreTzCustom && (
                  <Input
                    aria-label="自定义时区偏移"
                    placeholder="+08:00"
                    className={cn(monoInput, "w-28")}
                    value={activeDraft.timezone}
                    onChange={(e) => updateDraft((p) => ({ ...p, timezone: e.target.value }))}
                  />
                )}
                {resetBtn("core.timezone")}
              </div>
            </Line>

            <Line label={<ConfigLabel item={byKey.get("egress.api_via")} fallback="控制面厂商 API 出口" />}>
              <div className="flex items-center gap-2">
                <AppSelect
                  id="cfg-egress-via"
                  ariaLabel="控制面厂商 API 出口"
                  className="w-56"
                  value={activeDraft.egressVia || "__direct__"}
                  onValueChange={(v) =>
                    updateDraft((p) => ({ ...p, egressVia: v === "__direct__" ? "" : v }))
                  }
                  options={egressOptions}
                />
                {resetBtn("egress.api_via")}
              </div>
            </Line>

            <Line label={<ConfigLabel item={byKey.get("oidc.email")} fallback="OIDC 默认邮箱" />}>
              <div className="flex items-center gap-2">
                <Input
                  id="cfg-oidc-email"
                  type="email"
                  placeholder="未设置"
                  className={cn(monoInput, "w-64 max-w-full")}
                  value={activeDraft.oidcEmail}
                  onChange={(e) => updateDraft((p) => ({ ...p, oidcEmail: e.target.value }))}
                />
                {resetBtn("oidc.email")}
              </div>
            </Line>

            <div className="px-5 py-3.5 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <ConfigLabel item={byKey.get("protection.hosts")} fallback="允许 SSH/防火墙纳管的服务器" />
                {resetBtn("protection.hosts")}
              </div>
              {protectionCandidates.length === 0 ? (
                <div className="text-meta text-muted-foreground">暂无服务器</div>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {protectionCandidates.map((host) => {
                    const checked = activeDraft.protectionHosts.includes(host);
                    return (
                      <button
                        key={host}
                        type="button"
                        aria-pressed={checked}
                        onClick={() => toggleProtectionHost(host)}
                        className={cn(
                          "inline-flex items-center gap-1.5 h-8 rounded-md border px-2.5 font-mono text-xs transition-colors cursor-pointer",
                          checked
                            ? "border-primary bg-primary/10 text-foreground font-medium"
                            : "border-border bg-background text-muted-foreground hover:text-foreground hover:bg-accent/50",
                        )}
                      >
                        {checked && <CheckIcon className="size-3 text-primary" />}
                        <span>{host}</span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            <Line label="控制面备份目标服务器">
              <div className="flex items-center gap-2">
                <span className="font-mono text-body">
                  {typeof backupTarget === "string" && backupTarget ? backupTarget : "未开启"}
                </span>
                <StatusBadge tone="idle" text="只读" />
                <Button type="button" variant="ghost" size="xs" onClick={onGoCore}>
                  备份设置
                </Button>
              </div>
            </Line>
          </Panel>
        </section>

        {/* 2. 新建服务全局默认值 */}
        <section id="sys-sec-defaults" className={FORM_SECTION}>
          <SectionTitle
            action={
              defaultsItem?.customized ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  disabled={resettingKey === "defaults.global" || savingAll}
                  onClick={() => void resetKey("defaults.global")}
                >
                  <RotateCcwIcon className="size-3" />
                  恢复默认
                </Button>
              ) : undefined
            }
          >
            <ConfigLabel item={defaultsItem} fallback="新建服务全局默认值" />
          </SectionTitle>
          <Panel className="divide-y text-body">
            <Line label="默认容器时区">
              <div className="flex flex-wrap items-center gap-2">
                <AppSelect
                  id="cfg-def-tz"
                  ariaLabel="默认容器时区"
                  className="w-52"
                  value={showDefTzCustom ? "__custom__" : defTz || "__unset__"}
                  onValueChange={(v) => {
                    if (v === "__custom__") {
                      setDefTzCustom(true);
                      return;
                    }
                    setDefTzCustom(false);
                    updateDraft((p) => ({
                      ...p,
                      defaults: { ...p.defaults, timezone: v === "__unset__" ? "" : v },
                    }));
                  }}
                  options={[
                    { value: "__unset__", label: "未设置" },
                    { value: "default", label: "跟随控制面（default）" },
                    { value: "off", label: "关闭（off）" },
                    ...TIMEZONE_PRESETS.map((tz) => ({ value: tz, label: tz })),
                    { value: "__custom__", label: "自定义偏移" },
                  ]}
                />
                {showDefTzCustom && (
                  <Input
                    aria-label="自定义容器时区偏移"
                    placeholder="+08:00"
                    className={cn(monoInput, "w-28")}
                    value={activeDraft.defaults.timezone}
                    onChange={(e) =>
                      updateDraft((p) => ({
                        ...p,
                        defaults: { ...p.defaults, timezone: e.target.value },
                      }))
                    }
                  />
                )}
              </div>
            </Line>

            <div className="px-5 py-4 grid grid-cols-1 sm:grid-cols-3 gap-3">
              <Field label="默认内存上限（MB）" htmlFor="cfg-def-mem">
                <Input
                  id="cfg-def-mem"
                  inputMode="numeric"
                  placeholder="不限"
                  className={monoInput}
                  value={activeDraft.defaults.memoryMb}
                  onChange={(e) =>
                    updateDraft((p) => ({
                      ...p,
                      defaults: { ...p.defaults, memoryMb: e.target.value },
                    }))
                  }
                />
              </Field>
              <Field label="默认 CPU 上限（核）" htmlFor="cfg-def-cpu">
                <Input
                  id="cfg-def-cpu"
                  inputMode="decimal"
                  placeholder="不限"
                  className={monoInput}
                  value={activeDraft.defaults.cpuCores}
                  onChange={(e) =>
                    updateDraft((p) => ({
                      ...p,
                      defaults: { ...p.defaults, cpuCores: e.target.value },
                    }))
                  }
                />
              </Field>
              <Field label="默认进程数上限" htmlFor="cfg-def-pids">
                <Input
                  id="cfg-def-pids"
                  inputMode="numeric"
                  placeholder="不限"
                  className={monoInput}
                  value={activeDraft.defaults.pids}
                  onChange={(e) =>
                    updateDraft((p) => ({
                      ...p,
                      defaults: { ...p.defaults, pids: e.target.value },
                    }))
                  }
                />
              </Field>
            </div>

            <div className="px-5 py-4 grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="默认单日志文件上限（MB）" htmlFor="cfg-def-log-mb">
                <Input
                  id="cfg-def-log-mb"
                  inputMode="decimal"
                  placeholder="不限"
                  className={monoInput}
                  value={activeDraft.defaults.logMaxMb}
                  onChange={(e) =>
                    updateDraft((p) => ({
                      ...p,
                      defaults: { ...p.defaults, logMaxMb: e.target.value },
                    }))
                  }
                />
              </Field>
              <Field label="默认日志文件保留份数" htmlFor="cfg-def-log-files">
                <Input
                  id="cfg-def-log-files"
                  inputMode="numeric"
                  placeholder="不限"
                  className={monoInput}
                  value={activeDraft.defaults.logMaxFiles}
                  onChange={(e) =>
                    updateDraft((p) => ({
                      ...p,
                      defaults: { ...p.defaults, logMaxFiles: e.target.value },
                    }))
                  }
                />
              </Field>
            </div>
          </Panel>
        </section>

        {/* 3. 告警与心跳 */}
        <section id="sys-sec-alerts" className={FORM_SECTION}>
          <SectionTitle>告警与心跳</SectionTitle>
          <Panel className="divide-y text-body">
            <Line label={<ConfigLabel item={byKey.get("alerts.include_logs")} fallback="告警通知附带服务最近日志" />}>
              <Switch
                aria-label="告警通知附带服务最近日志"
                checked={activeDraft.alertsIncludeLogs}
                onCheckedChange={(v) => updateDraft((p) => ({ ...p, alertsIncludeLogs: v }))}
              />
            </Line>

            <Line label={<ConfigLabel item={byKey.get("alerts.digest_hour")} fallback="每日告警汇总时刻" />}>
              <div className="flex items-center gap-2">
                <AppSelect
                  id="cfg-digest-hour"
                  ariaLabel="每日告警汇总时刻"
                  className="w-32"
                  value={activeDraft.alertsDigestHour}
                  onValueChange={(v) => updateDraft((p) => ({ ...p, alertsDigestHour: v }))}
                  options={DIGEST_HOUR_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
                />
                {resetBtn("alerts.digest_hour")}
              </div>
            </Line>

            <Line label={<ConfigLabel item={byKey.get("core.heartbeat_url")} fallback="服务心跳报到基地址" />}>
              <div className="flex items-center gap-2">
                <Input
                  id="cfg-heartbeat-url"
                  type="url"
                  placeholder="未设置"
                  className={cn(monoInput, "w-72 max-w-full")}
                  value={activeDraft.heartbeatUrl}
                  onChange={(e) => updateDraft((p) => ({ ...p, heartbeatUrl: e.target.value }))}
                />
                {resetBtn("core.heartbeat_url")}
              </div>
            </Line>

            <div className="px-5 py-3.5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <ConfigLabel item={deadmanItem} fallback="控制面外部反向心跳地址" />
                {deadmanItem?.customized && !activeDraft.deadmanUrlClear && (
                  <div className="flex items-center gap-2">
                    <code className="font-mono text-xs text-muted-foreground">
                      {typeof deadmanItem.value === "string" ? deadmanItem.value : "已配置"}
                    </code>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() =>
                        updateDraft((p) => ({ ...p, deadmanUrlClear: true, deadmanUrlInput: "" }))
                      }
                    >
                      清除
                    </Button>
                  </div>
                )}
                {activeDraft.deadmanUrlClear && (
                  <div className="flex items-center gap-2">
                    <StatusBadge tone="warn" text="保存后清除" />
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => updateDraft((p) => ({ ...p, deadmanUrlClear: false }))}
                    >
                      撤销
                    </Button>
                  </div>
                )}
              </div>
              <Input
                id="cfg-deadman-url"
                type="url"
                placeholder={
                  deadmanItem?.customized && !activeDraft.deadmanUrlClear
                    ? "输入新地址覆盖"
                    : "未设置"
                }
                className={monoInput}
                value={activeDraft.deadmanUrlInput}
                onChange={(e) =>
                  updateDraft((p) => ({
                    ...p,
                    deadmanUrlInput: e.target.value,
                    deadmanUrlClear: false,
                  }))
                }
              />
            </div>

            <Line label={<ConfigLabel item={byKey.get("core.deadman_interval_mins")} fallback="控制面反向心跳间隔（分钟）" />}>
              <div className="flex items-center gap-2">
                <Input
                  id="cfg-deadman-interval"
                  type="number"
                  min={1}
                  max={1440}
                  className={cn(monoInput, "w-28 text-right")}
                  value={activeDraft.deadmanIntervalMins}
                  onChange={(e) =>
                    updateDraft((p) => ({ ...p, deadmanIntervalMins: e.target.value }))
                  }
                />
                <span className="text-meta text-muted-foreground">分钟</span>
                {resetBtn("core.deadman_interval_mins")}
              </div>
            </Line>
          </Panel>
        </section>

        {/* 4. 数据保留 */}
        <section id="sys-sec-retention" className={FORM_SECTION}>
          <SectionTitle>数据保留</SectionTitle>
          <Panel className="divide-y text-body">
            {RETENTION_SPECS.map((spec) => (
              <Line
                key={spec.key}
                label={<ConfigLabel item={byKey.get(spec.key)} fallback={spec.label} />}
              >
                <div className="flex items-center gap-2">
                  <Input
                    id={`cfg-${spec.key}`}
                    type="number"
                    min={spec.min}
                    max={spec.max}
                    className={cn(monoInput, "w-28 text-right")}
                    value={activeDraft.retention[spec.key]}
                    onChange={(e) =>
                      updateDraft((p) => ({
                        ...p,
                        retention: { ...p.retention, [spec.key]: e.target.value },
                      }))
                    }
                  />
                  <span className="text-meta text-muted-foreground">天</span>
                  {resetBtn(spec.key)}
                </div>
              </Line>
            ))}
          </Panel>
        </section>

        {/* 5. 未来新增配置项兼容区 */}
        {extraItems.length > 0 && (
          <section id="sys-sec-extra" className={FORM_SECTION}>
            <SectionTitle>其他配置</SectionTitle>
            <Panel className="divide-y text-body">
              {extraItems.map((item) => (
                <Line key={item.key} label={<ConfigLabel item={item} fallback={item.key} />}>
                  <div className="flex items-center gap-2">
                    {item.value_type === "bool" ? (
                      <Switch
                        aria-label={item.description || item.key}
                        checked={activeDraft.extra[item.key] === "true"}
                        onCheckedChange={(v) =>
                          updateDraft((p) => ({
                            ...p,
                            extra: { ...p.extra, [item.key]: v ? "true" : "false" },
                          }))
                        }
                      />
                    ) : (
                      <Input
                        id={`cfg-extra-${item.key}`}
                        className={cn(monoInput, "w-64 max-w-full")}
                        value={activeDraft.extra[item.key] ?? ""}
                        onChange={(e) =>
                          updateDraft((p) => ({
                            ...p,
                            extra: { ...p.extra, [item.key]: e.target.value },
                          }))
                        }
                      />
                    )}
                    {resetBtn(item.key)}
                  </div>
                </Line>
              ))}
            </Panel>
          </section>
        )}

        <SaveBar
          changed={plan.changedLabels}
          disabled={savingAll ? "保存中…" : (plan.error ?? undefined)}
          submitText={savingAll ? "保存中…" : "保存设置"}
          onReset={() => {
            setDraft(null);
            setCoreTzCustom(false);
            setDefTzCustom(false);
          }}
          onSubmit={() => void saveAll()}
        />

        {/* 6. 事件推送（Webhook） */}
        <WebhookPanel
          hooks={hooks}
          hookError={hookError}
          setHookModal={setHookModal}
          setSelectedHook={setSelectedHook}
        />

        {/* 7. Prometheus 指标预览 */}
        <PrometheusPanel
          promLoading={promLoading}
          loadProm={loadProm}
          promText={promText}
        />
      </AnchorSettingsLayout>

      <WebhookSheet
        selectedHook={selectedHook}
        setSelectedHook={setSelectedHook}
        removeHook={removeHook}
        testHook={testHook}
      />

      <WebhookDialog
        hookModal={hookModal}
        setHookModal={setHookModal}
        hookBusy={hookBusy}
        saveHook={saveHook}
      />
    </div>
  );
}
