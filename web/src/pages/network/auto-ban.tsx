import { useEffect, useState } from "react";
import {
  PlayIcon,
  PlusIcon,
  SaveIcon,
  ShieldBanIcon,
  ShieldCheckIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import {
  QuickBanDialog,
  type QuickBanTarget,
} from "@/components/AlertActions";
import { ErrorNote } from "@/components/common";
import { DataTable, type Col } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field, Picker, Segmented } from "@/components/fields";
import { Panel } from "@/components/kit";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type {
  AutoBanConfig,
  AutoBanEventView,
  AutoBanMode,
  AutoBanRuleConfig,
  AutoBanScopePolicy,
  AutoBanView,
  IpBanView,
} from "@/types";

const RULE_META: {
  key: "http_401_403" | "scanner" | "login_lockout";
  title: string;
  showRatio: boolean;
}[] = [
  { key: "http_401_403", title: "401/403 异常", showRatio: true },
  { key: "scanner", title: "扫描器拦截", showRatio: false },
  { key: "login_lockout", title: "登录/门禁防爆破", showRatio: false },
];

const RULE_NAME: Record<string, string> = {
  http_401_403: "401/403 异常",
  scanner: "扫描器拦截",
  login_lockout: "登录/门禁防爆破",
};

const clock = (ms: number) =>
  new Date(ms).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });

export function AutoBanPanel({
  bans,
  onBansChanged,
}: {
  bans: IpBanView[];
  onBansChanged?: () => void;
}) {
  const { data, error, refresh } = usePoll<AutoBanView>(
    "/api/ip-acl/auto-ban",
    30000,
  );
  const [draft, setDraft] = useState<AutoBanConfig | null>(null);
  const [dirty, setDirty] = useState(false);
  const [newWhitelist, setNewWhitelist] = useState("");
  const [saving, setSaving] = useState(false);
  const [running, setRunning] = useState(false);
  const [busyEvent, setBusyEvent] = useState<number | null>(null);
  const [banTarget, setBanTarget] = useState<QuickBanTarget | null>(null);

  useEffect(() => {
    if (data && !dirty) {
      setDraft(structuredClone(data.config));
    }
  }, [data, dirty]);

  const updateRule = (
    key: "http_401_403" | "scanner" | "login_lockout",
    patch: Partial<AutoBanRuleConfig>,
  ) => {
    setDraft((prev) =>
      prev ? { ...prev, [key]: { ...prev[key], ...patch } } : prev,
    );
    setDirty(true);
  };

  const saveConfig = async () => {
    if (!draft) return;
    setSaving(true);
    try {
      const updated = await api.put<AutoBanView>("/api/ip-acl/auto-ban", draft);
      setDraft(structuredClone(updated.config));
      setDirty(false);
      refresh();
      toast.success("已保存自动封禁策略");
    } catch (e) {
      toast.error("保存失败", { description: (e as Error).message });
    } finally {
      setSaving(false);
    }
  };

  const runNow = async () => {
    setRunning(true);
    try {
      await api.post<AutoBanView>("/api/ip-acl/auto-ban/run", {});
      refresh();
      onBansChanged?.();
      toast.success("已完成一轮自动封禁评估");
    } catch (e) {
      toast.error("评估失败", { description: (e as Error).message });
    } finally {
      setRunning(false);
    }
  };

  const addWhitelist = async () => {
    const entry = newWhitelist.trim();
    if (!entry) return;
    try {
      const updated = await api.post<AutoBanView>(
        "/api/ip-acl/auto-ban/whitelist",
        { entry },
      );
      setDraft(structuredClone(updated.config));
      setDirty(false);
      setNewWhitelist("");
      refresh();
      toast.success(`已加入白名单：${entry}`);
    } catch (e) {
      toast.error("添加失败", { description: (e as Error).message });
    }
  };

  const removeWhitelist = (entry: string) => {
    setDraft((prev) =>
      prev
        ? { ...prev, whitelist: prev.whitelist.filter((x) => x !== entry) }
        : prev,
    );
    setDirty(true);
  };

  const unbanAndWhitelist = async (ev: AutoBanEventView, banId?: string) => {
    setBusyEvent(ev.id);
    try {
      const updated = await api.post<AutoBanView>(
        "/api/ip-acl/auto-ban/whitelist",
        {
          entry: ev.ip,
          unban_id: banId ?? null,
        },
      );
      setDraft(structuredClone(updated.config));
      setDirty(false);
      refresh();
      onBansChanged?.();
      toast.success(banId ? `已解封 ${ev.ip} 并加入白名单` : `已加入白名单：${ev.ip}`);
    } catch (e) {
      toast.error("操作失败", { description: (e as Error).message });
    } finally {
      setBusyEvent(null);
    }
  };

  const cols: Col<AutoBanEventView>[] = [
    {
      key: "at",
      header: "时间",
      width: "w-32",
      cell: (ev) => (
        <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
          {clock(ev.at)}
        </span>
      ),
    },
    {
      key: "rule",
      header: "规则",
      cell: (ev) => (
        <span className="text-xs">{RULE_NAME[ev.rule_id] ?? ev.rule_id}</span>
      ),
    },
    {
      key: "ip",
      header: "来源 IP",
      cell: (ev) => (
        <div className="space-y-0.5">
          <span className="font-mono font-medium">{ev.ip}</span>
          <div className="text-[11px] text-muted-foreground tabular-nums">
            {ev.total > 0 ? `${ev.hits}/${ev.total} 次` : `${ev.hits} 次`}
            {(ev.hosts?.length ?? 0) > 1
              ? ` · 跨 ${ev.hosts!.length} 个域名`
              : ev.hosts?.[0]
                ? ` · ${ev.hosts[0]}`
                : ""}
          </div>
        </div>
      ),
    },
    {
      key: "scope",
      header: "范围",
      cell: (ev) => (
        <span className="font-mono text-meta">
          {ev.scope_kind === "global"
            ? "全局"
            : `${ev.scope_kind}:${ev.scope_target ?? ""}`}
        </span>
      ),
    },
    {
      key: "action",
      header: "结果",
      bare: true,
      cell: (ev) => {
        if (ev.action === "ban") {
          return <StatusBadge tone="error" text="已自动封禁" />;
        }
        if (ev.action === "suggest") {
          return <StatusBadge tone="warn" text="建议封禁" />;
        }
        if (ev.action === "skipped_limit") {
          return <StatusBadge tone="warn" text="已达上限" />;
        }
        return <StatusBadge tone="ok" text="受保护跳过" />;
      },
    },
    {
      key: "reason",
      header: "详情",
      cell: (ev) => (
        <span className="text-xs text-muted-foreground wrap-anywhere">
          {ev.reason || "—"}
        </span>
      ),
    },
    {
      key: "ops",
      header: "操作",
      right: true,
      bare: true,
      cell: (ev) => {
        const activeBan = ev.ban_id
          ? bans.find((b) => b.id === ev.ban_id && !b.disabled && !b.expired)
          : bans.find(
              (b) =>
                !b.disabled &&
                !b.expired &&
                (b.cidr === ev.ip ||
                  b.cidr === `${ev.ip}/32` ||
                  b.cidr === `${ev.ip}/128`),
            );
        if (activeBan) {
          return (
            <Button
              type="button"
              size="xs"
              variant="outline"
              disabled={busyEvent === ev.id}
              onClick={() => void unbanAndWhitelist(ev, activeBan.id)}
            >
              解封并加白
            </Button>
          );
        }
        if (ev.action === "suggest") {
          return (
            <Button
              type="button"
              size="xs"
              variant="destructive"
              onClick={() =>
                setBanTarget({
                  ip: ev.ip,
                  scopeKind: ev.scope_kind,
                  scopeTarget: ev.scope_target || "",
                  reason: ev.reason || "自动封禁建议确认",
                  hosts: ev.hosts,
                })
              }
            >
              <ShieldBanIcon className="size-3" />
              封禁
            </Button>
          );
        }
        return null;
      },
    },
  ];

  return (
    <div className="space-y-4">
      <ErrorNote error={error} />

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          <span className="tabular-nums">
            生效自动封禁：{data?.active_auto_bans ?? 0} /{" "}
            {draft?.max_active_bans ?? data?.config.max_active_bans ?? 200}
          </span>
          {dirty && <StatusBadge tone="warn" text="未保存" />}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={running}
            onClick={() => void runNow()}
          >
            <PlayIcon className="size-3.5" />
            {running ? "评估中…" : "立即评估"}
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={!dirty || saving}
            onClick={() => void saveConfig()}
          >
            <SaveIcon className="size-3.5" />
            {saving ? "保存中…" : "保存策略"}
          </Button>
        </div>
      </div>

      {draft && (
        <>
          <div className="grid grid-cols-1 gap-3">
            {RULE_META.map(({ key, title, showRatio }) => {
              const r = draft[key];
              return (
                <Panel key={key} className="p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-sm">{title}</span>
                    <Segmented
                      value={r.mode}
                      onChange={(mode) =>
                        updateRule(key, { mode: mode as AutoBanMode })
                      }
                      options={[
                        ["off", "关闭"],
                        ["suggest", "仅建议"],
                        ["auto", "自动封禁"],
                      ]}
                    />
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
                    <Field label="作用范围">
                      <Picker
                        value={r.scope}
                        options={[
                          { value: "adaptive", label: "单域/多域全局" },
                          { value: "route", label: "仅单域名" },
                          { value: "global", label: "全局" },
                        ]}
                        onChange={(v) =>
                          updateRule(key, { scope: v as AutoBanScopePolicy })
                        }
                      />
                    </Field>
                    <Field label="最少命中次数">
                      <Input
                        type="number"
                        min={1}
                        value={r.min_hits}
                        onChange={(e) =>
                          updateRule(key, {
                            min_hits: Math.max(1, Number(e.target.value) || 1),
                          })
                        }
                      />
                    </Field>
                    <Field label="窗口（分钟）">
                      <Input
                        type="number"
                        min={1}
                        value={r.window_mins}
                        onChange={(e) =>
                          updateRule(key, {
                            window_mins: Math.max(
                              1,
                              Number(e.target.value) || 1,
                            ),
                          })
                        }
                      />
                    </Field>
                    {showRatio && (
                      <Field label="异常占比（%）">
                        <Input
                          type="number"
                          min={0}
                          max={100}
                          value={r.min_error_pct}
                          onChange={(e) =>
                            updateRule(key, {
                              min_error_pct: Math.min(
                                100,
                                Math.max(0, Number(e.target.value) || 0),
                              ),
                            })
                          }
                        />
                      </Field>
                    )}
                    <Field label="首次封禁（小时）">
                      <Input
                        type="number"
                        min={1}
                        value={Math.max(1, Math.round(r.ban_ttl_secs / 3600))}
                        onChange={(e) => {
                          const secs =
                            Math.max(1, Number(e.target.value) || 1) * 3600;
                          updateRule(key, {
                            ban_ttl_secs: secs,
                            repeat_ttl_secs: Math.max(r.repeat_ttl_secs, secs),
                          });
                        }}
                      />
                    </Field>
                    <Field label="重复升级（小时）">
                      <Input
                        type="number"
                        min={1}
                        value={Math.max(1, Math.round(r.repeat_ttl_secs / 3600))}
                        onChange={(e) =>
                          updateRule(key, {
                            repeat_ttl_secs:
                              Math.max(1, Number(e.target.value) || 1) * 3600,
                          })
                        }
                      />
                    </Field>
                  </div>
                </Panel>
              );
            })}
          </div>

          <Panel className="p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-sm font-medium">
                <ShieldCheckIcon className="size-4 text-emerald-600 dark:text-emerald-400" />
                保护与白名单
              </div>
              <div className="flex items-center gap-2 text-xs">
                <span className="text-muted-foreground">活跃自动封禁上限</span>
                <Input
                  type="number"
                  min={1}
                  max={2000}
                  className="w-24 h-8"
                  value={draft.max_active_bans}
                  onChange={(e) => {
                    setDraft((prev) =>
                      prev
                        ? {
                            ...prev,
                            max_active_bans: Math.min(
                              2000,
                              Math.max(1, Number(e.target.value) || 1),
                            ),
                          }
                        : prev,
                    );
                    setDirty(true);
                  }}
                />
              </div>
            </div>

            {data?.protected_sources && data.protected_sources.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {data.protected_sources.map((src) => (
                  <span
                    key={src}
                    className="rounded-md bg-emerald-500/10 px-2 py-1 text-[11px] text-emerald-700 dark:text-emerald-300"
                  >
                    {src}
                  </span>
                ))}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2">
              <Input
                value={newWhitelist}
                onChange={(e) => setNewWhitelist(e.target.value)}
                placeholder="203.0.113.10、203.0.113.0/24 或 @server:home"
                className="w-80 max-w-full font-mono text-xs"
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    void addWhitelist();
                  }
                }}
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void addWhitelist()}
              >
                <PlusIcon className="size-3.5" />
                加入白名单
              </Button>
            </div>

            {draft.whitelist.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {draft.whitelist.map((entry) => (
                  <span
                    key={entry}
                    className="inline-flex items-center gap-1 rounded-md border bg-secondary/50 px-2 py-1 font-mono text-xs"
                  >
                    {entry}
                    <button
                      type="button"
                      aria-label={`移除 ${entry}`}
                      onClick={() => removeWhitelist(entry)}
                      className="text-muted-foreground hover:text-foreground cursor-pointer"
                    >
                      <XIcon className="size-3" />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </Panel>
        </>
      )}

      <div className="space-y-2">
        <div className="text-xs font-medium text-muted-foreground">
          最近自动处置与观察记录
        </div>
        <DataTable
          fill
          rows={data?.recent_events ?? []}
          rowKey={(ev) => String(ev.id)}
          cols={cols}
          empty={<EmptyState title="暂无自动封禁或观察记录" />}
        />
      </div>

      <QuickBanDialog
        target={banTarget}
        onClose={() => setBanTarget(null)}
        onDone={() => {
          refresh();
          onBansChanged?.();
        }}
      />
    </div>
  );
}
