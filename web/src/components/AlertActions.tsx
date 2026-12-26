import { useEffect, useMemo, useState } from "react";
import {
  ArrowLeftRight,
  BellOff,
  ChevronDown,
  RotateCw,
  ShieldBan,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { Field, Picker } from "@/components/fields";
import { ConfirmDialog } from "@/components/kit";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import {
  collectSyncWarnings,
  describeBanImpact,
  detectLocalProtectedReason,
  isHighImpactBan,
} from "@/lib/banView";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import type {
  AlertMeta,
  AlertOffenderIp,
  IpBanScopeKind,
  IpBanView,
} from "@/types";
import type {
  IpAclSyncResult,
  IpBanCreateResult,
  RouteFailoverView,
} from "@/types.gen";

/** 统一计算告警规则对应的页面跳转地址。 */
export function alertDestination(
  rule: string,
  subject?: string | null,
  isCustom?: boolean,
): string | null {
  if (rule === "daily_digest") return null;
  if (rule === "auto_ban") return "/network?tab=access&sub=auto";
  if (rule === "login_lockout") {
    return subject ? `/domains/${encodeURIComponent(subject)}` : "/account";
  }
  if (!subject) return null;
  if (isCustom) return `/services/${encodeURIComponent(subject)}?tab=metrics`;
  if (rule === "expiry_soon" || rule === "expiry_urgent") {
    const [kind, ...parts] = subject.split(":");
    const name = encodeURIComponent(parts.join(":"));
    return kind === "domain"
      ? `/domains/${name}`
      : `/servers/${name}?tab=settings`;
  }
  const name = encodeURIComponent(subject);
  if (
    [
      "domain_down",
      "cert_expiring",
      "sso_login_failed",
      "route_5xx",
      "route_429_surge",
      "route_401_403_surge",
      "route_slow_degradation",
      "failover",
    ].includes(rule)
  ) {
    const suffix =
      rule === "route_401_403_surge" || rule === "route_429_surge"
        ? "?tab=logs"
        : "";
    return `/domains/${name}${suffix}`;
  }
  if (["link_cert_expiring", "link_ca_expiring"].includes(rule)) {
    return "/domains?tab=entries";
  }
  if (rule === "custom_cert_expiring") {
    const [kind, ...parts] = subject.split(":");
    if (kind === "route") return `/domains/${encodeURIComponent(parts.join(":"))}`;
    return "/domains?tab=entries";
  }
  if (
    [
      "container_restarting",
      "http_5xx",
      "oom_killed",
      "heal",
      "backup",
      "backup_spike",
      "update",
      "auto_update",
    ].includes(rule)
  ) {
    return `/services/${name}?tab=logs`;
  }
  if (["monitor_failed", "svc_mem_near_limit", "heartbeat_late"].includes(rule)) {
    return `/services/${name}?tab=metrics`;
  }
  if (["log_keyword", "port_down"].includes(rule)) {
    return `/services/${encodeURIComponent(subject.split(":")[0])}?tab=metrics`;
  }
  if (rule === "mem_forecast") {
    if (subject.startsWith("服务 ")) {
      return `/services/${encodeURIComponent(subject.slice(3))}?tab=metrics`;
    }
    if (subject.startsWith("服务器 ")) {
      return `/servers/${encodeURIComponent(subject.slice(4))}`;
    }
  }
  if (
    ["link_loss", "tailnet_relay", "tailnet_key_expiring", "external_incident"].includes(
      rule,
    )
  ) {
    return "/network";
  }
  if (rule === "vendor_token_invalid" || rule === "edge_quota") {
    return "/security?tab=external-creds";
  }
  if (rule === "host_unit_down") {
    return `/servers/${encodeURIComponent(subject.split(":")[0])}?tab=procs`;
  }
  if (rule === "task" || rule === "task_slow" || rule === "task_output_changed") {
    return `/tasks/${name}`;
  }
  if (
    [
      "host_cpu_high",
      "host_mem_high",
      "host_swap_high",
      "host_swap_thrash",
      "inode_high",
      "agent_mem_high",
      "traffic_quota",
      "clock_skew",
      "disk_forecast",
      "server_offline",
      "exposure",
      "ssh_login",
      "unmanaged_container",
    ].includes(rule)
  ) {
    return `/servers/${name}${rule === "disk_forecast" ? "?tab=disk" : ""}`;
  }
  return null;
}

export interface QuickBanTarget {
  ip: string;
  scopeKind: IpBanScopeKind;
  scopeTarget: string;
  reason: string;
  hosts?: string[];
  protectedReason?: string | null;
  isSshAlert?: boolean;
}

/** 封禁/解封/放行接口存在 sync_warnings 时用警告提示展示，不能只报成功。 */
export function notifyIpAclResult(
  successMessage: string,
  warnings?: readonly string[] | null,
) {
  const list = collectSyncWarnings([{ sync_warnings: warnings }]);
  if (list.length > 0) {
    toast.warning(`${successMessage}（部分入口同步异常）`, {
      description: list.join("；"),
    });
  } else {
    toast.success(successMessage);
  }
}

const TTL_PRESETS: [string, number | null][] = [
  ["1 小时", 3600],
  ["24 小时", 86400],
  ["7 天", 7 * 86400],
  ["永久", null],
];

export function QuickBanDialog({
  target,
  onClose,
  onDone,
}: {
  target: QuickBanTarget | null;
  onClose: () => void;
  onDone?: () => void;
}) {
  const { status } = useStatus();
  const [cidr, setCidr] = useState("");
  const [scopeKind, setScopeKind] = useState<IpBanScopeKind>("route");
  const [scopeTarget, setScopeTarget] = useState("");
  const [ttlSecs, setTtlSecs] = useState<number | null>(86400);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!target) return;
    setCidr(target.ip);
    setScopeKind(target.scopeKind);
    setScopeTarget(target.scopeKind === "global" ? "" : target.scopeTarget);
    setTtlSecs(86400);
    setReason(target.reason);
  }, [target]);

  const gateways = useMemo(
    () =>
      (status?.gateways ?? [])
        .filter((g) => g.spec.kind === "caddy")
        .map((g) => g.name),
    [status?.gateways],
  );
  const routes = useMemo(() => {
    const caddySet = new Set(gateways);
    const list = (status?.routes ?? [])
      .filter((r) => {
        const gws = [
          r.live_gateway,
          r.gateway,
          r.spec.gateway,
          r.spec.backup_gateway,
        ].filter(Boolean) as string[];
        return gws.length === 0
          ? caddySet.size > 0
          : gws.some((g) => caddySet.has(g));
      })
      .map((r) => r.spec.hostname);
    const base =
      list.length > 0
        ? list
        : (status?.routes ?? []).map((r) => r.spec.hostname);
    if (
      target?.scopeKind === "route" &&
      target.scopeTarget &&
      !base.includes(target.scopeTarget)
    ) {
      return [target.scopeTarget, ...base];
    }
    return base;
  }, [status?.routes, gateways, target]);
  const serverIps = useMemo(
    () =>
      (status?.servers ?? [])
        .map((s) => s.public_ip)
        .filter((ip): ip is string => Boolean(ip)),
    [status?.servers],
  );

  const protectedReason = useMemo(() => {
    const trimmed = cidr.trim();
    if (
      target?.protectedReason &&
      (!trimmed || trimmed === target.ip.trim())
    ) {
      return target.protectedReason;
    }
    return detectLocalProtectedReason(trimmed, { serverIps });
  }, [cidr, target, serverIps]);

  const isProtected = Boolean(protectedReason);
  const highImpact = isHighImpactBan(scopeKind, ttlSecs);
  const impactText = describeBanImpact({
    scopeKind,
    scopeTarget,
    ttlSecs,
    gatewayCount: gateways.length,
    isSshAlert: target?.isSshAlert,
  });

  const submit = async () => {
    if (!cidr.trim() || isProtected) return;
    if (scopeKind !== "global" && !scopeTarget.trim()) {
      toast.error("请选择封禁目标");
      return;
    }
    setBusy(true);
    try {
      const res = await api.post<IpBanCreateResult>("/api/ip-acl/bans", {
        cidr: cidr.trim(),
        scope_kind: scopeKind,
        scope_target: scopeKind === "global" ? "" : scopeTarget.trim(),
        ttl_secs: ttlSecs,
        reason: reason.trim() || "手动封禁",
        force: false,
      });
      notifyIpAclResult(`已封禁 ${cidr.trim()}`, res?.sync_warnings);
      onDone?.();
      onClose();
    } catch (e) {
      toast.error("封禁失败", { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={Boolean(target)} onOpenChange={(o) => !o && !busy && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ShieldBan className="size-4" />
            封禁来源 IP
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-3 text-sm">
          {protectedReason && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
              受保护地址（{protectedReason}），不可封禁
            </div>
          )}
          {target?.hosts && target.hosts.length > 0 && (
            <div className="text-xs text-muted-foreground wrap-anywhere">
              涉及域名（{target.hosts.length}）：{target.hosts.join("、")}
            </div>
          )}
          <Field label="IP 或 CIDR" htmlFor="quick-ban-cidr">
            <Input
              id="quick-ban-cidr"
              value={cidr}
              onChange={(e) => setCidr(e.target.value)}
              className="font-mono"
            />
          </Field>
          <Field label="作用范围">
            <Picker
              value={scopeKind}
              options={[
                { value: "route", label: "仅指定域名" },
                { value: "gateway", label: "仅指定网关" },
                { value: "global", label: "全部入口（全局）" },
              ]}
              onChange={(v) => {
                const next = v as IpBanScopeKind;
                setScopeKind(next);
                if (next === "global") setScopeTarget("");
                else if (next === "route") {
                  const preferred =
                    (target?.scopeKind === "route" ? target.scopeTarget : "") ||
                    target?.hosts?.[0] ||
                    routes[0] ||
                    "";
                  setScopeTarget(preferred);
                } else {
                  setScopeTarget(gateways[0] || "");
                }
              }}
            />
          </Field>
          {scopeKind === "route" && (
            <Field label="目标域名">
              <Picker
                value={scopeTarget}
                options={routes.map((h) => ({ value: h, label: h }))}
                onChange={setScopeTarget}
              />
            </Field>
          )}
          {scopeKind === "gateway" && (
            <Field label="目标网关">
              <Picker
                value={scopeTarget}
                options={gateways.map((g) => ({ value: g, label: g }))}
                onChange={setScopeTarget}
              />
            </Field>
          )}
          <Field label="封禁时长">
            <div className="flex flex-wrap gap-1.5">
              {TTL_PRESETS.map(([label, secs]) => (
                <Button
                  key={label}
                  type="button"
                  size="xs"
                  variant={ttlSecs === secs ? "default" : "outline"}
                  onClick={() => setTtlSecs(secs)}
                >
                  {label}
                </Button>
              ))}
            </div>
          </Field>
          <Field label="封禁原因" htmlFor="quick-ban-reason">
            <Input
              id="quick-ban-reason"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </Field>
          <div
            className={cn(
              "rounded-lg border px-3 py-2 text-xs wrap-anywhere",
              highImpact
                ? "border-destructive/40 bg-destructive/10 text-destructive"
                : "bg-muted/40 text-muted-foreground",
            )}
          >
            {impactText}
          </div>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
            取消
          </Button>
          <Button
            type="button"
            variant={highImpact ? "destructive" : "default"}
            disabled={busy || isProtected || !cidr.trim()}
            onClick={submit}
          >
            {busy ? "封禁中…" : "确认封禁"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function matchActiveBan(ip: string, bans: IpBanView[]): IpBanView | undefined {
  const candidates = new Set([ip, `${ip}/32`, `${ip}/128`]);
  return bans.find((b) => !b.expired && candidates.has(b.cidr));
}

export function AlertOffendersPanel({
  meta,
  rule,
  subject,
  open,
}: {
  meta?: AlertMeta | null;
  rule: string;
  subject?: string | null;
  open: boolean;
}) {
  const offenders = meta?.offenders ?? [];
  const autoActions = meta?.auto_actions ?? [];
  const hasContent = offenders.length > 0 || autoActions.length > 0;
  const { data: bans, refresh: refreshBans } = usePoll<IpBanView[]>(
    open && hasContent ? "/api/ip-acl/bans" : null,
    15000,
  );
  const [banTarget, setBanTarget] = useState<QuickBanTarget | null>(null);
  const [selectedIps, setSelectedIps] = useState<string[]>([]);
  const [busyKey, setBusyKey] = useState<string | null>(null);

  useEffect(() => {
    setSelectedIps([]);
  }, [rule, subject, open]);

  if (!hasContent) return null;

  const activeBans = bans ?? [];
  const batchCandidates = offenders.filter(
    (o) => !o.protected_reason && !matchActiveBan(o.ip, activeBans),
  );

  const toggleSelect = (ip: string) => {
    setSelectedIps((prev) =>
      prev.includes(ip) ? prev.filter((x) => x !== ip) : [...prev, ip],
    );
  };

  const unban = async (ban: IpBanView) => {
    setBusyKey(`unban:${ban.id}`);
    try {
      const res = await api.del<IpAclSyncResult>(
        `/api/ip-acl/bans/${encodeURIComponent(ban.id)}`,
      );
      notifyIpAclResult(`已解除 ${ban.cidr} 封禁`, res?.sync_warnings);
      refreshBans();
    } catch (e) {
      toast.error("解除封禁失败", { description: (e as Error).message });
    } finally {
      setBusyKey(null);
    }
  };

  const unbanAndWhitelist = async (ip: string, banId?: string | null) => {
    setBusyKey(`wl:${ip}`);
    try {
      await api.post("/api/ip-acl/auto-ban/whitelist", {
        entry: ip,
        unban_id: banId ?? null,
      });
      toast.success(banId ? `已解封 ${ip} 并加入白名单` : `已将 ${ip} 加入自动封禁白名单`);
      refreshBans();
    } catch (e) {
      toast.error("加入白名单失败", { description: (e as Error).message });
    } finally {
      setBusyKey(null);
    }
  };

  const batchBan = async () => {
    const targets = offenders.filter(
      (o) =>
        selectedIps.includes(o.ip) &&
        !o.protected_reason &&
        !matchActiveBan(o.ip, activeBans),
    );
    if (!targets.length) return;
    setBusyKey("batch");
    const results = await Promise.allSettled(
      targets.map((o) =>
        api.post<IpBanCreateResult>("/api/ip-acl/bans", {
          cidr: o.ip,
          scope_kind: o.suggested_scope,
          scope_target:
            o.suggested_scope === "global" ? "" : o.suggested_target || "",
          ttl_secs: 86400,
          reason: `告警批量封禁（${rule}，${o.count} 次）`,
          force: false,
        }),
      ),
    );
    const fulfilled = results.filter(
      (r): r is PromiseFulfilledResult<IpBanCreateResult> =>
        r.status === "fulfilled",
    );
    const warnings = collectSyncWarnings(fulfilled.map((r) => r.value));
    const ok = fulfilled.length;
    setBusyKey(null);
    setSelectedIps([]);
    refreshBans();
    if (ok > 0) {
      notifyIpAclResult(`已封禁 ${ok} 个来源 IP（24 小时）`, warnings);
    }
    if (ok < targets.length) {
      toast.error(`${targets.length - ok} 个 IP 封禁失败`);
    }
  };

  const buildReason = (o: AlertOffenderIp) => {
    const scopeHint =
      (o.hosts?.length ?? 0) > 1
        ? `跨 ${o.hosts!.length} 个域名`
        : o.hosts?.[0] || subject || "";
    return `${rule}：${o.count} 次${scopeHint ? `（${scopeHint}）` : ""}`;
  };

  return (
    <div className="space-y-4">
      {autoActions.length > 0 && (
        <div className="space-y-2">
          <div className="text-xs font-medium text-muted-foreground">自动处置</div>
          <div className="rounded-lg border divide-y text-xs">
            {autoActions.map((act, idx) => {
              const ban = act.ban_id
                ? activeBans.find((b) => b.id === act.ban_id && !b.expired)
                : matchActiveBan(act.target, activeBans);
              return (
                <div
                  key={`${act.rule_id}-${act.target}-${idx}`}
                  className="px-3 py-2.5 flex flex-wrap items-center justify-between gap-2"
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <StatusBadge
                        tone={act.action === "ban" ? "bad" : "warn"}
                        text={act.action === "ban" ? "已自动封禁" : "观察建议"}
                      />
                      <span className="font-mono font-medium">{act.target}</span>
                    </div>
                    {act.summary && (
                      <div className="text-muted-foreground wrap-anywhere">
                        {act.summary}
                      </div>
                    )}
                  </div>
                  {ban ? (
                    <div className="flex items-center gap-1.5 shrink-0">
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        disabled={busyKey !== null}
                        onClick={() => void unban(ban)}
                      >
                        解封
                      </Button>
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        disabled={busyKey !== null}
                        onClick={() => void unbanAndWhitelist(act.target, ban.id)}
                      >
                        解封并加白
                      </Button>
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {offenders.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-muted-foreground">
              来源 IP 排行（{offenders.length}）
            </span>
            {batchCandidates.length > 1 && (
              <Button
                type="button"
                size="xs"
                variant="destructive"
                disabled={selectedIps.length === 0 || busyKey !== null}
                onClick={() => void batchBan()}
              >
                <ShieldBan className="size-3" />
                批量封禁{selectedIps.length > 0 ? ` (${selectedIps.length})` : ""}
              </Button>
            )}
          </div>
          <div className="rounded-lg border divide-y text-xs">
            {offenders.map((o) => {
              const activeBan = matchActiveBan(o.ip, activeBans);
              const multiHosts = (o.hosts?.length ?? 0) > 1;
              const scopeLabel =
                o.suggested_scope === "route" && o.suggested_target
                  ? `单域 · ${o.suggested_target}`
                  : multiHosts
                    ? `跨 ${o.hosts!.length} 个域名 · 全局`
                    : "全局";
              return (
                <div key={o.ip} className="px-3 py-2.5 space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      {!activeBan && !o.protected_reason && batchCandidates.length > 1 && (
                        <Checkbox
                          checked={selectedIps.includes(o.ip)}
                          onCheckedChange={() => toggleSelect(o.ip)}
                        />
                      )}
                      <span className="font-mono font-medium text-foreground">
                        {o.ip}
                      </span>
                      <span className="tabular-nums text-muted-foreground">
                        {o.total > 0 ? `${o.count}/${o.total} 次` : `${o.count} 次`}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      {activeBan ? (
                        <>
                          <StatusBadge tone="bad" text="已封禁" />
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            disabled={busyKey !== null}
                            onClick={() => void unban(activeBan)}
                          >
                            解封
                          </Button>
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            disabled={busyKey !== null}
                            onClick={() =>
                              void unbanAndWhitelist(o.ip, activeBan.id)
                            }
                          >
                            加白
                          </Button>
                        </>
                      ) : o.protected_reason ? null : (
                        <Button
                          type="button"
                          size="xs"
                          variant={
                            o.suggested_scope === "global"
                              ? "destructive"
                              : "outline"
                          }
                          disabled={busyKey !== null}
                          onClick={() =>
                            setBanTarget({
                              ip: o.ip,
                              scopeKind: o.suggested_scope,
                              scopeTarget:
                                o.suggested_target ||
                                (o.hosts?.length === 1 ? o.hosts[0] : "") ||
                                "",
                              reason: buildReason(o),
                              hosts: o.hosts,
                              protectedReason: o.protected_reason,
                              isSshAlert: rule === "ssh_login",
                            })
                          }
                        >
                          <ShieldBan className="size-3" />
                          封禁
                        </Button>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                    <span className="rounded bg-secondary px-1.5 py-0.5">
                      {scopeLabel}
                    </span>
                    {o.protected_reason && (
                      <span className="inline-flex items-center gap-1 rounded bg-emerald-500/10 px-1.5 py-0.5 text-emerald-700 dark:text-emerald-300">
                        <ShieldCheck className="size-3" />
                        {o.protected_reason}
                      </span>
                    )}
                    {o.hosts && o.hosts.length > 1 && (
                      <span className="truncate max-w-full">
                        {o.hosts.slice(0, 4).join("、")}
                        {o.hosts.length > 4 ? ` 等 ${o.hosts.length} 个` : ""}
                      </span>
                    )}
                  </div>
                  {o.paths && o.paths.length > 0 && (
                    <div className="font-mono text-[11px] text-muted-foreground truncate">
                      {o.paths.join(" · ")}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      <QuickBanDialog
        target={banTarget}
        onClose={() => setBanTarget(null)}
        onDone={refreshBans}
      />
    </div>
  );
}

/** 告警抽屉内的快捷处置按钮（按规则类型动态给出重启、切备用入口、清理镜像、静默等）。 */
export function AlertRemediationButtons({
  rule,
  ruleName,
  subject,
  onDone,
}: {
  rule: string;
  ruleName?: string;
  subject?: string | null;
  onDone?: () => void;
}) {
  const { status, refresh } = useStatus();
  const actions = useActions();
  const [busy, setBusy] = useState(false);
  const [confirmRestart, setConfirmRestart] = useState<string | null>(null);
  const [confirmFailover, setConfirmFailover] = useState<{
    host: string;
    toBackup: boolean;
    targetName: string;
  } | null>(null);
  const [confirmMute, setConfirmMute] = useState<{
    minutes: number;
    label: string;
  } | null>(null);

  const displayRuleName = ruleName?.trim() || rule;

  const serviceName =
    subject &&
    ["container_restarting", "oom_killed", "monitor_failed", "http_5xx", "heal"].includes(
      rule,
    ) &&
    status?.services.some((s) => s.name === subject)
      ? subject
      : null;

  const failoverRoute =
    subject && ["domain_down", "route_5xx"].includes(rule)
      ? status?.routes.find(
          (r) => r.spec.hostname === subject && Boolean(r.spec.backup_gateway),
        )
      : undefined;

  const diskServer =
    subject && rule === "disk_forecast" && status?.servers.some((s) => s.name === subject)
      ? subject
      : null;

  const canMute = Boolean(rule) && rule !== "daily_digest";

  const muteRule = async (minutes: number, label: string) => {
    setBusy(true);
    try {
      await api.put(`/api/alerts/${encodeURIComponent(rule)}`, {
        mute_minutes: minutes,
      });
      setConfirmMute(null);
      toast.success(`已静默「${displayRuleName}」${label}`, {
        action: {
          label: "撤销",
          onClick: () => {
            api
              .put(`/api/alerts/${encodeURIComponent(rule)}`, {
                mute_minutes: 0,
              })
              .then(() => {
                toast.success(`已取消静默「${displayRuleName}」`);
                onDone?.();
              })
              .catch((err) => {
                toast.error("撤销静默失败", {
                  description: (err as Error).message,
                });
              });
          },
        },
      });
      onDone?.();
    } catch (e) {
      toast.error("静默失败", { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const runFailover = async () => {
    if (!confirmFailover) return;
    setBusy(true);
    try {
      const res = await api.post<RouteFailoverView>(
        `/api/routes/${encodeURIComponent(confirmFailover.host)}/failover`,
        {
          target: confirmFailover.toBackup ? "backup" : "primary",
          force: false,
          verify_before_dns: true,
        },
      );
      toast.success(
        res.changed ? `已切到 ${confirmFailover.targetName}` : "当前已在目标入口",
      );
      refresh();
      onDone?.();
      setConfirmFailover(null);
    } catch (e) {
      toast.error("切换入口失败", { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  if (!serviceName && !failoverRoute && !diskServer && !canMute) return null;

  return (
    <>
      <div className="flex flex-wrap items-center gap-1.5">
        {serviceName && (
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={busy}
            onClick={() => setConfirmRestart(serviceName)}
          >
            <RotateCw className="size-3" />
            重启服务
          </Button>
        )}
        {failoverRoute && (
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={busy}
            onClick={() =>
              setConfirmFailover({
                host: failoverRoute.spec.hostname,
                toBackup: !failoverRoute.on_backup,
                targetName: failoverRoute.on_backup
                  ? failoverRoute.gateway || "主入口"
                  : failoverRoute.spec.backup_gateway || "备用入口",
              })
            }
          >
            <ArrowLeftRight className="size-3" />
            {failoverRoute.on_backup ? "切回主入口" : "切备用入口"}
          </Button>
        )}
        {diskServer && (
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={busy}
            onClick={() => actions.prune(diskServer)}
          >
            <Trash2 className="size-3" />
            清理镜像
          </Button>
        )}
        {canMute && (
          <DropdownMenu modal={false}>
            <DropdownMenuTrigger asChild>
              <Button type="button" variant="outline" size="xs" disabled={busy}>
                <BellOff className="size-3" />
                静默此类告警
                <ChevronDown className="size-3 opacity-60" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start">
              <DropdownMenuItem
                onSelect={() => setConfirmMute({ minutes: 60, label: "1 小时" })}
              >
                1 小时
              </DropdownMenuItem>
              <DropdownMenuItem
                onSelect={() =>
                  setConfirmMute({ minutes: 1440, label: "24 小时" })
                }
              >
                24 小时
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(confirmMute)}
        title={`静默「${displayRuleName}」${confirmMute?.label ?? ""}？`}
        confirmText="确认静默"
        danger={false}
        busy={busy}
        onCancel={() => setConfirmMute(null)}
        onConfirm={() => {
          if (confirmMute) {
            void muteRule(confirmMute.minutes, confirmMute.label);
          }
        }}
      >
        将静默规则「{displayRuleName}」下所有对象的告警通知 {confirmMute?.label ?? ""}，期间不再推送。
      </ConfirmDialog>

      <ConfirmDialog
        open={Boolean(confirmRestart)}
        title={`重启服务 ${confirmRestart ?? ""}？`}
        confirmText="重启"
        onCancel={() => setConfirmRestart(null)}
        onConfirm={() => {
          const target = confirmRestart;
          setConfirmRestart(null);
          if (target) {
            actions.restart(target);
            onDone?.();
          }
        }}
      >
        将立即重启该服务容器。
      </ConfirmDialog>

      <ConfirmDialog
        open={Boolean(confirmFailover)}
        title={`将 ${confirmFailover?.host ?? ""} 切到 ${confirmFailover?.targetName ?? ""}？`}
        confirmText="确认切换"
        busy={busy}
        onCancel={() => setConfirmFailover(null)}
        onConfirm={() => void runFailover()}
      >
        切换前会探测目标入口连通性。
      </ConfirmDialog>
    </>
  );
}
