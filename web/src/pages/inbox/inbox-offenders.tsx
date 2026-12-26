import { useMemo, useState } from "react";
import { toast } from "sonner";
import { api } from "@/api";
import { notifyIpAclResult } from "@/components/AlertActions";
import { AppSelect, type SelectOption } from "@/components/AppSelect";
import { StatusBadge, Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { detectLocalProtectedReason } from "@/lib/banView";
import { cn } from "@/lib/utils";
import type {
  AlertMeta,
  AlertOffenderIp,
  IpBanScopeKind,
  IpBanView,
  Status,
} from "@/types";
import type { IpAclSyncResult } from "@/types.gen";

export const BAN_TTL_OPTIONS: SelectOption[] = [
  { value: "3600", label: "1 小时" },
  { value: "86400", label: "24 小时" },
  { value: "604800", label: "7 天" },
  { value: "permanent", label: "永久" },
];

export function parseBanTtlValue(value: string): number | null {
  if (value === "permanent") return null;
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : 86400;
}

export function matchActiveBan(
  ip: string,
  bans: readonly IpBanView[],
): IpBanView | undefined {
  const candidates = new Set([ip, `${ip}/32`, `${ip}/128`]);
  return bans.find((b) => !b.disabled && !b.expired && candidates.has(b.cidr));
}

export function resolveBanScope(
  scopeValue: string,
): { scopeKind: IpBanScopeKind; scopeTarget: string } {
  if (scopeValue.startsWith("route:")) {
    return { scopeKind: "route", scopeTarget: scopeValue.slice(6) };
  }
  return { scopeKind: "global", scopeTarget: "" };
}

export function computeDefaultBanScopeValue(
  offenders: readonly AlertOffenderIp[],
  subject: string | null | undefined,
  caddyRoutes: readonly string[],
): string {
  const caddySet = new Set(caddyRoutes.map((h) => h.toLowerCase()));
  const findCaddy = (host?: string | null) => {
    const trimmed = host?.trim();
    if (!trimmed) return null;
    return (
      caddyRoutes.find((r) => r.toLowerCase() === trimmed.toLowerCase()) ??
      (caddySet.size === 0 ? trimmed : null)
    );
  };
  const fromSubject = findCaddy(subject);
  if (fromSubject) return `route:${fromSubject}`;
  const singleTarget = offenders.find(
    (o) => o.suggested_scope === "route" && o.suggested_target,
  )?.suggested_target;
  const fromSuggested = findCaddy(singleTarget);
  if (fromSuggested) return `route:${fromSuggested}`;
  return "global";
}

/** 抽屉内的“来源 IP”与“自动处置”区块：复选框默认不勾选，受保护禁用+Tag，已封禁显示解封，不再逐行放封禁按钮。 */
export function InboxOffenders({
  meta,
  subject,
  status,
  bans,
  checkedIps,
  onToggleIp,
  ttlValue,
  onTtlChange,
  scopeValue,
  onScopeChange,
  onBansChanged,
}: {
  meta?: AlertMeta | null;
  subject?: string | null;
  status: Status | null | undefined;
  bans: readonly IpBanView[];
  checkedIps: readonly string[];
  onToggleIp: (ip: string) => void;
  ttlValue: string;
  onTtlChange: (val: string) => void;
  scopeValue: string;
  onScopeChange: (val: string) => void;
  onBansChanged: () => void;
}) {
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const offenders = meta?.offenders ?? [];
  const autoActions = meta?.auto_actions ?? [];

  const serverIps = useMemo(
    () =>
      (status?.servers ?? [])
        .map((s) => s.public_ip)
        .filter((ip): ip is string => Boolean(ip)),
    [status?.servers],
  );

  const scopeOptions = useMemo<SelectOption[]>(() => {
    const caddyGw = new Set(
      (status?.gateways ?? [])
        .filter((g) => g.spec.kind === "caddy")
        .map((g) => g.name),
    );
    const caddyRoutes = (status?.routes ?? [])
      .filter((r) => {
        const gws = [
          r.live_gateway,
          r.gateway,
          r.spec.gateway,
          r.spec.backup_gateway,
        ].filter(Boolean) as string[];
        return gws.length === 0
          ? caddyGw.size > 0
          : gws.some((g) => caddyGw.has(g));
      })
      .map((r) => r.spec.hostname);
    const currentDomain =
      subject &&
      caddyRoutes.find((r) => r.toLowerCase() === subject.toLowerCase());
    const opts: SelectOption[] = [];
    if (currentDomain) {
      opts.push({ value: `route:${currentDomain}`, label: `仅此域名（${currentDomain}）` });
    } else if (scopeValue.startsWith("route:")) {
      const h = scopeValue.slice(6);
      opts.push({ value: scopeValue, label: `仅此域名（${h}）` });
    }
    opts.push({ value: "global", label: "全部域名" });
    for (const h of caddyRoutes) {
      const val = `route:${h}`;
      if (!opts.some((o) => o.value === val)) {
        opts.push({ value: val, label: `仅 ${h}` });
      }
    }
    return opts;
  }, [status?.gateways, status?.routes, subject, scopeValue]);

  const unban = async (ban: IpBanView) => {
    setBusyKey(`unban:${ban.id}`);
    try {
      const res = await api.del<IpAclSyncResult>(
        `/api/ip-acl/bans/${encodeURIComponent(ban.id)}`,
      );
      notifyIpAclResult(`已解除 ${ban.cidr} 封禁`, res?.sync_warnings);
      onBansChanged();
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
      toast.success(
        banId ? `已解封 ${ip} 并加入白名单` : `已将 ${ip} 加入自动封禁白名单`,
      );
      onBansChanged();
    } catch (e) {
      toast.error("加入白名单失败", { description: (e as Error).message });
    } finally {
      setBusyKey(null);
    }
  };

  if (!offenders.length && !autoActions.length) return null;

  return (
    <div className="space-y-4">
      {autoActions.length > 0 && (
        <div className="space-y-2">
          <div className="text-xs font-medium text-muted-foreground">自动处置</div>
          <div className="rounded-lg border divide-y text-xs">
            {autoActions.map((act, idx) => {
              const ban = act.ban_id
                ? bans.find((b) => b.id === act.ban_id && !b.disabled && !b.expired)
                : matchActiveBan(act.target, bans);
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
                  {ban && (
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
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {offenders.length > 0 && (
        <div className="space-y-2">
          <div className="text-xs font-medium text-muted-foreground">
            来源 IP（{offenders.length}）
          </div>
          <div className="rounded-lg border divide-y text-sm">
            {offenders.map((o) => {
              const activeBan = matchActiveBan(o.ip, bans);
              const protectedReason =
                o.protected_reason ||
                detectLocalProtectedReason(o.ip, { serverIps });
              const selectable = !activeBan && !protectedReason;
              const checked = selectable && checkedIps.includes(o.ip);
              const subLine =
                o.paths && o.paths.length > 0
                  ? o.paths.join("、")
                  : o.hosts && o.hosts.length > 1
                    ? `跨 ${o.hosts.length} 个域名：${o.hosts.slice(0, 3).join("、")}`
                    : "";

              return (
                <div
                  key={o.ip}
                  className={cn(
                    "px-3 py-2.5 flex items-start gap-3",
                    selectable && "hover:bg-accent/40",
                  )}
                >
                  <Checkbox
                    aria-label={`选择 ${o.ip}`}
                    className="mt-0.5 shrink-0"
                    checked={checked}
                    disabled={!selectable}
                    onCheckedChange={() => selectable && onToggleIp(o.ip)}
                  />
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-medium text-foreground">
                        {o.ip}
                      </span>
                      {protectedReason && <Tag>{protectedReason}</Tag>}
                      {activeBan && <StatusBadge tone="bad" text="已封禁" />}
                    </div>
                    {subLine && (
                      <div className="font-mono text-xs text-muted-foreground truncate">
                        {subLine}
                      </div>
                    )}
                  </div>
                  <div className="shrink-0 flex items-center gap-1.5">
                    <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                      {o.total > 0 ? `${o.count}/${o.total} 次` : `${o.count} 次`}
                    </span>
                    {activeBan && (
                      <>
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
                          onClick={() => void unbanAndWhitelist(o.ip, activeBan.id)}
                        >
                          加白
                        </Button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <AppSelect
              value={ttlValue}
              onValueChange={onTtlChange}
              options={BAN_TTL_OPTIONS}
              ariaLabel="封禁时长"
              searchable={false}
              className="w-28"
            />
            <AppSelect
              value={scopeValue}
              onValueChange={onScopeChange}
              options={scopeOptions}
              ariaLabel="封禁范围"
              className="max-w-full min-w-36"
            />
          </div>
        </div>
      )}
    </div>
  );
}
