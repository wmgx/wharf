import { useEffect, useMemo, useState } from "react";
import { ShieldBan } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/api";
import { Field, Picker } from "@/components/fields";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  collectSyncWarnings,
  describeBanImpact,
  detectLocalProtectedReason,
  isHighImpactBan,
} from "@/lib/banView";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import type { IpBanScopeKind } from "@/types";
import type { IpBanCreateResult } from "@/types.gen";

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
  if (rule === "aliyun_auth_invalid") return `/security?tab=external-creds&account=${name}`;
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
