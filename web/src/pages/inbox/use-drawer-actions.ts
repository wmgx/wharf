import { useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { notifyIpAclResult } from "@/components/AlertActions";
import {
  extractRouteDiagnosis,
  isRouteDiagnosisHealthy,
  runWithConcurrency,
} from "@/lib/alertView";
import {
  collectSyncWarnings,
  describeBanImpact,
  detectLocalProtectedReason,
  isHighImpactBan,
} from "@/lib/banView";
import type {
  AlertMeta,
  AlertOffenderIp,
  AlertTarget,
  DoctorReport,
  IpBanScopeKind,
  IpBanView,
  RouteDiagnosis,
  Status,
} from "@/types";
import type { IpBanCreateResult } from "@/types.gen";
import type { GroupRecheckProgress } from "./drawer-sections";
import {
  computeDefaultBanScopeValue,
  matchActiveBan,
  parseBanTtlValue,
  resolveBanScope,
} from "./inbox-offenders";

/** 单条或合并项域名重新检测：并发上限 3，关闭或切换抽屉立即停止发新请求。 */
export function useDomainRecheck(resetKey: string, onRefresh: () => void) {
  const [rechecking, setRechecking] = useState(false);
  const [recheckError, setRecheckError] = useState<unknown>(null);
  const [recheckByHost, setRecheckByHost] = useState<Record<string, RouteDiagnosis>>({});
  const [groupProgress, setGroupProgress] = useState<GroupRecheckProgress | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const closedRef = useRef(false);

  useEffect(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    closedRef.current = !resetKey;
    setRechecking(false);
    setRecheckError(null);
    setGroupProgress(null);
    return () => {
      closedRef.current = true;
      abortRef.current?.abort();
    };
  }, [resetKey]);

  const runRecheck = async (hosts: readonly string[]) => {
    if (rechecking || !hosts.length) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    closedRef.current = false;
    setRechecking(true);
    setRecheckError(null);

    if (hosts.length === 1) {
      const host = hosts[0];
      try {
        const report = await api.get<DoctorReport>(
          `/api/doctor?host=${encodeURIComponent(host)}`,
          { signal: controller.signal },
        );
        if (closedRef.current || controller.signal.aborted) return;
        const diag = extractRouteDiagnosis(report, host);
        if (!diag) throw new Error(`未返回 ${host} 的检查结果`);
        setRecheckByHost((prev) => ({ ...prev, [host]: diag }));
        if (isRouteDiagnosisHealthy(diag)) {
          toast.success(`${host} 已恢复正常`);
          onRefresh();
        }
      } catch (e) {
        if (!closedRef.current && !controller.signal.aborted) {
          setRecheckError(e);
        }
      } finally {
        if (!closedRef.current) setRechecking(false);
      }
      return;
    }

    let done = 0;
    let ok = 0;
    let fail = 0;
    setGroupProgress({ done: 0, total: hosts.length, ok: 0, fail: 0 });
    await runWithConcurrency(
      hosts,
      3,
      async (host) => {
        try {
          const report = await api.get<DoctorReport>(
            `/api/doctor?host=${encodeURIComponent(host)}`,
            { signal: controller.signal },
          );
          if (closedRef.current || controller.signal.aborted) return;
          const diag = extractRouteDiagnosis(report, host);
          if (diag) {
            setRecheckByHost((prev) => ({ ...prev, [host]: diag }));
            if (isRouteDiagnosisHealthy(diag)) ok += 1;
            else fail += 1;
          } else {
            fail += 1;
          }
        } catch {
          if (closedRef.current || controller.signal.aborted) return;
          fail += 1;
        } finally {
          if (!closedRef.current && !controller.signal.aborted) {
            done += 1;
            setGroupProgress({ done, total: hosts.length, ok, fail });
          }
        }
      },
      () => closedRef.current || controller.signal.aborted,
    );
    if (closedRef.current || controller.signal.aborted) return;
    setRechecking(false);
    onRefresh();
    if (fail === 0) toast.success(`${hosts.length} 个域名都已恢复`);
    else if (ok > 0) toast.success(`检测完成：${ok} 个已恢复，${fail} 个仍异常`);
    else toast.error(`检测完成：${fail} 个域名仍异常`);
  };

  return { rechecking, recheckError, recheckByHost, groupProgress, runRecheck };
}

/** 抽屉来源 IP 勾选、时长/范围状态与提交逻辑（待处理抽屉与告警记录抽屉共用，轮询不丢勾选）。 */
export function useOffenderBanControl(opts: {
  resetKey: string;
  open: boolean;
  meta?: AlertMeta | null;
  rule?: string;
  subject?: string | null;
  status: Status | null | undefined;
}) {
  const { resetKey, open, meta, rule, subject, status } = opts;
  const [checkedIps, setCheckedIps] = useState<string[]>([]);
  const [ttlValue, setTtlValue] = useState("86400");
  const [scopeValue, setScopeValue] = useState("global");
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [banBusy, setBanBusy] = useState(false);

  const offenders = meta?.offenders ?? [];
  const hasOffenders = offenders.length > 0;
  const hasPanel = hasOffenders || (meta?.auto_actions?.length ?? 0) > 0;

  const { data: bans, refresh: refreshBans } = usePoll<IpBanView[]>(
    open && hasPanel ? "/api/ip-acl/bans" : null,
    15000,
  );
  const activeBans = bans ?? [];

  const caddyGateways = useMemo(
    () => (status?.gateways ?? []).filter((g) => g.spec.kind === "caddy").map((g) => g.name),
    [status?.gateways],
  );
  const caddyRoutes = useMemo(() => {
    const gwSet = new Set(caddyGateways);
    return (status?.routes ?? [])
      .filter((r) => {
        const gws = [r.live_gateway, r.gateway, r.spec.gateway, r.spec.backup_gateway].filter(Boolean) as string[];
        return gws.length === 0 ? gwSet.size > 0 : gws.some((g) => gwSet.has(g));
      })
      .map((r) => r.spec.hostname);
  }, [status?.routes, caddyGateways]);
  const serverIps = useMemo(
    () => (status?.servers ?? []).map((s) => s.public_ip).filter((ip): ip is string => Boolean(ip)),
    [status?.servers],
  );

  useEffect(() => {
    setCheckedIps([]);
    setTtlValue("86400");
    setScopeValue(
      offenders.length
        ? computeDefaultBanScopeValue(offenders, subject, caddyRoutes)
        : "global",
    );
    setConfirmOpen(false);
    // 仅在切换抽屉目标时重置交互状态，轮询刷新不丢已勾选 IP。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [resetKey]);

  const selectedOffenders = useMemo(
    () =>
      offenders.filter(
        (o) =>
          checkedIps.includes(o.ip) &&
          !matchActiveBan(o.ip, activeBans) &&
          !o.protected_reason &&
          !detectLocalProtectedReason(o.ip, { serverIps }),
      ),
    [offenders, checkedIps, activeBans, serverIps],
  );

  const { scopeKind, scopeTarget } = resolveBanScope(scopeValue);
  const ttlSecs = parseBanTtlValue(ttlValue);
  const highImpact = isHighImpactBan(scopeKind, ttlSecs);

  const toggleIp = (ip: string) =>
    setCheckedIps((prev) =>
      prev.includes(ip) ? prev.filter((x) => x !== ip) : [...prev, ip],
    );

  const executeBan = async () => {
    if (!selectedOffenders.length || !rule) return;
    setBanBusy(true);
    try {
      await banSelectedOffenders({
        offenders: selectedOffenders,
        rule,
        scopeKind,
        scopeTarget,
        ttlSecs,
      });
      setConfirmOpen(false);
      setCheckedIps([]);
      refreshBans();
    } finally {
      setBanBusy(false);
    }
  };

  const triggerBan = () => {
    if (!selectedOffenders.length || banBusy) return;
    if (highImpact) setConfirmOpen(true);
    else void executeBan();
  };

  const impactDescription = describeBanImpact({
    scopeKind,
    scopeTarget,
    ttlSecs,
    gatewayCount: caddyGateways.length,
    isSshAlert: rule === "ssh_login",
  });

  return {
    hasOffenders,
    hasPanel,
    activeBans,
    refreshBans,
    checkedIps,
    toggleIp,
    ttlValue,
    setTtlValue,
    scopeValue,
    setScopeValue,
    selectedOffenders,
    banBusy,
    triggerBan,
    confirmOpen,
    setConfirmOpen,
    executeBan,
    impactDescription,
  };
}

/** 批量封禁抽屉里勾选的来源 IP，汇总 sync_warnings 并提示失败数。 */
export async function banSelectedOffenders(opts: {
  offenders: readonly AlertOffenderIp[];
  rule: string;
  scopeKind: IpBanScopeKind;
  scopeTarget: string;
  ttlSecs: number | null;
}): Promise<{ okCount: number; failedCount: number }> {
  const results = await Promise.allSettled(
    opts.offenders.map((o) =>
      api.post<IpBanCreateResult>("/api/ip-acl/bans", {
        cidr: o.ip,
        scope_kind: opts.scopeKind,
        scope_target: opts.scopeKind === "global" ? "" : opts.scopeTarget,
        ttl_secs: opts.ttlSecs,
        reason: `告警封禁（${opts.rule}，${o.count} 次）`,
        force: false,
      }),
    ),
  );
  const fulfilled = results.filter(
    (r): r is PromiseFulfilledResult<IpBanCreateResult> => r.status === "fulfilled",
  );
  const warnings = collectSyncWarnings(fulfilled.map((r) => r.value));
  const okCount = fulfilled.length;
  const failedCount = opts.offenders.length - okCount;
  if (okCount > 0) notifyIpAclResult(`已封禁 ${okCount} 个 IP`, warnings);
  if (failedCount > 0) toast.error(`${failedCount} 个 IP 封禁失败`);
  return { okCount, failedCount };
}

/** 单条或合并项标为已知 / 取消已知：部分失败列出失败数，成功项仍可撤销。 */
export async function toggleAlertAckBatch(opts: {
  targets: readonly AlertTarget[];
  unack: boolean;
  onRefresh: () => void;
}): Promise<{ okCount: number; failedCount: number }> {
  const { targets, unack, onRefresh } = opts;
  if (!targets.length) return { okCount: 0, failedCount: 0 };
  const endpoint = unack ? "/api/alerts/unack" : "/api/alerts/ack";
  const undoEndpoint = unack ? "/api/alerts/ack" : "/api/alerts/unack";
  const verb = unack ? "取消已知" : "标为已知";

  const results = await Promise.allSettled(
    targets.map((t) => api.post(endpoint, t)),
  );
  const done = targets.filter((_, i) => results[i].status === "fulfilled");
  const failedCount = targets.length - done.length;
  onRefresh();

  if (failedCount > 0) {
    toast.error(targets.length === 1 ? `${verb}失败` : `${failedCount} 条${verb}失败`);
  }
  if (done.length > 0) {
    toast.success(
      targets.length === 1 ? `已${verb}` : `已将 ${done.length} 条${verb}`,
      {
        action: {
          label: "撤销",
          onClick: async () => {
            const undo = await Promise.allSettled(
              done.map((t) => api.post(undoEndpoint, t)),
            );
            if (undo.some((r) => r.status === "rejected")) {
              toast.error("部分事项未能撤销");
            }
            onRefresh();
          },
        },
      },
    );
  }
  return { okCount: done.length, failedCount };
}
