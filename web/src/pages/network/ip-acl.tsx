import { useEffect, useMemo, useState } from "react";
import { PlusIcon, ShieldBanIcon, ShieldCheckIcon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { notifyIpAclResult } from "@/components/AlertActions";
import { ErrorNote } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field, Picker, Segmented } from "@/components/fields";
import { ConfirmDialog, Facts } from "@/components/kit";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import {
  describeBanImpact,
  detectLocalProtectedReason,
  isHighImpactBan,
} from "@/lib/banView";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import type { AllowLeaseView, IpBanScopeKind, IpBanView } from "@/types";
import type { AllowMeResult, IpAclSyncResult, IpBanCreateResult } from "@/types.gen";
import { AutoBanPanel } from "./auto-ban";

type Sub = "bans" | "auto" | "leases";

const BAN_TTL_PRESETS: [string, number | null][] = [
  ["1 小时", 3600],
  ["24 小时", 86400],
  ["7 天", 7 * 86400],
  ["永久", null],
];

export function IpAclPanel() {
  const { status } = useStatus();
  const [params, setParams] = useSearchParams();
  const rawSub = params.get("sub");
  const sub: Sub =
    rawSub === "leases" ? "leases" : rawSub === "auto" ? "auto" : "bans";

  const { data: bans, error: bansError, refresh: refreshBans } = usePoll<IpBanView[]>(
    "/api/ip-acl/bans",
    15000,
  );
  const { data: leases, error: leasesError, refresh: refreshLeases } = usePoll<AllowLeaseView[]>(
    "/api/ip-acl/leases",
    15000,
  );

  // 新建封禁
  const [banOpen, setBanOpen] = useState(false);
  const [cidr, setCidr] = useState("");
  const [scopeKind, setScopeKind] = useState<IpBanScopeKind>("global");
  const [scopeTarget, setScopeTarget] = useState("");
  const [banTtlSecs, setBanTtlSecs] = useState<number | null>(86400);
  const [banReason, setBanReason] = useState("");
  const [banBusy, setBanBusy] = useState(false);

  // 新建临时放行
  const [leaseOpen, setLeaseOpen] = useState(false);
  const [leaseKind, setLeaseKind] = useState<"route" | "forward">("route");
  const [leaseRoute, setLeaseRoute] = useState("");
  const [leaseForward, setLeaseForward] = useState("");
  const [leaseIp, setLeaseIp] = useState("");
  const [leaseMins, setLeaseMins] = useState("60");
  const [leaseNote, setLeaseNote] = useState("");
  const [leaseBusy, setLeaseBusy] = useState(false);

  // 永久删除确认（不做 3 分钟自动回滚）
  const [removing, setRemoving] = useState<{ kind: Sub; id: string; label: string } | null>(null);
  const [selectedBan, setSelectedBan] = useState<IpBanView | null>(null);
  const [selectedLease, setSelectedLease] = useState<AllowLeaseView | null>(null);
  const [removeBusy, setRemoveBusy] = useState(false);

  useEffect(() => {
    const reqNew = params.get("new");
    if (reqNew === "lease") {
      setLeaseOpen(true);
      const next = new URLSearchParams(params);
      next.set("tab", "access");
      next.set("sub", "leases");
      next.delete("new");
      setParams(next, { replace: true });
    } else if (reqNew === "ban") {
      setBanOpen(true);
      const next = new URLSearchParams(params);
      next.set("tab", "access");
      next.delete("sub");
      next.delete("new");
      setParams(next, { replace: true });
    }
  }, [params, setParams]);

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
    return list.length > 0
      ? list
      : (status?.routes ?? []).map((r) => r.spec.hostname);
  }, [status?.routes, gateways]);
  const serverIps = useMemo(
    () =>
      (status?.servers ?? [])
        .map((s) => s.public_ip)
        .filter((ip): ip is string => Boolean(ip)),
    [status?.servers],
  );
  const activeLeaseCidrs = useMemo(
    () =>
      (leases ?? [])
        .filter((l) => !l.disabled && !l.expired)
        .map((l) => l.cidr),
    [leases],
  );
  const protectedReason = useMemo(
    () => detectLocalProtectedReason(cidr, { serverIps, activeLeaseCidrs }),
    [cidr, serverIps, activeLeaseCidrs],
  );
  const isProtected = Boolean(protectedReason);
  const highImpactBan = isHighImpactBan(scopeKind, banTtlSecs);
  const banImpactText = describeBanImpact({
    scopeKind,
    scopeTarget,
    ttlSecs: banTtlSecs,
    gatewayCount: gateways.length,
  });

  const createBan = async () => {
    if (isProtected) return;
    if (!cidr.trim() || !banReason.trim()) {
      toast.error("IP/CIDR 与封禁原因不能为空");
      return;
    }
    if (scopeKind !== "global" && !scopeTarget.trim()) {
      toast.error("请选择封禁目标");
      return;
    }
    setBanBusy(true);
    try {
      const res = await api.post<IpBanCreateResult>("/api/ip-acl/bans", {
        cidr: cidr.trim(),
        scope_kind: scopeKind,
        scope_target: scopeKind === "global" ? "" : scopeTarget.trim(),
        ttl_secs: banTtlSecs,
        reason: banReason.trim(),
        force: false,
      });
      notifyIpAclResult("已添加来源 IP 封禁", res?.sync_warnings);
      setBanOpen(false);
      setCidr("");
      setBanReason("");
      setBanTtlSecs(86400);
      refreshBans();
    } catch (e) {
      toast.error("添加失败", { description: (e as Error).message });
    } finally {
      setBanBusy(false);
    }
  };

  const createLease = async () => {
    if (!leaseNote.trim()) {
      toast.error("请填写放行说明");
      return;
    }
    const targetRoute = leaseKind === "route" ? leaseRoute || routes[0] || "" : "";
    const targetForward = leaseKind === "forward" ? leaseForward.trim() : "";
    if (leaseKind === "route" && !targetRoute) {
      toast.error("请选择域名路由");
      return;
    }
    if (leaseKind === "forward" && !targetForward) {
      toast.error("请填写四层转发目标，格式 网关:端口");
      return;
    }
    setLeaseBusy(true);
    try {
      const res = await api.post<AllowMeResult>("/api/ip-acl/allow-me", {
        route: leaseKind === "route" ? targetRoute : null,
        forward: leaseKind === "forward" ? targetForward : null,
        ip: leaseIp.trim() || null,
        ttl_secs: Math.max(60, (Number(leaseMins) || 60) * 60),
        note: leaseNote.trim(),
      });
      notifyIpAclResult("已创建临时敲门放行", res?.sync_warnings);
      setLeaseOpen(false);
      setLeaseIp("");
      setLeaseNote("");
      refreshLeases();
    } catch (e) {
      toast.error("创建失败", { description: (e as Error).message });
    } finally {
      setLeaseBusy(false);
    }
  };

  const disableItem = async (kind: "bans" | "leases", id: string) => {
    setRemoveBusy(true);
    try {
      if (kind === "bans") {
        const res = await api.del<IpAclSyncResult>(
          `/api/ip-acl/bans/${encodeURIComponent(id)}`,
        );
        notifyIpAclResult("已停用封禁（保留记录）", res?.sync_warnings);
        setSelectedBan(null);
        refreshBans();
      } else {
        const res = await api.del<IpAclSyncResult>(
          `/api/ip-acl/leases/${encodeURIComponent(id)}`,
        );
        notifyIpAclResult("已停用放行（保留记录）", res?.sync_warnings);
        setSelectedLease(null);
        refreshLeases();
      }
    } catch (e) {
      toast.error("停用失败", { description: (e as Error).message });
    } finally {
      setRemoveBusy(false);
    }
  };

  const enableItem = async (kind: "bans" | "leases", id: string) => {
    setRemoveBusy(true);
    try {
      if (kind === "bans") {
        const res = await api.post<IpBanCreateResult>(
          `/api/ip-acl/bans/${encodeURIComponent(id)}/enable`,
          { force: false },
        );
        notifyIpAclResult("已按原时长重新启用封禁", res?.sync_warnings);
        setSelectedBan(null);
        refreshBans();
      } else {
        const res = await api.post<AllowMeResult>(
          `/api/ip-acl/leases/${encodeURIComponent(id)}/enable`,
          {},
        );
        notifyIpAclResult("已按原时长重新启用放行", res?.sync_warnings);
        setSelectedLease(null);
        refreshLeases();
      }
    } catch (e) {
      toast.error("启用失败", { description: (e as Error).message });
    } finally {
      setRemoveBusy(false);
    }
  };

  const confirmRemove = async () => {
    if (!removing) return;
    setRemoveBusy(true);
    try {
      if (removing.kind === "bans") {
        const res = await api.del<IpAclSyncResult>(
          `/api/ip-acl/bans/${encodeURIComponent(removing.id)}?purge=true`,
        );
        notifyIpAclResult("已彻底删除封禁记录", res?.sync_warnings);
        refreshBans();
      } else {
        const res = await api.del<IpAclSyncResult>(
          `/api/ip-acl/leases/${encodeURIComponent(removing.id)}?purge=true`,
        );
        notifyIpAclResult("已彻底删除放行记录", res?.sync_warnings);
        refreshLeases();
      }
      setRemoving(null);
    } catch (e) {
      toast.error("删除失败", { description: (e as Error).message });
    } finally {
      setRemoveBusy(false);
    }
  };

  const changeSub = (nextSub: Sub) => {
    const next = new URLSearchParams(params);
    next.set("tab", "access");
    if (nextSub === "bans") next.delete("sub");
    else next.set("sub", nextSub);
    setParams(next, { replace: true });
  };

  const unbanAndWhitelist = async (ban: IpBanView) => {
    setRemoveBusy(true);
    try {
      await api.post("/api/ip-acl/auto-ban/whitelist", {
        entry: ban.cidr,
        unban_id: ban.id,
      });
      toast.success(`已解除 ${ban.cidr} 并加入自动封禁白名单`);
      setSelectedBan(null);
      refreshBans();
    } catch (e) {
      toast.error("操作失败", { description: (e as Error).message });
    } finally {
      setRemoveBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Segmented
          value={sub}
          onChange={changeSub}
          options={[
            ["bans", `IP 封禁（${bans?.length ?? 0}）`],
            ["auto", "自动封禁"],
            ["leases", `临时放行（${leases?.length ?? 0}）`],
          ]}
        />
        <div className="flex gap-2">
          {sub === "bans" ? (
            <Button type="button" size="sm" onClick={() => setBanOpen(true)}>
              <PlusIcon className="size-3.5" />
              封禁来源 IP
            </Button>
          ) : sub === "leases" ? (
            <Button type="button" size="sm" onClick={() => setLeaseOpen(true)}>
              <PlusIcon className="size-3.5" />
              临时放行（Allow Me）
            </Button>
          ) : null}
        </div>
      </div>

      {sub === "bans" && (
        <>
          <ErrorNote error={bansError} />
          <DataTable
            fill
            rows={bans ?? []}
            rowKey={(b) => b.id}
            onRowClick={(b) => setSelectedBan(b)}
            empty={<EmptyState title="没有被封禁的 IP" />}
            cols={[
              {
                key: "cidr",
                header: "IP / 网段",
                cell: (b) => (
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono font-medium">{b.cidr}</span>
                    {b.actor?.startsWith("auto:") && (
                      <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-700 dark:text-amber-300">
                        自动
                      </span>
                    )}
                  </div>
                ),
              },
              {
                key: "scope",
                header: "范围",
                cell: (b) => (
                  <span className="font-mono text-meta">
                    {b.scope_kind === "global"
                      ? "全局"
                      : `${b.scope_kind}:${b.scope_target ?? ""}`}
                  </span>
                ),
              },
              { key: "reason", header: "原因", cell: (b) => b.reason || "-" },
              {
                key: "status",
                header: "状态",
                bare: true,
                cell: (b) => (
                  <StatusBadge
                    tone={b.disabled || b.expired ? "idle" : "error"}
                    text={
                      b.disabled
                        ? "已停用"
                        : b.expired
                          ? "已过期"
                          : b.expires_at
                            ? "限时封禁"
                            : "永久封禁"
                    }
                  />
                ),
              },
              {
                key: "expires",
                header: "到期时间",
                cell: (b) => (
                  <span className="text-meta text-muted-foreground tabular-nums">
                    {b.expires_at ? new Date(b.expires_at).toLocaleString("zh-CN") : "永不"}
                  </span>
                ),
              },
            ]}
          />
        </>
      )}

      {sub === "auto" && (
        <AutoBanPanel bans={bans ?? []} onBansChanged={refreshBans} />
      )}

      {sub === "leases" && (
        <>
          <ErrorNote error={leasesError} />
          <DataTable
            fill
            rows={leases ?? []}
            rowKey={(l) => l.id}
            onRowClick={(l) => setSelectedLease(l)}
            empty={<EmptyState title="暂无临时放行记录" />}
            cols={[
              {
                key: "cidr",
                header: "来源 IP / CIDR",
                cell: (l) => <span className="font-mono font-medium">{l.cidr}</span>,
              },
              {
                key: "target",
                header: "目标",
                cell: (l) => (
                  <span className="font-mono text-meta">
                    {l.target_kind}:{l.target_key}
                  </span>
                ),
              },
              { key: "note", header: "说明", cell: (l) => l.note || "-" },
              {
                key: "status",
                header: "状态",
                bare: true,
                cell: (l) => (
                  <StatusBadge
                    tone={l.disabled || l.expired ? "idle" : "ok"}
                    text={l.disabled ? "已停用" : l.expired ? "已过期" : "放行中"}
                  />
                ),
              },
              {
                key: "expires",
                header: "到期时间",
                cell: (l) => (
                  <span className="text-meta text-muted-foreground tabular-nums">
                    {new Date(l.expires_at).toLocaleString("zh-CN")}
                  </span>
                ),
              },
            ]}
          />
        </>
      )}

      <Sheet open={Boolean(selectedBan)} onOpenChange={(o) => !o && setSelectedBan(null)}>
        <SheetContent className="w-full sm:max-w-md flex flex-col gap-0 p-0">
          {selectedBan && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="font-mono pr-6">{selectedBan.cidr}</SheetTitle>
              </SheetHeader>
              <div className="flex-1 overflow-y-auto px-5 py-4">
                <Facts
                  items={[
                    ["范围", selectedBan.scope_kind === "global" ? "全局" : `${selectedBan.scope_kind}:${selectedBan.scope_target ?? ""}`],
                    [
                      "状态",
                      <StatusBadge
                        tone={selectedBan.disabled || selectedBan.expired ? "idle" : "error"}
                        text={
                          selectedBan.disabled
                            ? "已停用"
                            : selectedBan.expired
                              ? "已过期"
                              : selectedBan.expires_at
                                ? "限时封禁"
                                : "永久封禁"
                        }
                      />,
                    ],
                    ["来源", selectedBan.actor?.startsWith("auto:") ? `自动（${selectedBan.actor.slice(5)}）` : selectedBan.actor || "手动"],
                    ["原因", selectedBan.reason || "—"],
                    ["到期时间", selectedBan.expires_at ? new Date(selectedBan.expires_at).toLocaleString("zh-CN") : "永不"],
                  ]}
                />
              </div>
              <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  {selectedBan.disabled || selectedBan.expired ? (
                    <Button
                      type="button"
                      size="sm"
                      disabled={removeBusy}
                      onClick={() => void enableItem("bans", selectedBan.id)}
                    >
                      重新生效
                    </Button>
                  ) : (
                    <>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={removeBusy}
                        onClick={() => void disableItem("bans", selectedBan.id)}
                      >
                        停用
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={removeBusy}
                        onClick={() => void unbanAndWhitelist(selectedBan)}
                      >
                        停用并加白
                      </Button>
                    </>
                  )}
                  <Button
                    type="button"
                    variant="destructive"
                    size="sm"
                    disabled={removeBusy}
                    onClick={() => {
                      const b = selectedBan;
                      setSelectedBan(null);
                      setRemoving({ kind: "bans", id: b.id, label: `封禁 ${b.cidr}` });
                    }}
                  >
                    彻底删除
                  </Button>
                </div>
                <Button type="button" variant="outline" size="sm" onClick={() => setSelectedBan(null)}>
                  关闭
                </Button>
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>

      <Sheet open={Boolean(selectedLease)} onOpenChange={(o) => !o && setSelectedLease(null)}>
        <SheetContent className="w-full sm:max-w-md flex flex-col gap-0 p-0">
          {selectedLease && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="font-mono pr-6">{selectedLease.cidr}</SheetTitle>
              </SheetHeader>
              <div className="flex-1 overflow-y-auto px-5 py-4">
                <Facts
                  items={[
                    ["目标", `${selectedLease.target_kind}:${selectedLease.target_key}`],
                    [
                      "状态",
                      <StatusBadge
                        tone={selectedLease.disabled || selectedLease.expired ? "idle" : "ok"}
                        text={
                          selectedLease.disabled
                            ? "已停用"
                            : selectedLease.expired
                              ? "已过期"
                              : "放行中"
                        }
                      />,
                    ],
                    ["说明", selectedLease.note || "—"],
                    ["到期时间", new Date(selectedLease.expires_at).toLocaleString("zh-CN")],
                  ]}
                />
              </div>
              <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  {selectedLease.disabled || selectedLease.expired ? (
                    <Button
                      type="button"
                      size="sm"
                      disabled={removeBusy}
                      onClick={() => void enableItem("leases", selectedLease.id)}
                    >
                      重新生效
                    </Button>
                  ) : (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={removeBusy}
                      onClick={() => void disableItem("leases", selectedLease.id)}
                    >
                      停用
                    </Button>
                  )}
                  <Button
                    type="button"
                    variant="destructive"
                    size="sm"
                    disabled={removeBusy}
                    onClick={() => {
                      const l = selectedLease;
                      setSelectedLease(null);
                      setRemoving({ kind: "leases", id: l.id, label: `放行 ${l.cidr}` });
                    }}
                  >
                    彻底删除
                  </Button>
                </div>
                <Button type="button" variant="outline" size="sm" onClick={() => setSelectedLease(null)}>
                  关闭
                </Button>
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>

      <Dialog open={banOpen} onOpenChange={setBanOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ShieldBanIcon className="size-4" />
              封禁来源 IP / 网段
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-sm">
            {protectedReason && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
                受保护地址（{protectedReason}），不可封禁
              </div>
            )}
            <Field label="IP 或 CIDR" htmlFor="ban-cidr">
              <Input
                id="ban-cidr"
                value={cidr}
                onChange={(e) => setCidr(e.target.value)}
                placeholder="203.0.113.50 或 203.0.113.0/24"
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
                  else if (next === "route") setScopeTarget(routes[0] || "");
                  else setScopeTarget(gateways[0] || "");
                }}
              />
            </Field>
            {scopeKind === "gateway" && (
              <Field label="目标网关">
                <Picker
                  value={scopeTarget}
                  options={gateways.map((g) => ({ value: g, label: g }))}
                  onChange={setScopeTarget}
                />
              </Field>
            )}
            {scopeKind === "route" && (
              <Field label="目标域名">
                <Picker
                  value={scopeTarget}
                  options={routes.map((h) => ({ value: h, label: h }))}
                  onChange={setScopeTarget}
                />
              </Field>
            )}
            <Field label="封禁时长">
              <div className="flex flex-wrap gap-1.5">
                {BAN_TTL_PRESETS.map(([label, secs]) => (
                  <Button
                    key={label}
                    type="button"
                    size="xs"
                    variant={banTtlSecs === secs ? "default" : "outline"}
                    onClick={() => setBanTtlSecs(secs)}
                  >
                    {label}
                  </Button>
                ))}
              </div>
            </Field>
            <Field label="封禁原因" htmlFor="ban-reason">
              <Input
                id="ban-reason"
                value={banReason}
                onChange={(e) => setBanReason(e.target.value)}
                placeholder="手动封禁"
              />
            </Field>
            <div
              className={cn(
                "rounded-lg border px-3 py-2 text-xs wrap-anywhere",
                highImpactBan
                  ? "border-destructive/40 bg-destructive/10 text-destructive"
                  : "bg-muted/40 text-muted-foreground",
              )}
            >
              {banImpactText}
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" disabled={banBusy} onClick={() => setBanOpen(false)}>
              取消
            </Button>
            <Button
              type="button"
              variant={highImpactBan ? "destructive" : "default"}
              disabled={banBusy || isProtected || !cidr.trim()}
              onClick={createBan}
            >
              {banBusy ? "提交中…" : "确认封禁"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={leaseOpen} onOpenChange={setLeaseOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ShieldCheckIcon className="size-4" />
              临时放行（Allow Me）
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-sm">
            <Field label="目标类型">
              <Segmented
                value={leaseKind}
                onChange={setLeaseKind}
                options={[
                  ["route", "域名路由"],
                  ["forward", "四层转发"],
                ]}
              />
            </Field>
            {leaseKind === "route" ? (
              <Field label="目标域名">
                <Picker
                  value={leaseRoute || routes[0] || ""}
                  options={routes.map((h) => ({ value: h, label: h }))}
                  onChange={setLeaseRoute}
                />
              </Field>
            ) : (
              <Field label="四层目标（网关:端口）" htmlFor="lease-fwd">
                <Input
                  id="lease-fwd"
                  value={leaseForward}
                  onChange={(e) => setLeaseForward(e.target.value)}
                  placeholder="gw-main:5432"
                  className="font-mono"
                />
              </Field>
            )}
            <Field label="来源 IP/CIDR（留空则自动识别当前请求 IP）" htmlFor="lease-ip">
              <Input
                id="lease-ip"
                value={leaseIp}
                onChange={(e) => setLeaseIp(e.target.value)}
                placeholder="自动识别"
                className="font-mono"
              />
            </Field>
            <Field label="放行时长（分钟）" htmlFor="lease-mins">
              <Input
                id="lease-mins"
                type="number"
                value={leaseMins}
                onChange={(e) => setLeaseMins(e.target.value)}
              />
            </Field>
            <Field label="说明" htmlFor="lease-note">
              <Input
                id="lease-note"
                value={leaseNote}
                onChange={(e) => setLeaseNote(e.target.value)}
                placeholder="临时维护放行"
              />
            </Field>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setLeaseOpen(false)}>
              取消
            </Button>
            <Button type="button" disabled={leaseBusy} onClick={createLease}>
              {leaseBusy ? "提交中…" : "确认放行"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(removing)}
        title={`永久移除${removing?.label ?? ""}？`}
        confirmText="确认删除"
        busy={removeBusy}
        onCancel={() => setRemoving(null)}
        onConfirm={confirmRemove}
      >
        删除后立即生效且无法自动撤销。
      </ConfirmDialog>
    </div>
  );
}
