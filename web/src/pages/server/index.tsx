import { ChartNoAxesColumnIcon, CompassIcon, PlusIcon } from "lucide-react";
import { useState } from "react";
import { Navigate, useLocation, useParams, useSearchParams } from "react-router-dom";
import { api } from "@/api";
import { AddServer } from "@/components/add-server";
import { AppSelect } from "@/components/AppSelect";
import { Empty, ErrorNote } from "@/components/common";
import { Field } from "@/components/fields";
import { bytes } from "@/components/metrics";
import { issueCount, IssueRow, useIssues } from "@/components/issues";
import { Rows } from "@/components/kit";
import { StatusBadge, StatusDot } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import type { PlacementRecommendation } from "@/types";
import { CreateCloudServer, type CreateDraft } from "./cloud";
import { ServerDetail } from "./detail";
import { ResourceTop } from "./top";

const OLD_TABS: Record<string, string> = {
  entries: "/domains?tab=entries",
  network: "/network",
  topology: "/network",
  data: "/data",
};

export function Servers() {
  const { name } = useParams<{ name: string }>();
  const { search } = useLocation();
  const { status } = useStatus();
  const { guardedNavigate } = useShell();
  const issues = useIssues();
  const [searchParams, setSearchParams] = useSearchParams();
  const [draft, setDraft] = useState<CreateDraft>();
  const add = searchParams.get("add");
  const openAdd = (restore?: CreateDraft) => {
    setDraft(restore);
    const next = new URLSearchParams(searchParams);
    next.set("add", restore ? "cloud" : "1");
    setSearchParams(next, { replace: true });
  };
  const closeAdd = () => {
    setDraft(undefined);
    const next = new URLSearchParams(searchParams);
    next.delete("add");
    next.delete("account");
    next.delete("region");
    next.delete("machine");
    setSearchParams(next, { replace: true });
  };
  const [recOpen, setRecOpen] = useState(false);
  const [recMem, setRecMem] = useState("512");
  const [recDisk, setRecDisk] = useState("2048");
  const [recBusy, setRecBusy] = useState(false);
  const [recErr, setRecErr] = useState<unknown>(null);
  const [recs, setRecs] = useState<PlacementRecommendation[]>([]);

  const loadRecommend = async () => {
    setRecBusy(true);
    setRecErr(null);
    try {
      const p = new URLSearchParams();
      if (recMem.trim()) p.set("memory_mb", recMem.trim());
      if (recDisk.trim()) p.set("disk_mb", recDisk.trim());
      setRecs(await api.get<PlacementRecommendation[]>(`/api/servers/recommend?${p.toString()}`));
    } catch (e) {
      setRecErr(e);
    } finally {
      setRecBusy(false);
    }
  };

  const params = new URLSearchParams(search);
  const view = !name ? params.get("view") : null;
  const top = view === "top";
  if (view === "cloud") {
    const server = params.get("server");
    const account = params.get("account");
    const accounts = "/security?tab=external-creds" + (account ? `&account=${encodeURIComponent(account)}` : "");
    return <Navigate to={server ? `/servers/${encodeURIComponent(server)}` : accounts} replace />;
  }
  const old = name ? undefined : OLD_TABS[params.get("tab") ?? ""];

  if (old) {
    params.delete("tab");
    const q = params.toString();
    return (
      <Navigate
        to={q ? `${old}${old.includes("?") ? "&" : "?"}${q}` : old}
        replace
      />
    );
  }

  if (!name && !top && status?.servers.length) {
    return (
      <Navigate
        to={`/servers/${encodeURIComponent(status.servers[0].name)}${add ? search : ""}`}
        replace
      />
    );
  }

  const servers = status?.servers ?? [];
  const pending = issues.filter((issue) => issue.code === "pending_server_removal");

  return (
    <div className="flex min-w-0 flex-col xl:flex-row gap-5 items-start">
      <div className="xl:hidden w-full flex items-center gap-2">
        <AppSelect
          ariaLabel="切换服务器"
          className="h-9 min-w-0 flex-1 font-mono"
          value={top ? "__top__" : (name ?? servers[0]?.name ?? "")}
          options={[
            ...servers.map((s) => ({
              value: s.name,
              label: s.name,
              hint: s.online ? "在线" : "离线",
            })),
            { value: "__top__", label: "资源排行" },
          ]}
          onValueChange={(v) =>
            guardedNavigate(
              v === "__top__"
                ? "/servers?view=top"
                : `/servers/${encodeURIComponent(v)}`,
            )
          }
        />
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => openAdd()}
        >
          <PlusIcon className="size-3.5" />
          添加
        </Button>
      </div>

      <aside className="hidden xl:flex flex-col w-64 shrink-0 sticky top-0 self-start -my-5 -ml-3 sm:-ml-6 h-[calc(100vh-3.5rem)] border-r bg-card overflow-hidden">
        <div className="flex items-center justify-between px-3.5 pt-4 pb-2">
          <h2 className="text-body font-semibold">服务器 <span className="font-normal text-muted-foreground">{status && servers.length}</span></h2>
          <Button type="button" variant="outline" size="xs" onClick={() => openAdd()}>
            <PlusIcon />添加
          </Button>
        </div>
        <div className="overflow-y-auto min-h-0 flex-1 space-y-1 px-2 pb-2">
          {!status
            ? [0, 1, 2].map((i) => (
                <div key={i} className="p-3">
                  <Skeleton className="h-10 rounded-lg" />
                </div>
              ))
            : servers.map((s) => {
                const active = !top && s.name === name;
                const svcCount = status.services.filter(
                  (v) => v.spec.server === s.name,
                ).length;
                const ic = issueCount(
                  issues.filter(
                    (i) => i.subject?.kind === "server" && i.subject.name === s.name,
                  ),
                );
                const diskPct = s.report?.disk && s.report.disk.total > 0
                  ? Math.round((1 - s.report.disk.free / s.report.disk.total) * 100)
                  : null;
                const region = s.report?.egress_info?.city || s.report?.egress_info?.country;
                return (
                  <button
                    key={s.name}
                    type="button"
                    onClick={() =>
                      guardedNavigate(`/servers/${encodeURIComponent(s.name)}`)
                    }
                    className={cn(
                      "w-full rounded-lg px-2.5 py-3 text-left transition-colors cursor-pointer",
                      active ? "bg-primary/[0.07]" : "hover:bg-accent/50",
                    )}
                    aria-current={active ? "page" : undefined}
                  >
                    <div className="flex items-center gap-2">
                      <StatusDot
                        tone={!s.online ? "bad" : ic > 0 ? "warn" : "ok"}
                      />
                      <span className={cn("font-mono text-body font-medium truncate", active && "text-primary")}>
                        {s.name}
                      </span>
                      {s.agent_outdated && (
                        <span
                          className="size-1.5 rounded-full bg-primary shrink-0"
                          title="Agent 有新版本"
                        />
                      )}
                      <span className="ml-auto text-meta tabular-nums text-muted-foreground shrink-0">
                        {!s.joined ? "待加入" : s.online ? `${svcCount} 服务` : "离线"}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-2 text-meta text-muted-foreground tabular-nums">
                      <span className="truncate">{[region || s.report?.os, s.report?.gcp && "Google Cloud"].filter(Boolean).join(" · ") || "—"}</span>
                      <span className="shrink-0 flex items-center gap-1.5">
                        {diskPct != null && (
                          <span className={diskPct >= 85 ? "text-warning font-medium" : undefined}>
                            盘 {diskPct}%
                          </span>
                        )}
                        {ic > 0 && <span className="text-warning">{ic} 异常</span>}
                      </span>
                    </div>
                  </button>
                );
              })}
        </div>
        <div className="flex items-center gap-1 border-t p-2 shrink-0">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="text-muted-foreground flex-1"
            onClick={() => {
              setRecOpen(true);
              void loadRecommend();
            }}
          >
            <CompassIcon className="size-3.5" />
            选机
          </Button>
          <Button
            type="button"
            variant={top ? "secondary" : "ghost"}
            size="sm"
            className="flex-1"
            onClick={() => guardedNavigate("/servers?view=top")}
          >
            <ChartNoAxesColumnIcon className="size-3.5" />资源排行
          </Button>
        </div>
      </aside>

      <div className="min-w-0 flex-1 w-full pb-5">
        {pending.length > 0 && (
          <div className="mb-4">
            <Rows>{pending.map((issue) => <IssueRow key={issue.subject?.name} issue={issue} />)}</Rows>
          </div>
        )}
        {top ? (
          <ResourceTop servers={servers} />
        ) : name ? (
          <ServerDetail key={name} />
        ) : !status ? (
          <Skeleton className="h-64 rounded-xl" />
        ) : (
          <Empty action={<Button onClick={() => openAdd()}>添加服务器</Button>}>还没有接入服务器</Empty>
        )}
      </div>

      {(add === "1" || add === "cloud") && (
        <AddServer initial={add === "cloud" ? "cloud" : "join"} onClose={closeAdd}>
          <CreateCloudServer
            account={searchParams.get("account") ?? undefined}
            current={servers.find((s) => s.name === name)?.report?.gcp}
            draft={draft}
            onBack={openAdd}
            onClose={closeAdd}
          />
        </AddServer>
      )}

      <Dialog open={recOpen} onOpenChange={setRecOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>推荐部署服务器</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-body">
            <div className="flex flex-wrap items-end gap-2">
              <Field label="预计内存 (MB)">
                <Input inputMode="numeric" className="w-32 font-mono" value={recMem} onChange={(e) => setRecMem(e.target.value.replace(/\D/g, ""))} />
              </Field>
              <Field label="预计磁盘 (MB)">
                <Input inputMode="numeric" className="w-32 font-mono" value={recDisk} onChange={(e) => setRecDisk(e.target.value.replace(/\D/g, ""))} />
              </Field>
              <Button type="button" size="sm" disabled={recBusy} onClick={() => void loadRecommend()}>
                {recBusy ? "计算中…" : "重新评估"}
              </Button>
            </div>
            <ErrorNote error={recErr} />
            <div className="max-h-72 overflow-y-auto divide-y rounded-lg border">
              {recs.map((r) => (
                <div key={r.server} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-medium">{r.server}</span>
                      <StatusBadge tone={!r.online ? "error" : r.eligible ? "ok" : "warn"} text={r.eligible ? `推荐分 ${r.score.toFixed(0)}` : "余量不足"} />
                    </div>
                    <div className="text-muted-foreground mt-0.5">{r.reason}</div>
                  </div>
                  <div className="text-right font-mono text-muted-foreground shrink-0 tabular-nums">
                    <div>余内 {bytes(r.mem_headroom_bytes)}</div>
                    <div>余盘 {bytes(r.disk_headroom_bytes)}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setRecOpen(false)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
