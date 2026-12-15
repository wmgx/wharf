import { PlusIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { Navigate, useLocation, useParams, useSearchParams } from "react-router-dom";
import { AddServer } from "@/components/add-server";
import { AppSelect } from "@/components/AppSelect";
import { Empty } from "@/components/common";
import { issueCount, useIssues } from "@/components/issues";
import { StatusDot } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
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
  const [adding, setAdding] = useState(searchParams.get("add") === "1");

  useEffect(() => {
    if (searchParams.get("add") === "1") setAdding(true);
  }, [searchParams]);

  const params = new URLSearchParams(search);
  const top = !name && params.get("view") === "top";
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
        to={`/servers/${encodeURIComponent(status.servers[0].name)}${searchParams.get("add") === "1" ? "?add=1" : ""}`}
        replace
      />
    );
  }

  const servers = status?.servers ?? [];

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
          onClick={() => setAdding(true)}
        >
          <PlusIcon className="size-3.5" />
          接入
        </Button>
      </div>

      <aside className="hidden xl:flex flex-col w-64 shrink-0 sticky top-0 self-start -my-5 -ml-3 sm:-ml-6 h-[calc(100vh-3.5rem)] border-r bg-card overflow-hidden">
        <div className="overflow-y-auto min-h-0 flex-1 divide-y">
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
                      "w-full px-3.5 py-3 text-left transition-colors cursor-pointer",
                      active ? "bg-accent" : "hover:bg-accent/50",
                    )}
                  >
                    <div className="flex items-center gap-2">
                      <StatusDot
                        tone={!s.online ? "bad" : ic > 0 ? "warn" : "ok"}
                      />
                      <span className="font-mono text-body font-medium truncate">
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
                      <span className="truncate">{region || s.report?.os || "—"}</span>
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
        <div className="flex items-center justify-between gap-2 border-t px-2 h-11 shrink-0">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="text-muted-foreground"
            onClick={() => setAdding(true)}
          >
            <PlusIcon className="size-3.5" />
            接入服务器
          </Button>
          <Button
            type="button"
            variant={top ? "secondary" : "ghost"}
            size="sm"
            onClick={() => guardedNavigate("/servers?view=top")}
          >
            排行
          </Button>
        </div>
      </aside>

      <div className="min-w-0 flex-1 w-full pb-5 xl:pt-5">
        {top ? (
          <ResourceTop servers={servers} />
        ) : name ? (
          <ServerDetail key={name} />
        ) : !status ? (
          <Skeleton className="h-64 rounded-xl" />
        ) : (
          <Empty
            action={<Button onClick={() => setAdding(true)}>接入服务器</Button>}
          >
            还没有接入服务器
          </Empty>
        )}
      </div>

      <AddServer
        open={adding}
        onClose={() => {
          setAdding(false);
          const next = new URLSearchParams(searchParams);
          next.delete("add");
          setSearchParams(next);
        }}
      />
    </div>
  );
}
