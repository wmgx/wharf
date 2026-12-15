import {
  EyeIcon,
  EyeOffIcon,
  FileTextIcon,
  MoreHorizontalIcon,
  RefreshCwIcon,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import { api } from "@/api";
import { CodeBlock, Empty, ErrorNote, StatusBadge } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";

type HostUnit = {
  unit: string;
  description?: string;
  command?: string;
  working_dir?: string;
  user?: string;
  unit_file?: string;
  env_files?: string[];
  configs?: string[];
  state: string;
  since?: string;
  memory?: number;
  listens?: string[];
  domains?: string[];
  gateway?: boolean;
  watched: boolean;
};

const mb = (b?: number) => (b ? `${Math.round(b / 2 ** 20)} MB` : undefined);

/** 宿主机程序管理：查看 systemd 单元、接管巡检、查日志与控制启停 */
export function ServerHostUnits({
  server,
  online,
}: {
  server: string;
  online: boolean;
}) {
  const base = `/api/servers/${encodeURIComponent(server)}/host-units`;
  const [data, setData] = useState<HostUnit[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(false);
  const [acting, setActing] = useState<string | null>(null);
  const [selectedUnit, setSelectedUnit] = useState<string | null>(null);
  const [logs, setLogs] = useState<{ unit: string; text: string | null } | null>(
    null,
  );

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.get<HostUnit[]>(base));
    } catch (e) {
      setError(e);
    } finally {
      setLoading(false);
    }
  }, [base]);

  useEffect(() => {
    if (online) void load();
  }, [load, online]);

  const watch = async (u: HostUnit) => {
    try {
      await api.put(`${base}/${encodeURIComponent(u.unit)}/watch`, {
        watch: !u.watched,
      });
      toast.success(
        u.watched ? `不再监视 ${u.unit}` : `已接管 ${u.unit}：异常退出会通知`,
      );
      void load();
    } catch (e) {
      toast.error("修改失败", { description: (e as Error).message });
    }
  };

  const unitAction = async (
    unit: string,
    action: "start" | "stop" | "restart" | "enable" | "disable",
  ) => {
    setActing(`${unit}:${action}`);
    try {
      await api.post(`${base}/${encodeURIComponent(unit)}/action`, {
        action,
      });
      toast.success(`已执行 ${unit} ${action}`);
      void load();
    } catch (e) {
      toast.error("执行失败", { description: (e as Error).message });
    } finally {
      setActing(null);
    }
  };

  const openLogs = async (unit: string) => {
    setLogs({ unit, text: null });
    try {
      const text = await api.get<string>(
        `${base}/${encodeURIComponent(unit)}/logs?lines=300`,
      );
      setLogs({ unit, text: text || "（没有日志）" });
    } catch (e) {
      setLogs({ unit, text: `读取失败：${(e as Error).message}` });
    }
  };

  if (!online) return <Empty>服务器离线，读不到宿主机程序</Empty>;

  const active = selectedUnit ? data?.find((u) => u.unit === selectedUnit) ?? null : null;

  return (
    <>
      <ErrorNote error={error} />
      <DataTable
        fill
        loading={loading && !data}
        title={`宿主机单元（${data?.length ?? 0}）`}
        actions={
          <Button
            variant="outline"
            size="sm"
            disabled={loading}
            onClick={() => void load()}
          >
            <RefreshCwIcon className={loading ? "animate-spin" : undefined} />
            重新读取
          </Button>
        }
        rows={data ?? []}
        rowKey={(u) => u.unit}
        onRowClick={(u) => setSelectedUnit(u.unit)}
        empty={<EmptyState title="没有发现自建 systemd 单元" />}
        cols={[
          {
            key: "unit",
            header: "服务单元",
            cell: (u) => (
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-mono font-medium">
                    {u.unit.replace(/\.service$/, "")}
                  </span>
                  {u.gateway && <Badge variant="outline">入口</Badge>}
                  {u.watched && <Badge variant="secondary">已接管</Badge>}
                </div>
                {u.description && (
                  <div className="text-meta text-muted-foreground truncate max-w-80">
                    {u.description}
                  </div>
                )}
              </div>
            ),
          },
          {
            key: "state",
            header: "状态",
            cell: (u) => (
              <StatusBadge
                tone={
                  u.state === "running"
                    ? "ok"
                    : u.state === "failed"
                      ? "bad"
                      : "warn"
                }
              >
                {u.state === "running" ? "运行中" : u.state}
              </StatusBadge>
            ),
          },
          {
            key: "memory",
            header: "内存",
            className: "font-mono text-meta tabular-nums",
            cell: (u) => mb(u.memory) ?? "-",
          },
          {
            key: "since",
            header: "启动时间",
            show: "hidden lg:table-cell",
            className: "text-meta text-muted-foreground whitespace-nowrap",
            cell: (u) => u.since ?? "-",
          },
          {
            key: "network",
            header: "监听与域名",
            show: "hidden md:table-cell",
            cell: (u) => (
              <div className="space-y-0.5 font-mono text-meta max-w-72">
                {Boolean(u.listens?.length) && (
                  <div className="text-muted-foreground truncate">
                    {u.listens!.join(" · ")}
                  </div>
                )}
                {Boolean(u.domains?.length) && (
                  <div className="flex flex-wrap gap-x-2" onClick={(e) => e.stopPropagation()}>
                    {u.domains!.map((d) => (
                      <a
                        key={d}
                        href={`https://${d}`}
                        target="_blank"
                        rel="noreferrer"
                        className="text-primary hover:underline"
                      >
                        {d}
                      </a>
                    ))}
                  </div>
                )}
                {!u.listens?.length && !u.domains?.length && (
                  <span className="text-muted-foreground">-</span>
                )}
              </div>
            ),
          },
          {
            key: "actions",
            header: "操作",
            right: true,
            bare: true,
            cell: (u) => (
              <div className="inline-flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                <Button
                  variant="ghost"
                  size="xs"
                  onClick={() => void openLogs(u.unit)}
                >
                  <FileTextIcon className="size-3.5" />
                  日志
                </Button>
                <Button
                  variant={u.watched ? "ghost" : "outline"}
                  size="xs"
                  onClick={() => void watch(u)}
                >
                  {u.watched ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                  {u.watched ? "取消接管" : "接管"}
                </Button>
                <DropdownMenu modal={false}>
                  <DropdownMenuTrigger asChild>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-xs"
                      disabled={acting?.startsWith(`${u.unit}:`)}
                      aria-label={`${u.unit} 控制操作`}
                    >
                      <MoreHorizontalIcon className="size-3.5" />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end">
                    <DropdownMenuItem onSelect={() => void unitAction(u.unit, "restart")}>
                      重启单元
                    </DropdownMenuItem>
                    {u.state === "running" ? (
                      <DropdownMenuItem onSelect={() => void unitAction(u.unit, "stop")}>
                        停止单元
                      </DropdownMenuItem>
                    ) : (
                      <DropdownMenuItem onSelect={() => void unitAction(u.unit, "start")}>
                        启动单元
                      </DropdownMenuItem>
                    )}
                  </DropdownMenuContent>
                </DropdownMenu>
              </div>
            ),
          },
        ]}
      />

      <Sheet open={Boolean(active)} onOpenChange={(o) => !o && setSelectedUnit(null)}>
        <SheetContent className="w-full sm:max-w-lg overflow-y-auto p-5">
          {active && (
            <div className="space-y-4">
              <SheetHeader className="p-0">
                <SheetTitle className="font-mono">
                  {active.unit.replace(/\.service$/, "")}
                </SheetTitle>
              </SheetHeader>
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge
                  tone={
                    active.state === "running"
                      ? "ok"
                      : active.state === "failed"
                        ? "bad"
                        : "warn"
                  }
                >
                  {active.state === "running" ? "运行中" : active.state}
                </StatusBadge>
                {active.gateway && <Badge variant="outline">入口</Badge>}
                {active.watched && <Badge variant="secondary">已接管</Badge>}
              </div>
              <dl className="grid grid-cols-[72px_minmax(0,1fr)] gap-x-3 gap-y-2 text-xs">
                {active.description && <Item k="描述" v={active.description} />}
                {active.command && <Item k="启动命令" v={active.command} mono />}
                {active.working_dir && <Item k="工作目录" v={active.working_dir} mono />}
                {active.user && <Item k="用户" v={active.user} mono />}
                {mb(active.memory) && <Item k="内存" v={mb(active.memory)!} mono />}
                {active.since && <Item k="启动自" v={active.since} />}
                {Boolean(active.listens?.length) && (
                  <Item k="监听" v={active.listens!.join("  ")} mono />
                )}
                {active.unit_file && <Item k="unit 文件" v={active.unit_file} mono />}
                {Boolean(active.configs?.length) && (
                  <Item k="配置" v={active.configs!.join("  ")} mono />
                )}
                {Boolean(active.env_files?.length) && (
                  <Item k="环境文件" v={active.env_files!.join("  ")} mono />
                )}
              </dl>
              <div className="flex flex-wrap gap-2 pt-2 border-t">
                <Button size="sm" variant="outline" onClick={() => void openLogs(active.unit)}>
                  查看日志
                </Button>
                <Button size="sm" variant="outline" onClick={() => void watch(active)}>
                  {active.watched ? "取消接管" : "接管"}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={acting?.startsWith(`${active.unit}:`)}
                  onClick={() => void unitAction(active.unit, "restart")}
                >
                  重启
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={acting?.startsWith(`${active.unit}:`)}
                  onClick={() =>
                    void unitAction(active.unit, active.state === "running" ? "stop" : "start")
                  }
                >
                  {active.state === "running" ? "停止" : "启动"}
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>

      <Dialog open={Boolean(logs)} onOpenChange={(o) => !o && setLogs(null)}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-4xl">
          <DialogHeader>
            <DialogTitle>{logs?.unit} 的日志</DialogTitle>
          </DialogHeader>
          <div className="max-h-[70vh] overflow-auto">
            {logs?.text === null ? (
              <Skeleton className="h-60" />
            ) : (
              <CodeBlock>{logs?.text ?? ""}</CodeBlock>
            )}
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}

function Item({ k, v, mono }: { k: string; v: string; mono?: boolean }) {
  return (
    <>
      <dt className="text-muted-foreground">{k}</dt>
      <dd className={mono ? "break-all font-mono" : undefined}>{v}</dd>
    </>
  );
}
