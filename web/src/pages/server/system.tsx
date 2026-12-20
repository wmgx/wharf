import { RefreshCwIcon, SearchIcon } from "lucide-react";
import { useMemo, useState } from "react";
import { AptUpgrade } from "@/components/apt-upgrade";
import { Empty, Notice, SectionTitle, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Panel, Tip } from "@/components/kit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type { HostInfo, ServerView } from "@/types";
import { ServerBaseline } from "./baseline";
import { size } from "./format";

const DOCKER_KIND: Record<string, string> = {
  Images: "镜像",
  Containers: "容器",
  "Local Volumes": "数据卷",
  "Build Cache": "构建缓存",
};

export function SystemInfo({
  info,
  server,
  onRefresh,
  loading,
}: {
  info: HostInfo;
  server: ServerView;
  onRefresh: () => void;
  loading: boolean;
}) {
  const [pkgQuery, setPkgQuery] = useState("");
  const [selectedPkgs, setSelectedPkgs] = useState<string[]>([]);
  const [onlySelected, setOnlySelected] = useState(false);
  const [previewOpen, setPreviewOpen] = useState(false);

  const allUpdates = useMemo(
    () =>
      [...(info.updates ?? [])].sort(
        (a, b) => Number(b.security) - Number(a.security),
      ),
    [info.updates],
  );

  const filtered = useMemo(() => {
    const q = pkgQuery.trim().toLowerCase();
    if (!q) return allUpdates;
    return allUpdates.filter((u) =>
      `${u.name} ${u.from ?? ""} ${u.to}`.toLowerCase().includes(q),
    );
  }, [allUpdates, pkgQuery]);

  const selectedItems = useMemo(
    () => allUpdates.filter((u) => selectedPkgs.includes(u.name)),
    [allUpdates, selectedPkgs],
  );

  const rows = onlySelected ? selectedItems : filtered;
  const visibleSet = new Set(rows.map((u) => u.name));
  const hiddenCount = selectedItems.filter(
    (u) => !visibleSet.has(u.name),
  ).length;
  const visibleChecked = selectedItems.length - hiddenCount;

  const headerCheckbox = (
    <Checkbox
      aria-label="全选当前列表"
      disabled={rows.length === 0}
      checked={
        visibleChecked === 0
          ? false
          : visibleChecked === rows.length
            ? true
            : "indeterminate"
      }
      onCheckedChange={(on) =>
        setSelectedPkgs((prev) =>
          on
            ? [...new Set([...prev, ...visibleSet])]
            : prev.filter((name) => !visibleSet.has(name)),
        )
      }
    />
  );

  return (
    <div className="space-y-6">
      <section className="space-y-3">
        <SectionTitle
          action={
            <Tip text="重新读取系统更新">
              <Button
                aria-label="重新读取"
                variant="ghost"
                size="icon-sm"
                disabled={loading}
                onClick={onRefresh}
              >
                <RefreshCwIcon
                  className={loading ? "animate-spin" : undefined}
                />
              </Button>
            </Tip>
          }
        >
          待安装系统更新（{allUpdates.length}）
        </SectionTitle>

        {info.reboot_required && (
          <Notice kind="warn">装了需要重启才生效的系统更新</Notice>
        )}

        {info.updates && (
          <AptUpgrade
            server={server.name}
            enabled={server.online && Boolean(server.settings.host_terminal)}
            count={allUpdates.length}
            onDone={onRefresh}
          />
        )}

        {!info.updates ? (
          <Empty>当前不是 apt 系统，无法读取待装更新</Empty>
        ) : allUpdates.length === 0 ? (
          <Empty>系统包已是最新</Empty>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-full sm:w-72">
                <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  aria-label="筛选软件包"
                  placeholder="按包名或版本筛选"
                  className="h-8 pl-8 text-body"
                  value={onlySelected ? "" : pkgQuery}
                  onChange={(e) => {
                    setOnlySelected(false);
                    setPkgQuery(e.target.value);
                  }}
                />
              </div>
              <label className="flex items-center gap-2 text-meta md:hidden cursor-pointer">
                {headerCheckbox}
                <span>全选当前</span>
              </label>
              {hiddenCount > 0 && (
                <span role="status" className="text-meta text-warning">
                  另有 {hiddenCount} 项已选包不在当前筛选中
                </span>
              )}
              <div className="ml-auto flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant={onlySelected ? "secondary" : "ghost"}
                  aria-pressed={onlySelected}
                  onClick={() => setOnlySelected(!onlySelected)}
                >
                  {onlySelected ? "返回全部筛选" : `仅看已选 (${selectedItems.length})`}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={selectedItems.length === 0}
                  onClick={() => setPreviewOpen(true)}
                >
                  预览已选（{selectedItems.length}）
                </Button>
              </div>
            </div>

            <DataTable
              rows={rows}
              rowKey={(u) => u.name}
              empty={
                onlySelected ? (
                  "尚未选择任何软件包"
                ) : (
                  <EmptyState
                    title="没有匹配的软件包"
                    action={
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => setPkgQuery("")}
                      >
                        清除筛选
                      </Button>
                    }
                  />
                )
              }
              cols={[
                {
                  key: "name",
                  header: (
                    <span className="flex items-center gap-2.5">
                      {headerCheckbox}
                      <span>包名</span>
                    </span>
                  ),
                  cell: (u) => (
                    <label className="flex items-center gap-2.5 cursor-pointer">
                      <Checkbox
                        checked={selectedPkgs.includes(u.name)}
                        onCheckedChange={(on) =>
                          setSelectedPkgs((prev) =>
                            on
                              ? [...prev, u.name]
                              : prev.filter((x) => x !== u.name),
                          )
                        }
                      />
                      <span className="font-mono text-xs break-all">
                        {u.name}
                      </span>
                    </label>
                  ),
                },
                {
                  key: "from",
                  header: "当前版本",
                  cell: (u) => (
                    <span className="font-mono text-meta text-muted-foreground">
                      {u.from || "新装"}
                    </span>
                  ),
                },
                {
                  key: "to",
                  header: "目标版本",
                  cell: (u) => (
                    <span className="font-mono text-meta">{u.to}</span>
                  ),
                },
                {
                  key: "security",
                  header: "安全",
                  cell: (u) =>
                    u.security ? (
                      <Badge variant="destructive">安全更新</Badge>
                    ) : (
                      <span className="text-meta text-muted-foreground">—</span>
                    ),
                },
              ]}
            />
          </div>
        )}
      </section>

      <section className="space-y-2">
        <SectionTitle>系统基线</SectionTitle>
        <ServerBaseline server={server} />
      </section>

      <Dialog open={previewOpen} onOpenChange={setPreviewOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>
              已选择 {selectedItems.length} 个系统更新（{server.name}）
            </DialogTitle>
            <DialogDescription>
              后端统一通过 apt-get upgrade 整批升级；可核对跨筛选选中的完整清单后点击页面上方「安装更新」。
            </DialogDescription>
          </DialogHeader>
          <DialogBody className="max-h-72 overflow-y-auto space-y-1 text-meta font-mono">
            {selectedItems.map((u) => (
              <div
                key={u.name}
                className="flex items-center justify-between gap-2 border-b py-1 last:border-0"
              >
                <span className="truncate">{u.name}</span>
                <span className="text-muted-foreground shrink-0">
                  {u.from || "新装"} → {u.to}
                </span>
              </div>
            ))}
          </DialogBody>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setPreviewOpen(false)}
            >
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function LogRow({ label, bytes }: { label: string; bytes?: number }) {
  return (
    <TableRow>
      <TableCell>{label}</TableCell>
      <TableCell />
      <TableCell className="text-right font-mono text-xs">
        {size(bytes)}
      </TableCell>
      <TableCell />
    </TableRow>
  );
}

export function SystemDisk({
  info,
}: {
  info: HostInfo;
  server?: ServerView;
}) {
  return (
    <div className="space-y-2">
      <div className="text-body font-medium">Docker 与系统日志占用汇总</div>
      <Panel>
        <Table containerClassName="table-scroll">
          <TableHeader>
            <TableRow>
              <TableHead>类型</TableHead>
              <TableHead className="text-right">数量</TableHead>
              <TableHead className="text-right">占用</TableHead>
              <TableHead className="text-right">可回收</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {info.docker.map((d) => (
              <TableRow key={d.kind}>
                <TableCell>{DOCKER_KIND[d.kind] ?? d.kind}</TableCell>
                <TableCell className="text-right font-mono text-xs">
                  {d.total}
                  <span className="text-muted-foreground">
                    {" "}
                    / {d.active} 在用
                  </span>
                </TableCell>
                <TableCell className="text-right font-mono text-xs">
                  {d.size}
                </TableCell>
                <TableCell className="text-right font-mono text-xs text-muted-foreground">
                  {d.reclaimable}
                </TableCell>
              </TableRow>
            ))}
            <LogRow label="容器日志" bytes={info.container_logs} />
            <LogRow label="journal 日志" bytes={info.journal} />
            <LogRow label="/var/log" bytes={info.var_log} />
          </TableBody>
        </Table>
      </Panel>
    </div>
  );
}

export function SshLogins({ info }: { info: HostInfo }) {
  if (!info.ssh_logins?.length) return null;
  return (
    <div className="mt-6 space-y-2">
      <SectionTitle>最近 SSH 登录</SectionTitle>
      <Panel>
        <Table containerClassName="table-scroll">
          <TableHeader>
            <TableRow>
              <TableHead>时间</TableHead>
              <TableHead>用户</TableHead>
              <TableHead>来源</TableHead>
              <TableHead>方式</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {info.ssh_logins.map((l, i) => (
              <TableRow key={i}>
                <TableCell>
                  <Tip text={new Date(l.at).toLocaleString("zh-CN")}>
                    <span>{ago(l.at)}</span>
                  </Tip>
                </TableCell>
                <TableCell className="font-mono text-xs">{l.user}</TableCell>
                <TableCell className="font-mono text-xs">{l.from}</TableCell>
                <TableCell className="text-xs text-muted-foreground">
                  {l.method}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Panel>
    </div>
  );
}
