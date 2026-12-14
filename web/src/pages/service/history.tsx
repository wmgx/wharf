import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { HistoryIcon, SearchIcon } from "lucide-react";
import { usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { CodeBlock } from "@/components/CodeHighlight";
import { EmptyState } from "@/components/EmptyState";
import { DataTable } from "@/components/DataTable";
import { PagedList } from "@/components/PagedList";
import { ServerTag, ago } from "@/components/common";
import { Segmented } from "@/components/fields";
import { Tip } from "@/components/kit";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import type { DeploymentView } from "@/types";
import { ServiceTimeline } from "./timeline";

export function HistoryTab({ name }: { name: string }) {
  const [params, setParams] = useSearchParams();
  const [query, setQuery] = useState("");
  const show = params.get("view") === "versions" || params.get("show") === "versions"
    ? "versions"
    : "events";

  return (
    <div className="flex flex-wrap items-center gap-3">
      <Segmented
        value={show}
        options={[
          ["events", "服务事件"],
          ["versions", "部署版本"],
        ]}
        onChange={(v) => {
          const next = new URLSearchParams(params);
          next.delete("show");
          if (v === "versions") next.set("view", "versions");
          else next.delete("view");
          setParams(next, { replace: true });
        }}
      />
      {show === "events" && (
        <div className="relative w-full sm:w-72">
          <SearchIcon className="size-4 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="筛选已加载的服务事件"
            placeholder="搜索已加载的事件、类型或操作人"
            className="h-8 pl-8 text-body"
          />
        </div>
      )}
      <div className={show === "events" ? "contents" : "hidden"}>
        <ServiceTimeline key={name} name={name} query={query} />
      </div>
      {show === "versions" && (
        <div className="w-full min-w-0"><DeploymentsHistory name={name} /></div>
      )}
    </div>
  );
}

function versionKey(d: DeploymentView) {
  return JSON.stringify([
    d.hash,
    d.commit ?? "",
    d.images.map((i) => i.digest ?? i.id).sort(),
  ]);
}

function DeploymentsHistory({ name }: { name: string }) {
  const { data } = usePoll<DeploymentView[]>(
    `/api/services/${encodeURIComponent(name)}/deployments`,
    15000,
  );
  const actions = useActions();
  const [inspecting, setInspecting] = useState<DeploymentView | null>(null);
  const [confirmRollback, setConfirmRollback] = useState<DeploymentView | null>(
    null,
  );

  if (!data) return <Skeleton className="h-40 rounded-xl" />;
  if (data.length === 0) return <EmptyState title="暂无部署版本记录" />;

  const current = data.find((d) => d.started !== false);

  return (
    <>
      <PagedList rows={data} filter={name}>
        {(items) => (
          <DataTable
            rows={items}
            rowKey={(d) => String(d.id)}
            onRowClick={(d) => setInspecting(d)}
            cols={[
              {
                key: "id",
                header: "版本",
                cell: (d) => <span className="font-mono">#{d.id}</span>,
              },
              {
                key: "created_at",
                header: "部署时间",
                cell: (d) => (
                  <Tip text={new Date(d.created_at).toLocaleString("zh-CN")}>
                    <span>{ago(d.created_at)}</span>
                  </Tip>
                ),
              },
              {
                key: "server",
                header: "服务器",
                cell: (d) => <ServerTag name={d.server} />,
              },
              {
                key: "images",
                header: "镜像与提交",
                width: "w-1/3",
                className: "max-w-0",
                cell: (d) => (
                  <div
                    className="truncate font-mono text-meta text-muted-foreground"
                    title={[
                      d.commit,
                      ...d.images.map((im) => im.digest ?? im.image),
                    ]
                      .filter(Boolean)
                      .join(" ")}
                  >
                    {d.commit && (
                      <span className="mr-2 text-foreground">
                        {d.commit.slice(0, 12)}
                      </span>
                    )}
                    {d.images.map((im) => im.digest ?? im.image).join(" ")}
                  </div>
                ),
              },
              {
                key: "op",
                header: "",
                bare: true,
                right: true,
                cell: (d) => (
                  <div
                    className="flex items-center justify-end gap-1.5"
                    onClick={(e) => e.stopPropagation()}
                  >
                    {d.started === false ? (
                      <Badge variant="secondary">未启动</Badge>
                    ) : d.id === current?.id ? (
                      <Badge variant="secondary">当前版本</Badge>
                    ) : current && versionKey(d) === versionKey(current) ? (
                      <span className="text-meta text-muted-foreground">
                        与当前一致
                      </span>
                    ) : (
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        disabled={!d.spec}
                        title={
                          d.spec ? "" : "该历史记录未保存当时的完整配置"
                        }
                        onClick={() => setConfirmRollback(d)}
                      >
                        <HistoryIcon className="size-3" />
                        回到此版本
                      </Button>
                    )}
                  </div>
                ),
              },
            ]}
          />
        )}
      </PagedList>

      <Dialog
        open={Boolean(inspecting)}
        onOpenChange={(o) => !o && setInspecting(null)}
      >
        {inspecting && (
          <DialogContent
            aria-describedby={undefined}
            className="flex max-h-[85dvh] flex-col gap-0 overflow-hidden p-0 sm:max-w-3xl"
          >
            <DialogHeader className="border-b px-5 py-3 text-left">
              <DialogTitle>
                部署版本 #{inspecting.id} · {name}
              </DialogTitle>
              <DialogDescription>
                {new Date(inspecting.created_at).toLocaleString("zh-CN")} · 哈希{" "}
                {inspecting.hash.slice(0, 12)}
              </DialogDescription>
            </DialogHeader>
            <DialogBody className="space-y-3 overflow-y-auto px-5 py-4">
              {inspecting.compose ? (
                <CodeBlock
                  title="渲染后的 compose（密钥已保留引用占位）"
                  lang="yaml"
                  code={inspecting.compose}
                  maxHeightClass="max-h-80"
                />
              ) : (
                <p className="text-meta text-muted-foreground">
                  此版本记录未包含 Compose 快照。
                </p>
              )}
              {inspecting.spec && (
                <details className="text-meta">
                  <summary className="cursor-pointer text-muted-foreground">
                    当时记录的服务规格（JSON）
                  </summary>
                  <div className="mt-2">
                    <CodeBlock
                      lang="json"
                      code={JSON.stringify(inspecting.spec, null, 2)}
                      maxHeightClass="max-h-64"
                    />
                  </div>
                </details>
              )}
            </DialogBody>
            <DialogFooter className="border-t px-5 py-2.5">
              <Button
                type="button"
                variant="outline"
                onClick={() => setInspecting(null)}
              >
                关闭
              </Button>
              {inspecting.spec && inspecting.id !== current?.id && (
                <Button
                  type="button"
                  onClick={() => {
                    const target = inspecting;
                    setInspecting(null);
                    setConfirmRollback(target);
                  }}
                >
                  回滚到此版本
                </Button>
              )}
            </DialogFooter>
          </DialogContent>
        )}
      </Dialog>

      <Dialog
        open={Boolean(confirmRollback)}
        onOpenChange={(o) => !o && setConfirmRollback(null)}
      >
        {confirmRollback && (
          <DialogContent aria-describedby={undefined} className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle>
                确认将 {name} 回滚到 #{confirmRollback.id}？
              </DialogTitle>
            </DialogHeader>
            <p className="text-body text-muted-foreground">
              将按当时记录的镜像与配置生成部署计划；回滚不会删除或修改任何现有数据卷内容。
            </p>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setConfirmRollback(null)}
              >
                取消
              </Button>
              <Button
                type="button"
                onClick={() => {
                  const id = confirmRollback.id;
                  setConfirmRollback(null);
                  actions.rollback(name, id);
                }}
              >
                预览回滚计划
              </Button>
            </DialogFooter>
          </DialogContent>
        )}
      </Dialog>
    </>
  );
}
