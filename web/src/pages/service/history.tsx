import { useState } from "react";
import { EyeIcon, HistoryIcon, RotateCcwIcon, SearchIcon } from "lucide-react";
import { usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { CodeBlock } from "@/components/CodeHighlight";
import { ServerTag, ago } from "@/components/common";
import { Tip } from "@/components/kit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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
import { Skeleton } from "@/components/ui/skeleton";
import type { DeploymentView } from "@/types";
import { ServiceTimeline } from "./timeline";

export function HistoryTab({ name }: { name: string }) {
  const [query, setQuery] = useState("");

  return (
    <div className="space-y-4">
      <div className="space-y-3">
        <div className="relative w-full sm:w-72">
          <SearchIcon className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="筛选已加载的服务事件"
            placeholder="搜索已加载的事件、类型或操作人"
            className="h-8 pl-8 text-body"
          />
        </div>
        <ServiceTimeline key={name} name={name} query={query} />
      </div>

      <DeploymentsHistory name={name} />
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

  const current = data.find((d) => d.started !== false);

  return (
    <>
      <Card className="gap-0">
        <CardHeader className="px-5 pt-4 pb-2">
          <CardTitle className="text-title flex items-center gap-1.5">
            <HistoryIcon className="size-4 text-muted-foreground" />
            <span>部署记录与版本回滚（{data.length}）</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="px-5 pb-4 divide-y text-body">
          {data.length === 0 ? (
            <div className="py-3 text-muted-foreground">暂无部署版本记录</div>
          ) : (
            data.map((d) => {
              const isCurrent = d.started !== false && d.id === current?.id;
              const sameAsCurrent =
                !isCurrent &&
                d.started !== false &&
                Boolean(current && versionKey(d) === versionKey(current));
              const imageText = d.images.map((im) => im.image || im.digest).join(" ");
              return (
                <div
                  key={d.id}
                  className="py-2.5 flex flex-wrap items-center justify-between gap-2"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                      <span className="font-semibold text-foreground">#{d.id}</span>
                      {d.commit && <span className="text-foreground">{d.commit.slice(0, 12)}</span>}
                      {imageText && (
                        <span className="truncate max-w-md text-muted-foreground" title={imageText}>
                          {imageText}
                        </span>
                      )}
                      {isCurrent && (
                        <Badge variant="secondary" className="text-meta font-sans font-normal">
                          当前线上
                        </Badge>
                      )}
                      {d.started === false && (
                        <Badge variant="secondary" className="text-meta font-sans font-normal">
                          未启动
                        </Badge>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-meta text-muted-foreground">
                      <Tip text={new Date(d.created_at).toLocaleString("zh-CN")}>
                        <span>{ago(d.created_at)}</span>
                      </Tip>
                      <span>·</span>
                      <ServerTag name={d.server} />
                      <span>·</span>
                      <span>
                        指纹 <code className="font-mono">{d.hash.slice(0, 10)}</code>
                      </span>
                      {sameAsCurrent && <span>· 与当前一致</span>}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => setInspecting(d)}
                    >
                      <EyeIcon className="size-3" />
                      版本快照
                    </Button>
                    {!isCurrent && !sameAsCurrent && d.started !== false && (
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        disabled={!d.spec}
                        title={d.spec ? "" : "该历史记录未保存当时的完整配置"}
                        onClick={() => setConfirmRollback(d)}
                      >
                        <RotateCcwIcon className="size-3" />
                        回滚到此版本
                      </Button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </CardContent>
      </Card>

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
