import { useState } from "react";
import { DownloadIcon, PlayIcon, UploadIcon } from "lucide-react";
import { ApiError, usePoll } from "@/api";
import { ActionRunDialog } from "@/components/ActionRunDialog";
import { Button } from "@/components/ui/button";
import { ErrorNote } from "@/components/common";
import { Tag } from "@/components/StatusBits";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { actionEffectLabel, actionLabel, catalogActions, safeActionError } from "@/lib/serviceActions";
import type { ActionCatalog } from "@/types";

export function ServiceActionsCard({
  name,
  runnable,
  setName,
}: {
  name: string;
  runnable: boolean;
  setName: string;
}) {
  const { data, loading, error } = usePoll<ActionCatalog>(
    `/api/services/${encodeURIComponent(name)}/actions`,
    60000,
  );
  return (
    <ServiceActionsCardView
      runnable={runnable}
      setName={setName}
      catalog={data}
      loading={loading}
      error={error && new ApiError(safeActionError(error.body), error.status)}
    />
  );
}

export function ServiceActionsCardView({
  runnable,
  setName,
  catalog,
  loading = false,
  error = null,
}: {
  runnable: boolean;
  setName: string;
  catalog: ActionCatalog | null;
  loading?: boolean;
  error?: unknown;
}) {
  const items = catalogActions(catalog);
  const [running, setRunning] = useState<string | null>(null);
  return (
    <Card className="gap-0 min-w-0 overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1 px-5 pt-4 pb-2 min-w-0">
        <div className="flex min-w-0 items-center gap-2">
          <h2 className="text-title font-semibold shrink-0">可用动作</h2>
          <Tag>
            <span className="truncate">{catalog?.set || setName}</span>
          </Tag>
        </div>
        {catalog?.about && (
          <span className="min-w-0 text-meta text-muted-foreground wrap-anywhere">
            {catalog.about}
          </span>
        )}
      </div>
      <div className="px-5 pb-4 text-body min-w-0">
        {error ? (
          <ErrorNote error={error} />
        ) : loading && !catalog ? (
          <Skeleton className="h-16 rounded-lg" />
        ) : items.length === 0 ? (
          <div className="py-1 text-muted-foreground">暂无可用动作</div>
        ) : (
          <div className="divide-y min-w-0">
            {catalog && items.map((item) => {
              const effect = actionEffectLabel(item.effect);
              const label = actionLabel(catalog.actions[item.name]);
              const Icon = label === "下载" ? DownloadIcon : label === "上传" ? UploadIcon : PlayIcon;
              return (
                <div key={item.name} className="py-2.5 space-y-1.5 min-w-0">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0">
                      <span className="font-mono font-medium text-foreground break-all">{item.name}</span>
                      <Tag tone={effect.tone}>{effect.text}</Tag>
                    </div>
                    <Button type="button" variant="outline" size="xs" disabled={!runnable} onClick={() => setRunning(item.name)}>
                      <Icon className="size-3" />{label}
                    </Button>
                  </div>
                  {item.about && (
                    <div className="text-meta text-muted-foreground wrap-anywhere">
                      {item.about}
                    </div>
                  )}
                  {item.args.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                      {item.args.map((arg) => (
                        <span
                          key={arg.name}
                          title={arg.about || undefined}
                          className={
                            arg.required
                              ? "inline-flex max-w-full items-center gap-1 rounded bg-secondary px-1.5 py-0.5 text-meta text-foreground"
                              : "inline-flex max-w-full items-center gap-1 rounded bg-secondary/60 px-1.5 py-0.5 text-meta text-muted-foreground"
                          }
                        >
                          <span className="font-mono break-all">{arg.name}</span>
                          {arg.required && (
                            <span className="shrink-0 font-sans text-primary">必填</span>
                          )}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
      {running && catalog?.actions[running] && (
        <ActionRunDialog
          service={catalog.name}
          actionName={running}
          info={catalog.actions[running]}
          runnable={runnable}
          onClose={() => setRunning(null)}
        />
      )}
    </Card>
  );
}
