import { useMemo, useState } from "react";
import { SearchIcon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ErrorNote, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { PagedList } from "@/components/PagedList";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { PLAN_ACTION_META, PLAN_LAYER_LABELS, formatPlanAddress } from "@/lib/planDisplay";
import type { PlanDetail, PlanSummary } from "@/types";

const STATUS_META: Record<PlanSummary["status"], ["ok" | "warn" | "idle", string]> = {
  pending: ["warn", "待执行"],
  applied: ["idle", "已执行"],
  expired: ["idle", "已过期"],
};

export function ObservePlansPanel() {
  const actions = useActions();
  const [pendingOnly, setPendingOnly] = useState(false);
  const [query, setQuery] = useState("");
  const [detail, setDetail] = useState<PlanDetail | null>(null);
  const [loadingId, setLoadingId] = useState<string | null>(null);

  const path = pendingOnly ? "/api/plans?pending=true&limit=50" : "/api/plans?limit=50";
  const { data, error, refresh } = usePoll<PlanSummary[]>(path, 15000);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (data ?? []).filter((p) => {
      if (!q) return true;
      const addrs = p.addresses ?? [];
      const formatted = addrs.map(formatPlanAddress).join(" ");
      return `${p.plan_id} ${p.note ?? ""} ${addrs.join(" ")} ${formatted}`.toLowerCase().includes(q);
    });
  }, [data, query]);

  const openDetail = async (p: PlanSummary) => {
    setLoadingId(p.plan_id);
    try {
      const full = await api.get<PlanDetail>(`/api/plans/${encodeURIComponent(p.plan_id)}`);
      setDetail(full);
    } catch (e) {
      toast.error("读取计划详情失败", { description: (e as Error).message });
    } finally {
      setLoadingId(null);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative w-full sm:w-72">
          <SearchIcon className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜计划编号、备注或资源…"
            className="h-8 pl-8 text-body"
          />
        </div>
        <label className="inline-flex items-center gap-1.5 text-xs cursor-pointer">
          <Checkbox checked={pendingOnly} onCheckedChange={(v) => setPendingOnly(Boolean(v))} />
          <span>仅看未执行</span>
        </label>
      </div>

      <ErrorNote error={error} />

      <PagedList rows={filtered} filter={`${pendingOnly}:${query}`}>
        {(items) => (
          <DataTable
            fill
            rows={items}
            rowKey={(p) => p.plan_id}
            empty={<EmptyState title="暂无计划记录" />}
            onRowClick={(p) => openDetail(p)}
            cols={[
              {
                key: "id",
                header: "计划",
                cell: (p) => (
                  <div className="min-w-0 space-y-0.5">
                    <div className="font-mono text-meta">{p.plan_id}</div>
                    {p.note && <div className="text-xs text-muted-foreground truncate">{p.note}</div>}
                  </div>
                ),
              },
              {
                key: "addresses",
                header: "涉及对象",
                cell: (p) => (
                  <span
                    className="font-mono text-meta text-muted-foreground break-all"
                    title={p.addresses?.length ? p.addresses.join("、") : undefined}
                  >
                    {p.addresses?.length ? p.addresses.slice(0, 4).map(formatPlanAddress).join("、") : "-"}
                    {p.addresses && p.addresses.length > 4 ? ` 等 ${p.addresses.length} 项` : ""}
                  </span>
                ),
              },
              {
                key: "count",
                header: "改动项",
                right: true,
                cell: (p) => <span className="font-mono tabular-nums">{p.item_count}</span>,
              },
              {
                key: "status",
                header: "状态",
                bare: true,
                cell: (p) => {
                  const [tone, label] = STATUS_META[p.status];
                  return <StatusBadge tone={tone} text={label} />;
                },
              },
              {
                key: "time",
                header: "生成时间",
                cell: (p) => <span className="text-muted-foreground whitespace-nowrap">{ago(p.created_at)}</span>,
              },
              {
                key: "view",
                header: "",
                right: true,
                bare: true,
                cell: (p) => (
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    disabled={loadingId === p.plan_id}
                    onClick={(e) => {
                      e.stopPropagation();
                      openDetail(p);
                    }}
                  >
                    {loadingId === p.plan_id ? "加载中…" : "详情"}
                  </Button>
                ),
              },
            ]}
          />
        )}
      </PagedList>

      <Dialog open={Boolean(detail)} onOpenChange={(v) => !v && setDetail(null)}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle className="font-mono text-base">计划 {detail?.plan_id}</DialogTitle>
          </DialogHeader>
          {detail && (
            <div className="max-h-[60vh] space-y-3 overflow-y-auto text-xs">
              {detail.note && <div className="rounded-md border bg-muted/40 p-2.5">备注：{detail.note}</div>}
              {!!detail.warnings?.length && (
                <div className="rounded-md border border-warning/40 bg-warning/10 p-2.5 text-warning">
                  {detail.warnings.join("；")}
                </div>
              )}
              {!!detail.preflight?.length && (
                <div className="divide-y rounded-lg border">
                  {detail.preflight.map((f, i) => {
                    const [tone, label]: ["error" | "warn" | "idle", string] =
                      f.level === "will_fail"
                        ? ["error", "会失败"]
                        : f.level === "may_fail"
                          ? ["warn", "可能失败"]
                          : ["idle", "未检查"];
                    return (
                      <div key={`${f.address}-${f.check}-${i}`} className="flex items-start justify-between gap-2 p-2.5">
                        <div className="min-w-0 space-y-0.5">
                          <div className="font-mono text-[11px] text-muted-foreground">
                            {formatPlanAddress(f.address)}
                            {f.server ? ` @${f.server}` : ""}
                          </div>
                          <div className="wrap-anywhere">{f.message}</div>
                        </div>
                        <StatusBadge tone={tone} text={label} />
                      </div>
                    );
                  })}
                </div>
              )}
              <div className="divide-y rounded-lg border">
                {detail.items.map((it) => {
                  const action = PLAN_ACTION_META[it.action];
                  return (
                    <div key={it.id} className="space-y-1 p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0 break-all" title={it.address}>
                          <span className="font-mono font-medium">{formatPlanAddress(it.address)}</span>
                          <span className="ml-2 text-muted-foreground">
                            {PLAN_LAYER_LABELS[it.layer] ?? it.layer}
                          </span>
                        </div>
                        <StatusBadge tone={action?.tone ?? "warn"} text={action?.text ?? it.action} />
                      </div>
                      <div className="text-muted-foreground wrap-anywhere">{it.reason}</div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setDetail(null)}>
              关闭
            </Button>
            {detail?.latest_run_id && (
              <Button size="sm" onClick={() => {
                setDetail(null);
                actions.view(detail.latest_run_id!, `计划 ${detail.plan_id} 的最新执行`);
              }}>
                查看最新执行
              </Button>
            )}
            {detail?.status === "pending" && (
              <Button size="sm" onClick={() => {
                setDetail(null);
                actions.plan({ title: `执行计划 ${detail.plan_id}`, preparedPlan: detail, onSettled: refresh });
              }}>
                预览并执行
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
