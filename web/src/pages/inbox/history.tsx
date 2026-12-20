import { useState } from "react";
import { usePoll } from "@/api";
import { StatusBadge } from "@/components/common";
import { DataTable, type Col } from "@/components/DataTable";
import { Facts } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import type { AlertHistoryView, AlertsView } from "@/types";

const clock = (ms: number) =>
  new Date(ms).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });

export function History({ onOpenRule }: { onOpenRule?: (ruleId: string) => void }) {
  const { data: v } = usePoll<AlertsView>("/api/alerts", 30000);
  const { data: rows } = usePoll<AlertHistoryView[]>("/api/alerts/history?limit=100", 30000);
  const [selected, setSelected] = useState<AlertHistoryView | null>(null);
  const items = rows ?? v?.history ?? [];

  const nameOf = (id: string) =>
    id === "daily_digest"
      ? "每日汇总"
      : (v?.rules.find((r) => r.id === id)?.name ??
        v?.notices.find((n) => n.id === id)?.name ??
        id);

  const cols: Col<AlertHistoryView>[] = [
    {
      key: "at",
      header: "时间",
      width: "w-32",
      cell: (h) => <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">{clock(h.at)}</span>,
    },
    {
      key: "state",
      header: "状态",
      width: "w-20",
      cell: (h) => <StatusBadge tone={h.ok ? "ok" : "bad"}>{h.ok ? "恢复" : "告警"}</StatusBadge>,
    },
    {
      key: "title",
      header: "内容",
      cell: (h) => (
        <div className="min-w-0 wrap-anywhere">
          <span>{h.title}</span>
          {h.skipped && <span className="ml-1.5 text-xs text-muted-foreground">（未发送：{h.skipped}）</span>}
        </div>
      ),
    },
    {
      key: "source",
      header: "规则",
      right: true,
      cell: (h) => <span className="text-xs text-muted-foreground">{nameOf(h.source)}</span>,
    },
  ];

  return (
    <div className="space-y-3">
      <DataTable
        fill
        rows={items}
        rowKey={(h) => `${h.at}-${h.source}-${h.title}`}
        cols={cols}
        onRowClick={(h) => setSelected(h)}
        empty="最近 14 天没有推送"
      />
      <Sheet open={!!selected} onOpenChange={(o) => !o && setSelected(null)}>
        <SheetContent className="w-full sm:max-w-md overflow-y-auto overflow-x-hidden p-5">
          {selected && (
            <div className="flex flex-col gap-5">
              <SheetHeader className="p-0">
                <div className="flex items-center gap-2">
                  <StatusBadge tone={selected.ok ? "ok" : "bad"}>{selected.ok ? "恢复" : "告警"}</StatusBadge>
                  <SheetTitle className="text-base">{nameOf(selected.source)}</SheetTitle>
                </div>
              </SheetHeader>
              <Facts
                items={[
                  ["时间", <span className="tabular-nums">{new Date(selected.at).toLocaleString("zh-CN")}</span>],
                  ["内容", <span className="wrap-anywhere">{selected.title}</span>],
                  ["规则", <span className="font-mono text-xs">{selected.source}</span>],
                  ...(selected.skipped ? [["发送状态", `未发送：${selected.skipped}`] as [string, string]] : []),
                ]}
              />
              {onOpenRule && selected.source !== "daily_digest" && (
                <div className="flex items-center gap-2 border-t pt-4">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      const src = selected.source;
                      setSelected(null);
                      onOpenRule(src);
                    }}
                  >
                    查看对应规则
                  </Button>
                </div>
              )}
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
