import { usePoll } from "@/api";
import { Empty, SectionTitle, StatusBadge } from "@/components/common";
import { Panel } from "@/components/kit";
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
  const items = rows ?? v?.history ?? [];

  const nameOf = (id: string) =>
    id === "daily_digest"
      ? "每日汇总"
      : (v?.rules.find((r) => r.id === id)?.name ??
        v?.notices.find((n) => n.id === id)?.name ??
        id);

  return (
    <div className="space-y-3">
      <SectionTitle count={items.length}>最近推送</SectionTitle>
      {items.length ? (
        <Panel className="grid gap-1.5 p-4 text-sm">
          {items.map((h, i) => (
            <div key={`${h.at}-${h.source}-${i}`} className="flex flex-wrap items-center gap-2">
              <span className="w-24 shrink-0 text-xs text-muted-foreground tabular-nums">
                {clock(h.at)}
              </span>
              <StatusBadge tone={h.ok ? "ok" : "bad"}>{h.ok ? "恢复" : "告警"}</StatusBadge>
              <span className="min-w-0 break-words">{h.title}</span>
              {h.skipped && (
                <span className="text-xs text-muted-foreground">（没发：{h.skipped}）</span>
              )}
              {onOpenRule ? (
                <button
                  type="button"
                  className="ml-auto text-xs text-muted-foreground hover:text-foreground hover:underline"
                  onClick={() => onOpenRule(h.source)}
                >
                  {nameOf(h.source)}
                </button>
              ) : (
                <span className="ml-auto text-xs text-muted-foreground">{nameOf(h.source)}</span>
              )}
            </div>
          ))}
        </Panel>
      ) : (
        <Empty>最近 14 天没有推送</Empty>
      )}
    </div>
  );
}
