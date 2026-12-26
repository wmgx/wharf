import { StatusBadge, type UiTone } from "@/components/StatusBits";
import {
  formatDuration,
  formatShortClock,
  severityLabel,
  type InboxSeverity,
} from "@/lib/alertView";
import { cn } from "@/lib/utils";
import type { Status } from "@/types";
import {
  groupDisplayReason,
  itemDisplayReason,
  type InboxEntry,
} from "./types";

const SEVERITY_TONE: Record<InboxSeverity, UiTone> = {
  error: "bad",
  warn: "warn",
  update: "idle",
};

/** 待处理列表单行（整行点击打开抽屉，行上不放按钮，严格对齐定稿原型）。 */
export function InboxRow({
  entry,
  status,
  nowMs,
  selected,
  onSelect,
}: {
  entry: InboxEntry;
  status: Status | null | undefined;
  nowMs: number;
  selected: boolean;
  onSelect: () => void;
}) {
  const isGroup = entry.kind === "group";
  const key = isGroup ? entry.key : entry.item.id;
  const severity = isGroup ? entry.severity : entry.item.severity;
  const title = isGroup ? entry.title : entry.item.title;
  const reason = isGroup
    ? groupDisplayReason(entry, status)
    : itemDisplayReason(entry.item, status, true);
  const since = isGroup ? entry.earliestSince : entry.item.since;
  const dimmed = isGroup
    ? entry.members.every((m) => m.acked)
    : entry.item.acked;
  const duration =
    since != null ? formatDuration(Math.max(0, nowMs - since)) : null;

  return (
    <button
      type="button"
      data-list-key={key}
      onClick={onSelect}
      className={cn(
        "w-full text-left px-4 py-3.5 flex items-center gap-4 transition-colors hover:bg-accent/40 cursor-pointer focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring",
        selected && "bg-accent/60",
        dimmed && "opacity-65",
      )}
    >
      <span className="w-16 shrink-0">
        <StatusBadge tone={SEVERITY_TONE[severity]} text={severityLabel(severity)} />
      </span>
      <span className="min-w-0 flex-1 space-y-0.5">
        <span className="block font-medium text-sm text-foreground truncate">
          {title}
        </span>
        <span className="block text-xs text-muted-foreground truncate">
          {reason}
        </span>
      </span>
      {duration && since != null && (
        <span
          className="shrink-0 text-xs text-muted-foreground tabular-nums whitespace-nowrap"
          title={`${formatShortClock(since)} 起`}
        >
          {duration}
        </span>
      )}
    </button>
  );
}
