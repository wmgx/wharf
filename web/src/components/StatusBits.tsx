import type React from "react";
import { cn } from "@/lib/utils";

export type UiTone = "ok" | "warn" | "error" | "bad" | "idle";

function normTone(t: UiTone): "ok" | "warn" | "bad" | "idle" {
  return t === "error" ? "bad" : t;
}

export function StatusDot({ tone, className }: { tone: UiTone; className?: string }) {
  const k = normTone(tone);
  return (
    <span
      className={cn(
        "inline-block size-2 rounded-full shrink-0",
        k === "ok"
          ? "bg-success"
          : k === "warn"
            ? "bg-warning"
            : k === "bad"
              ? "bg-destructive"
              : "bg-muted-foreground/50",
        className
      )}
    />
  );
}

/** 状态标签：不描边，只用淡底色 + 圆点；文字保持正文色，颜色只给圆点和故障态 */
export function StatusBadge({ tone, text }: { tone: UiTone; text: string }) {
  const k = normTone(tone);
  return (
    <span
      className={cn(
        "inline-flex max-w-full items-center gap-1.5 px-2 py-0.5 rounded-md text-meta font-medium shrink-0 whitespace-nowrap",
        k === "ok"
          ? "bg-success/10 text-foreground"
          : k === "warn"
            ? "bg-warning/14 text-foreground"
            : k === "bad"
              ? "bg-destructive/12 text-destructive"
              : "bg-secondary text-muted-foreground"
      )}
    >
      <StatusDot tone={k} className="size-1.5" />
      <span className="truncate" title={text}>{text}</span>
    </span>
  );
}

/** 轻标签：不描边 */
export function Tag({ children, tone = "neutral" }: { children: React.ReactNode; tone?: "neutral" | "info" | "danger" }) {
  return (
    <span
      className={cn(
        "inline-flex max-w-full items-center px-1.5 rounded text-meta leading-5 whitespace-nowrap",
        tone === "info" ? "bg-primary/10 text-primary" : tone === "danger" ? "bg-destructive/12 text-destructive" : "bg-secondary text-muted-foreground"
      )}
    >
      {children}
    </span>
  );
}

export function DualTrendSvg({
  seriesA,
  seriesB,
  labelA = "CPU",
  labelB = "内存",
}: {
  seriesA: number[];
  seriesB: number[];
  labelA?: string;
  labelB?: string;
}) {
  const toPts = (vals: number[]) =>
    vals
      .map((v, i) => {
        const x = 24 + (i * 490) / Math.max(1, vals.length - 1);
        const y = 114 - Math.min(100, Math.max(0, v)) * 0.96;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");

  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-4 text-[11px] text-muted-foreground">
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-0.5 bg-chart-1 inline-block" />
          {labelA} %
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-0.5 bg-chart-2 inline-block" />
          {labelB} %
        </span>
      </div>
      <svg viewBox="0 0 536 128" className="w-full h-32 overflow-visible">
        {[25, 50, 75, 100].map((v) => {
          const y = 114 - v * 0.96;
          return (
            <g key={v}>
              <line x1={24} y1={y} x2={514} y2={y} stroke="var(--border)" strokeDasharray="3 3" strokeWidth={1} />
              <text x={0} y={y + 3} fill="var(--muted-foreground)" fontSize={9}>{v}%</text>
            </g>
          );
        })}
        <polyline fill="none" stroke="var(--chart-2)" strokeWidth={2} points={toPts(seriesB)} />
        <polyline fill="none" stroke="var(--chart-1)" strokeWidth={2} points={toPts(seriesA)} />
      </svg>
    </div>
  );
}
