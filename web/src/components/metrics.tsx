import { useMemo, useRef, useState } from "react";
import { usePoll } from "@/api";
import { ErrorNote, SectionTitle } from "@/components/common";
import { Segmented } from "@/components/fields";
import { cn } from "@/lib/utils";
import { Card, CardContent } from "@/components/ui/card";

type Range = "1h" | "24h" | "7d" | "14d";
const RANGES: [Range, string][] = [
  ["1h", "1 小时"],
  ["24h", "24 小时"],
  ["7d", "7 天"],
  ["14d", "14 天"],
];

type Point = [number, number];

interface MetricsView {
  from: number;
  to: number;
  step_ms: number;
  series: Record<string, Point[]>;
}

export function bytes(n: number): string {
  const units = ["B", "K", "M", "G", "T"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(n < 10 && i > 0 ? 1 : 0)}${units[i]}`;
}

const pct = (n: number) => `${n.toFixed(1)}%`;
const rate = (n: number) => `${bytes(n)}/s`;
const qps = (n: number) => `${n.toFixed(n < 10 ? 2 : 0)}/s`;
const ms = (n: number) => (n < 1000 ? `${n.toFixed(0)}ms` : `${(n / 1000).toFixed(1)}s`);
const secs = (n: number) => (n < 90 ? `${n.toFixed(0)} 秒` : `${(n / 60).toFixed(1)} 分`);

interface Line {
  label: string;
  points: Point[];
  color: string;
}

function SparkTile({
  label,
  value,
  unit,
  sub,
  points,
  color,
  size = "sm",
  warn,
  max,
}: {
  label: string;
  value: string;
  unit?: string;
  sub?: string;
  points: Point[];
  color: string;
  size?: "sm" | "lg";
  warn?: boolean;
  max?: number;
}) {
  const lg = size === "lg";
  const line = useMemo(() => {
    if (points.length < 2) return "";
    const ys = points.map((p) => p[1]);
    const top = max ?? Math.max(...ys) * 1.15;
    const lo = max != null ? 0 : Math.min(...ys) * 0.85;
    const span = Math.max(1e-6, top - lo);
    return points
      .map((p, i) => {
        const x = (i * 120) / (points.length - 1);
        const y = 32 - ((p[1] - lo) / span) * 32;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  }, [points, max]);

  return (
    <div className={cn("rounded-lg border bg-background/40 min-w-0", lg ? "p-4" : "p-3")}>
      <div className="text-meta text-muted-foreground">{label}</div>
      <div className="mt-0.5 flex items-baseline gap-1 tabular-nums">
        <span className={cn("font-semibold", lg ? "text-[1.5rem]" : "text-[1.125rem]", warn && "text-warning")}>{value}</span>
        {unit && <span className="text-meta text-muted-foreground truncate">{unit}</span>}
      </div>
      <div className={cn("mt-2", lg ? "h-14" : "h-8")}>
        {line ? (
          <svg viewBox="0 0 120 32" preserveAspectRatio="none" className={cn("w-full overflow-visible", lg ? "h-14" : "h-8")}>
            <polygon points={`0,32 ${line} 120,32`} fill={color} opacity={0.12} />
            <polyline points={line} fill="none" stroke={color} strokeWidth={1.5} vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
          </svg>
        ) : (
          <div className="h-full flex items-center text-meta text-muted-foreground/60">—</div>
        )}
      </div>
      {sub && <div className="mt-1.5 text-meta text-muted-foreground tabular-nums truncate">{sub}</div>}
    </div>
  );
}

/** 服务器（`host`）或服务（`svc`）的资源曲线，加上事件点（部署、备份耗时）。 */
export function MetricsPanel({
  subject,
  kind,
  title = "资源",
  summary = false,
  summarySize = "sm",
}: {
  subject: string;
  kind: "host" | "svc";
  title?: string;
  summary?: boolean;
  summarySize?: "sm" | "lg";
}) {
  const [range, setRange] = useState<Range>("24h");
  const { data, error } = usePoll<MetricsView>(`/api/metrics?subject=${encodeURIComponent(subject)}&range=${range}`, 60000);
  const s = data?.series ?? {};
  const get = (name: string) => s[`${kind}.${name}`] ?? [];
  const last = (name: string) => get(name).at(-1)?.[1];
  const peak = (pts: Point[]) => (pts.length ? Math.max(...pts.map((p) => p[1])) : undefined);
  const span: [number, number] = data ? [data.from, data.to] : [0, 1];
  const gap = (data?.step_ms ?? 60000) * 2.5;
  const memTotal = last("mem_total");
  const diskTotal = last("disk_total");
  const deploys = s["deploy.secs"] ?? [];
  const backups = s["backup.secs"] ?? [];

  if (summary) {
    if (error) return <ErrorNote error={error} />;
    const cpuPts = get("cpu");
    const memPts = get("mem");
    const netRxPts = get("net_rx");
    const p95Pts = s["req.p95"] ?? [];
    const diskPts = get("disk");
    const cpuVal = last("cpu");
    const memVal = last("mem");
    const netVal = last("net_rx");
    const p95Val = p95Pts.at(-1)?.[1];
    const diskVal = last("disk");
    const cpuPeak = peak(cpuPts);
    const memPeak = peak(memPts);
    const memPct = memVal != null && memTotal ? Math.round((memVal / memTotal) * 100) : null;
    return (
      <div className={cn("grid grid-cols-2 gap-3", summarySize === "lg" ? "lg:grid-cols-4" : "sm:grid-cols-4")}>
        <SparkTile
          label="CPU"
          value={cpuVal != null ? cpuVal.toFixed(1) : "—"}
          unit={cpuVal != null ? "%" : undefined}
          sub={cpuPeak != null ? `峰值 ${pct(cpuPeak)}` : "近 24 小时"}
          points={cpuPts}
          max={100}
          color="var(--chart-1)"
          size={summarySize}
        />
        <SparkTile
          label="内存"
          value={memVal != null ? bytes(memVal) : "—"}
          unit={memTotal ? `/ ${bytes(memTotal)}` : undefined}
          sub={
            memPct != null && memPeak != null
              ? `${memPct}% · 峰值 ${bytes(memPeak)}`
              : memPeak != null
                ? `峰值 ${bytes(memPeak)}`
                : "近 24 小时"
          }
          points={memPts}
          color="var(--chart-2)"
          warn={memPct != null && memPct >= 80}
          size={summarySize}
        />
        <SparkTile
          label={kind === "host" ? "磁盘" : "网络"}
          value={kind === "host" ? (diskVal != null ? bytes(diskVal) : "—") : (netVal != null ? bytes(netVal) : "—")}
          unit={kind === "host" ? (diskTotal ? `/ ${bytes(diskTotal)}` : undefined) : netVal != null ? "/s" : undefined}
          sub={kind === "host" ? (diskTotal ? `共 ${bytes(diskTotal)}` : "近 24 小时") : "入站速率"}
          points={kind === "host" ? diskPts : netRxPts}
          color="var(--chart-1)"
          size={summarySize}
        />
        <SparkTile
          label="响应"
          value={p95Val != null ? (p95Val < 1000 ? p95Val.toFixed(0) : (p95Val / 1000).toFixed(1)) : "—"}
          unit={p95Val != null ? (p95Val < 1000 ? "ms" : "s") : undefined}
          sub={p95Pts.length ? "P95 延迟" : "暂无请求数据"}
          points={p95Pts}
          color="var(--chart-2)"
          size={summarySize}
        />
      </div>
    );
  }

  const resources = (
    <>
      <Chart title="CPU" span={span} gap={gap} max={kind === "host" ? 100 : undefined} format={pct} lines={[{ label: "CPU", points: get("cpu"), color: "var(--primary)" }]} />
      <Chart
        title="内存"
        note={memTotal ? `共 ${bytes(memTotal)}` : undefined}
        span={span}
        gap={gap}
        max={memTotal}
        format={bytes}
        lines={[{ label: "已用", points: get("mem"), color: "var(--primary)" }]}
      />
    </>
  );

  return (
    <>
      {title ? <SectionTitle action={<Segmented value={range} options={RANGES} onChange={setRange} />}>{title}</SectionTitle> : <div className="mb-3 flex justify-end"><Segmented value={range} options={RANGES} onChange={setRange} /></div>}
      <ErrorNote error={error} />
      <div className="grid gap-3 md:grid-cols-2">
        {resources}
        <Chart
          title="网络"
          span={span}
          gap={gap}
          format={rate}
          lines={[
            { label: "收", points: get("net_rx"), color: "var(--primary)" },
            { label: "发", points: get("net_tx"), color: "var(--success)" },
          ]}
        />
        {kind === "svc" && (s["req.qps"]?.length ?? 0) > 0 && (
          <>
            <Chart title="请求" span={span} gap={gap} format={qps} lines={[{ label: "QPS", points: s["req.qps"] ?? [], color: "var(--primary)" }]} />
            <Chart
              title="延迟"
              span={span}
              gap={gap}
              format={ms}
              lines={[
                { label: "p50", points: s["req.p50"] ?? [], color: "var(--primary)" },
                { label: "p95", points: s["req.p95"] ?? [], color: "var(--warning)" },
              ]}
            />
            <Chart title="5xx" span={span} gap={gap} format={pct} lines={[{ label: "5xx", points: s["req.err"] ?? [], color: "var(--destructive)" }]} />
          </>
        )}
        {kind === "host" ? (
          <Chart
            title="磁盘"
            note={diskTotal ? `共 ${bytes(diskTotal)}` : undefined}
            span={span}
            gap={gap}
            max={diskTotal}
            format={bytes}
            lines={[{ label: "已用", points: get("disk"), color: "var(--warning)" }]}
          />
        ) : (
          (deploys.length > 0 || backups.length > 0) && (
            <Chart
              title="耗时"
              span={span}
              gap={0}
              format={secs}
              lines={[
                { label: "部署", points: deploys, color: "var(--primary)" },
                { label: "备份", points: backups, color: "var(--warning)" },
              ].filter((l) => l.points.length > 0)}
            />
          )
        )}
      </div>
    </>
  );
}

const W = 600;
const H = 140;
const PAD = { top: 8, bottom: 18, left: 0, right: 0 };

/** 折线图：时间是横轴；相邻两点隔得比 `gap` 远就断开（agent 离线）。`gap` 为 0 时只画点（事件）。 */
export function Chart({
  title,
  note,
  lines,
  span,
  gap,
  max,
  format,
}: {
  title: string;
  note?: string;
  lines: Line[];
  span: [number, number];
  gap: number;
  max?: number;
  format: (n: number) => string;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const ref = useRef<SVGSVGElement>(null);
  const [from, to] = span;
  const top = useMemo(() => {
    const peak = Math.max(0, ...lines.flatMap((l) => l.points.map((p) => p[1])));
    return max && max > 0 ? max : peak > 0 ? peak * 1.15 : 1;
  }, [lines, max]);
  const x = (t: number) => ((t - from) / (to - from || 1)) * W;
  const y = (v: number) => PAD.top + (1 - Math.min(v, top) / top) * (H - PAD.top - PAD.bottom);
  const empty = lines.every((l) => l.points.length === 0);

  const path = (points: Point[]) => {
    let d = "";
    points.forEach(([t, v], i) => {
      const jump = i === 0 || t - points[i - 1][0] > gap;
      d += `${jump ? "M" : "L"}${x(t).toFixed(1)},${y(v).toFixed(1)}`;
    });
    return d;
  };

  // 鼠标所在时间点上每条线最近的值。
  const nearest = (points: Point[], t: number) => {
    let best: Point | null = null;
    for (const p of points) if (!best || Math.abs(p[0] - t) < Math.abs(best[0] - t)) best = p;
    return best && Math.abs(best[0] - t) <= Math.max(gap, (to - from) / 60) ? best : null;
  };
  const hoverT = hover != null ? from + (hover / W) * (to - from) : null;
  const hovered = hoverT != null ? lines.map((l) => ({ l, p: nearest(l.points, hoverT) })) : [];
  const shown = hovered.length ? hovered : lines.map((l) => ({ l, p: l.points.at(-1) ?? null }));
  const at = hovered.find((h) => h.p)?.p?.[0];

  const onMove = (e: React.PointerEvent) => {
    const r = ref.current?.getBoundingClientRect();
    if (r) setHover(((e.clientX - r.left) / r.width) * W);
  };

  return (
    <Card className="gap-0">
      <CardContent className="px-4 py-3.5">
        <div className="mb-2 flex items-baseline justify-between gap-2 text-sm">
          <span className="font-medium">
            {title}
            {note && <span className="ml-2 text-xs font-normal text-muted-foreground">{note}</span>}
          </span>
          <span className="flex gap-3 font-mono text-xs tabular-nums">
            {at != null && <span className="text-muted-foreground">{clock(at, to - from)}</span>}
            {shown.map(({ l, p }) => (
              <span key={l.label} className="flex items-center gap-1">
                {lines.length > 1 && <span className="size-2 rounded-full" style={{ background: l.color }} />}
                {lines.length > 1 && <span className="text-muted-foreground">{l.label}</span>}
                {p ? format(p[1]) : "-"}
              </span>
            ))}
          </span>
        </div>
        <svg
          ref={ref}
          viewBox={`0 0 ${W} ${H}`}
          preserveAspectRatio="none"
          className="h-32 w-full touch-none overflow-visible"
          onPointerMove={onMove}
          onPointerLeave={() => setHover(null)}
        >
          {[0.25, 0.5, 0.75].map((f) => (
            <line key={f} x1={0} x2={W} y1={y(top * f)} y2={y(top * f)} className="stroke-border" strokeDasharray="2 4" vectorEffect="non-scaling-stroke" />
          ))}
          <line x1={0} x2={W} y1={y(0)} y2={y(0)} className="stroke-border" vectorEffect="non-scaling-stroke" />
          {empty && (
            <text x={W / 2} y={H / 2} textAnchor="middle" className="fill-muted-foreground text-xs" style={{ fontSize: 12 }}>
              没有数据
            </text>
          )}
          {lines.map((l) =>
            gap > 0 ? (
              <path key={l.label} d={path(l.points)} fill="none" stroke={l.color} strokeWidth={1.5} strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
            ) : (
              l.points.map(([t, v]) => <circle key={`${l.label}${t}`} cx={x(t)} cy={y(v)} r={3} fill={l.color} vectorEffect="non-scaling-stroke" />)
            ),
          )}
          {hover != null && <line x1={hover} x2={hover} y1={PAD.top} y2={H - PAD.bottom} className="stroke-muted-foreground/50" vectorEffect="non-scaling-stroke" />}
        </svg>
        <div className="mt-1 flex justify-between font-mono text-xs text-muted-foreground">
          <span>{clock(from, to - from)}</span>
          <span>{empty ? "" : `最高 ${format(top)}`}</span>
          <span>现在</span>
        </div>
      </CardContent>
    </Card>
  );
}

function clock(ms: number, span: number): string {
  const d = new Date(ms);
  const hm = d.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });
  return span > 86400000 ? `${d.getMonth() + 1}-${d.getDate()} ${hm}` : hm;
}
