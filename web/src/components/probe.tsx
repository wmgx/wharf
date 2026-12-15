import { Tip } from "@/components/kit";
import { Dot, ago } from "@/components/common";
import type { ProbeView } from "@/types";

/** 安全格式化探测时间，无效或缺失返回 null。 */
function formatProbeIso(at: unknown): string | null {
  if (typeof at !== "string" && typeof at !== "number") return null;
  const d = new Date(at);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/** 域名行只显示状态，探测原文留在悬停提示中。 */
export function Probe({ probe }: { probe?: ProbeView }) {
  if (!probe) return null;
  const tone = probe.ok ? "ok" : probe.fails >= 3 ? "bad" : "warn";
  const detail = probe.detail ?? (probe.ok ? "正常" : "异常");
  const text = probe.ok
    ? detail
    : `${detail}${probe.fails > 1 ? `（连续 ${probe.fails} 次）` : ""}`;
  const cert =
    probe.cert_days === undefined ? "" : ` · 证书剩 ${probe.cert_days} 天`;
  const iso = formatProbeIso(probe.at);
  const when = iso ? `${ago(iso)}探测：` : "探测：";
  return (
    <Tip text={<span className="block max-w-[min(28rem,calc(100vw-2rem))] break-words">{`${when}${text}${cert}`}</span>}><span className="inline-flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground">
      <Dot tone={tone} />
      <span className={probe.fails >= 3 && !probe.ok ? "text-destructive" : undefined}>
        {probe.ok ? "能打开" : "打不开"}
      </span>
    </span></Tip>
  );
}
