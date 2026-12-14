import { clsx, type ClassValue } from "clsx";
import { extendTailwindMerge } from "tailwind-merge";

// 让 tailwind-merge 知道 text-page/title/body/meta 是字号，不是颜色；
// 否则 cn("text-body", "text-muted-foreground") 会把字号当成冲突的颜色删掉。
const twMerge = extendTailwindMerge({
  extend: { classGroups: { "font-size": [{ text: ["page", "title", "body", "meta"] }] } },
});

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/** 在新标签页打开外部地址；没写协议时默认 https。 */
export function openExternal(url: string) {
  const full = /^https?:\/\//.test(url) ? url : `https://${url}`;
  window.open(full, "_blank", "noopener,noreferrer");
}

const CRON_DOW = ["日", "一", "二", "三", "四", "五", "六"];

/** 把 5 段 cron 转成人话；识别不了就原样返回。 */
export function humanCron(expr: string): string {
  const p = expr.trim().split(/\s+/);
  if (p.length !== 5) return expr;
  const [m, h, dom, mon, dow] = p;
  if (!/^\d+$/.test(m) || !/^\d+$/.test(h) || mon !== "*") return expr;
  const hhmm = `${h.padStart(2, "0")}:${m.padStart(2, "0")}`;
  if (dom === "*" && dow === "*") return `每天 ${hhmm}`;
  if (dom === "*" && /^\d$/.test(dow)) return `每周${CRON_DOW[Number(dow) % 7]} ${hhmm}`;
  if (/^\d+$/.test(dom) && dow === "*") return `每月 ${dom} 日 ${hhmm}`;
  return expr;
}

/** 日志/终端这类"整页主角"：高度随窗口走，吃满页头以下的可视区。 */
export const FILL_LOG = "h-[calc(100vh-22rem)] min-h-56";
export const FILL_LOG_WITH_TOOLBAR = "h-[calc(100vh-25rem)] min-h-56";

/** 5 段 cron 的下一次触发时间；最多往后找 32 天，找不到返回 null。 */
export function nextCron(expr: string, from = new Date()): Date | null {
  const p = expr.trim().split(/\s+/);
  if (p.length !== 5) return null;
  const field = (f: string, lo: number, hi: number): Set<number> | null => {
    const out = new Set<number>();
    for (const part of f.split(",")) {
      if (!/^(?:\*|\d+(?:-\d+)?)(?:\/\d+)?$/.test(part)) return null;
      const [range, stepS] = part.split("/");
      const step = stepS ? Number(stepS) : 1;
      let a = lo;
      let b = hi;
      if (range !== "*") {
        const [x, y] = range.split("-").map(Number);
        if (!Number.isInteger(x)) return null;
        a = x;
        b = y === undefined ? (stepS ? hi : x) : y;
      }
      if (a < lo || b > hi || b < a || !Number.isInteger(step) || step < 1) return null;
      for (let v = a; v <= b; v += step) out.add(v);
    }
    return out;
  };
  const [mi, ho, dom, mon, dow] = [
    field(p[0], 0, 59),
    field(p[1], 0, 23),
    field(p[2], 1, 31),
    field(p[3], 1, 12),
    field(p[4], 0, 7),
  ];
  if (!mi || !ho || !dom || !mon || !dow) return null;
  if (dow.has(7)) dow.add(0);
  const domAny = p[2] === "*";
  const dowAny = p[4] === "*";
  const t = new Date(from.getTime());
  t.setSeconds(0, 0);
  t.setMinutes(t.getMinutes() + 1);
  for (let i = 0; i < 32 * 24 * 60; i++) {
    const dayOk = domAny && dowAny ? true : domAny ? dow.has(t.getDay()) : dowAny ? dom.has(t.getDate()) : dom.has(t.getDate()) || dow.has(t.getDay());
    if (mon.has(t.getMonth() + 1) && dayOk && ho.has(t.getHours()) && mi.has(t.getMinutes())) return t;
    t.setMinutes(t.getMinutes() + 1);
  }
  return null;
}

/** 「今天 04:00」「明天 04:00」「周一 05:00」「12-08 04:00」 */
export function humanWhen(d: Date, now = new Date()): string {
  const hm = `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
  const day0 = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const diff = Math.round((new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime() - day0) / 86400000);
  if (diff === 0) return `今天 ${hm}`;
  if (diff === 1) return `明天 ${hm}`;
  if (diff < 7) return `${"周日 周一 周二 周三 周四 周五 周六".split(" ")[d.getDay()]} ${hm}`;
  return `${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")} ${hm}`;
}
