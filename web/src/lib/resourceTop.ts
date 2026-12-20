import type { ImageRow, UsageKind, UsageRow } from "../types.gen";

export type UsageSortKey = "cpu" | "mem" | "memory_pct" | "net";
export type ImageSortKey = "size" | "created_at";
export type SortDir = "desc" | "asc";
export type KindFilter = "all" | UsageKind;

export interface ImageRefParts {
  primary: string;
  tag?: string;
  digest: boolean;
}

/** 拆分镜像引用，把 64 位裸 sha256 缩写为前 12 位，普通镜像拆出仓库名与标签。 */
export function formatImageRef(raw: string): ImageRefParts {
  if (/^sha256:[0-9a-f]{13,}$/i.test(raw)) {
    return { primary: raw.slice(0, 19), digest: true };
  }
  const at = raw.indexOf("@sha256:");
  if (at > 0) {
    return {
      primary: raw.slice(0, at),
      tag: `@${raw.slice(at + 1, at + 20)}`,
      digest: true,
    };
  }
  const slash = raw.lastIndexOf("/");
  const colon = raw.lastIndexOf(":");
  if (colon > slash && colon < raw.length - 1) {
    return {
      primary: raw.slice(0, colon),
      tag: raw.slice(colon),
      digest: false,
    };
  }
  return { primary: raw, digest: false };
}

function usageMetric(row: UsageRow, key: UsageSortKey): number | null {
  if (key === "net") {
    return row.net_rx == null || row.net_tx == null ? null : row.net_rx + row.net_tx;
  }
  return row[key] ?? null;
}

/** 资源排行排序：空值始终排在末尾，同值按名称和机器名稳定排序。 */
export function sortUsageRows(rows: UsageRow[], key: UsageSortKey, dir: SortDir): UsageRow[] {
  return rows.slice().sort((a, b) => {
    const av = usageMetric(a, key);
    const bv = usageMetric(b, key);
    if (av == null && bv == null) return a.name.localeCompare(b.name) || a.server.localeCompare(b.server);
    if (av == null) return 1;
    if (bv == null) return -1;
    const diff = dir === "asc" ? av - bv : bv - av;
    return diff !== 0 ? diff : a.name.localeCompare(b.name) || a.server.localeCompare(b.server);
  });
}

export function filterUsageRows(rows: UsageRow[], kind: KindFilter, query: string): UsageRow[] {
  const q = query.trim().toLowerCase();
  return rows.filter((r) => {
    if (kind !== "all" && r.kind !== kind) return false;
    if (!q) return true;
    return `${r.name} ${r.server}`.toLowerCase().includes(q);
  });
}

export interface UnusedSummary {
  entries: { server: string; bytes: number }[];
  totalBytes: number;
}

/** 汇总未引用镜像占用，过滤掉 0 字节项并按占用大小降序排列。 */
export function summarizeUnused(unused?: Record<string, number> | null): UnusedSummary {
  const entries = Object.entries(unused ?? {})
    .filter(([, bytes]) => bytes > 0)
    .map(([server, bytes]) => ({ server, bytes }))
    .sort((a, b) => b.bytes - a.bytes || a.server.localeCompare(b.server));
  const totalBytes = entries.reduce((sum, item) => sum + item.bytes, 0);
  return { entries, totalBytes };
}

/** 同一镜像可能有多个标签，只要任意标签被容器引用就不能算未引用。 */
export function inUseImageIds(images: ImageRow[]): Set<string> {
  return new Set(images.filter((r) => r.used_by.length > 0).map((r) => `${r.server}/${r.id}`));
}

export function sortImageRows(rows: ImageRow[], key: ImageSortKey, dir: SortDir): ImageRow[] {
  return rows.slice().sort((a, b) => {
    if (key === "size") {
      const diff = dir === "asc" ? a.size - b.size : b.size - a.size;
      return diff !== 0 ? diff : a.image.localeCompare(b.image) || a.server.localeCompare(b.server);
    }
    const at = a.created_at ? Date.parse(a.created_at) : Number.NaN;
    const bt = b.created_at ? Date.parse(b.created_at) : Number.NaN;
    const aValid = !Number.isNaN(at);
    const bValid = !Number.isNaN(bt);
    if (!aValid && !bValid) return b.size - a.size;
    if (!aValid) return 1;
    if (!bValid) return -1;
    const diff = dir === "asc" ? at - bt : bt - at;
    return diff !== 0 ? diff : b.size - a.size;
  });
}
