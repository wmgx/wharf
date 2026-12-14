import { useRef, useState, type ReactNode } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { AppSelect } from "@/components/AppSelect";
import { Button } from "@/components/ui/button";

// 只对已经筛选和排序的历史记录分页。
export function PagedList<T>({
  rows,
  filter = "",
  children,
}: {
  rows: T[];
  filter?: string;
  children: (items: T[]) => ReactNode;
}) {
  const root = useRef<HTMLDivElement>(null);
  const sizeChanged = useRef(false);
  const [size, setSize] = useState(10);
  const [cursor, setCursor] = useState({ filter, page: 1 });
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const page = cursor.filter === filter ? Math.min(cursor.page, pages) : 1;
  if (filter !== cursor.filter || page !== cursor.page) setCursor({ filter, page });
  const start = (page - 1) * size;
  const items = rows.slice(start, start + size);
  const go = (next: number) => {
    const scrollBox = root.current?.closest("#wharf-main-scroll") ?? root.current?.closest("main");
    const top = (scrollBox?.getBoundingClientRect().top ?? 0) + (root.current ? parseFloat(getComputedStyle(root.current).scrollMarginTop) : 0);
    if (root.current && root.current.getBoundingClientRect().top < top) {
      root.current.scrollIntoView({ block: "start" });
    }
    setCursor({ filter, page: next });
  };

  const first = Math.max(1, Math.min(page - 2, pages - 4));
  return (
    <div ref={root} tabIndex={-1} className="paged-list outline-none scroll-mt-[calc(var(--sticky-head-h,0px)+0.75rem)]">
      {children(items)}
      {rows.length > 10 && (
        <nav aria-label="列表分页" className="flex items-center justify-between flex-wrap gap-2 pt-3 text-meta text-muted-foreground tabular-nums">
          <span aria-live="polite">
            {start + 1}–{start + items.length} / 共 {rows.length} 条
          </span>
          <div className="flex items-center gap-1">
            <AppSelect
              ariaLabel="每页条数"
              className="mr-1 shadow-none h-7"
              value={String(size)}
              options={[10, 20, 50].map((n) => ({ value: String(n), label: n + " 条/页" }))}
              onValueChange={(v) => {
                if (Number(v) === size) return;
                sizeChanged.current = true;
                setSize(Number(v));
                go(1);
              }}
              onCloseAutoFocus={(event) => {
                if (!sizeChanged.current) return;
                sizeChanged.current = false;
                event.preventDefault();
                root.current?.focus({ preventScroll: true });
              }}
            />
            <Button type="button" size="icon-xs" className="max-sm:size-8" variant="ghost" aria-label="上一页" disabled={page === 1} onClick={() => go(page - 1)}>
              <ChevronLeft />
            </Button>
            <span className="sm:hidden text-foreground">
              {page} / {pages}
            </span>
            {Array.from({ length: Math.min(pages, 5) }, (_, i) => first + i).map((n) => (
              <Button
                key={n}
                type="button"
                className="hidden sm:inline-flex"
                size="icon-xs"
                variant={page === n ? "secondary" : "ghost"}
                aria-label={`第 ${n} 页`}
                aria-current={page === n ? "page" : undefined}
                onClick={() => go(n)}
              >
                {n}
              </Button>
            ))}
            <Button type="button" size="icon-xs" className="max-sm:size-8" variant="ghost" aria-label="下一页" disabled={page === pages} onClick={() => go(page + 1)}>
              <ChevronRight />
            </Button>
          </div>
        </nav>
      )}
    </div>
  );
}

/** 服务端游标分页导航条：绝不虚构总数，仅展示当前页状态与上/下一页 */
export function CursorPagedNav({
  count,
  pageSize,
  onPageSizeChange,
  hasPrev,
  hasMore,
  onPrev,
  onNext,
  pageIndex,
}: {
  count: number;
  pageSize: number;
  onPageSizeChange: (n: number) => void;
  hasPrev: boolean;
  hasMore: boolean;
  onPrev: () => void;
  onNext: () => void;
  pageIndex: number;
}) {
  if (!hasPrev && !hasMore && count <= 10) return null;
  return (
    <nav aria-label="服务端分页" className="flex items-center justify-between flex-wrap gap-2 pt-3 text-meta text-muted-foreground tabular-nums">
      <span aria-live="polite">第 {pageIndex} 页 · 本页 {count} 条{hasMore ? " · 还有更多" : ""}</span>
      <div className="flex items-center gap-1">
        <AppSelect
          ariaLabel="每页条数"
          className="mr-1 shadow-none h-7"
          value={String(pageSize)}
          options={[10, 20, 50].map((n) => ({ value: String(n), label: n + " 条/页" }))}
          onValueChange={(v) => onPageSizeChange(Number(v))}
        />
        <Button type="button" size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={!hasPrev} onClick={onPrev}>
          上一页
        </Button>
        <Button type="button" size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={!hasMore} onClick={onNext}>
          下一页
        </Button>
      </div>
    </nav>
  );
}
