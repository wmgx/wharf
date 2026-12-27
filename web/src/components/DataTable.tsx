import React from "react";
import { EmptyState } from "@/components/EmptyState";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

export interface Col<T> {
  key: string;
  header: React.ReactNode;
  cell: (row: T) => React.ReactNode;
  right?: boolean;
  bare?: boolean;
  className?: string;
  width?: string;
  show?: string;
  hideOnMobile?: boolean;
}

interface DataTableProps<T> {
  title?: React.ReactNode;
  actions?: React.ReactNode;
  rows: T[];
  rowKey: (row: T) => string;
  cols: Col<T>[];
  empty?: React.ReactNode;
  onRowClick?: (row: T) => void;
  fill?: boolean;
  loading?: boolean;
  maxHeightClass?: string;
}

/** 统一的"标题条 + 真表格"：桌面粘性表头，窄屏（<768px）卡片，整行可键盘访问 */
export function DataTable<T>({
  title,
  actions,
  rows,
  rowKey,
  cols,
  empty = "暂无数据",
  onRowClick,
  fill = false,
  loading = false,
  maxHeightClass = "max-h-72",
}: DataTableProps<T>) {
  const rowActions = (row: T) =>
    onRowClick && {
      tabIndex: 0,
      "data-list-key": rowKey(row),
      onClick: () => onRowClick(row),
      onKeyDown: (event: React.KeyboardEvent) => {
        if (event.target !== event.currentTarget || (event.key !== "Enter" && event.key !== " ")) return;
        event.preventDefault();
        onRowClick(row);
      },
    };
  const rowFocus = "cursor-pointer focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring";
  const skeletonCount = fill ? 6 : 4;
  return (
    <section className="space-y-2">
      {(title || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-2 min-h-7">
          <h2 className="text-body font-medium text-muted-foreground flex items-center gap-1.5">{title}</h2>
          {actions && <div className="flex items-center gap-1.5">{actions}</div>}
        </div>
      )}

      <div className="rounded-xl border bg-card overflow-clip text-body">
        {loading && rows.length === 0 ? (
          <div className={cn("p-4 space-y-2.5", fill && "h-[calc(100vh-17rem)] min-h-60")}>
            <div className="flex items-center gap-4 border-b pb-2.5">
              {cols.slice(0, 5).map((c) => (
                <Skeleton key={c.key} className="h-3.5 w-20" />
              ))}
            </div>
            {Array.from({ length: skeletonCount }, (_, i) => (
              <div key={i} className="flex items-center gap-4 py-1.5">
                {cols.slice(0, 5).map((c, j) => (
                  <Skeleton key={c.key} className={cn("h-4", j === 0 ? "w-32" : "flex-1")} />
                ))}
              </div>
            ))}
          </div>
        ) : rows.length === 0 ? (
          <div
            className={cn(
              "px-4 py-10 text-center text-muted-foreground",
              fill && "h-[calc(100vh-17rem)] min-h-60 flex items-center justify-center",
            )}
          >
            {typeof empty === "string" ? <EmptyState title={empty} /> : empty}
          </div>
        ) : (
          <>
            <div
              className={cn(
                "hidden md:block table-scroll",
                fill ? "table-fill" : cn("table-compact", maxHeightClass),
              )}
            >
              <table className="w-full text-left">
                <thead className="border-b text-meta text-muted-foreground">
                  <tr>
                    {cols.map((c) => (
                      <th
                        key={c.key}
                        className={cn("px-4 py-2.5 font-normal whitespace-nowrap", c.right && "text-right w-px", c.width, c.show)}
                      >
                        {c.header}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {rows.map((r) => (
                    <tr
                      key={rowKey(r)}
                      {...rowActions(r)}
                      className={cn("hover:bg-accent/40 transition-colors", onRowClick && rowFocus)}
                    >
                      {cols.map((c) => (
                        <td
                          key={c.key}
                          className={cn("px-4 py-3 in-[.paged-list]:py-1.5 align-middle", c.right && "text-right whitespace-nowrap", c.className, c.show)}
                        >
                          {c.cell(r)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className={cn("md:hidden divide-y overflow-y-auto", fill ? "max-h-[65dvh]" : maxHeightClass)}>
              {rows.map((r) => {
                const [first, ...rest] = cols;
                const fields = rest.filter((c) => !c.bare && !c.hideOnMobile);
                const actionsCol = rest.filter((c) => c.bare && !c.hideOnMobile);
                return (
                  <div key={rowKey(r)} {...rowActions(r)} className={cn("px-4 py-3 space-y-1.5", onRowClick && rowFocus)}>
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">{first.cell(r)}</div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {actionsCol.map((c) => (
                          <span key={c.key}>{c.cell(r)}</span>
                        ))}
                      </div>
                    </div>
                    {fields.map((c) => (
                      <div key={c.key} className="flex items-center justify-between gap-3 text-muted-foreground">
                        <span className="shrink-0 max-w-[45%]">{c.header}</span>
                        <span className="text-foreground text-right min-w-0 wrap-anywhere">{c.cell(r)}</span>
                      </div>
                    ))}
                  </div>
                );
              })}
            </div>
          </>
        )}
      </div>
    </section>
  );
}
