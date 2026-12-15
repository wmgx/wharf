import { StickyHead } from "@/components/StickyHead";
import type React from "react";
import { ChevronDown } from "lucide-react";
import { Checkbox } from "@/components/ui/checkbox";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/lib/utils";

/** 一级页面统一页头：页签在左，操作按钮在页签行右侧 */
export function PageHeader({
  title,
  meta,
  actions,
  children,
  className,
}: {
  title: React.ReactNode;
  count?: number;
  meta?: React.ReactNode;
  actions?: React.ReactNode;
  children?: React.ReactNode;
  className?: string;
}) {
  void title;
  void meta;
  const body = children ? (
    <div className={cn("relative", className)}>
      {children}
      {actions && <div className="mt-2 flex flex-wrap items-center gap-2 sm:absolute sm:right-0 sm:bottom-1.5 sm:mt-0">{actions}</div>}
    </div>
  ) : actions ? (
    <div className={cn("flex flex-wrap justify-end gap-2", className)}>{actions}</div>
  ) : null;
  return children ? <StickyHead>{body}</StickyHead> : body;
}

/** 筛选开关：选中时浅底色 */
export function FilterChip({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={cn(
        "h-8 px-2.5 rounded-md border text-body whitespace-nowrap cursor-pointer transition-colors tabular-nums",
        active
          ? "border-primary/40 bg-primary/10 text-primary font-medium"
          : "border-border bg-background text-muted-foreground hover:bg-accent hover:text-foreground"
      )}
    >
      {children}
    </button>
  );
}

/** 多选筛选下拉 */
export function MultiFilter<T extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: { value: T; label: string; count?: number }[];
  value: T[];
  onChange: (v: T[]) => void;
}) {
  const picked = options.filter((o) => value.includes(o.value));
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type="button"
          className={cn(
            "h-8 inline-flex items-center gap-1.5 rounded-md border px-2.5 text-body whitespace-nowrap cursor-pointer transition-colors",
            picked.length ? "border-primary/40 bg-primary/5 text-foreground" : "bg-background text-muted-foreground hover:text-foreground"
          )}
        >
          {picked.length ? picked.map((p) => p.label).join("、") : label}
          <ChevronDown className="size-3.5 opacity-60" />
        </button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-56 p-1 text-body">
        {options.map((o) => {
          const on = value.includes(o.value);
          return (
            <label key={o.value} className="flex items-center gap-2 rounded-md px-2 py-1.5 hover:bg-accent cursor-pointer">
              <Checkbox checked={on} onCheckedChange={(v) => onChange(v ? [...value, o.value] : value.filter((x) => x !== o.value))} />
              <span className="flex-1">{o.label}</span>
              {o.count != null && <span className="text-meta tabular-nums text-muted-foreground">{o.count}</span>}
            </label>
          );
        })}
        {value.length > 0 && (
          <button
            type="button"
            onClick={() => onChange([])}
            className="mt-1 w-full border-t px-2 pt-2 pb-1 text-left text-meta text-muted-foreground hover:text-foreground cursor-pointer"
          >
            清除
          </button>
        )}
      </PopoverContent>
    </Popover>
  );
}
