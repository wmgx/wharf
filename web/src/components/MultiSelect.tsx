import { useMemo, useRef, useState } from "react";
import { Check, Search, X } from "lucide-react";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/lib/utils";

/** 可搜索多选：展示全部候选项，不截断 */
export function MultiSelect({
  value,
  onChange,
  options,
  placeholder = "无",
  ariaLabel,
}: {
  value: string[];
  onChange: (v: string[]) => void;
  options: { value: string; label: string }[];
  placeholder?: string;
  ariaLabel?: string;
}) {
  const ref = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const shown = useMemo(
    () => options.filter((o) => `${o.label} ${o.value}`.toLowerCase().includes(q.trim().toLowerCase())),
    [options, q]
  );
  const toggle = (v: string) => onChange(value.includes(v) ? value.filter((x) => x !== v) : [...value, v]);
  const changeOpen = (next: boolean) => {
    setOpen(next);
    if (!next) setQ("");
  };

  return (
    <Popover open={open} onOpenChange={changeOpen}>
      <PopoverTrigger asChild>
        <button
          ref={ref}
          type="button"
          role="combobox"
          aria-expanded={open}
          aria-label={ariaLabel}
          className="flex min-h-9 w-full items-center rounded-md border border-input bg-card px-2 py-1 text-left text-sm shadow-xs hover:bg-accent/40 cursor-pointer"
        >
          <span className="flex min-w-0 flex-1 flex-wrap gap-1">
            {value.length === 0 && <span className="px-1 text-muted-foreground">{placeholder}</span>}
            {value.map((v) => (
              <span key={v} className="inline-flex h-6 items-center gap-1 rounded bg-accent px-1.5 text-xs">
                {options.find((o) => o.value === v)?.label ?? v}
                <X
                  className="size-3 text-muted-foreground hover:text-foreground"
                  aria-label="移除"
                  onClick={(e) => {
                    e.stopPropagation();
                    toggle(v);
                  }}
                />
              </span>
            ))}
          </span>
        </button>
      </PopoverTrigger>
      <PopoverContent
        container={ref.current?.closest<HTMLElement>('[role="dialog"]')}
        align="start"
        sideOffset={4}
        className="w-[var(--radix-popover-trigger-width)] p-1"
        onKeyDown={(event) => {
          if (event.key !== "Escape") return;
          event.preventDefault();
          event.stopPropagation();
          changeOpen(false);
        }}
      >
        <div className="relative mb-1">
          <Search className="pointer-events-none absolute left-2 top-1/2 size-3 -translate-y-1/2 text-muted-foreground" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            aria-label="搜索选项"
            placeholder="搜索"
            className="h-7 w-full rounded border bg-background pl-6 pr-2 text-body focus:outline-none focus:ring-1 focus:ring-ring"
          />
        </div>
        <div className="max-h-60 space-y-0.5 overflow-y-auto">
          {shown.length === 0 && <div className="px-2 py-3 text-center text-meta text-muted-foreground">无匹配项</div>}
          {shown.map((o) => (
            <button
              key={o.value}
              type="button"
              aria-pressed={value.includes(o.value)}
              onClick={() => toggle(o.value)}
              className={cn(
                "flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-body hover:bg-accent/60 cursor-pointer",
                value.includes(o.value) && "bg-accent/50"
              )}
            >
              <span className="truncate">{o.label}</span>
              <Check className={cn("size-3.5 shrink-0 text-primary", value.includes(o.value) ? "opacity-100" : "opacity-0")} />
            </button>
          ))}
        </div>
      </PopoverContent>
    </Popover>
  );
}
