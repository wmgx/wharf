import { useMemo, useRef, useState } from "react";
import { Check, ChevronDown, Search } from "lucide-react";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/lib/utils";

export interface SelectOption {
  value: string;
  label: string;
  hint?: string;
  disabled?: boolean;
}

interface AppSelectProps {
  value: string;
  onValueChange: (value: string) => void;
  options: SelectOption[];
  placeholder?: string;
  disabled?: boolean;
  searchable?: boolean;
  className?: string;
  contentClassName?: string;
  ariaLabel?: string;
  id?: string;
  onCloseAutoFocus?: (event: Event) => void;
}

/** 统一 shadcn 风格下拉选择组件，浮于弹窗之上，支持 Esc 仅关闭自身并恢复焦点 */
export function AppSelect({
  value,
  onValueChange,
  options,
  placeholder = "请选择",
  disabled = false,
  searchable,
  className,
  contentClassName,
  ariaLabel,
  id,
  onCloseAutoFocus,
}: AppSelectProps) {
  const triggerRef = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");

  const showSearch = searchable ?? options.length >= 9;
  const selected = options.find((o) => o.value === value);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return options;
    return options.filter(
      (o) =>
        o.label.toLowerCase().includes(q) ||
        o.value.toLowerCase().includes(q) ||
        (o.hint && o.hint.toLowerCase().includes(q))
    );
  }, [options, query]);

  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        if (disabled) return;
        setOpen(next);
        if (!next) setQuery("");
      }}
    >
      <PopoverTrigger asChild>
        <button
          ref={triggerRef}
          id={id}
          type="button"
          role="combobox"
          aria-expanded={open}
          aria-label={ariaLabel}
          disabled={disabled}
          className={cn(
            "inline-flex items-center justify-between gap-2 h-8 px-2.5 rounded-md border border-input bg-background text-xs text-foreground shadow-2xs transition-colors hover:bg-accent/40 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer",
            className
          )}
        >
          <span className={cn("truncate text-left", !selected && "text-muted-foreground")}>
            {selected ? selected.label : placeholder}
          </span>
          <ChevronDown className="size-3.5 text-muted-foreground shrink-0" />
        </button>
      </PopoverTrigger>
      <PopoverContent
        onCloseAutoFocus={onCloseAutoFocus}
        container={triggerRef.current?.closest<HTMLElement>('[role="dialog"]')}
        align="start"
        sideOffset={4}
        className={cn("p-1 w-auto min-w-[var(--radix-popover-trigger-width)] max-w-xs", contentClassName)}
      >
        {showSearch && (
          <div className="relative mb-1">
            <Search className="size-3 text-muted-foreground absolute left-2 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="筛选选项…"
              aria-label="筛选选项"
              className="w-full h-7 pl-6 pr-2 rounded border bg-background text-xs focus:outline-none focus:ring-1 focus:ring-ring"
            />
          </div>
        )}
        <div className="max-h-60 overflow-y-auto space-y-0.5">
          {filtered.length === 0 ? (
            <div className="px-2 py-3 text-center text-[11px] text-muted-foreground">无匹配项</div>
          ) : (
            filtered.map((opt) => {
              const active = opt.value === value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  disabled={opt.disabled}
                  onClick={() => {
                    onValueChange(opt.value);
                    setOpen(false);
                    setQuery("");
                  }}
                  className={cn(
                    "w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded text-xs text-left transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed",
                    active ? "bg-accent text-foreground font-medium" : "hover:bg-accent/60 text-foreground"
                  )}
                >
                  <span className="truncate">
                    <span>{opt.label}</span>
                    {opt.hint && <span className="ml-1.5 text-[11px] text-muted-foreground">{opt.hint}</span>}
                  </span>
                  <Check className={cn("size-3.5 shrink-0 text-primary", active ? "opacity-100" : "opacity-0")} />
                </button>
              );
            })
          )}
        </div>
      </PopoverContent>
    </Popover>
  );
}
