import { BracesIcon } from "lucide-react";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { usePoll } from "@/api";
import { Input } from "@/components/ui/input";
import { Popover, PopoverAnchor, PopoverContent } from "@/components/ui/popover";
import { cn } from "@/lib/utils";
import type { SecretView } from "@/types";

interface RefCandidate {
  token: string;
  label: string;
  kind: "密钥" | "变量";
}

function queryBeforeCaret(value: string): string | null {
  const m = /\[\[([^\]\s]*)$/.exec(value);
  return m ? m[1] : null;
}

/** 支持输入 `[[` 或点击 `{}` 按钮插入密钥与全局变量引用的单行输入框。 */
export function SecretVarInput({
  value,
  onChange,
  ariaLabel,
  placeholder,
  className,
  onlySecrets = false,
}: {
  value: string;
  onChange: (value: string) => void;
  ariaLabel?: string;
  placeholder?: string;
  className?: string;
  onlySecrets?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  // 与动作弹窗一致，未校验的输入不写入 HTML 属性。
  useLayoutEffect(() => {
    if (inputRef.current && inputRef.current.value !== value) inputRef.current.value = value;
  }, [value]);

  const { data: secrets } = usePoll<SecretView[]>("/api/secrets", 60000);
  const { data: vars } = usePoll<SecretView[]>(onlySecrets ? null : "/api/vars", 60000);

  const candidates = useMemo<RefCandidate[]>(() => {
    const out: RefCandidate[] = (secrets ?? [])
      .filter((s) => !s.managed)
      .map((s) => ({ token: `[[${s.name}]]`, label: s.name, kind: "密钥" }));
    if (!onlySecrets) {
      for (const v of vars ?? []) {
        out.push({ token: `[[var:${v.name}]]`, label: v.name, kind: "变量" });
      }
    }
    return out;
  }, [secrets, vars, onlySecrets]);

  const term = useMemo(() => (queryBeforeCaret(value) ?? "").toLowerCase(), [value]);
  const filtered = useMemo(
    () =>
      term
        ? candidates.filter(
            (c) => c.label.toLowerCase().includes(term) || c.token.toLowerCase().includes(term),
          )
        : candidates,
    [candidates, term],
  );

  const insertToken = (token: string) => {
    const replaced = value.replace(/\[\[[^\]\s]*$/, "");
    const next = replaced !== value ? `${replaced}${token}` : value ? `${value}${token}` : token;
    onChange(next);
    setOpen(false);
    inputRef.current?.focus();
  };

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <div className="relative flex-1 min-w-0">
        <PopoverAnchor asChild>
          <Input
            ref={inputRef}
            aria-label={ariaLabel}
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => {
              const next = e.target.value;
              onChange(next);
              if (queryBeforeCaret(next) !== null) {
                setOpen(true);
                setActiveIdx(0);
              } else if (!next) {
                setOpen(false);
              }
            }}
            onKeyDown={(e) => {
              if (!open || filtered.length === 0) return;
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIdx((i) => (i + 1) % filtered.length);
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIdx((i) => (i - 1 + filtered.length) % filtered.length);
              } else if (e.key === "Enter") {
                e.preventDefault();
                insertToken(filtered[activeIdx].token);
              } else if (e.key === "Escape") {
                setOpen(false);
              }
            }}
            onBlur={() => setTimeout(() => setOpen(false), 160)}
            placeholder={placeholder}
            className={cn("h-8 pr-8 font-mono text-body", className)}
          />
        </PopoverAnchor>
        <button
          type="button"
          title="插入密钥或全局变量"
          onMouseDown={(e) => {
            e.preventDefault();
            setOpen((v) => !v);
            setActiveIdx(0);
          }}
          className="absolute right-1.5 top-1/2 -translate-y-1/2 size-5 rounded hover:bg-accent text-muted-foreground hover:text-foreground inline-flex items-center justify-center cursor-pointer"
        >
          <BracesIcon className="size-3.5" />
        </button>

        <PopoverContent
          container={inputRef.current?.closest<HTMLElement>('[role="dialog"]')}
          align="start"
          sideOffset={4}
          onOpenAutoFocus={(e) => e.preventDefault()}
          onCloseAutoFocus={(e) => e.preventDefault()}
          className="w-auto min-w-[max(var(--radix-popover-trigger-width),18rem)] max-w-lg p-1 max-h-56 overflow-y-auto text-xs"
        >
          {filtered.length === 0 ? (
            <div className="px-2 py-2 text-muted-foreground">暂无可用密钥或变量</div>
          ) : (
            <div>
              <div className="px-2 py-1 text-[10px] text-muted-foreground border-b mb-1">
                ↑↓ 选择 · 回车插入
              </div>
              {filtered.map((item, idx) => (
                <button
                  key={item.token}
                  type="button"
                  onMouseDown={(e) => {
                    e.preventDefault();
                    insertToken(item.token);
                  }}
                  className={cn(
                    "w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded text-left cursor-pointer",
                    idx === activeIdx ? "bg-accent text-foreground" : "hover:bg-accent/60",
                  )}
                >
                  <span className="font-mono truncate">{item.label}</span>
                  <span className="text-[11px] text-muted-foreground shrink-0">{item.kind}</span>
                </button>
              ))}
            </div>
          )}
        </PopoverContent>
      </div>
    </Popover>
  );
}
