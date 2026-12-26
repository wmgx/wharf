import { CheckIcon, ChevronsUpDownIcon, PlusIcon, Trash2Icon, XIcon } from "lucide-react";
import { useState, type ReactNode } from "react";
import { SecretVarInput } from "@/components/SecretVarInput";
import { Button } from "@/components/ui/button";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/lib/utils";
import { formatEnv, nameFromImage, nameFromRepo, parseEnv, portsFor, portsValid, toName } from "@/lib/serviceFields";
import type { PortSpec, ServerView } from "@/types";
import { Dot, serverText, serverTone, type Tone } from "./common";

export { formatEnv, nameFromImage, nameFromRepo, parseEnv, portsFor, portsValid, toName };

/** 单行表单输入通用样式 */
export const monoInput = "h-8 font-mono text-body";

export function Field({ label, htmlFor, help, note, className, children }: { label?: ReactNode; htmlFor?: string; help?: ReactNode; note?: ReactNode; className?: string; children: ReactNode }) {
  return (
    <div className={cn("grid content-start gap-1.5 min-w-0", className)}>
      {(label || note) && (
        <div className="flex items-baseline justify-between gap-2">
          {label ? <Label htmlFor={htmlFor}>{label}</Label> : <span />}
          {note && <span className="text-meta text-muted-foreground tabular-nums">{note}</span>}
        </div>
      )}
      {children}
      {help && <p className="text-xs text-muted-foreground">{help}</p>}
    </div>
  );
}

/** 键值对列表：一行一对，可选右上角操作 */
export function KvRows({
  rows,
  onChange,
  keyPlaceholder,
  valuePlaceholder,
  compact,
  secretRefs,
  title,
  actions,
  addLabel = "添加",
  emptyText,
}: {
  rows: { key: string; value: string }[];
  onChange: (rows: { key: string; value: string }[]) => void;
  keyPlaceholder: string;
  valuePlaceholder: string;
  compact?: boolean;
  secretRefs?: boolean;
  title?: ReactNode;
  actions?: ReactNode;
  addLabel?: string;
  emptyText?: string;
}) {
  const kw = compact ? "w-28" : "w-44 sm:w-56";
  const edit = (i: number, patch: Partial<{ key: string; value: string }>) =>
    onChange(rows.map((x, j) => (j === i ? { ...x, ...patch } : x)));
  return (
    <div className="space-y-2 text-body">
      {(title || actions || addLabel) && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-medium">{title}</span>
          <span className="flex flex-wrap items-center gap-1.5">
            {actions}
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-muted-foreground"
              onClick={() => onChange([...rows, { key: "", value: "" }])}
            >
              <PlusIcon className="size-3.5" />
              {addLabel}
            </Button>
          </span>
        </div>
      )}
      {rows.map((r, i) => (
        <div key={i} className="flex items-center gap-2">
          <Input
            value={r.key}
            placeholder={keyPlaceholder}
            onChange={(e) => edit(i, { key: e.target.value })}
            className={cn(monoInput, kw, "shrink-0")}
          />
          {secretRefs ? (
            <SecretVarInput
              value={r.value}
              placeholder={valuePlaceholder}
              onChange={(v) => edit(i, { value: v })}
            />
          ) : (
            <Input
              value={r.value}
              placeholder={valuePlaceholder}
              onChange={(e) => edit(i, { value: e.target.value })}
              className={monoInput}
            />
          )}
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            aria-label="删除"
            onClick={() => onChange(rows.filter((_, j) => j !== i))}
          >
            <Trash2Icon className="size-3.5 text-muted-foreground" />
          </Button>
        </div>
      ))}
      {rows.length === 0 && emptyText && (
        <div className="text-meta text-muted-foreground">{emptyText}</div>
      )}
    </div>
  );
}

/** 3 列资源上限输入（内存 / CPU / 进程数） */
export function LimitsFields({
  value,
  onChange,
  peakMem,
  peakCpu,
  disabled,
}: {
  value: { memory: string; cpu: string; pids: string };
  onChange: (field: "memory" | "cpu" | "pids", val: string) => void;
  peakMem?: string;
  peakCpu?: string;
  disabled?: boolean;
}) {
  const bad = (v: string, min: number, int: boolean) =>
    v.trim() !== "" && (!Number.isFinite(Number(v)) || Number(v) < min || (int && !Number.isInteger(Number(v))));
  return (
    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
      <Field label="内存 MB" htmlFor="service-memory" note={peakMem ? `近 7 天最高 ${peakMem}` : undefined}>
        <Input
          id="service-memory"
          value={value.memory}
          disabled={disabled}
          onChange={(e) => onChange("memory", e.target.value)}
          placeholder="不限"
          className={cn(monoInput, bad(value.memory, 32, true) && "border-destructive")}
        />
      </Field>
      <Field label="CPU 核" htmlFor="service-cpu" note={peakCpu ? `近 7 天最高 ${peakCpu}` : undefined}>
        <Input
          id="service-cpu"
          value={value.cpu}
          disabled={disabled}
          onChange={(e) => onChange("cpu", e.target.value)}
          placeholder="不限"
          className={cn(monoInput, bad(value.cpu, 0.01, false) && "border-destructive")}
        />
      </Field>
      <Field label="进程数" htmlFor="service-pids">
        <Input
          id="service-pids"
          value={value.pids}
          disabled={disabled}
          onChange={(e) => onChange("pids", e.target.value)}
          placeholder="不限"
          className={cn(monoInput, bad(value.pids, 1, true) && "border-destructive")}
        />
      </Field>
    </div>
  );
}

/** 一行：左边名字，右边控件 */
export function Line({ label, children, className }: { label: ReactNode; children: ReactNode; className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-center justify-between gap-x-3 gap-y-2 px-5 py-3 min-h-14", className)}>
      <span className="shrink-0 text-body">{label}</span>
      {children}
    </div>
  );
}

/** 两三个选项的分段选择。 */
export function Segmented<T extends string>({ value, options, onChange }: { value: T; options: [T, ReactNode][]; onChange: (v: T) => void }) {
  return (
    <div className="inline-flex max-w-full overflow-x-auto no-scrollbar rounded-lg bg-muted p-0.5 text-body">
      {options.map(([v, label]) => (
        <button
          key={v}
          type="button"
          aria-pressed={value === v}
          onClick={() => onChange(v)}
          className={cn(
            "shrink-0 whitespace-nowrap rounded-md px-3 py-1 transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
            value === v ? "bg-card font-medium text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
          )}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

const num = (v: string) => (v === "" ? undefined : Number(v));

export function PortsEditor({ ports, onChange, compose = false }: { ports: PortSpec[]; onChange: (p: PortSpec[]) => void; compose?: boolean }) {
  const set = (i: number, patch: Partial<PortSpec>) => onChange(ports.map((p, j) => (j === i ? { ...p, ...patch } : p)));
  return (
    <div className="space-y-2">
      {ports.length > 0 && (
        <div
          className={cn(
            "hidden sm:grid gap-2 text-meta text-muted-foreground",
            compose ? "grid-cols-[8rem_8rem_3rem_2rem]" : "grid-cols-[8rem_8rem_8rem_3rem_2rem]",
          )}
        >
          <span>名称</span>
          {!compose && <span>容器端口</span>}
          <span>宿主机端口</span>
          <span>UDP</span>
          <span />
        </div>
      )}
      {ports.map((p, i) => (
        <div
          key={i}
          className={cn(
            "grid grid-cols-2 gap-2 items-center",
            compose ? "sm:grid-cols-[8rem_8rem_3rem_2rem]" : "sm:grid-cols-[8rem_8rem_8rem_3rem_2rem]",
          )}
        >
          <Input
            className="h-8 font-mono text-body"
            placeholder="例如 http"
            value={p.name}
            onChange={(e) => set(i, { name: toName(e.target.value) })}
          />
          {!compose && (
            <Input
              type="number"
              className="h-8 font-mono text-body"
              placeholder="80"
              value={p.container ?? ""}
              onChange={(e) => set(i, { container: num(e.target.value) })}
            />
          )}
          <Input
            type="number"
            className="h-8 font-mono text-body"
            placeholder={compose ? "" : "自动"}
            value={p.host ?? (compose ? p.container : undefined) ?? ""}
            onChange={(e) => set(i, { host: num(e.target.value), ...(compose && { container: undefined }) })}
          />
          <label className="inline-flex items-center gap-1.5 text-meta text-muted-foreground cursor-pointer sm:justify-center">
            <input
              type="checkbox"
              aria-label="UDP"
              checked={Boolean(p.udp)}
              onChange={(e) => set(i, { udp: e.target.checked || undefined })}
              className="size-3.5 accent-primary rounded"
            />
            <span className="sm:hidden">UDP</span>
          </label>
          <Button type="button" variant="ghost" size="icon-xs" aria-label="移除端口" onClick={() => onChange(ports.filter((_, j) => j !== i))}>
            <XIcon className="size-3.5 text-muted-foreground" />
          </Button>
        </div>
      ))}
      <Button type="button" variant="outline" size="sm" className="w-fit h-7 text-meta" onClick={() => onChange([...ports, { name: ports.length ? `p${ports.length + 1}` : "http" }])}>
        <PlusIcon className="size-3.5" />
        端口
      </Button>
    </div>
  );
}

interface Option {
  value: string;
  label: string;
  tone?: Tone;
  hint?: string;
  disabled?: boolean;
}

/** 可以输入筛选的下拉选择。 */
export function Picker({ id, value, options, onChange, placeholder }: { id?: string; value: string; options: Option[]; onChange: (v: string) => void; placeholder?: string }) {
  const [open, setOpen] = useState(false);
  const current = options.find((o) => o.value === value);
  return (
    // modal：放在抽屉或对话框里时，弹层自己也要能接收点击。
    <Popover open={open} onOpenChange={setOpen} modal>
      <PopoverTrigger asChild>
        <Button id={id} variant="outline" role="combobox" aria-expanded={open} className="w-full justify-between font-normal">
          {current ? (
            <span className="flex min-w-0 items-center gap-2">
              {current.tone && <Dot tone={current.tone} />}
              <span className="truncate">{current.label}</span>
              {current.hint && <span className="text-xs text-muted-foreground">{current.hint}</span>}
            </span>
          ) : (
            <span className="text-muted-foreground">{placeholder ?? "选择…"}</span>
          )}
          <ChevronsUpDownIcon className="opacity-50" />
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-(--radix-popover-trigger-width) p-0" align="start">
        <Command>
          <CommandInput placeholder="输入筛选…" />
          <CommandList>
            <CommandEmpty>没有匹配的选项</CommandEmpty>
            <CommandGroup>
              {options.map((o) => (
                <CommandItem
                  key={o.value}
                  value={`${o.label} ${o.hint ?? ""}`}
                  disabled={o.disabled}
                  onSelect={() => {
                    onChange(o.value);
                    setOpen(false);
                  }}
                >
                  {o.tone && <Dot tone={o.tone} />}
                  <span>{o.label}</span>
                  {o.hint && <span className="text-xs text-muted-foreground">{o.hint}</span>}
                  <CheckIcon className={cn("ml-auto", o.value === value ? "opacity-100" : "opacity-0")} />
                </CommandItem>
              ))}
            </CommandGroup>
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  );
}

export function serverOptions(servers: ServerView[]): Option[] {
  return [...servers]
    .sort((a, b) => Number(b.online) - Number(a.online))
    .map((s) => ({ value: s.name, label: s.name, tone: serverTone(s), hint: serverText(s) }));
}

/** 域名建议：已有域名的后缀 + 厂商账号里的 zone。 */
export function DomainChips({ suggestions, onPick }: { suggestions: string[]; onPick: (s: string) => void }) {
  if (!suggestions.length) return null;
  return (
    <div className="flex flex-wrap gap-1.5">
      {suggestions.map((s) => (
        <button
          type="button"
          key={s}
          onClick={() => onPick(s)}
          className="h-6 rounded-full border px-2.5 font-mono text-xs text-muted-foreground transition-colors hover:border-primary hover:bg-primary/5 hover:text-primary"
        >
          {s}
        </button>
      ))}
    </div>
  );
}
