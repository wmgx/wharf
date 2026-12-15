import { CheckIcon, ChevronsUpDownIcon, PlusIcon, XIcon } from "lucide-react";
import { useState, type ReactNode } from "react";
import { AppSelect } from "@/components/AppSelect";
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

export function Field({ label, htmlFor, help, children }: { label?: ReactNode; htmlFor?: string; help?: ReactNode; children: ReactNode }) {
  return (
    <div className="grid content-start gap-2">
      {label && <Label htmlFor={htmlFor}>{label}</Label>}
      {children}
      {help && <p className="text-xs text-muted-foreground">{help}</p>}
    </div>
  );
}

/** 一行：左边名字，右边控件 */
export function Line({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 px-5 py-3 min-h-14">
      <span className="shrink-0 text-body">{label}</span>
      {children}
    </div>
  );
}

/** 两三个选项的分段选择。 */
export function Segmented<T extends string>({ value, options, onChange }: { value: T; options: [T, string][]; onChange: (v: T) => void }) {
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
    <div className="grid gap-2">
      {ports.map((p, i) => (
        <div className="flex flex-wrap items-end gap-2 text-meta text-muted-foreground" key={i}>
          <label className="grid min-w-28 flex-1 gap-1">
            名称
            <Input className="text-foreground" placeholder="例如 http" value={p.name} onChange={(e) => set(i, { name: toName(e.target.value) })} />
          </label>
          {!compose && (
            <label className="grid min-w-24 flex-1 gap-1">
              容器端口
              <Input type="number" className="text-foreground" value={p.container ?? ""} onChange={(e) => set(i, { container: num(e.target.value) })} />
            </label>
          )}
          <label className="grid min-w-28 flex-1 gap-1">
            宿主机端口
            <Input
              type="number"
              className="text-foreground"
              placeholder={compose ? undefined : "自动"}
              value={p.host ?? (compose ? p.container : undefined) ?? ""}
              onChange={(e) => set(i, { host: num(e.target.value), ...(compose && { container: undefined }) })}
            />
          </label>
          <label className="grid gap-1">
            协议
            <AppSelect
              ariaLabel="端口协议"
              className="h-9 w-24 shrink-0"
              value={p.udp ? "udp" : "tcp"}
              onValueChange={(v) => set(i, { udp: v === "udp" || undefined })}
              options={[
                { value: "tcp", label: "TCP" },
                { value: "udp", label: "UDP" },
              ]}
            />
          </label>
          <Button type="button" variant="ghost" size="icon" aria-label="移除端口" onClick={() => onChange(ports.filter((_, j) => j !== i))}>
            <XIcon />
          </Button>
        </div>
      ))}
      <Button type="button" variant="outline" size="sm" className="w-fit" onClick={() => onChange([...ports, { name: ports.length ? `p${ports.length + 1}` : "http" }])}>
        <PlusIcon />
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
