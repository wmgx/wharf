import { useState } from "react";
import { usePoll } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { Field, Line, monoInput } from "@/components/fields";
import { Checkbox } from "@/components/ui/checkbox";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import type { EgressPreset, EgressSpec, EgressView } from "@/types";

/** 服务器设置里的出口（单行 Line 结构）：经哪台出口与是否提供出口。 */
export function EgressFields({
  server,
  egress,
  onEgress,
  via,
  onVia,
}: {
  server: string;
  egress?: EgressSpec;
  onEgress: (v: EgressSpec | undefined) => void;
  via: string;
  onVia: (v: string) => void;
}) {
  const { data } = usePoll<EgressView>("/api/egress", 60000);
  const { status } = useStatus();
  const presets = data?.presets ?? [];
  const exits = (status?.servers ?? [])
    .filter((s) => s.name !== server && s.settings.egress)
    .map((s) => s.name);
  const proxies = Object.keys(data?.proxies ?? {});
  const users = (status?.servers ?? [])
    .filter((s) => s.settings.via?.split(",").some((name) => name.trim() === server))
    .map((s) => s.name);
  if (data?.via === server) users.push("控制面");
  return (
    <>
      <Line label="经出口出去">
        <AppSelect
          ariaLabel="经出口出去"
          value={via || "__none__"}
          onValueChange={(v) => onVia(v === "__none__" ? "" : v)}
          className="w-72 max-w-full"
          options={[
            { value: "__none__", label: "不经出口" },
            ...exits.map((n) => ({ value: n, label: `经 ${n}` })),
            ...proxies.map((n) => ({ value: `proxy:${n}`, label: `经 ${n}（外部代理）` })),
            ...(via && !exits.includes(via) && !proxies.some((n) => via === `proxy:${n}`)
              ? [{ value: via, label: `经 ${via}` }]
              : []),
          ]}
        />
      </Line>
      <Line label="这台提供出口">
        <span className="flex items-center gap-3">
          {users.length > 0 && <span className="text-meta text-muted-foreground">{users.join("、")} 在用</span>}
          <Switch
            checked={Boolean(egress)}
            disabled={users.length > 0}
            onCheckedChange={(v) => onEgress(v ? { presets: ["github"] } : undefined)}
            aria-label="这台提供出口"
          />
        </span>
      </Line>
      {egress && <EgressRules egress={egress} presets={presets} onEgress={onEgress} />}
    </>
  );
}

export function EgressRules({ egress, presets, onEgress }: {
  egress: EgressSpec;
  presets: EgressPreset[];
  onEgress: (value: EgressSpec) => void;
}) {
  const [domains, setDomains] = useState((egress?.domains ?? []).join("\n"));

  const update = (patch: Partial<EgressSpec>) =>
    onEgress({ ...egress, ...patch });
  const togglePreset = (name: string, on: boolean) => {
    const cur = egress?.presets ?? [];
    update({ presets: on ? [...cur, name] : cur.filter((p) => p !== name) });
  };
  const setDomainText = (text: string) => {
    setDomains(text);
    const list = text
      .split(/[\s,]+/)
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);
    update({ domains: list.length ? list : undefined });
  };

  return (
    <>
      <Line label="全部外网流量都走">
        <Switch
          checked={Boolean(egress.all)}
          onCheckedChange={(v) => update({ all: v || undefined })}
          aria-label="全部外网流量都走"
        />
      </Line>
      {!egress.all && (
        <div className="px-5 py-4 space-y-3">
          {presets.length > 0 && (
            <div className="flex flex-wrap gap-1.5 text-body">
              {presets.map((p) => (
                <label
                  key={p.name}
                  className={cn("inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-meta", egress.presets?.includes(p.name) && "border-primary bg-accent")}
                  title={p.domains.join("\n")}
                >
                  <Checkbox
                    checked={(egress.presets ?? []).includes(p.name)}
                    onCheckedChange={(v) => togglePreset(p.name, v === true)}
                  />
                  {p.label}
                </label>
              ))}
            </div>
          )}
          <Field label="自定义域名">
            <Textarea
              rows={2}
              className={cn(monoInput, "min-h-16 h-auto py-1.5")}
              value={domains}
              placeholder={"example.com\n*.example.org"}
              onChange={(e) => setDomainText(e.target.value)}
            />
          </Field>
        </div>
      )}
    </>
  );
}
