import { useState } from "react";
import { usePoll } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { Field, Line, monoInput } from "@/components/fields";
import { Checkbox } from "@/components/ui/checkbox";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import type { EgressPreset, EgressSpec } from "@/types";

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
  const { data } = usePoll<{ presets: EgressPreset[] }>("/api/egress", 60000);
  const { status } = useStatus();
  const presets = data?.presets ?? [];
  const exits = (status?.servers ?? [])
    .filter((s) => s.name !== server && s.settings.egress)
    .map((s) => s.name);
  const users = (status?.servers ?? [])
    .filter((s) => s.settings.via === server)
    .map((s) => s.name);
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
      <Line label="经出口出去">
        <AppSelect
          ariaLabel="经出口出去"
          value={via || "__none__"}
          onValueChange={(v) => onVia(v === "__none__" ? "" : v)}
          className="w-72 max-w-full"
          options={[
            { value: "__none__", label: "不经出口" },
            ...exits.map((n) => ({ value: n, label: `经 ${n}` })),
            ...(via && !exits.includes(via)
              ? [{ value: via, label: `经 ${via}（未开出口）` }]
              : []),
          ]}
        />
      </Line>
      <Line label="这台提供出口">
        <span className="flex items-center gap-3">
          {users.length > 0 && (
            <span className="text-meta text-muted-foreground">
              {users.join("、")} 在用
            </span>
          )}
          <Switch
            checked={Boolean(egress)}
            disabled={users.length > 0}
            onCheckedChange={(v) =>
              onEgress(v ? { presets: ["github"] } : undefined)
            }
            aria-label="这台提供出口"
          />
        </span>
      </Line>
      {egress && (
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
                <div className="flex flex-wrap gap-x-4 gap-y-2 text-body">
                  {presets.map((p) => (
                    <label
                      key={p.name}
                      className="inline-flex items-center gap-1.5 cursor-pointer"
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
      )}
    </>
  );
}
