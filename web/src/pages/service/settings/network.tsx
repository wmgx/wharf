import { PlusIcon, Trash2Icon } from "lucide-react";
import { FORM_SECTION } from "@/components/AnchorSettingsLayout";
import { AppSelect } from "@/components/AppSelect";
import { SectionTitle } from "@/components/common";
import { Line, Segmented, monoInput, toName } from "@/components/fields";
import { Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import type { PortSpec, ServiceSpec } from "@/types";
import { portNum } from "./helpers";

export const NetworkSection = ({
  draft, set, isCompose, ports, updatePorts, serverLanAddrs,
}: {
  draft: ServiceSpec;
  set: (p: Partial<ServiceSpec>) => void;
  isCompose: boolean;
  ports: PortSpec[];
  updatePorts: (next: PortSpec[]) => void;
  serverLanAddrs: string[];
}) => (
  <section id="svc-sec-net" className={FORM_SECTION}>
    <SectionTitle
      action={
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="text-muted-foreground"
          onClick={() =>
            updatePorts([
              ...ports,
              { name: ports.length ? `p${ports.length + 1}` : "http" },
            ])
          }
        >
          <PlusIcon className="size-3.5" />
          端口
        </Button>
      }
    >
      端口与网络
    </SectionTitle>
    <Panel className="divide-y text-body">
      {ports.length > 0 && (
        <div className="px-5 py-4 space-y-2">
          <div
            className={cn(
              "hidden sm:grid gap-2 text-meta text-muted-foreground",
              isCompose
                ? "grid-cols-[9rem_9rem_3rem_2rem]"
                : "grid-cols-[9rem_9rem_9rem_3rem_2rem]",
            )}
          >
            <span>名称</span>
            {!isCompose && <span>容器端口</span>}
            <span>宿主机端口</span>
            <span>UDP</span>
            <span />
          </div>
          {ports.map((p, i) => {
            const setP = (patch: Partial<PortSpec>) =>
              updatePorts(
                ports.map((x, j) => (j === i ? { ...x, ...patch } : x)),
              );
            const dup = ports.filter((x) => x.name === p.name).length > 1;
            return (
              <div
                key={i}
                className={cn(
                  "grid grid-cols-2 gap-2 items-center",
                  isCompose
                    ? "sm:grid-cols-[9rem_9rem_3rem_2rem]"
                    : "sm:grid-cols-[9rem_9rem_9rem_3rem_2rem]",
                )}
              >
                <Input
                  value={p.name}
                  placeholder="http"
                  onChange={(e) => setP({ name: toName(e.target.value) })}
                  className={cn(monoInput, (!p.name || dup) && "border-destructive")}
                />
                {!isCompose && (
                  <Input
                    type="number"
                    value={p.container ?? ""}
                    placeholder="8080"
                    onChange={(e) => setP({ container: portNum(e.target.value) })}
                    className={cn(monoInput, p.container == null && "border-destructive")}
                  />
                )}
                <Input
                  type="number"
                  value={p.host ?? (isCompose ? p.container : undefined) ?? ""}
                  placeholder={isCompose ? "" : "自动"}
                  onChange={(e) =>
                    setP({
                      host: portNum(e.target.value),
                      ...(isCompose && { container: undefined }),
                    })
                  }
                  className={cn(monoInput, isCompose && p.host == null && "border-destructive")}
                />
                <Checkbox
                  checked={Boolean(p.udp)}
                  onCheckedChange={(v) => setP({ udp: v === true || undefined })}
                  aria-label="UDP"
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  aria-label="移除端口"
                  onClick={() => updatePorts(ports.filter((_, j) => j !== i))}
                >
                  <Trash2Icon className="size-3.5 text-muted-foreground" />
                </Button>
              </div>
            );
          })}
        </div>
      )}

      {!isCompose && (
        <div className="px-5 py-3 space-y-2">
          <div className="flex items-center justify-between gap-3 min-h-8">
            <span className="text-body">局域网地址</span>
            <Segmented
              value={draft.lan == null ? "inherit" : String(draft.lan)}
              onChange={(v) =>
                set({
                  lan: v === "inherit" ? undefined : v === "true",
                })
              }
              options={[
                ["inherit", "跟服务器"],
                ["true", "必绑"],
                ["false", "不绑"],
              ]}
            />
          </div>
          {draft.lan !== false && serverLanAddrs.length > 0 && (
            <div className="flex flex-wrap justify-end gap-1.5 font-mono text-meta text-muted-foreground">
              {serverLanAddrs.map((ip) => (
                <span key={ip} className="rounded border px-1.5">
                  {ip}
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      <Line label="外网出口">
        <AppSelect
          ariaLabel="外网出口"
          value={draft.use_egress ? "default" : "off"}
          onValueChange={(v) => set({ use_egress: v === "default" ? true : undefined })}
          className="w-48"
          options={[
            { value: "off", label: "不走出口" },
            { value: "default", label: "经服务器默认出口" },
          ]}
        />
      </Line>
    </Panel>
  </section>
);
