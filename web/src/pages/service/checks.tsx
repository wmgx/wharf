import { useEffect, useState } from "react";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { Field, Line, Picker, serverOptions } from "@/components/fields";
import { Panel, SaveBar, useDraft } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { DialogFooter } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { useStatus } from "@/status";
import type { ServiceSpec, ServiceView } from "@/types";

export function ServiceChecks({
  svc,
  kind,
  inDialog = false,
  onClose,
  initialMonitor,
  onSaveMonitor,
}: {
  svc: ServiceView;
  kind: "monitor" | "backup";
  inDialog?: boolean;
  onClose?: () => void;
  initialMonitor?: ServiceSpec["monitor"];
  onSaveMonitor?: (monitor: ServiceSpec["monitor"]) => void;
}) {
  const { draft, set, reset, dirty } = useDraft(
    inDialog && initialMonitor !== undefined ? { ...svc.spec, monitor: initialMonitor } : svc.spec,
  );
  const actions = useActions();
  const { status } = useStatus();
  const [expect, setExpect] = useState(draft.monitor?.expect?.toString() ?? "");
  useEffect(() => {
    setExpect((inDialog ? initialMonitor : svc.spec.monitor)?.expect?.toString() ?? "");
  }, [inDialog, initialMonitor, svc.spec.monitor]);
  const monitor = draft.monitor;
  const ports = (draft.ports ?? []).filter((p) => !p.udp);
  const servers = serverOptions((status?.servers ?? []).filter((s) => s.joined && s.name !== svc.spec.server));
  const hasData = !!svc.spec.volumes?.some((v) => !v.from_service) || "compose" in svc.spec.source;
  const updateMonitor = (patch: Partial<NonNullable<ServiceSpec["monitor"]>>) => { if (monitor) set({ monitor: { ...monitor, ...patch } }); };
  const expectNum = Number(expect.trim() || 0);
  const valid = kind !== "monitor" || !monitor || (monitor.path.startsWith("/") && Number.isInteger(expectNum) && (expectNum === 0 || expectNum >= 100 && expectNum < 600));
  if (kind === "backup" && !hasData) return null;

  const submitMonitor = () => {
    if (onSaveMonitor) {
      onSaveMonitor(draft.monitor);
      onClose?.();
      return;
    }
    onClose?.();
    actions.plan({ title: `修改 ${svc.name}`, changes: [{ op: "upsert_service", name: svc.name, spec: { ...svc.spec, monitor: draft.monitor } }] });
  };

  if (inDialog && kind === "monitor") {
    return (
      <div className="space-y-4 text-body">
        <Line label="启用每分钟 HTTP 检查" className="px-0 py-1">
          <div className="flex items-center gap-2.5">
            {!ports.length && <span className="text-meta text-muted-foreground">没有 TCP 端口</span>}
            <Switch
              checked={!!monitor}
              disabled={!ports.length}
              onCheckedChange={(checked) => set({ monitor: checked ? { path: "/" } : undefined })}
              aria-label="启用每分钟 HTTP 检查"
            />
          </div>
        </Line>
        {monitor && (
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="路径" htmlFor="service-monitor-path">
              <Input
                id="service-monitor-path"
                placeholder="/health"
                className="font-mono"
                value={monitor.path}
                onChange={(e) => updateMonitor({ path: e.target.value })}
              />
            </Field>
            <Field label="端口" htmlFor="service-monitor-port">
              <AppSelect
                id="service-monitor-port"
                ariaLabel="端口"
                className="w-full"
                value={monitor.port ?? "__default__"}
                options={[
                  { value: "__default__", label: `默认（${ports[0]?.name ?? "-"}）` },
                  ...ports.map((p) => ({ value: p.name, label: p.name })),
                ]}
                onValueChange={(v) => updateMonitor({ port: v === "__default__" ? undefined : v })}
              />
            </Field>
            <Field label="期望状态码" htmlFor="service-monitor-expect">
              <Input
                id="service-monitor-expect"
                inputMode="numeric"
                placeholder="2xx / 3xx"
                className="font-mono"
                value={expect}
                onChange={(e) => {
                  const v = e.target.value;
                  setExpect(v);
                  updateMonitor({ expect: Number(v.trim() || 0) || undefined });
                }}
              />
            </Field>
            <Field label="应答包含关键字" htmlFor="service-monitor-keyword">
              <Input
                id="service-monitor-keyword"
                placeholder="可选"
                value={monitor.keyword ?? ""}
                onChange={(e) => updateMonitor({ keyword: e.target.value || undefined })}
              />
            </Field>
          </div>
        )}
        <DialogFooter className="pt-2">
          <Button type="button" variant="outline" size="sm" onClick={onClose}>
            取消
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={!dirty(["monitor"]) || !valid}
            onClick={submitMonitor}
          >
            {onSaveMonitor ? "保存" : "预览改动"}
          </Button>
        </DialogFooter>
      </div>
    );
  }

  return <>
    {kind === "monitor" ? (<Panel className="grid gap-3 p-4">
      <label className="flex items-center gap-2 text-sm">
        <Checkbox checked={!!monitor} disabled={!ports.length} onCheckedChange={(checked) => set({ monitor: checked ? { path: "/" } : undefined })} />每分钟检查一次，连续 3 次不正常就通知</label>
      {!ports.length && <span className="text-xs text-muted-foreground">服务没有 TCP 端口，检查不了</span>}{monitor && <div className="grid gap-3 sm:grid-cols-2">
        <Field label="路径" htmlFor="service-monitor-path">
          <Input id="service-monitor-path" placeholder="/health" value={monitor.path} onChange={(e) => updateMonitor({ path: e.target.value })} />
        </Field>
        <Field label="端口" htmlFor="service-monitor-port">
          <Picker id="service-monitor-port" value={monitor.port ?? ""} options={[{ value: "", label: `默认（${ports[0]?.name ?? "-"}）` }, ...ports.map((p) => ({ value: p.name, label: p.name }))]} onChange={(v) => updateMonitor({ port: v || undefined })} />
        </Field>
        <Field label="期望状态码" htmlFor="service-monitor-expect" help="不填时 2xx、3xx 都算正常">
          <Input id="service-monitor-expect" inputMode="numeric" value={expect} onChange={(e) => { const v = e.target.value; setExpect(v); updateMonitor({ expect: Number(v.trim() || 0) || undefined }); }} />
        </Field>
        <Field label="应答里要包含" htmlFor="service-monitor-keyword" help="不填就只看状态码">
          <Input id="service-monitor-keyword" value={monitor.keyword ?? ""} onChange={(e) => updateMonitor({ keyword: e.target.value || undefined })} />
        </Field>
      </div>}
    </Panel>) : (<Panel className="p-4">
      {!servers.length && !draft.backup ? <span className="text-sm text-muted-foreground">需要另一台服务器存放备份</span> : <Field label="备份到" htmlFor="service-backup" help="每天自动备份到选中的服务器。">
        <Picker id="service-backup" placeholder={draft.backup?.to} value={draft.backup?.to ?? ""} options={[{ value: "", label: "不备份" }, ...servers]} onChange={(v) => set({ backup: v ? { ...draft.backup, to: v } : undefined })} />
      </Field>}
    </Panel>)}
    <SaveBar changed={dirty([kind]) ? [kind === "monitor" ? "健康检查" : "备份"] : []} disabled={valid ? undefined : "健康检查的路径或状态码不正确"} onReset={() => { reset(); setExpect(svc.spec.monitor?.expect?.toString() ?? ""); }} onSubmit={() => actions.plan({ title: `修改 ${svc.name}`, changes: [{ op: "upsert_service", name: svc.name, spec: { ...svc.spec, [kind]: draft[kind] } }] })} />
  </>;
}
