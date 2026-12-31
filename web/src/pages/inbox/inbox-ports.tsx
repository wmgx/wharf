import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { SheetFooter } from "@/components/ui/sheet";
import { portKey, programName, reachText, setPortAck, unconfirmed, useExposures } from "@/lib/exposure";

export function InboxPorts({ servers, onClose, onRefresh }: {
  servers: string[];
  onClose: () => void;
  onRefresh: () => void;
}) {
  const { views, failed, refresh } = useExposures(servers);
  const [checked, setChecked] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const rows = [...(views ?? [])].flatMap(([server, view]) =>
    view.ports.filter(unconfirmed).map((p) => ({
      server, p, port: portKey(p), id: `${server}/${portKey(p)}`,
    })),
  );
  const selected = rows.filter((r) => checked.includes(r.id));

  async function confirm() {
    setBusy(true);
    const batches = new Map<string, string[]>();
    for (const { server, port } of selected) {
      const ports = batches.get(server) ?? [];
      if (!ports.includes(port)) ports.push(port);
      batches.set(server, ports);
    }
    const errors = await setPortAck(batches, true, () => { refresh(); onRefresh(); });
    setBusy(false);
    if (!errors.length && !failed.length) onClose();
    else setChecked(selected.filter((r) => errors.includes(r.server)).map((r) => r.id));
  }

  return <>
    <div className="flex-1 overflow-y-auto px-5 py-4 space-y-2 text-sm">
      {failed.length > 0 && <p className="text-destructive wrap-anywhere">
        {failed.join("、")} 读取失败 <Button variant="ghost" size="xs" onClick={refresh}>重试</Button>
      </p>}
      {!views ? "读取中…" : !rows.length ? (!failed.length && "没有待确认的端口") : <>
        <label className="flex items-center gap-2 text-xs text-muted-foreground">
          <Checkbox checked={!selected.length ? false : selected.length === rows.length ? true : "indeterminate"}
            disabled={busy} onCheckedChange={(v) => setChecked(v ? rows.map((r) => r.id) : [])} />
          全选（{rows.length}）
        </label>
        <div className="rounded-lg border divide-y text-sm">
          {rows.map(({ server, p, port, id }) => (
            <label key={`${id}/${p.addr}`} className="px-3 py-2.5 flex items-start gap-3 hover:bg-accent/40">
              <Checkbox className="mt-0.5 shrink-0" checked={checked.includes(id)} disabled={busy}
                onCheckedChange={(v) => setChecked(v ? [...checked, id] : checked.filter((k) => k !== id))} />
              <span className="min-w-0 flex-1 space-y-0.5 wrap-anywhere">
                <span className="flex flex-wrap items-center gap-2 font-mono text-xs font-medium">{server} <span>{port}</span></span>
                <span className="text-xs text-muted-foreground">{programName(p.name, p.process)}</span>
              </span>
              <span className="shrink-0 text-xs text-muted-foreground">{reachText(p.reach)}</span>
            </label>
          ))}
        </div>
      </>}
    </div>
    <SheetFooter className="border-t px-5 py-3 flex-row justify-end">
      <Button size="sm" disabled={busy || !selected.length} onClick={confirm}>标为正常</Button>
    </SheetFooter>
  </>;
}
