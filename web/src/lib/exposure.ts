import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api } from "@/api";
import type { ExposureView, PortRow } from "@/types.gen";

export const exposurePath = (server: string) => `/api/servers/${encodeURIComponent(server)}/exposure`;
export const portKey = (p: Pick<PortRow, "proto" | "port">) => `${p.proto}/${p.port}`;
export const unconfirmed = (p: PortRow) => !p.expected && !p.acked && p.reach !== "closed";

export function programName(name: string, process?: string | null) {
  return process && process !== name && process !== "docker-proxy" ? `${name} · ${process}` : name;
}

export function reachText(reach?: string | null) {
  if (reach === "open") return "公网可达";
  if (reach === "limited") return "部分来源可连";
  if (reach === "closed") return "公网连不到";
  return reach ? "读不到云防火墙" : "";
}

export function useExposures(servers: string[]) {
  const [views, setViews] = useState<Map<string, ExposureView> | null>(null);
  const [failed, setFailed] = useState<string[]>([]);
  const [revision, reload] = useState(0);
  const key = servers.join(",");
  useEffect(() => {
    const ctrl = new AbortController();
    setViews(null);
    const names = key ? key.split(",") : [];
    Promise.allSettled(names.map((name) => api.get<ExposureView>(exposurePath(name), { signal: ctrl.signal })))
      .then((results) => {
        if (ctrl.signal.aborted) return;
        const data = new Map<string, ExposureView>();
        const errors: string[] = [];
        results.forEach((r, i) => {
          if (r.status === "fulfilled") data.set(names[i], r.value);
          else errors.push(names[i]);
        });
        setViews(data);
        setFailed(errors);
      });
    return () => ctrl.abort();
  }, [key, revision]);
  return { views, failed, refresh: () => reload((n) => n + 1) };
}

export async function setPortAck(batches: Map<string, string[]>, acked: boolean, refresh: () => void) {
  const changed = new Map<string, string[]>();
  const failed: string[] = [];
  await Promise.all([...batches].map(async ([server, ports]) => {
    try {
      const view = await api.post<ExposureView>(`/api/servers/${encodeURIComponent(server)}/exposure/ack`, { ports, acked });
      if (view.changed_ports?.length) changed.set(server, view.changed_ports);
    } catch {
      failed.push(server);
    }
  }));
  refresh();
  if (failed.length) toast.error(`${failed.join("、")}${acked ? "标为正常" : "撤销"}失败`);
  if (changed.size && acked) {
    toast.success("已标为正常", {
      action: { label: "撤销", onClick: () => void setPortAck(changed, false, refresh) },
    });
  }
  return failed;
}
