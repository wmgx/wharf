import { toast } from "sonner";
import { api } from "@/api";
import type { Tone } from "@/components/common";
import type { EdgeAppView, EdgeKind, EdgeLive, EdgeSource } from "@/types";

export const KIND_NAME: Record<EdgeKind, string> = { worker: "Worker", pages: "Pages" };

export function edgeTone(live?: EdgeLive, drift?: string): { tone: Tone; text: string } {
  if (drift) return { tone: "warn", text: "有差异" };
  if (!live) return { tone: "idle", text: "同步中" };
  if (live.error) return { tone: "bad", text: "同步失败" };
  if (!live.exists) return { tone: "warn", text: "未发布" };
  return { tone: "ok", text: "在线" };
}

export function edgeSourceLabel(source?: EdgeSource): string {
  if (!source) return "Cloudflare 面板";
  const where = source.git ? `${source.git.repo.replace(/^https:\/\//, "")} @ ${source.git.ref}` : "本机上传";
  if (source.script) return `${where} · ${source.script}`;
  if (source.build) return `${where} · ${source.build}`;
  return `${where} · wrangler`;
}

export const projectOf = (a: EdgeAppView) => a.spec.project ?? a.name;

/** 发起一次 Cloudflare 应用的单步任务（重新发布、回滚），返回 run_id。 */
export async function edgeTask(path: string, body: object, what: string): Promise<string | null> {
  try {
    const { run_id } = await api.post<{ run_id: string }>(path, body);
    return run_id;
  } catch (e) {
    toast.error(`${what}失败`, { description: (e as Error).message });
    return null;
  }
}
