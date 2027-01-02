import type { AnchorSection } from "@/components/AnchorSettingsLayout";
import type { ServiceSpec } from "@/types";

export type ViewMode = "form" | "json";
export type EnvMode = "kv" | "text";
export type EnvRow = { key: string; value: string };

export const envRowsFrom = (env?: Record<string, string>): EnvRow[] =>
  Object.entries(env ?? {}).map(([key, value]) => ({ key, value }));

export const envObjFrom = (rows: EnvRow[]): Record<string, string> => {
  const out: Record<string, string> = {};
  for (const r of rows) {
    const k = r.key.trim();
    if (k) out[k] = r.value;
  }
  return out;
};

export const portNum = (v: string) => (v === "" ? undefined : Number(v));

export const parsedNum = (v: string) => (v.trim() ? Number(v) : undefined);

export const settingsSections = (
  isImage: boolean,
  isCompose: boolean,
  dirty: (keys: (keyof ServiceSpec)[]) => boolean,
): AnchorSection[] => [
  { id: "svc-sec-source", label: isImage ? "镜像" : isCompose ? "compose.yaml" : "代码", dirty: dirty(["source"]) },
  { id: "svc-sec-basic", label: "基础信息", dirty: dirty(["display_name", "group", "hidden", "primary_domain"]) },
  { id: "svc-sec-net", label: "端口与网络", dirty: dirty(["ports", "lan", "use_egress"]) },
  { id: "svc-sec-env", label: "环境变量", dirty: dirty(["container", "env"]) },
  { id: "svc-sec-files", label: "配置文件", dirty: dirty(["files"]) },
  {
    id: "svc-sec-limits",
    label: "资源上限",
    dirty: dirty(["limits", "container_limits"]),
  },
  {
    id: "svc-sec-auto",
    label: "更新与重启",
    dirty: dirty([
      "auto_update",
      "auto_update_policy",
      "auto_update_allow_stateful",
      "auto_update_backup",
      "update_ignore",
      "crash_guard",
      "restart_schedule",
    ]),
  },
  {
    id: "svc-sec-adv",
    label: "高级",
    dirty: dirty(["init_cmd", "start_timeout_secs", "stop_grace_secs", "self_refs"]),
  },
  { id: "svc-sec-danger", label: "危险操作" },
];
