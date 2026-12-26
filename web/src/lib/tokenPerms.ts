import type { Perm } from "../types.gen";

export const PERMS: [Perm, string, string][] = [
  ["use", "使用服务", "调用服务的动作，例如加代理用户、传文件"],
  ["read", "查看", "看所有状态、日志、配置（不含密钥明文）"],
  ["plan", "预览改动", "预览改动、探测网络"],
  ["apply", "执行改动", "执行不含高风险项的计划、上传代码、触发备份"],
  ["confirm", "确认高风险", "删数据、覆盖、公开到外网、从备份恢复"],
  ["exec", "容器执行", "容器终端、端口转发、改服务文件、容器/脚本任务"],
  ["host", "宿主机操作", "宿主机命令/目录/apt、特权或 host 网络容器、未纳管容器、系统配置（需目标服务器开对应开关；控制面所在机还需管理权限）"],
  ["admin", "管理", "服务器增删、厂商账号、密钥、访问令牌、审计、升级、SSO 与应用账号"],
];

export const PERM_LABEL: Record<Perm, string> = {
  summary: "查看摘要",
  use: "使用服务",
  read: "查看",
  plan: "预览改动",
  apply: "执行改动",
  confirm: "确认高风险",
  exec: "容器执行",
  host: "宿主机操作",
  admin: "管理",
};

export type Preset = "ai" | "use" | "read" | "all" | "custom";

export const PRESETS: Record<Exclude<Preset, "custom">, Perm[]> = {
  ai: ["read", "plan", "apply", "exec"],
  use: ["use"],
  read: ["read"],
  all: PERMS.map(([p]) => p),
};

/** 仅勾 use、summary 或两者组合时不自动补查看权限；勾了其他权限才自动勾上。 */
export function requiresRead(perms: readonly Perm[]): boolean {
  return perms.some((p) => p !== "use" && p !== "summary" && p !== "read");
}

export function resolveCustomPerms(selected: readonly Perm[]): Perm[] {
  if (requiresRead(selected) && !selected.includes("read")) {
    return [...selected, "read"];
  }
  return [...selected];
}

export function toggleCustomPerm(selected: readonly Perm[], perm: Perm, checked: boolean): Perm[] {
  if (checked) {
    return selected.includes(perm) ? [...selected] : [...selected, perm];
  }
  if (perm === "read" && requiresRead(selected)) {
    return [...selected];
  }
  return selected.filter((x) => x !== perm);
}
