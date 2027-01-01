import type { PlanItem } from "../types";

export const PLAN_ACTION_META: Record<
  PlanItem["action"],
  { text: string; cls: string; tone: "ok" | "warn" | "error" | "idle" }
> = {
  create: { text: "新建", cls: "text-success", tone: "ok" },
  update: { text: "修改", cls: "text-warning", tone: "warn" },
  delete: { text: "删除", cls: "text-destructive", tone: "error" },
  adopt: { text: "接管", cls: "text-muted-foreground", tone: "idle" },
};

export const PLAN_LAYER_LABELS: Record<string, string> = {
  config: "配置",
  cloud: "云服务器",
  cloud_firewall: "云防火墙",
  power: "电源",
  volume: "数据卷",
  container: "容器",
  gateway: "入口",
  dns: "DNS",
  tunnel: "隧道",
  edge: "边缘",
};

export const PLAN_ADDRESS_KINDS: Record<string, string> = {
  server: "服务器",
  service: "服务",
  gateway: "网关",
  route: "域名",
  edge: "边缘应用",
  bookmark: "书签",
  action_set: "动作定义",
  egress_proxy: "外部出口",
  var: "变量",
  dns: "DNS",
  volume: "数据卷",
  tunnel: "隧道",
  cloud: "云服务器",
  secret: "密钥",
  account: "账号",
  task: "定时任务",
  token: "访问令牌",
};

export function formatPlanAddress(address: string): string {
  const slash = address.indexOf("/");
  if (slash <= 0) return address;
  const prefix = address.slice(0, slash);
  const rest = address.slice(slash + 1);
  if (!rest) return address;
  const label = PLAN_ADDRESS_KINDS[prefix];
  return label ? `${label} ${rest}` : address;
}

export const AUDIT_KIND_LABELS: Record<string, string> = {
  "": "全部类别",
  api: "接口操作",
  login: "登录与安全",
  apply: "执行计划",
  service: "服务",
  server: "服务器",
  secret: "密钥",
  route: "域名",
  gateway: "网关",
  task: "定时任务",
  system: "系统",
};
