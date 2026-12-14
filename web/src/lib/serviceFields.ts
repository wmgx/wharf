import type { PortSpec } from "@/types";

/** `KEY=VALUE` 一行一个，和 .env 一样写法。 */
export function parseEnv(text: string): Record<string, string> {
  const env: Record<string, string> = {};
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const kv = line.replace(/^export\s+/, "");
    const i = kv.indexOf("=");
    if (i <= 0) continue;
    const v = kv.slice(i + 1);
    env[kv.slice(0, i).trim()] = stripOuterQuotes(v);
  }
  return env;
}

function stripOuterQuotes(value: string): string {
  const quote = value[0];
  if (value.length < 2 || (quote !== "\"" && quote !== "'") || value.at(-1) !== quote) return value;
  for (let i = 1; i < value.length; i++) {
    if (value[i] === "\\") i++;
    else if (value[i] === quote) return i === value.length - 1 ? value.slice(1, -1) : value;
  }
  return value;
}

export function formatEnv(env?: Record<string, string>): string {
  return Object.entries(env ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

/** 名称规则和后端一致：小写字母、数字、减号。 */
export function toName(s: string): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
}

/** `ghcr.io/foo/bar-app:1.2` → `bar-app` */
export function nameFromImage(image: string): string {
  const last = image.split("@")[0].split("/").pop() ?? "";
  return toName(last.split(":")[0]);
}

/** `https://github.com/owner/my-app.git` → `my-app` */
export function nameFromRepo(repo: string): string {
  const last = repo.trim().replace(/\/+$/, "").split("/").pop() ?? "";
  return toName(last.replace(/\.git$/, ""));
}

const portOk = (n?: number | null) => n != null && n > 0 && n < 65536;

/** compose 来源只有宿主机端口；其余来源容器端口必填、宿主机端口选填。 */
export function portsValid(ports: PortSpec[], compose: boolean): boolean {
  return ports.every((p) => p.name && (compose ? portOk(p.host) : portOk(p.container) && (p.host == null || portOk(p.host))));
}

/** 提交前按来源去掉另一侧：切换来源时填过的值不带过去。 */
export function portsFor(ports: PortSpec[], compose: boolean): PortSpec[] {
  return ports.map((p) =>
    compose
      ? { name: p.name, host: p.host ?? p.container, ...(p.udp ? { udp: true } : {}) }
      : { name: p.name, container: p.container, host: p.host, ...(p.udp ? { udp: true } : {}) },
  );
}
