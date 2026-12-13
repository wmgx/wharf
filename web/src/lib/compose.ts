/*! @license yaml 2.9.1 | ISC License | Copyright Eemeli Aro <eemeli@gmail.com> */
import { isAlias, parseDocument, visit } from "yaml";
import { toName } from "@/lib/serviceFields";
import type { PortSpec } from "@/types";

export const MAX_COMPOSE_ALIAS_COUNT = 50;

export interface ComposePort {
  service: string;
  host: number;
  container: number;
  udp?: boolean;
}

export interface ComposePortDetail {
  service: string;
  raw: string;
  host?: number;
  hostEnd?: number;
  container?: number;
  containerEnd?: number;
  udp?: boolean;
  dynamic?: boolean;
  unparsed?: boolean;
}

export type ComposeVolumeKind = "bind" | "named" | "external_named" | "tmpfs" | "anonymous" | "unknown";

export interface ComposeVolume {
  service: string;
  source: string;
  target: string;
  kind: ComposeVolumeKind;
  /** 顶层 volumes 声明了 external 或固定全局物理卷名时的真实资源名。 */
  externalName?: string;
  dynamic?: boolean;
  unparsed?: boolean;
  raw?: string;
}

export interface ComposeEnvEntry {
  service: string;
  key: string;
  /** 环境变量键+值的非可逆哈希摘要（绝不包含原值明文）。 */
  valueDigest: string;
}

export interface ComposeEnvFile {
  service: string;
  path: string;
  dynamic?: boolean;
}

export interface ComposeContainerName {
  service: string;
  name: string;
  dynamic?: boolean;
}

export interface ComposeUnverifiedItem {
  id: string;
  service: string;
  reason: string;
}

export interface ComposeInfo {
  /** compose 里的服务名，按出现顺序。 */
  services: string[];
  images: string[];
  /** 表单预填和原有消费方使用的静态宿主端口列表（只含确定数字端口）。 */
  ports: ComposePort[];
  /** 供风险检测使用的完整端口列表（含端口段、仅容器端口、动态变量与不可解析条目）。 */
  portDetails: ComposePortDetail[];
  volumes: ComposeVolume[];
  containerNames: ComposeContainerName[];
  envEntries: ComposeEnvEntry[];
  envFiles: ComposeEnvFile[];
  errors: string[];
  unverified: ComposeUnverifiedItem[];
  /** 非可逆内容摘要（包含环境变量值变化、端口与挂载变更，不含原值）。 */
  contentDigest: string;
}

/** 32 位双种子 FNV-1a 非可逆哈希（仅作变更指纹与脱敏比对，不可还原原值）。 */
export function digestText(input: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b1;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= c ^ (i & 0xff);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16).padStart(8, "0")}${(h2 >>> 0).toString(16).padStart(8, "0")}`;
}

function hasComposeInterpolation(text: string): boolean {
  return /\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*/.test(text);
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function scalarText(v: unknown): string {
  if (typeof v === "string") return v.trim();
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return "";
}

function parsePortRange(spec: string): { start: number; end: number } | null {
  const s = spec.trim();
  if (!s) return null;
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    return n >= 1 && n <= 65535 ? { start: n, end: n } : null;
  }
  const m = /^(\d+)-(\d+)$/.exec(s);
  if (!m) return null;
  const start = Number(m[1]);
  const end = Number(m[2]);
  if (start < 1 || end > 65535 || start > end) return null;
  return { start, end };
}

function parseShortPort(service: string, rawInput: string): ComposePortDetail {
  const raw = rawInput.trim();
  if (!raw) return { service, raw, unparsed: true };
  if (hasComposeInterpolation(raw)) {
    const lower = raw.toLowerCase();
    return { service, raw, udp: lower.endsWith("/udp") ? true : undefined, dynamic: true };
  }

  const slashParts = raw.split("/");
  if (slashParts.length > 2) return { service, raw, unparsed: true };
  const addrPart = slashParts[0].trim();
  const proto = (slashParts[1] ?? "tcp").trim().toLowerCase();
  if (proto !== "tcp" && proto !== "udp") return { service, raw, unparsed: true };
  const udp = proto === "udp" ? true : undefined;

  let rest = addrPart;
  if (rest.startsWith("[")) {
    const closeIdx = rest.indexOf("]");
    if (closeIdx < 0) return { service, raw, unparsed: true };
    const afterBracket = rest.slice(closeIdx + 1);
    if (!afterBracket.startsWith(":")) return { service, raw, unparsed: true };
    rest = afterBracket.slice(1);
  }

  const parts = rest.split(":");
  let hostSpec: string | undefined;
  let containerSpec: string;
  if (parts.length === 1) {
    containerSpec = parts[0];
  } else if (parts.length === 2) {
    hostSpec = parts[0];
    containerSpec = parts[1];
  } else if (parts.length === 3) {
    // IPv4:host:container，如 127.0.0.1:8080:80 或 :8080:80
    hostSpec = parts[1];
    containerSpec = parts[2];
  } else {
    return { service, raw, unparsed: true };
  }

  const cRange = parsePortRange(containerSpec);
  if (!cRange) return { service, raw, udp, unparsed: true };

  if (hostSpec === undefined || hostSpec === "") {
    return { service, raw, container: cRange.start, containerEnd: cRange.end, udp };
  }
  const hRange = parsePortRange(hostSpec);
  if (!hRange) return { service, raw, udp, unparsed: true };
  return {
    service,
    raw,
    host: hRange.start,
    hostEnd: hRange.end,
    container: cRange.start,
    containerEnd: cRange.end,
    udp,
  };
}

function parseLongPort(service: string, obj: Record<string, unknown>): ComposePortDetail {
  const raw = JSON.stringify(obj);
  const protoRaw = scalarText(obj.protocol ?? "tcp").toLowerCase();
  const pubRaw = obj.published !== undefined && obj.published !== null ? scalarText(obj.published) : "";
  const targetRaw = obj.target !== undefined && obj.target !== null ? scalarText(obj.target) : "";
  const hostIpRaw = obj.host_ip !== undefined && obj.host_ip !== null ? scalarText(obj.host_ip) : "";

  if ([protoRaw, pubRaw, targetRaw, hostIpRaw].some(hasComposeInterpolation)) {
    return { service, raw, udp: protoRaw === "udp" ? true : undefined, dynamic: true };
  }
  if (protoRaw && protoRaw !== "tcp" && protoRaw !== "udp") {
    return { service, raw, unparsed: true };
  }
  const udp = protoRaw === "udp" ? true : undefined;
  const cRange = targetRaw ? parsePortRange(targetRaw) : null;
  if (!cRange) return { service, raw, udp, unparsed: true };
  if (!pubRaw) {
    return { service, raw, container: cRange.start, containerEnd: cRange.end, udp };
  }
  const hRange = parsePortRange(pubRaw);
  if (!hRange) return { service, raw, udp, unparsed: true };
  return {
    service,
    raw,
    host: hRange.start,
    hostEnd: hRange.end,
    container: cRange.start,
    containerEnd: cRange.end,
    udp,
  };
}

interface TopVolumeDef {
  external: boolean;
  explicitName?: string;
  dynamic?: boolean;
}

function readTopVolumes(rawVolumes: unknown): Map<string, TopVolumeDef> {
  const map = new Map<string, TopVolumeDef>();
  if (!isPlainObject(rawVolumes)) return map;
  for (const [volName, cfg] of Object.entries(rawVolumes)) {
    if (!isPlainObject(cfg)) {
      map.set(volName, { external: false });
      continue;
    }
    const ext = cfg.external;
    const extIsObj = isPlainObject(ext);
    const external = ext === true || extIsObj;
    const explicitName = extIsObj && scalarText(ext.name)
      ? scalarText(ext.name)
      : scalarText(cfg.name) || undefined;
    const dynamic = explicitName ? hasComposeInterpolation(explicitName) : false;
    map.set(volName, { external, explicitName, dynamic });
  }
  return map;
}

function isHostBindPath(source: string): boolean {
  return (
    source.startsWith("/") ||
    source.startsWith(".") ||
    source.startsWith("~") ||
    source.startsWith("\\") ||
    /^[A-Za-z]:[\\/]/.test(source)
  );
}

function splitShortVolume(raw: string): { source: string; target: string } | null {
  const s = raw.trim();
  if (!s) return null;
  // Windows 盘符前缀 C:\foo:/bar[:ro]
  if (/^[A-Za-z]:[\\/]/.test(s)) {
    const rest = s.slice(2);
    const parts = rest.split(":");
    if (parts.length < 2) return null;
    return { source: s.slice(0, 2) + parts[0], target: parts[1] };
  }
  const parts = s.split(":");
  if (parts.length === 1) return { source: "", target: parts[0] };
  return { source: parts[0], target: parts[1] };
}

function classifyNamedVolume(source: string, topVolumes: Map<string, TopVolumeDef>): {
  kind: ComposeVolumeKind;
  externalName?: string;
  dynamic?: boolean;
} {
  const def = topVolumes.get(source);
  if (!def) return { kind: "named" };
  if (def.dynamic) return { kind: "unknown", dynamic: true };
  if (def.external || def.explicitName) {
    return { kind: "external_named", externalName: def.explicitName ?? source };
  }
  return { kind: "named" };
}

function parseShortVolume(service: string, rawInput: string, topVolumes: Map<string, TopVolumeDef>): ComposeVolume {
  const raw = rawInput.trim();
  if (!raw) return { service, source: "", target: "", kind: "unknown", unparsed: true, raw };
  if (hasComposeInterpolation(raw)) {
    const split = splitShortVolume(raw);
    return {
      service,
      source: split?.source ?? raw,
      target: split?.target ?? "",
      kind: "unknown",
      dynamic: true,
      raw,
    };
  }
  const split = splitShortVolume(raw);
  if (!split) return { service, source: "", target: "", kind: "unknown", unparsed: true, raw };
  if (!split.source) {
    return { service, source: "", target: split.target, kind: "anonymous", raw };
  }
  if (isHostBindPath(split.source)) {
    return { service, source: split.source, target: split.target, kind: "bind", raw };
  }
  const cls = classifyNamedVolume(split.source, topVolumes);
  return {
    service,
    source: split.source,
    target: split.target,
    kind: cls.kind,
    ...(cls.externalName ? { externalName: cls.externalName } : {}),
    ...(cls.dynamic ? { dynamic: true } : {}),
    raw,
  };
}

function parseLongVolume(service: string, obj: Record<string, unknown>, topVolumes: Map<string, TopVolumeDef>): ComposeVolume {
  const raw = JSON.stringify(obj);
  const type = scalarText(obj.type || "volume").toLowerCase();
  const source = scalarText(obj.source);
  const target = scalarText(obj.target);

  if ([type, source, target].some(hasComposeInterpolation)) {
    return { service, source: source || raw, target, kind: "unknown", dynamic: true, raw };
  }
  if (type === "tmpfs") {
    return { service, source: source || "tmpfs", target, kind: "tmpfs", raw };
  }
  if (type === "bind") {
    return { service, source, target, kind: source ? "bind" : "unknown", ...(source ? {} : { unparsed: true }), raw };
  }
  if (type === "volume") {
    if (!source) return { service, source: "", target, kind: "anonymous", raw };
    const cls = classifyNamedVolume(source, topVolumes);
    return {
      service,
      source,
      target,
      kind: cls.kind,
      ...(cls.externalName ? { externalName: cls.externalName } : {}),
      ...(cls.dynamic ? { dynamic: true } : {}),
      raw,
    };
  }
  return { service, source: source || raw, target, kind: "unknown", unparsed: true, raw };
}

function collectEnvironment(service: string, rawEnv: unknown): ComposeEnvEntry[] {
  const out: ComposeEnvEntry[] = [];
  if (Array.isArray(rawEnv)) {
    for (const item of rawEnv) {
      const text = scalarText(item);
      if (!text) continue;
      const eq = text.indexOf("=");
      const key = (eq >= 0 ? text.slice(0, eq) : text).trim();
      if (!key) continue;
      out.push({ service, key, valueDigest: digestText(`${service}:${text}`) });
    }
  } else if (isPlainObject(rawEnv)) {
    for (const [key, val] of Object.entries(rawEnv)) {
      const valText = val === null || val === undefined ? "" : String(val);
      out.push({ service, key, valueDigest: digestText(`${service}:${key}=${valText}`) });
    }
  }
  return out;
}

function collectEnvFiles(service: string, rawEnvFile: unknown): ComposeEnvFile[] {
  const out: ComposeEnvFile[] = [];
  const pushPath = (path: string) => {
    const clean = path.trim();
    if (!clean) return;
    out.push({
      service,
      path: clean,
      ...(hasComposeInterpolation(clean) ? { dynamic: true } : {}),
    });
  };
  if (typeof rawEnvFile === "string") {
    pushPath(rawEnvFile);
  } else if (Array.isArray(rawEnvFile)) {
    for (const item of rawEnvFile) {
      if (typeof item === "string") pushPath(item);
      else if (isPlainObject(item)) {
        const p = scalarText(item.path);
        if (p) pushPath(p);
      }
    }
  }
  return out;
}

/**
 * 使用官方 `yaml` 解析 compose.yaml（限制别名展开次数，纯静态只读不执行任何模板或命令）。
 * 同时服务于表单端口预填、镜像源提示及 Compose 复制风险检测。
 */
export function parseCompose(text: string): ComposeInfo {
  const emptyDigest = digestText(text);
  const info: ComposeInfo = {
    services: [],
    images: [],
    ports: [],
    portDetails: [],
    volumes: [],
    containerNames: [],
    envEntries: [],
    envFiles: [],
    errors: [],
    unverified: [],
    contentDigest: emptyDigest,
  };
  if (!text.trim()) return info;

  let doc;
  try {
    doc = parseDocument(text, {
      uniqueKeys: false,
      prettyErrors: true,
    });
  } catch (e) {
    info.errors.push((e as Error).message || "YAML 解析失败");
    return info;
  }

  for (const err of doc.errors) {
    info.errors.push(err.message);
  }

  let aliasCount = 0;
  visit(doc, {
    Alias() {
      aliasCount++;
    },
    Node(_key, node) {
      if (isAlias(node)) return;
    },
  });
  if (aliasCount > MAX_COMPOSE_ALIAS_COUNT) {
    info.errors.push(`YAML 别名引用数量超过安全上限（${MAX_COMPOSE_ALIAS_COUNT}）`);
  }

  let root: unknown;
  try {
    root = doc.toJS({ maxAliasCount: MAX_COMPOSE_ALIAS_COUNT });
  } catch (e) {
    info.errors.push((e as Error).message || "YAML 别名或结构展开失败");
    return info;
  }

  if (root === null || root === undefined) return info;
  if (!isPlainObject(root)) {
    info.errors.push("Compose 根节点必须是键值对映射");
    return info;
  }

  if (root.services !== undefined && !isPlainObject(root.services)) {
    info.errors.push("services 字段必须是服务映射对象");
    return info;
  }

  const topVolumes = readTopVolumes(root.volumes);
  const services = isPlainObject(root.services) ? root.services : {};

  for (const [service, rawSvc] of Object.entries(services)) {
    info.services.push(service);
    if (rawSvc !== null && rawSvc !== undefined && !isPlainObject(rawSvc)) {
      info.unverified.push({
        id: `svc:${service}:invalid`,
        service,
        reason: `服务 ${service} 定义格式异常，无法静态分析`,
      });
      continue;
    }
    if (!isPlainObject(rawSvc)) continue;

    const image = scalarText(rawSvc.image);
    if (image) info.images.push(image);

    const containerName = scalarText(rawSvc.container_name);
    if (containerName) {
      const dynamic = hasComposeInterpolation(containerName);
      info.containerNames.push({ service, name: containerName, ...(dynamic ? { dynamic: true } : {}) });
      if (dynamic) {
        info.unverified.push({
          id: `container_name:${service}:dynamic`,
          service,
          reason: `container_name 含动态变量，无法静态核实（${service}）`,
        });
      }
    }

    if (Array.isArray(rawSvc.ports)) {
      for (const item of rawSvc.ports) {
        const detail =
          typeof item === "string" || typeof item === "number"
            ? parseShortPort(service, String(item))
            : isPlainObject(item)
              ? parseLongPort(service, item)
              : { service, raw: String(item ?? ""), unparsed: true };
        info.portDetails.push(detail);
        if (detail.dynamic || detail.unparsed) {
          info.unverified.push({
            id: `port:${service}:${digestText(detail.raw)}`,
            service,
            reason: `${detail.dynamic ? "端口含动态变量" : "端口格式无法静态识别"}：${detail.raw}（${service}）`,
          });
        } else if (detail.host && detail.container && detail.host === detail.hostEnd && detail.container === detail.containerEnd) {
          info.ports.push({
            service,
            host: detail.host,
            container: detail.container,
            ...(detail.udp ? { udp: true } : {}),
          });
        } else if (detail.host && detail.hostEnd && detail.host !== detail.hostEnd) {
          // 端口区间静态展开为宿主机端口信息由 portDetails 参与碰撞检测
          info.ports.push({
            service,
            host: detail.host,
            container: detail.container ?? detail.host,
            ...(detail.udp ? { udp: true } : {}),
          });
        }
      }
    } else if (rawSvc.ports !== undefined && rawSvc.ports !== null) {
      info.unverified.push({
        id: `ports:${service}:non_array`,
        service,
        reason: `ports 字段不是列表，无法静态解析（${service}）`,
      });
    }

    if (Array.isArray(rawSvc.volumes)) {
      for (const item of rawSvc.volumes) {
        const vol =
          typeof item === "string"
            ? parseShortVolume(service, item, topVolumes)
            : isPlainObject(item)
              ? parseLongVolume(service, item, topVolumes)
              : { service, source: "", target: "", kind: "unknown" as const, unparsed: true, raw: String(item ?? "") };
        if (vol.kind === "tmpfs") continue;
        info.volumes.push(vol);
        if (vol.dynamic || vol.unparsed) {
          info.unverified.push({
            id: `volume:${service}:${digestText(vol.raw ?? `${vol.source}:${vol.target}`)}`,
            service,
            reason: `${vol.dynamic ? "挂载含动态变量" : "挂载格式无法静态识别"}：${vol.raw ?? vol.source}（${service}）`,
          });
        }
      }
    } else if (rawSvc.volumes !== undefined && rawSvc.volumes !== null) {
      info.unverified.push({
        id: `volumes:${service}:non_array`,
        service,
        reason: `volumes 字段不是列表，无法静态解析（${service}）`,
      });
    }

    info.envEntries.push(...collectEnvironment(service, rawSvc.environment));
    const envFiles = collectEnvFiles(service, rawSvc.env_file);
    info.envFiles.push(...envFiles);
    for (const ef of envFiles) {
      if (ef.dynamic) {
        info.unverified.push({
          id: `env_file:${service}:${digestText(ef.path)}`,
          service,
          reason: `env_file 含动态变量：${ef.path}（${service}）`,
        });
      }
    }
  }

  info.contentDigest = digestText(
    JSON.stringify({
      raw: digestText(text),
      services: info.services,
      ports: info.portDetails,
      volumes: info.volumes,
      containers: info.containerNames,
      env: info.envEntries.map((e) => `${e.service}:${e.key}:${e.valueDigest}`),
      envFiles: info.envFiles,
      errors: info.errors,
    }),
  );

  return info;
}

/** 同 agent 的 split_image：第一段带点、冒号或是 localhost 时是仓库地址，否则是 docker.io。 */
export function registryOf(image: string): string {
  const first = image.trim().split("/")[0] ?? "";
  return image.includes("/") && (first.includes(".") || first.includes(":") || first === "localhost") ? first : "docker.io";
}

/** compose 里写的端口转成表单端口：名称取服务名，同一服务多个端口时加容器端口区分。 */
export function composePorts(info: ComposeInfo): PortSpec[] {
  const count = new Map<string, number>();
  info.ports.forEach((p) => count.set(p.service, (count.get(p.service) ?? 0) + 1));
  const used = new Set<string>();
  const bindings = new Set<string>();
  return info.ports.flatMap((p) => {
    const binding = `${p.host}/${p.udp ? "udp" : "tcp"}`;
    if (bindings.has(binding)) return [];
    bindings.add(binding);
    const suffix = `${count.get(p.service)! > 1 ? `-${p.container}` : ""}${p.udp ? "-udp" : ""}`;
    const base = toName(p.service).slice(0, 48 - suffix.length) + suffix;
    let name = base || `p${p.host}`;
    for (let i = 2; used.has(name); i++) {
      const serial = `-${i}`;
      name = base.slice(0, 48 - serial.length) + serial;
    }
    used.add(name);
    return [{ name, host: p.host, ...(p.udp ? { udp: true } : {}) }];
  });
}
