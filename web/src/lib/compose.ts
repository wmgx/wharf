/*! @license yaml 2.9.1 | ISC License | Copyright Eemeli Aro <eemeli@gmail.com> */
import { isAlias, LineCounter, parseDocument, visit, type YAMLError } from "yaml";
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
  /** 由顶层命名卷（如 local driver_opts bind）解析出宿主机目录时记录原卷名。 */
  volumeName?: string;
  unverifiedReason?: string;
  dynamic?: boolean;
  unparsed?: boolean;
}

export interface ComposeEnvEntry {
  service: string;
  key: string;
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
  /** compose 里每个服务名与镜像的对应关系，按出现顺序。 */
  serviceImages: { service: string; image: string }[];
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
}

const SAFE_YAML_ERROR_MESSAGES: Record<string, string> = {
  ALIAS_PROPS: "别名节点不能附加锚点或标签，请将属性写在锚点定义处",
  BAD_ALIAS: "YAML 别名引用格式无效或锚点不存在，请检查 * 名称与 & 定义是否一致",
  BAD_COLLECTION_TYPE: "YAML 集合结构不完整或类型不匹配，请检查缩进与括号闭合",
  BAD_DIRECTIVE: "不支持的 YAML 指令行，请检查文件顶部配置",
  BAD_DQ_ESCAPE: "双引号字符串包含无效转义序列，请检查反斜杠转义",
  BAD_INDENT: "YAML 缩进对齐或未闭合结构有误，请检查缩进及 [ ] / { } 闭合",
  BAD_PROP_ORDER: "锚点与标签顺序有误，请检查节点前缀写法",
  BAD_SCALAR_START: "存在未转义或未闭合的特殊字符，若值含引号、冒号或括号请用引号完整包裹",
  BLOCK_AS_IMPLICIT_KEY: "映射键不能跨越多行或直接使用块结构，请检查冒号前后的写法",
  BLOCK_IN_FLOW: "行内集合（[ ] 或 { }）内不能嵌入块级缩进，请改用多行写法或补全括号",
  DUPLICATE_KEY: "同一映射中存在重复键名，请删除或合并重复配置",
  IMPOSSIBLE: "YAML 语法存在内部结构冲突，请检查附近缩进与符号配对",
  KEY_OVER_1024_CHARS: "YAML 键名长度超过限制，请检查是否缺少冒号或换行",
  MISSING_CHAR: "缺少闭合引号或括号（如 ]、}、引号），请检查并补全",
  MULTILINE_IMPLICIT_KEY: "映射键不能换行书写，请检查是否缺少值或闭合符号",
  MULTIPLE_ANCHORS: "同一节点重复声明了多个锚点（&），请只保留一个",
  MULTIPLE_DOCS: "Compose 配置包含多个 YAML 文档分隔符（---），请保留单个文档",
  MULTIPLE_TAGS: "同一节点重复声明了多个标签，请删除多余标签",
  NON_STRING_KEY: "YAML 映射键必须为字符串标量，请检查键名写法",
  RESOURCE_EXHAUSTION: `YAML 别名或嵌套层级超过安全上限（最多 ${MAX_COMPOSE_ALIAS_COUNT} 个别名）`,
  TAB_AS_INDENT: "YAML 缩进包含制表符（Tab），请改为空格缩进",
  TAG_RESOLVE_FAILED: "存在无法识别的 YAML 标签，请移除自定义标签写法",
  UNEXPECTED_TOKEN: "存在多余或未配对的分隔符（如 ]、}、,），请检查当前行附近语法",
};

function formatSafeYamlError(err: YAMLError, lineCounter: LineCounter): string {
  const offset = err.pos?.[0];
  let loc = "";
  if (typeof offset === "number" && offset >= 0) {
    const pos = lineCounter.linePos(offset);
    if (pos) loc = `第 ${pos.line} 行第 ${pos.col} 列：`;
  }
  const detail = SAFE_YAML_ERROR_MESSAGES[err.code] ?? "YAML 语法有误，请检查缩进、冒号及引号/括号闭合";
  return `${loc}${detail}`;
}

function formatSafeExpandError(err: unknown): string {
  const msg = err instanceof Error ? err.message : "";
  if (/excessive alias|maxAliasCount|alias count/i.test(msg)) {
    return `YAML 别名展开超过安全上限（${MAX_COMPOSE_ALIAS_COUNT}）`;
  }
  if (/merge source/i.test(msg)) {
    return "YAML 合并键（<<）只能引用映射对象或其别名，请检查合并来源";
  }
  if (/call stack|recursion/i.test(msg)) {
    return "YAML 嵌套层级过深，无法安全解析";
  }
  return "YAML 结构展开失败，请检查语法与锚点/合并键引用";
}

/** 规范化宿主机绑定目录路径，用于同机冲突比对与绑定判断。 */
export function normalizeBindPath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  if (/^[A-Za-z]:[\\/]/.test(trimmed)) {
    const normalized = trimmed.replace(/[\\/]+/g, "/");
    return normalized.length > 3 ? normalized.replace(/\/+$/, "") : normalized;
  }
  const collapsed = trimmed.replace(/\/+/g, "/");
  if (collapsed === "/" || collapsed === ".") return collapsed;
  return collapsed.replace(/\/+$/, "");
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
  bindDevice?: string;
  unverifiedReason?: string;
  dynamic?: boolean;
}

function isSimpleScalar(v: unknown): boolean {
  return typeof v === "string" || typeof v === "number" || typeof v === "boolean";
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
    const dynamicName = explicitName ? hasComposeInterpolation(explicitName) : false;

    if (external || explicitName) {
      map.set(volName, { external, explicitName, dynamic: dynamicName });
      continue;
    }

    // 检查命名卷 driver（省略默认 local）
    if (cfg.driver !== undefined && cfg.driver !== null) {
      if (!isSimpleScalar(cfg.driver)) {
        map.set(volName, {
          external: false,
          unverifiedReason: "驱动配置格式异常，无法确认是否随新项目隔离",
        });
        continue;
      }
      const driver = scalarText(cfg.driver).toLowerCase();
      if (hasComposeInterpolation(driver)) {
        map.set(volName, {
          external: false,
          dynamic: true,
          unverifiedReason: "驱动名称含动态变量，无法确认是否随新项目隔离",
        });
        continue;
      }
      if (driver && driver !== "local") {
        map.set(volName, {
          external: false,
          unverifiedReason: "使用了非 local 存储驱动，无法确认是否随新项目隔离",
        });
        continue;
      }
    }

    // 检查 driver_opts：识别 local bind 挂载宿主机目录，其余选项统一标为未核实且不回显参数明细
    const rawOpts = cfg.driver_opts;
    if (rawOpts !== undefined && rawOpts !== null) {
      if (!isPlainObject(rawOpts)) {
        map.set(volName, {
          external: false,
          unverifiedReason: "驱动参数格式异常，无法确认是否随新项目隔离",
        });
        continue;
      }
      const entries = Object.entries(rawOpts);
      if (entries.length > 0) {
        const hasComplexOrDynamic = entries.some(([k, v]) => {
          if (hasComposeInterpolation(k)) return true;
          if (v === null || v === undefined) return false;
          if (!isSimpleScalar(v)) return true;
          return hasComposeInterpolation(scalarText(v));
        });
        if (hasComplexOrDynamic) {
          map.set(volName, {
            external: false,
            dynamic: true,
            unverifiedReason: "驱动参数含动态变量或非常规字段，无法确认存储来源",
          });
          continue;
        }
        const optType = scalarText(rawOpts.type).toLowerCase();
        const optO = scalarText(rawOpts.o)
          .toLowerCase()
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        const device = scalarText(rawOpts.device);
        const isBind = optO.includes("bind") && (optType === "" || optType === "none" || optType === "bind");
        if (isBind) {
          if (device) {
            map.set(volName, { external: false, bindDevice: device });
          } else {
            map.set(volName, {
              external: false,
              unverifiedReason: "声明了 bind 挂载选项但未指定 device 宿主机目录",
            });
          }
          continue;
        }
        map.set(volName, {
          external: false,
          unverifiedReason: "配置了自定义存储驱动参数，无法确认是否随新项目隔离",
        });
        continue;
      }
    }

    map.set(volName, { external: false });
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

function classifyNamedVolume(source: string, target: string, topVolumes: Map<string, TopVolumeDef>): {
  kind: ComposeVolumeKind;
  source: string;
  target: string;
  externalName?: string;
  volumeName?: string;
  unverifiedReason?: string;
  dynamic?: boolean;
  unparsed?: boolean;
} {
  const def = topVolumes.get(source);
  if (!def) return { kind: "named", source, target };
  if (def.dynamic && !def.unverifiedReason) return { kind: "unknown", source, target, dynamic: true };
  if (def.bindDevice) {
    return { kind: "bind", source: def.bindDevice, target, volumeName: source };
  }
  if (def.unverifiedReason) {
    return {
      kind: "unknown",
      source,
      target,
      volumeName: source,
      unverifiedReason: def.unverifiedReason,
      ...(def.dynamic ? { dynamic: true } : { unparsed: true }),
    };
  }
  if (def.external || def.explicitName) {
    return { kind: "external_named", source, target, externalName: def.explicitName ?? source };
  }
  return { kind: "named", source, target };
}

function parseShortVolume(service: string, rawInput: string, topVolumes: Map<string, TopVolumeDef>): ComposeVolume {
  const raw = rawInput.trim();
  if (!raw) return { service, source: "", target: "", kind: "unknown", unparsed: true };
  if (hasComposeInterpolation(raw)) {
    const split = splitShortVolume(raw);
    return {
      service,
      source: split?.source ?? "",
      target: split?.target ?? "",
      kind: "unknown",
      dynamic: true,
    };
  }
  const split = splitShortVolume(raw);
  if (!split) return { service, source: "", target: "", kind: "unknown", unparsed: true };
  if (!split.source) {
    return { service, source: "", target: split.target, kind: "anonymous" };
  }
  if (isHostBindPath(split.source)) {
    return { service, source: split.source, target: split.target, kind: "bind" };
  }
  const cls = classifyNamedVolume(split.source, split.target, topVolumes);
  return { service, ...cls };
}

function parseLongVolume(service: string, obj: Record<string, unknown>, topVolumes: Map<string, TopVolumeDef>): ComposeVolume {
  const type = scalarText(obj.type || "volume").toLowerCase();
  const source = scalarText(obj.source);
  const target = scalarText(obj.target);

  if ([type, source, target].some(hasComposeInterpolation)) {
    return { service, source: hasComposeInterpolation(source) ? "" : source, target, kind: "unknown", dynamic: true };
  }
  if (type === "tmpfs") {
    return { service, source: source || "tmpfs", target, kind: "tmpfs" };
  }
  if (type === "bind") {
    return { service, source, target, kind: source ? "bind" : "unknown", ...(source ? {} : { unparsed: true }) };
  }
  if (type === "volume") {
    if (!source) return { service, source: "", target, kind: "anonymous" };
    const cls = classifyNamedVolume(source, target, topVolumes);
    return { service, ...cls };
  }
  return { service, source: "", target, kind: "unknown", unparsed: true };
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
      out.push({ service, key });
    }
  } else if (isPlainObject(rawEnv)) {
    for (const key of Object.keys(rawEnv)) {
      const clean = key.trim();
      if (clean) out.push({ service, key: clean });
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
 * 使用官方 `yaml` 解析 compose.yaml（支持 `<<` 合并键并限制别名展开次数，纯静态只读不执行任何模板或命令）。
 * 同时服务于表单端口预填、镜像源提示及 Compose 复制风险检测；报错信息经脱敏映射，不泄露用户输入内容。
 */
export function parseCompose(text: string): ComposeInfo {
  const info: ComposeInfo = {
    services: [],
    images: [],
    serviceImages: [],
    ports: [],
    portDetails: [],
    volumes: [],
    containerNames: [],
    envEntries: [],
    envFiles: [],
    errors: [],
    unverified: [],
  };
  if (!text.trim()) return info;

  const lineCounter = new LineCounter();
  let doc;
  try {
    doc = parseDocument(text, {
      merge: true,
      prettyErrors: false,
      lineCounter,
    });
  } catch (e) {
    info.errors.push(formatSafeExpandError(e));
    return info;
  }

  if (doc.errors.length > 0) {
    const seenErrs = new Set<string>();
    for (const err of doc.errors) {
      const safeMsg = formatSafeYamlError(err, lineCounter);
      if (!seenErrs.has(safeMsg)) {
        seenErrs.add(safeMsg);
        info.errors.push(safeMsg);
      }
    }
    return info;
  }

  let aliasCount = 0;
  let unresolvedAlias = false;
  visit(doc, {
    Alias(_key, node) {
      aliasCount++;
      if (isAlias(node) && !node.resolve(doc)) {
        unresolvedAlias = true;
      }
    },
  });
  if (aliasCount > MAX_COMPOSE_ALIAS_COUNT) {
    info.errors.push(`YAML 别名引用数量超过安全上限（${MAX_COMPOSE_ALIAS_COUNT}）`);
    return info;
  }
  if (unresolvedAlias) {
    info.errors.push("YAML 引用了未定义的锚点，请检查 * 别名与 & 定义是否对应");
    return info;
  }

  let root: unknown;
  try {
    root = doc.toJS({ maxAliasCount: MAX_COMPOSE_ALIAS_COUNT });
  } catch (e) {
    info.errors.push(formatSafeExpandError(e));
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
    if (image) {
      info.images.push(image);
      info.serviceImages.push({ service, image });
    }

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
      let portIdx = 0;
      for (const item of rawSvc.ports) {
        const idx = portIdx++;
        const detail =
          typeof item === "string" || typeof item === "number"
            ? parseShortPort(service, String(item))
            : isPlainObject(item)
              ? parseLongPort(service, item)
              : { service, raw: "", unparsed: true };
        info.portDetails.push(detail);
        if (detail.dynamic || detail.unparsed) {
          info.unverified.push({
            id: `port:${service}:${idx}`,
            service,
            reason: `${detail.dynamic ? "端口含动态变量，无法静态识别宿主端口" : "端口格式异常，无法静态识别"}（${service}）`,
          });
        } else if (detail.host && detail.container && detail.host === detail.hostEnd && detail.container === detail.containerEnd) {
          info.ports.push({
            service,
            host: detail.host,
            container: detail.container,
            ...(detail.udp ? { udp: true } : {}),
          });
        } else if (detail.host && detail.hostEnd && detail.host !== detail.hostEnd) {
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
      let volIdx = 0;
      for (const item of rawSvc.volumes) {
        const idx = volIdx++;
        const vol =
          typeof item === "string"
            ? parseShortVolume(service, item, topVolumes)
            : isPlainObject(item)
              ? parseLongVolume(service, item, topVolumes)
              : { service, source: "", target: "", kind: "unknown" as const, unparsed: true };
        if (vol.kind === "tmpfs") continue;
        info.volumes.push(vol);
        if (vol.unverifiedReason) {
          const nameLabel = vol.volumeName ? `命名卷 ${vol.volumeName}` : "命名卷";
          info.unverified.push({
            id: `volume:${service}:${idx}`,
            service,
            reason: `${nameLabel}：${vol.unverifiedReason}（${service}）`,
          });
        } else if (vol.dynamic || vol.unparsed) {
          info.unverified.push({
            id: `volume:${service}:${idx}`,
            service,
            reason: `${vol.dynamic ? "挂载含动态变量，无法静态识别来源" : "挂载格式异常，无法静态识别"}（${service}）`,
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
    let envFileIdx = 0;
    for (const ef of envFiles) {
      const idx = envFileIdx++;
      if (ef.dynamic) {
        info.unverified.push({
          id: `env_file:${service}:${idx}`,
          service,
          reason: `env_file 含动态变量，无法静态识别路径（${service}）`,
        });
      }
    }
  }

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
