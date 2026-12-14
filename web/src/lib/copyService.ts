import { cleanHow, type BuildHow } from "@/lib/build-how";
import {
  normalizeBindPath,
  parseCompose,
  type ComposeInfo,
  type ComposePortDetail,
} from "@/lib/compose";
import { parseEnv, portsFor } from "@/lib/serviceFields";
import type { Change, PortSpec, ServiceSpec, ServiceView, VolumeSpec } from "@/types";

export type ComposeRiskKind =
  | "parse_error"
  | "unverified"
  | "fixed_port"
  | "bind_or_volume"
  | "named_volume"
  | "inline_env"
  | "container_name";

export interface ComposeCopyRiskItem {
  id: string;
  kind: ComposeRiskKind;
  service: string;
  label: string;
  collisionKey?: string;
}

export interface ComposeCopyRiskReport {
  items: ComposeCopyRiskItem[];
  hardCollisions: ComposeCopyRiskItem[];
  parseErrors: string[];
  sameServer: boolean;
}

export type ComposeCopyGate =
  | { allowed: true }
  | { allowed: false; reason: "invalid_yaml" | "hard_collision" | "needs_ack" };

/** 复制非 Compose 服务时强制剥离固定宿主机端口，避免端口冲突。 */
export function sanitizeCopiedPorts(ports?: PortSpec[] | null): PortSpec[] {
  if (!ports?.length) return [];
  return ports.map((p) => ({
    name: p.name,
    ...(p.container != null ? { container: p.container } : {}),
    ...(p.udp ? { udp: true } : {}),
  }));
}

/** 复制非 Compose 服务时关闭额外 LAN 绑定，避免继承原服务的内网暴露。 */
export function sanitizeCopiedLan(_lan?: boolean | null): boolean {
  return false;
}

/** 根据原服务生成复制表单初始值，确保端口、LAN、域名、环境变量与数据卷安全初始化。 */
export function buildCopiedFormDefaults(copy: ServiceView) {
  const copySrc = copy.spec.source;
  const copyIsCompose = Boolean("compose" in copySrc);
  const sourceComposeText = "compose" in copySrc ? (copySrc.compose.content ?? "") : "";
  return {
    copyIsCompose,
    sourceComposeText,
    name: `${copy.name}-copy`,
    group: copy.spec.group ?? "",
    ports: copyIsCompose ? ([] as PortSpec[]) : sanitizeCopiedPorts(copy.spec.ports),
    lan: sanitizeCopiedLan(copy.spec.lan),
    container: copy.spec.container ?? "",
    envText: "",
    volumes: [] as VolumeSpec[],
    hostname: "",
    limits: copy.spec.limits ?? null,
    containerLimits: copy.spec.container_limits,
  };
}

export interface BuildDeployServiceChangesInput {
  kind: "image" | "git" | "compose" | "package";
  chosenServer: string;
  svcName: string;
  displayName: string;
  group: string;
  sourceValue: string;
  gitRef: string;
  path: string;
  how: BuildHow;
  ports: PortSpec[];
  lan?: boolean;
  envText: string;
  selectedContainer?: string;
  volumes: VolumeSpec[];
  limits?: ServiceSpec["limits"];
  copiedLimits?: ServiceSpec["limits"];
  copiedContainerLimits?: ServiceSpec["container_limits"];
  hostname: string;
  resolveEntry?: () => { gateway: string; changes: Change[] };
}

/** 构造提交到 POST /api/plan 的 ServiceSpec 与 Change 列表。 */
export function buildDeployServiceChanges(input: BuildDeployServiceChangesInput): Change[] {
  const {
    kind,
    chosenServer,
    svcName,
    displayName,
    group,
    sourceValue,
    gitRef,
    path,
    how,
    ports,
    lan,
    envText,
    selectedContainer,
    volumes,
    limits,
    copiedLimits,
    copiedContainerLimits,
    hostname,
    resolveEntry,
  } = input;

  const spec: ServiceSpec = {
    server: chosenServer,
    display_name: displayName.trim() || undefined,
    group: group.trim() || undefined,
    source:
      kind === "image"
        ? { image: sourceValue }
        : kind === "git"
          ? {
              build: {
                git: {
                  repo: sourceValue.replace(/\/+$/, ""),
                  ref: gitRef.trim(),
                },
                path: path.trim() || undefined,
                ...cleanHow(how),
              },
            }
          : kind === "package"
            ? { build: { upload: sourceValue, ...cleanHow(how) } }
            : { compose: { content: sourceValue } },
    ports: ports.length ? portsFor(ports, kind === "compose") : undefined,
    lan: kind === "compose" ? undefined : lan,
    env: envText.trim() ? parseEnv(envText) : undefined,
    container: selectedContainer,
    volumes: kind === "image" && volumes.length ? volumes : undefined,
    limits: kind === "image" ? limits : copiedLimits,
    container_limits: copiedContainerLimits,
  };

  const changes: Change[] = [{ op: "upsert_service", name: svcName, spec }];
  if (hostname.trim() && resolveEntry) {
    const { gateway, changes: gatewayChanges } = resolveEntry();
    changes.push(...gatewayChanges, {
      op: "upsert_route",
      spec: {
        hostname: hostname.trim().toLowerCase(),
        service: svcName,
        gateway,
      },
    });
  }
  return changes;
}

function portLabel(p: ComposePortDetail): string {
  const proto = p.udp ? "udp" : "tcp";
  const hostText = p.hostEnd && p.hostEnd !== p.host ? `${p.host}-${p.hostEnd}` : `${p.host}`;
  if (p.container != null) {
    const containerText =
      p.containerEnd && p.containerEnd !== p.container ? `${p.container}-${p.containerEnd}` : `${p.container}`;
    return `固定宿主端口 ${hostText} → ${containerText}/${proto}（${p.service}）`;
  }
  return `固定宿主端口 ${hostText}/${proto}（${p.service}）`;
}

function portsOverlap(a: ComposePortDetail, b: ComposePortDetail): boolean {
  if (a.host == null || b.host == null) return false;
  if (Boolean(a.udp) !== Boolean(b.udp)) return false;
  const aEnd = a.hostEnd ?? a.host;
  const bEnd = b.hostEnd ?? b.host;
  return a.host <= bEnd && b.host <= aEnd;
}

function collectRiskItems(parsed: ComposeInfo): {
  items: ComposeCopyRiskItem[];
  staticPorts: Map<string, ComposePortDetail>;
} {
  const items: ComposeCopyRiskItem[] = [];
  const seen = new Set<string>();
  const staticPorts = new Map<string, ComposePortDetail>();
  const push = (item: ComposeCopyRiskItem) => {
    if (seen.has(item.id)) return;
    seen.add(item.id);
    items.push(item);
  };

  parsed.errors.forEach((err, idx) => {
    push({
      id: `parse_error:${idx}`,
      kind: "parse_error",
      service: "compose",
      label: `YAML 解析失败，无法核实风险：${err}`,
    });
  });

  for (const uv of parsed.unverified) {
    push({
      id: `unverified:${uv.id}`,
      kind: "unverified",
      service: uv.service,
      label: `无法静态核实：${uv.reason}`,
    });
  }

  for (const p of parsed.portDetails) {
    if (p.dynamic || p.unparsed || p.host == null) continue;
    const proto = p.udp ? "udp" : "tcp";
    const hostSpan = p.hostEnd && p.hostEnd !== p.host ? `${p.host}-${p.hostEnd}` : `${p.host}`;
    const id = `fixed_port:${p.service}:${hostSpan}/${proto}`;
    staticPorts.set(id, p);
    push({
      id,
      kind: "fixed_port",
      service: p.service,
      label: portLabel(p),
      collisionKey: `fixed_port:${hostSpan}/${proto}`,
    });
  }

  for (const c of parsed.containerNames) {
    if (c.dynamic) continue;
    push({
      id: `container_name:${c.service}:${c.name}`,
      kind: "container_name",
      service: c.service,
      label: `固定容器名 ${c.name}（${c.service}）`,
      collisionKey: `container_name:${c.name}`,
    });
  }

  for (const v of parsed.volumes) {
    if (v.kind === "tmpfs" || v.kind === "anonymous" || v.dynamic || v.unparsed) continue;
    if (v.kind === "bind") {
      const normalizedSource = normalizeBindPath(v.source) || v.source;
      const prefix = v.volumeName
        ? `命名卷 ${v.volumeName} 绑定宿主机目录 ${v.source}`
        : `宿主机绑定目录 ${v.source}`;
      push({
        id: `bind:${v.service}:${v.volumeName ?? ""}:${normalizedSource}->${v.target}`,
        kind: "bind_or_volume",
        service: v.service,
        label: `${prefix} → ${v.target || "(容器内)"}（${v.service}）`,
        collisionKey: `bind:${normalizedSource}`,
      });
    } else if (v.kind === "external_named") {
      const extKey = v.externalName ?? v.source;
      push({
        id: `ext_vol:${v.service}:${extKey}->${v.target}`,
        kind: "bind_or_volume",
        service: v.service,
        label: `共享外部卷 ${extKey} → ${v.target || "(容器内)"}（${v.service}）`,
        collisionKey: `ext_vol:${extKey}`,
      });
    } else if (v.kind === "named") {
      push({
        id: `named_vol:${v.service}:${v.source}->${v.target}`,
        kind: "named_volume",
        service: v.service,
        label: `项目命名卷 ${v.source} → ${v.target || "(容器内)"}（${v.service}，随新服务项目自动隔离）`,
      });
    }
  }

  for (const env of parsed.envEntries) {
    push({
      id: `inline_env:${env.service}:${env.key}`,
      kind: "inline_env",
      service: env.service,
      label: `内联环境变量 ${env.key}（${env.service}）`,
    });
  }

  for (const ef of parsed.envFiles) {
    if (ef.dynamic) continue;
    push({
      id: `env_file:${ef.service}:${ef.path}`,
      kind: "inline_env",
      service: ef.service,
      label: `环境变量文件 ${ef.path}（${ef.service}）`,
    });
  }

  return { items, staticPorts };
}

export interface InspectComposeCopyOptions {
  targetServer?: string;
  sourceServer?: string;
}

function asComposeInfo(input: ComposeInfo | string): ComposeInfo {
  return typeof input === "string" ? parseCompose(input) : input;
}

/**
 * 扫描复制的 Compose（优先复用已解析的 ComposeInfo，避免重复解析），
 * 识别固定端口、绑定目录（含命名卷 bind driver_opts）/共享外部卷/隔离命名卷、
 * 内联环境变量与固定容器名；区分同服与跨服，并将 YAML 解析失败或动态值标记为未核实。
 */
export function inspectComposeCopyRisks(
  composeInput: ComposeInfo | string,
  sourceComposeInput?: ComposeInfo | string | null,
  opts?: InspectComposeCopyOptions,
): ComposeCopyRiskReport {
  const parsed = asComposeInfo(composeInput);
  const { items, staticPorts } = collectRiskItems(parsed);
  const sameServer = !opts?.targetServer || !opts?.sourceServer || opts.targetServer === opts.sourceServer;

  let hardCollisions: ComposeCopyRiskItem[] = [];
  if (sameServer && sourceComposeInput) {
    const srcParsed = asComposeInfo(sourceComposeInput);
    const { items: srcItems, staticPorts: srcPorts } = collectRiskItems(srcParsed);
    const srcKeys = new Set(srcItems.map((i) => i.collisionKey).filter((k): k is string => Boolean(k)));
    const srcPortList = [...srcPorts.values()];

    hardCollisions = items.filter((item) => {
      if (item.kind === "fixed_port") {
        const curPort = staticPorts.get(item.id);
        return Boolean(curPort && srcPortList.some((sp) => portsOverlap(curPort, sp)));
      }
      return Boolean(item.collisionKey && srcKeys.has(item.collisionKey));
    });
  }

  return {
    items,
    hardCollisions,
    parseErrors: parsed.errors,
    sameServer,
  };
}

/**
 * 复制 Compose 服务预览门禁：
 * - YAML 解析出错、合并键失败或别名超限时直接禁止预览；
 * - 同服存在端口/绑定目录/外部共享卷/固定容器名冲突时禁止预览；
 * - 含任意未核实项或待复核风险（包括项目命名卷、环境变量、跨服端口等）需显式勾选确认。
 */
export function canPreviewCopiedCompose(
  risks: ComposeCopyRiskReport,
  acknowledged: boolean,
): ComposeCopyGate {
  if (risks.parseErrors.length > 0) {
    return { allowed: false, reason: "invalid_yaml" };
  }
  if (risks.hardCollisions.length > 0) {
    return { allowed: false, reason: "hard_collision" };
  }
  if (risks.items.length > 0 && !acknowledged) {
    return { allowed: false, reason: "needs_ack" };
  }
  return { allowed: true };
}
