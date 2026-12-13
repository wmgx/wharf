import { parseCompose } from "@/components/compose";
import { parseEnv, portsFor } from "@/components/fields";
import { cleanHow, type BuildHow } from "@/lib/build-how";
import type { Change, PortSpec, ServiceSpec, ServiceView, VolumeSpec } from "@/types";

export type ComposeRiskKind = "fixed_port" | "bind_or_volume" | "inline_env" | "container_name";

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
  fingerprint: string;
}

export type ComposeCopyGate =
  | { allowed: true }
  | { allowed: false; reason: "hard_collision" | "needs_ack" };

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

const indentOf = (line: string) => line.length - line.trimStart().length;
const unquote = (s: string) => s.trim().replace(/^["']|["']$/g, "");

interface ExtraComposeDetails {
  envEntries: { service: string; raw: string }[];
  envFiles: { service: string; path: string }[];
  containerNames: { service: string; name: string }[];
  publishedPorts: { service: string; host: string; protocol: string }[];
  volumes: { service: string; source: string; target: string }[];
}

function scanComposeDetails(text: string): ExtraComposeDetails {
  const out: ExtraComposeDetails = {
    envEntries: [],
    envFiles: [],
    containerNames: [],
    publishedPorts: [],
    volumes: [],
  };

  let inServices = false;
  let svcIndent = -1;
  let service = "";
  let section: "environment" | "env_file" | "ports" | "volumes" | null = null;
  let sectionIndent = -1;
  let pendingPublished: string | undefined;
  let pendingProtocol = "tcp";
  let pendingVolSource: string | undefined;
  let pendingVolTarget: string | undefined;

  const flushPending = () => {
    if (section === "ports" && pendingPublished) {
      out.publishedPorts.push({
        service,
        host: pendingPublished,
        protocol: pendingProtocol,
      });
    }
    if (section === "volumes" && pendingVolSource) {
      out.volumes.push({
        service,
        source: pendingVolSource,
        target: pendingVolTarget ?? "",
      });
    }
    pendingPublished = undefined;
    pendingProtocol = "tcp";
    pendingVolSource = undefined;
    pendingVolTarget = undefined;
  };

  for (const rawLine of text.split("\n")) {
    const line = rawLine.replace(/\s+#.*$/, "");
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const indent = indentOf(line);

    if (indent === 0) {
      flushPending();
      inServices = trimmed === "services:";
      svcIndent = -1;
      service = "";
      section = null;
      sectionIndent = -1;
      continue;
    }
    if (!inServices) continue;

    if (svcIndent < 0) svcIndent = indent;
    if (indent === svcIndent) {
      flushPending();
      service = unquote(trimmed.replace(/:$/, ""));
      section = null;
      sectionIndent = -1;
      continue;
    }

    if (section && indent <= sectionIndent) {
      flushPending();
      section = null;
    }

    if (!section) {
      const m = /^([a-z_]+):\s*(.*)$/.exec(trimmed);
      if (!m) continue;
      const [, key, rest] = m;
      if (key === "container_name" && rest) {
        out.containerNames.push({ service, name: unquote(rest) });
      } else if (key === "env_file" && rest && !rest.startsWith("[")) {
        out.envFiles.push({ service, path: unquote(rest) });
      } else if (key === "environment" || key === "env_file" || key === "ports" || key === "volumes") {
        section = key;
        sectionIndent = indent;
        if (rest && rest !== "[]" && rest !== "{}") {
          // 行内 JSON/数组写法，如 environment: ["API_KEY=demo"] 或 ports: ["20000:80"]
          const inner = rest.replace(/^\[|\]$/g, "").split(",").map(unquote).filter(Boolean);
          for (const item of inner) {
            if (key === "environment") out.envEntries.push({ service, raw: item });
            if (key === "env_file") out.envFiles.push({ service, path: item });
          }
        }
      }
      continue;
    }

    if (section === "environment") {
      if (trimmed === "[]" || trimmed === "{}") continue;
      if (trimmed.startsWith("- ")) {
        out.envEntries.push({ service, raw: unquote(trimmed.slice(2)) });
      } else {
        out.envEntries.push({ service, raw: trimmed });
      }
      continue;
    }

    if (section === "env_file") {
      if (trimmed === "[]" || trimmed === "{}") continue;
      const val = unquote(trimmed.startsWith("- ") ? trimmed.slice(2) : trimmed);
      if (val) out.envFiles.push({ service, path: val });
      continue;
    }

    const item = trimmed.startsWith("- ") ? trimmed.slice(2).trim() : null;
    if (item !== null) flushPending();
    const kv = /^([a-z_]+):\s*(.*)$/.exec(item ?? trimmed);

    if (section === "ports") {
      if (kv) {
        if (kv[1] === "published" && kv[2]) pendingPublished = unquote(kv[2]);
        if (kv[1] === "protocol" && kv[2]) pendingProtocol = unquote(kv[2]).toLowerCase();
      } else if (item) {
        const cleaned = unquote(item);
        const [addrProto] = cleaned.split("/");
        const proto = cleaned.toLowerCase().includes("/udp") ? "udp" : "tcp";
        const parts = addrProto.split(":");
        if (parts.length >= 2) {
          const host = parts[parts.length - 2];
          if (host) out.publishedPorts.push({ service, host, protocol: proto });
        }
      }
      continue;
    }

    if (section === "volumes") {
      if (kv) {
        if (kv[1] === "source" && kv[2]) pendingVolSource = unquote(kv[2]);
        if (kv[1] === "target" && kv[2]) pendingVolTarget = unquote(kv[2]);
      } else if (item) {
        const parts = unquote(item).split(":");
        if (parts.length >= 2) {
          out.volumes.push({ service, source: parts[0], target: parts[1] });
        }
      }
    }
  }
  flushPending();
  return out;
}

function collectRiskItems(composeText: string): ComposeCopyRiskItem[] {
  if (!composeText.trim()) return [];
  const parsed = parseCompose(composeText);
  const extra = scanComposeDetails(composeText);
  const items: ComposeCopyRiskItem[] = [];
  const seen = new Set<string>();
  const push = (item: ComposeCopyRiskItem) => {
    if (seen.has(item.id)) return;
    seen.add(item.id);
    items.push(item);
  };

  for (const p of parsed.ports) {
    const proto = p.udp ? "udp" : "tcp";
    push({
      id: `fixed_port:${p.service}:${p.host}/${proto}`,
      kind: "fixed_port",
      service: p.service,
      label: `固定宿主端口 ${p.host} → ${p.container}/${proto}（${p.service}）`,
      collisionKey: `fixed_port:${p.host}/${proto}`,
    });
  }
  for (const p of extra.publishedPorts) {
    push({
      id: `fixed_port:${p.service}:${p.host}/${p.protocol}`,
      kind: "fixed_port",
      service: p.service,
      label: `固定宿主端口 ${p.host}/${p.protocol}（${p.service}）`,
      collisionKey: `fixed_port:${p.host}/${p.protocol}`,
    });
  }

  for (const c of extra.containerNames) {
    push({
      id: `container_name:${c.service}:${c.name}`,
      kind: "container_name",
      service: c.service,
      label: `固定容器名 ${c.name}（${c.service}）`,
      collisionKey: `container_name:${c.name}`,
    });
  }

  for (const v of [...parsed.volumes, ...extra.volumes]) {
    const isBind = v.source.startsWith("/") || v.source.startsWith(".") || v.source.startsWith("~");
    const kindLabel = isBind ? "宿主机绑定目录" : "命名卷挂载";
    push({
      id: `volume:${v.service}:${v.source}->${v.target}`,
      kind: "bind_or_volume",
      service: v.service,
      label: `${kindLabel} ${v.source} → ${v.target || "(容器内)"}（${v.service}）`,
      collisionKey: `volume:${v.source}`,
    });
  }

  for (const env of extra.envEntries) {
    const key = env.raw.split(/[=:]/, 1)[0]?.trim() || env.raw;
    push({
      id: `inline_env:${env.service}:${key}`,
      kind: "inline_env",
      service: env.service,
      label: `内联环境变量 ${key}（${env.service}）`,
    });
  }
  for (const ef of extra.envFiles) {
    push({
      id: `env_file:${ef.service}:${ef.path}`,
      kind: "inline_env",
      service: ef.service,
      label: `环境变量文件 ${ef.path}（${ef.service}）`,
    });
  }

  return items;
}

/** 扫描复制的 Compose 文本，识别固定端口、绑定挂载/数据卷、内联环境变量和固定容器名。 */
export function inspectComposeCopyRisks(
  composeText: string,
  sourceComposeText?: string,
): ComposeCopyRiskReport {
  const items = collectRiskItems(composeText);
  const sourceCollisionKeys = new Set(
    sourceComposeText
      ? collectRiskItems(sourceComposeText)
          .map((i) => i.collisionKey)
          .filter((k): k is string => Boolean(k))
      : [],
  );
  const hardCollisions = sourceComposeText
    ? items.filter((i) => i.collisionKey && sourceCollisionKeys.has(i.collisionKey))
    : [];
  const fingerprint = items.map((i) => i.id).sort().join("|");
  return { items, hardCollisions, fingerprint };
}

/**
 * 复制 Compose 服务预览门禁：
 * - 存在与原服务完全一致的硬冲突（相同宿主机端口/挂载源/容器名）时，禁止预览；
 * - 其余待复核项（内联环境变量或修改后仍含端口/卷）需用户显式勾选已复核。
 */
export function canPreviewCopiedCompose(
  risks: ComposeCopyRiskReport,
  acknowledgedFingerprint: string | null,
): ComposeCopyGate {
  if (risks.hardCollisions.length > 0) {
    return { allowed: false, reason: "hard_collision" };
  }
  if (risks.items.length > 0 && acknowledgedFingerprint !== risks.fingerprint) {
    return { allowed: false, reason: "needs_ack" };
  }
  return { allowed: true };
}
