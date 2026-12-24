import type { ConfigItemView } from "../types";
import type { ServiceDefaults } from "../types.gen";

/** 后端 config_api.rs parse_offset 原生支持的命名时区列表。 */
export const TIMEZONE_PRESETS: readonly string[] = [
  "Asia/Shanghai",
  "UTC",
  "Asia/Hong_Kong",
  "Asia/Singapore",
  "Asia/Taipei",
  "Asia/Tokyo",
  "Asia/Seoul",
  "Europe/London",
  "America/New_York",
  "America/Los_Angeles",
];

/** 每日告警汇总时刻选项（00:00 - 23:00）。 */
export const DIGEST_HOUR_OPTIONS: readonly { value: string; label: string }[] = Array.from(
  { length: 24 },
  (_, hour) => ({
    value: String(hour),
    label: `${String(hour).padStart(2, "0")}:00`,
  }),
);

export const CONFIG_TITLE: Record<string, string> = {
  "core.timezone": "控制面时区",
  "defaults.global": "新建服务全局默认值",
  "core.heartbeat_url": "服务心跳报到基地址",
  "core.deadman_url": "控制面外部反向心跳地址",
  "core.deadman_interval_mins": "控制面反向心跳间隔（分钟）",
  "oidc.email": "OIDC 默认邮箱",
  "alerts.include_logs": "告警通知附带服务最近日志",
  "alerts.digest_hour": "每日告警汇总时刻",
  "retention.audit_days": "操作审计保留天数",
  "retention.metrics_days": "资源监控指标保留天数",
  "retention.events_days": "集群事件保留天数",
  "retention.secret_keep_days": "密钥轮换后旧值保留天数",
  "egress.api_via": "控制面厂商 API 出口",
  "protection.hosts": "允许 SSH/防火墙纳管的服务器",
  "core_backup.to": "控制面备份目标服务器",
};

export type ConfigSectionId = "base" | "defaults" | "alerts" | "retention" | "extra";

export type RetentionKey =
  | "retention.audit_days"
  | "retention.metrics_days"
  | "retention.events_days"
  | "retention.secret_keep_days";

export interface RetentionSpec {
  key: RetentionKey;
  label: string;
  min: number;
  max: number;
  fallback: number;
}

export const RETENTION_SPECS: readonly RetentionSpec[] = [
  { key: "retention.audit_days", label: "操作审计保留天数", min: 7, max: 365, fallback: 90 },
  { key: "retention.metrics_days", label: "资源监控指标保留天数", min: 7, max: 90, fallback: 14 },
  { key: "retention.events_days", label: "集群事件保留天数", min: 14, max: 365, fallback: 90 },
  { key: "retention.secret_keep_days", label: "密钥轮换后旧值保留天数", min: 0, max: 30, fallback: 7 },
];

export const KNOWN_CONFIG_KEYS: ReadonlySet<string> = new Set(Object.keys(CONFIG_TITLE));

export interface ServiceDefaultsDraft {
  timezone: string;
  memoryMb: string;
  cpuCores: string;
  pids: string;
  logMaxMb: string;
  logMaxFiles: string;
  rawLogMaxBytes: number | null;
  rawLogMaxMbText: string;
}

export interface SystemConfigDraft {
  timezone: string;
  egressVia: string;
  oidcEmail: string;
  protectionHosts: string[];
  defaults: ServiceDefaultsDraft;
  alertsIncludeLogs: boolean;
  alertsDigestHour: string;
  heartbeatUrl: string;
  deadmanUrlInput: string;
  deadmanUrlClear: boolean;
  deadmanIntervalMins: string;
  retention: Record<RetentionKey, string>;
  extra: Record<string, string>;
}

export interface ConfigMutation {
  key: string;
  label: string;
  section: ConfigSectionId;
  op: "put" | "delete";
  value?: unknown;
}

export interface ConfigPlanResult {
  mutations: ConfigMutation[];
  dirtySections: ConfigSectionId[];
  changedLabels: string[];
  error: string | null;
}

const BYTES_PER_MIB = 1024 * 1024;
const TIMEZONE_SET = new Set(TIMEZONE_PRESETS);

function strValue(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function numText(value: unknown, fallback: number): string {
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  if (typeof value === "string" && value.trim() !== "") return value.trim();
  return String(fallback);
}

/** 解析逗号分隔的服务器列表并去重保序。 */
export function parseHostList(raw: unknown): string[] {
  if (typeof raw !== "string") return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const part of raw.split(",")) {
    const name = part.trim();
    if (!name || seen.has(name)) continue;
    seen.add(name);
    out.push(name);
  }
  return out;
}

/** 把字节数格式化为易读的 MiB 数字文本。 */
export function formatBytesAsMb(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "";
  const mb = bytes / BYTES_PER_MIB;
  return Number.isInteger(mb) ? String(mb) : String(Number(mb.toFixed(4)));
}

/** 把服务端配置列表映射为结构化表单草稿。 */
export function buildConfigDraft(items: readonly ConfigItemView[]): SystemConfigDraft {
  const byKey = new Map<string, ConfigItemView>();
  for (const item of items) byKey.set(item.key, item);

  const rawDefaults = byKey.get("defaults.global")?.value;
  const defaultsObj: ServiceDefaults =
    rawDefaults && typeof rawDefaults === "object" && !Array.isArray(rawDefaults)
      ? (rawDefaults as ServiceDefaults)
      : {};
  const rawLogBytes =
    typeof defaultsObj.log_max?.max_bytes === "number" && defaultsObj.log_max.max_bytes > 0
      ? defaultsObj.log_max.max_bytes
      : null;
  const rawLogMbText = rawLogBytes != null ? formatBytesAsMb(rawLogBytes) : "";

  const retention = {} as Record<RetentionKey, string>;
  for (const spec of RETENTION_SPECS) {
    const item = byKey.get(spec.key);
    const fallback =
      typeof item?.default_value === "number" ? item.default_value : spec.fallback;
    retention[spec.key] = numText(item?.value, fallback);
  }

  const extra: Record<string, string> = {};
  for (const item of items) {
    if (item.readonly || KNOWN_CONFIG_KEYS.has(item.key)) continue;
    if (item.value == null) extra[item.key] = "";
    else if (typeof item.value === "string") extra[item.key] = item.value;
    else extra[item.key] = JSON.stringify(item.value);
  }

  return {
    timezone: strValue(byKey.get("core.timezone")?.value) || "Asia/Shanghai",
    egressVia: strValue(byKey.get("egress.api_via")?.value),
    oidcEmail: strValue(byKey.get("oidc.email")?.value),
    protectionHosts: parseHostList(byKey.get("protection.hosts")?.value),
    defaults: {
      timezone: defaultsObj.timezone ?? "",
      memoryMb:
        defaultsObj.limits?.memory_mb != null ? String(defaultsObj.limits.memory_mb) : "",
      cpuCores:
        defaultsObj.limits?.cpu_milli != null
          ? String(Number((defaultsObj.limits.cpu_milli / 1000).toFixed(3)))
          : "",
      pids: defaultsObj.limits?.pids != null ? String(defaultsObj.limits.pids) : "",
      logMaxMb: rawLogMbText,
      logMaxFiles:
        defaultsObj.log_max?.max_files != null ? String(defaultsObj.log_max.max_files) : "",
      rawLogMaxBytes: rawLogBytes,
      rawLogMaxMbText: rawLogMbText,
    },
    alertsIncludeLogs: Boolean(byKey.get("alerts.include_logs")?.value),
    alertsDigestHour: numText(byKey.get("alerts.digest_hour")?.value, 9),
    heartbeatUrl: strValue(byKey.get("core.heartbeat_url")?.value),
    deadmanUrlInput: "",
    deadmanUrlClear: false,
    deadmanIntervalMins: numText(byKey.get("core.deadman_interval_mins")?.value, 5),
    retention,
    extra,
  };
}

/** 校验后端 parse_offset 支持的时区名或固定偏移（-12:00 至 +14:00）。 */
export function isValidTimezone(raw: string): boolean {
  const value = raw.trim();
  if (TIMEZONE_SET.has(value)) return true;
  const match = /^([+-])(\d{2}):(\d{2})$/.exec(value);
  if (!match) return false;
  const sign = match[1] === "-" ? -1 : 1;
  const hours = Number(match[2]);
  const minutes = Number(match[3]);
  if (minutes >= 60) return false;
  const seconds = sign * (hours * 60 + minutes) * 60;
  return seconds >= -12 * 3600 && seconds <= 14 * 3600;
}

/** 容器默认时区额外允许 default 与 off。 */
export function isValidContainerTimezone(raw: string): boolean {
  const value = raw.trim();
  return value === "default" || value === "off" || isValidTimezone(value);
}

/** 校验 http:// 或 https:// 地址。 */
export function isValidHttpUrl(raw: string): boolean {
  const value = raw.trim();
  if (!value || /[\u0000-\u001f\u007f]/.test(value)) return false;
  try {
    const parsed = new URL(value);
    return (parsed.protocol === "http:" || parsed.protocol === "https:") && parsed.hostname.length > 0;
  } catch {
    return false;
  }
}

/** 校验 OIDC 默认邮箱格式。 */
export function isValidEmail(raw: string): boolean {
  const value = raw.trim();
  if (!value || /\s/.test(value)) return false;
  const at = value.indexOf("@");
  if (at <= 0 || at !== value.lastIndexOf("@")) return false;
  const domain = value.slice(at + 1);
  return domain.includes(".") && !domain.startsWith(".") && !domain.endsWith(".");
}

function parseInteger(raw: string, min: number, max: number): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < min || n > max) return null;
  return n;
}

function parseOptionalInt(raw: string, min: number, max: number): { ok: true; value: number | null } | { ok: false } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, value: null };
  const n = parseInteger(trimmed, min, max);
  return n == null ? { ok: false } : { ok: true, value: n };
}

function defaultsChanged(base: ServiceDefaultsDraft, next: ServiceDefaultsDraft): boolean {
  return (
    base.timezone.trim() !== next.timezone.trim() ||
    base.memoryMb.trim() !== next.memoryMb.trim() ||
    base.cpuCores.trim() !== next.cpuCores.trim() ||
    base.pids.trim() !== next.pids.trim() ||
    base.logMaxMb.trim() !== next.logMaxMb.trim() ||
    base.logMaxFiles.trim() !== next.logMaxFiles.trim()
  );
}

/** 计算表单改动清单、校验错误和受影响分区。 */
export function planConfigChanges(
  items: readonly ConfigItemView[],
  draft: SystemConfigDraft,
): ConfigPlanResult {
  const base = buildConfigDraft(items);
  const byKey = new Map<string, ConfigItemView>();
  for (const item of items) byKey.set(item.key, item);

  const mutations: ConfigMutation[] = [];
  const dirtySet = new Set<ConfigSectionId>();
  const changedLabels: string[] = [];
  const labelSet = new Set<string>();
  const errors: string[] = [];

  const markDirty = (key: string, section: ConfigSectionId) => {
    const label = CONFIG_TITLE[key] ?? byKey.get(key)?.description ?? key;
    dirtySet.add(section);
    if (!labelSet.has(label)) {
      labelSet.add(label);
      changedLabels.push(label);
    }
    return label;
  };

  const push = (
    key: string,
    section: ConfigSectionId,
    op: "put" | "delete",
    value?: unknown,
  ) => {
    const label = markDirty(key, section);
    mutations.push({ key, label, section, op, value });
  };

  const fail = (key: string, section: ConfigSectionId, message: string) => {
    markDirty(key, section);
    errors.push(message);
  };

  // 1. 基础与接入
  const nextTz = draft.timezone.trim();
  if (nextTz !== base.timezone.trim()) {
    if (!nextTz) {
      push("core.timezone", "base", "delete");
    } else if (!isValidTimezone(nextTz)) {
      fail("core.timezone", "base", "控制面时区格式不对，请选预设或填写如 +08:00");
    } else {
      push("core.timezone", "base", "put", nextTz);
    }
  }

  const nextVia = draft.egressVia.trim();
  if (nextVia !== base.egressVia.trim()) {
    if (!nextVia) push("egress.api_via", "base", "delete");
    else push("egress.api_via", "base", "put", nextVia);
  }

  const nextEmail = draft.oidcEmail.trim();
  if (nextEmail !== base.oidcEmail.trim()) {
    if (!nextEmail) {
      push("oidc.email", "base", "delete");
    } else if (!isValidEmail(nextEmail)) {
      fail("oidc.email", "base", "OIDC 默认邮箱格式不对");
    } else {
      push("oidc.email", "base", "put", nextEmail);
    }
  }

  const nextHosts = parseHostList(draft.protectionHosts.join(","));
  if (nextHosts.join(",") !== base.protectionHosts.join(",")) {
    if (nextHosts.length === 0) push("protection.hosts", "base", "delete");
    else push("protection.hosts", "base", "put", nextHosts.join(","));
  }

  // 2. 新建服务全局默认值
  if (defaultsChanged(base.defaults, draft.defaults)) {
    const d = draft.defaults;
    const tz = d.timezone.trim();
    const beforeErrs = errors.length;
    if (tz && !isValidContainerTimezone(tz)) {
      fail("defaults.global", "defaults", "默认容器时区不支持，可填 default、off 或合法时区");
    }

    const mem = parseOptionalInt(d.memoryMb, 32, 1024 * 1024);
    if (!mem.ok) fail("defaults.global", "defaults", "默认内存上限须为不小于 32 的整数（MB）");

    let cpuMilli: number | null = null;
    const cpuRaw = d.cpuCores.trim();
    if (cpuRaw) {
      const cpu = Number(cpuRaw);
      if (!Number.isFinite(cpu) || cpu < 0.01) {
        fail("defaults.global", "defaults", "默认 CPU 上限须不小于 0.01 核");
      } else {
        cpuMilli = Math.round(cpu * 1000);
      }
    }

    const pids = parseOptionalInt(d.pids, 1, 1_000_000);
    if (!pids.ok) fail("defaults.global", "defaults", "默认进程数上限须为正整数");

    const mbRaw = d.logMaxMb.trim();
    const filesRaw = d.logMaxFiles.trim();
    let logMax: { max_bytes: number; max_files: number } | null = null;
    if (mbRaw || filesRaw) {
      if (!mbRaw || !filesRaw) {
        fail("defaults.global", "defaults", "默认日志单文件大小与保留份数须同时填写");
      } else {
        const mb = Number(mbRaw);
        const files = parseInteger(filesRaw, 1, 4_294_967_295);
        if (!Number.isFinite(mb) || mb <= 0) {
          fail("defaults.global", "defaults", "默认日志单文件大小须为正数（MB）");
        } else if (files == null) {
          fail("defaults.global", "defaults", "默认日志保留份数须为正整数");
        } else {
          const maxBytes =
            mbRaw === d.rawLogMaxMbText && d.rawLogMaxBytes != null
              ? d.rawLogMaxBytes
              : Math.max(1, Math.round(mb * BYTES_PER_MIB));
          logMax = { max_bytes: maxBytes, max_files: files };
        }
      }
    }

    if (errors.length === beforeErrs) {
      const memVal = mem.ok ? mem.value : null;
      const pidsVal = pids.ok ? pids.value : null;
      if (!tz && memVal == null && cpuMilli == null && pidsVal == null && logMax == null) {
        push("defaults.global", "defaults", "delete");
      } else {
        push("defaults.global", "defaults", "put", {
          timezone: tz || null,
          limits: {
            memory_mb: memVal,
            cpu_milli: cpuMilli,
            pids: pidsVal,
          },
          log_max: logMax,
        });
      }
    }
  }

  // 3. 告警与心跳
  if (draft.alertsIncludeLogs !== base.alertsIncludeLogs) {
    push("alerts.include_logs", "alerts", "put", draft.alertsIncludeLogs);
  }

  if (draft.alertsDigestHour.trim() !== base.alertsDigestHour.trim()) {
    const hour = parseInteger(draft.alertsDigestHour, 0, 23);
    if (hour == null) fail("alerts.digest_hour", "alerts", "每日告警汇总时刻须为 0 到 23 的整数");
    else push("alerts.digest_hour", "alerts", "put", hour);
  }

  const nextHb = draft.heartbeatUrl.trim();
  if (nextHb !== base.heartbeatUrl.trim()) {
    if (!nextHb) push("core.heartbeat_url", "alerts", "delete");
    else if (!isValidHttpUrl(nextHb)) fail("core.heartbeat_url", "alerts", "服务心跳报到基地址须以 http:// 或 https:// 开头");
    else push("core.heartbeat_url", "alerts", "put", nextHb);
  }

  const deadmanItem = byKey.get("core.deadman_url");
  const nextDeadman = draft.deadmanUrlInput.trim();
  if (draft.deadmanUrlClear && deadmanItem?.customized) {
    push("core.deadman_url", "alerts", "delete");
  } else if (nextDeadman) {
    if (!isValidHttpUrl(nextDeadman)) {
      fail("core.deadman_url", "alerts", "反向心跳地址须以 http:// 或 https:// 开头");
    } else {
      push("core.deadman_url", "alerts", "put", nextDeadman);
    }
  }

  if (draft.deadmanIntervalMins.trim() !== base.deadmanIntervalMins.trim()) {
    const mins = parseInteger(draft.deadmanIntervalMins, 1, 1440);
    if (mins == null) fail("core.deadman_interval_mins", "alerts", "反向心跳间隔须为 1 到 1440 的整数（分钟）");
    else push("core.deadman_interval_mins", "alerts", "put", mins);
  }

  // 4. 数据保留策略
  for (const spec of RETENTION_SPECS) {
    const raw = draft.retention[spec.key] ?? "";
    if (raw.trim() === (base.retention[spec.key] ?? "").trim()) continue;
    const days = parseInteger(raw, spec.min, spec.max);
    if (days == null) {
      fail(spec.key, "retention", `${spec.label}须为 ${spec.min} 到 ${spec.max} 的整数`);
    } else {
      push(spec.key, "retention", "put", days);
    }
  }

  // 5. 未来新增的未知配置项兜底
  for (const item of items) {
    if (item.readonly || KNOWN_CONFIG_KEYS.has(item.key)) continue;
    const raw = (draft.extra[item.key] ?? "").trim();
    const prev = (base.extra[item.key] ?? "").trim();
    if (raw === prev) continue;
    if (!raw) {
      push(item.key, "extra", "delete");
    } else if (item.value_type === "bool") {
      push(item.key, "extra", "put", raw === "true" || raw === "1");
    } else if (item.value_type === "integer" || item.value_type === "number") {
      const n = Number(raw);
      if (!Number.isFinite(n)) fail(item.key, "extra", `${item.key} 须为有效数字`);
      else push(item.key, "extra", "put", n);
    } else {
      push(item.key, "extra", "put", raw);
    }
  }

  return {
    mutations,
    dirtySections: [...dirtySet],
    changedLabels,
    error: errors[0] ?? null,
  };
}
