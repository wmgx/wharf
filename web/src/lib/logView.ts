const BEIJING_OFFSET_MS = 8 * 3600 * 1000;
const TS_ISO_RE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})$/;
const LOG_PREFIX_RE = /^((?:[^{|\r\n]* \| )?)(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))(\s|$)/;

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function pad3(n: number): string {
  return String(n).padStart(3, "0");
}

function parseIsoMs(input: string): { ms: number; hasFrac: boolean; tz: string } | null {
  const m = input.trim().match(TS_ISO_RE);
  if (!m) return null;
  const [, base, frac, rawTz] = m;
  const tz = rawTz.length === 5 ? `${rawTz.slice(0, 3)}:${rawTz.slice(3)}` : rawTz;
  const normFrac = frac ? `.${frac.slice(0, 3).padEnd(3, "0")}` : "";
  const ms = Date.parse(`${base}${normFrac}${tz}`);
  if (Number.isNaN(ms)) return null;
  return { ms, hasFrac: Boolean(frac), tz };
}

function isUtcOffset(tz: string): boolean {
  return tz === "Z" || tz === "+00:00" || tz === "-00:00";
}

/** 把 RFC 3339 / ISO 时间字符串格式化为东八区（+08:00）；无法解析时原样返回。 */
export function formatLogTimestamp(input: string, forceMillis = false): string {
  const parsed = parseIsoMs(input);
  if (!parsed) return input;
  const d = new Date(parsed.ms + BEIJING_OFFSET_MS);
  const date = `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;
  const time = `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}`;
  const millis = forceMillis || parsed.hasFrac ? `.${pad3(d.getUTCMilliseconds())}` : "";
  return `${date}T${time}${millis}+08:00`;
}

/** 把日志行首时间戳转成 HH:MM:SS：UTC 转东八区，已有非零偏移则保留其本地钟面。 */
export function formatLogClock(input: string): string {
  const parsed = parseIsoMs(input);
  if (!parsed) return input.slice(11, 19);
  if (!isUtcOffset(parsed.tz)) return input.trim().slice(11, 19);
  const d = new Date(parsed.ms + BEIJING_OFFSET_MS);
  return `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}`;
}

/** 把多行日志文本中以 UTC 结尾的行首/容器前缀时间戳转为东八区（+08:00）。 */
export function normalizeLogTextTimestamps(text: string): string {
  if (!text) return text;
  return text
    .split("\n")
    .map((line) => {
      const hasCr = line.endsWith("\r");
      const body = hasCr ? line.slice(0, -1) : line;
      const m = body.match(LOG_PREFIX_RE);
      if (!m) return line;
      const [, prefix, ts, sep] = m;
      const parsed = parseIsoMs(ts);
      if (!parsed || !isUtcOffset(parsed.tz)) return line;
      const rest = body.slice(prefix.length + ts.length + sep.length);
      return `${prefix}${formatLogTimestamp(ts)}${sep}${rest}${hasCr ? "\r" : ""}`;
    })
    .join("\n");
}

export function redactLog(text: string) {
  return text
    .replace(/([a-z][\w+.-]*:\/\/)[^/\s@]+@/gi, "$1***@")
    .replace(/((?:cookie|authorization|[\w-]*(?:password|passwd|token|secret|(?:api|access|private)[_-]?key))["']?\s*[:=]\s*).*/gi, "$1***")
    .replace(/[\w.+-]+@[\w.-]+\.[a-z]{2,}/gi, "[邮箱]")
    .replace(/\bBearer\s+\S+|\b(?:sk-|ghp_)[\w-]+/gi, "***")
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b|(?:[a-f\d]{1,4}:){2,}[a-f\d:]*:[a-f\d]+/gi, "[IP]")
    .replace(/\b(?:[a-z\d_-]+\.)+[a-z]{2,}\b/gi, "[域名]");
}

export function filterLog(text: string, query: string, context: number, condition: string, columns: string) {
  const q = query.trim().toLowerCase();
  const expr = condition.trim().match(/^([\w.-]+)\s*(>=|<=|!=|=|>|<)\s*(.+)$/);
  if (condition.trim() && !expr) return "筛选格式无效";
  const fields = columns.split(",").map((s) => s.trim()).filter(Boolean);
  const lines = text.split("\n");
  const selected = new Set<number>();
  const formatted = lines.map((line, i) => {
    let record: Record<string, unknown> = {};
    if (expr || fields.length) {
      try {
        record = JSON.parse(line);
      } catch {
        return fields.length ? "" : line;
      }
      if (!record || typeof record !== "object") return fields.length ? "" : line;
    }
    const view = fields.length
      ? JSON.stringify(Object.fromEntries(fields.filter((k) => Object.hasOwn(record, k)).map((k) => [k, record[k]])))
      : line;
    if (expr) {
      const [, key, op, value] = expr;
      if (!Object.hasOwn(record, key)) return view;
      const a = record[key];
      const b = Number(value);
      const match =
        op === "="
          ? String(a) === value
          : op === "!="
            ? String(a) !== value
            : op === ">"
              ? Number(a) > b
              : op === ">="
                ? Number(a) >= b
                : op === "<"
                  ? Number(a) < b
                  : Number(a) <= b;
      if (!match) return view;
    }
    if (line.toLowerCase().includes(q)) {
      const radius = q || expr ? context : 0;
      for (let n = i - radius; n <= i + radius; n++) selected.add(n);
    }
    return view;
  });
  return formatted.filter((_, i) => selected.has(i)).join("\n") || (text ? "没有匹配的日志" : "");
}
