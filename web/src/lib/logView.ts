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
