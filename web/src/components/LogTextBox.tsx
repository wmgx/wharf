import { filterLog, normalizeLogTextTimestamps, redactLog } from "@/lib/logView";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import React, { useMemo, useState } from "react";
import { Copy, Download, Pause, Play, Search, WrapText } from "lucide-react";
import { toast } from "sonner";
import { AppSelect } from "@/components/AppSelect";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

const LOG_TOKEN_RE =
  /(\[[a-zA-Z0-9._:-]+\]|\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b|\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b|\b(?:ERROR|FATAL|PANIC|CRIT|CRITICAL|ERR|OOM|SIGKILL)\b|\b(?:WARN|WARNING)\b|\b(?:INFO|OK|READY|SUCCESS|PASS)\b|\b(?:DEBUG|TRACE)\b|\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b|(?<=\s)(?:2\d{2}|3\d{2}|4\d{2}|5\d{2})(?=\s|$)|https?:\/\/\S+|(?<=\s)\/[a-zA-Z0-9._~/?=&%-]+|\b[a-zA-Z_][\w.-]*=[^\s,;]+|\b\d+(?:\.\d+)?(?:ms|s|MB|GB|KB|%)\b)/g;

function highlightQuery(text: string, query: string, keyPrefix: string): React.ReactNode {
  const q = query.trim();
  if (!q) return text;
  const lower = text.toLowerCase();
  const qLower = q.toLowerCase();
  if (!lower.includes(qLower)) return text;
  const parts: React.ReactNode[] = [];
  let cursor = 0;
  let idx = lower.indexOf(qLower, cursor);
  let k = 0;
  while (idx !== -1) {
    if (idx > cursor) parts.push(text.slice(cursor, idx));
    parts.push(
      <mark key={`${keyPrefix}-m-${k++}`} className="bg-amber-300/65 dark:bg-amber-500/40 text-foreground rounded-xs px-0.5">
        {text.slice(idx, idx + q.length)}
      </mark>
    );
    cursor = idx + q.length;
    idx = lower.indexOf(qLower, cursor);
  }
  if (cursor < text.length) parts.push(text.slice(cursor));
  return parts;
}

function renderLogLine(line: string, query: string): React.ReactNode {
  if (!line) return "\u00a0";
  const nodes: React.ReactNode[] = [];
  let last = 0;
  let k = 0;
  LOG_TOKEN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = LOG_TOKEN_RE.exec(line)) !== null) {
    if (m.index > last) {
      nodes.push(<React.Fragment key={`t-${k++}`}>{highlightQuery(line.slice(last, m.index), query, `p-${k}`)}</React.Fragment>);
    }
    const tok = m[0];
    let cls = "";
    if (tok.startsWith("[") && tok.endsWith("]")) cls = "text-violet-600 dark:text-violet-400 font-medium";
    else if (/^\d{4}-\d{2}-\d{2}|^\d{2}:\d{2}:\d{2}/.test(tok)) cls = "text-muted-foreground";
    else if (/^(ERROR|FATAL|PANIC|CRIT|CRITICAL|ERR|OOM|SIGKILL)$/.test(tok)) cls = "text-red-600 dark:text-red-400 font-semibold";
    else if (/^(WARN|WARNING)$/.test(tok)) cls = "text-amber-600 dark:text-amber-400 font-semibold";
    else if (/^(INFO|OK|READY|SUCCESS|PASS)$/.test(tok)) cls = "text-emerald-600 dark:text-emerald-400 font-medium";
    else if (/^(DEBUG|TRACE)$/.test(tok)) cls = "text-slate-500 dark:text-slate-400";
    else if (/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)$/.test(tok)) cls = "text-sky-600 dark:text-sky-400 font-semibold";
    else if (/^5\d{2}$/.test(tok)) cls = "text-red-600 dark:text-red-400 font-semibold";
    else if (/^4\d{2}$/.test(tok)) cls = "text-amber-600 dark:text-amber-400 font-semibold";
    else if (/^[23]\d{2}$/.test(tok)) cls = "text-emerald-600 dark:text-emerald-400 font-medium";
    else if (tok.startsWith("http") || tok.startsWith("/")) cls = "text-sky-700 dark:text-sky-300";
    else if (tok.includes("=")) {
      const eq = tok.indexOf("=");
      nodes.push(
        <span key={`kv-${k++}`}>
          <span className="text-indigo-600 dark:text-indigo-400">{highlightQuery(tok.slice(0, eq), query, `k-${k}`)}</span>
          <span className="text-muted-foreground">=</span>
          <span className="text-teal-700 dark:text-teal-300">{highlightQuery(tok.slice(eq + 1), query, `v-${k}`)}</span>
        </span>
      );
      last = m.index + tok.length;
      continue;
    } else cls = "text-teal-600 dark:text-teal-400";
    nodes.push(
      <span key={`s-${k++}`} className={cls}>
        {highlightQuery(tok, query, `h-${k}`)}
      </span>
    );
    last = m.index + tok.length;
  }
  if (last < line.length) {
    nodes.push(<React.Fragment key={`e-${k++}`}>{highlightQuery(line.slice(last), query, `e-${k}`)}</React.Fragment>);
  }
  return nodes;
}

function lineSeverityClass(line: string): string {
  if (/\b(ERROR|FATAL|PANIC|CRIT|CRITICAL|OOM|SIGKILL)\b|\s5\d{2}(\s|$)|exit code [1-9]/i.test(line)) {
    return "bg-destructive/6";
  }
  if (/\b(WARN|WARNING)\b|\s4\d{2}(\s|$)/.test(line)) {
    return "bg-warning/8";
  }
  return "";
}

export function LogTextBox({
  text,
  title,
  actions,
  summary,
  filename = "wharf.log",
  heightClass = "h-72",
  paused,
  onTogglePause,
  liveText,
  className,
}: {
  summary?: string;
  text?: string;
  liveText?: string;
  title?: string;
  actions?: React.ReactNode;
  filename?: string;
  heightClass?: string;
  paused?: boolean;
  onTogglePause?: () => void;
  className?: string;
}) {
  const [query, setQuery] = useState("");
  const [wrap, setWrap] = useState(true);
  const [context, setContext] = useState(0);
  const [advanced, setAdvanced] = useState(false);
  const [condition, setCondition] = useState("");
  const [columns, setColumns] = useState("");
  const [preview, setPreview] = useState("");

  const rawText = useMemo(
    () => normalizeLogTextTimestamps(text ?? liveText ?? ""),
    [text, liveText],
  );
  const filteredText = useMemo(
    () => filterLog(rawText, query, context, advanced ? condition : "", advanced ? columns : ""),
    [rawText, query, context, advanced, condition, columns]
  );
  const lineCount = useMemo(() => (filteredText ? filteredText.split("\n").length : 0), [filteredText]);

  const handleCopy = async (content: string) => {
    try {
      await navigator.clipboard.writeText(content);
      setPreview("");
      toast.success("已复制");
    } catch {
      toast.error("复制失败");
    }
  };

  const handleDownload = () => {
    try {
      const blob = new Blob([filteredText + "\n"], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      toast.error("下载失败");
    }
  };

  return (
    <div className={cn("rounded-xl border bg-card overflow-hidden", className)}>
      <div className="px-3 py-2 border-b bg-muted/40 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          {title && <span className="text-xs font-semibold text-foreground">{title}</span>}
          {actions}
          {onTogglePause && (
            <Button type="button" variant="outline" size="xs" onClick={onTogglePause} className="gap-1">
              {paused ? <Play className="size-3" /> : <Pause className="size-3" />}
              {paused ? "继续" : "暂停"}
            </Button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5 max-sm:w-full">
          <div className="relative max-sm:w-full">
            <Search className="size-3 text-muted-foreground absolute left-2 top-1/2 -translate-y-1/2 pointer-events-none" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="过滤关键词…"
              aria-label="过滤关键词"
              className="h-7 w-full sm:w-44 pl-7 text-xs bg-background"
            />
          </div>
          <Button type="button" variant={wrap ? "secondary" : "outline"} size="xs" onClick={() => setWrap((w) => !w)} title="切换自动换行" aria-label="切换自动换行">
            <WrapText className="size-3" />
          </Button>
          <Button variant={advanced ? "secondary" : "outline"} aria-pressed={advanced} size="xs" onClick={() => setAdvanced(!advanced)}>
            筛选
          </Button>
          <Button size="xs" variant="outline" disabled={!filteredText} onClick={() => setPreview(redactLog([summary, filteredText].filter(Boolean).join("\n")))}>
            {summary ? "脱敏摘要" : "脱敏复制"}
          </Button>
          <Button type="button" variant="outline" size="xs" onClick={() => handleCopy(filteredText)} title="复制日志" aria-label="复制日志">
            <Copy className="size-3" />
          </Button>
          <Button type="button" variant="outline" size="xs" onClick={handleDownload} title="下载日志" aria-label="下载日志">
            <Download className="size-3" />
          </Button>
        </div>
      </div>

      <Dialog open={!!preview} onOpenChange={(open) => !open && setPreview("")}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{summary ? "脱敏摘要" : "脱敏预览"}</DialogTitle>
          </DialogHeader>
          <textarea aria-label="待复制文本" className="h-52 min-w-0 w-full rounded-md border p-3 font-mono text-xs" value={preview} onChange={(e) => setPreview(e.target.value)} />
          <DialogFooter>
            <Button onClick={() => handleCopy(preview)}>复制</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {(advanced || query.trim()) && (
        <div className="flex flex-wrap items-center gap-2 px-3 py-2 border-b text-xs">
          <AppSelect
            ariaLabel="上下文"
            className="w-32"
            value={String(context)}
            onValueChange={(v) => setContext(+v)}
            options={[0, 2, 5, 10].map((n) => ({ value: String(n), label: n ? "前后各 " + n + " 行" : "只看匹配行" }))}
          />
          {advanced && (
            <>
              <Input aria-label="JSON 条件" className="h-7 w-44 text-xs" placeholder="条件，如 status>=500" value={condition} onChange={(e) => setCondition(e.target.value)} />
              <Input aria-label="JSON 选列" className="h-7 w-48 text-xs" placeholder="选列，如 time,status" value={columns} onChange={(e) => setColumns(e.target.value)} />
            </>
          )}
        </div>
      )}

      <div
        role="textbox"
        aria-readonly="true"
        aria-label={title || "日志内容"}
        data-log-viewer="highlighted"
        className={cn(
          "w-full overflow-y-auto bg-muted/20 py-2 font-mono text-[12px] leading-relaxed text-foreground select-text cursor-text selection:bg-primary/20",
          wrap ? "overflow-x-hidden" : "overflow-x-auto",
          heightClass
        )}
      >
        {filteredText.split("\n").map((ln, idx) => (
          <div key={idx} className={cn("flex items-start px-3 py-0.5 hover:bg-accent/35 transition-colors", lineSeverityClass(ln))}>
            <span className="select-none text-[11px] text-muted-foreground/45 text-right pr-3 w-8 shrink-0 tabular-nums">{idx + 1}</span>
            <span className={cn("min-w-0 flex-1", wrap ? "whitespace-pre-wrap break-words" : "whitespace-pre")}>{renderLogLine(ln, query)}</span>
          </div>
        ))}
      </div>

      <div className="px-3 py-1.5 border-t bg-muted/30 flex items-center justify-between text-[11px] text-muted-foreground tabular-nums">
        <span>{paused ? "已暂停" : ""}</span>
        <span>{lineCount} 行</span>
      </div>
    </div>
  );
}
