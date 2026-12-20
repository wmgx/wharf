import React from "react";
import { Copy } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export type CodeLang =
  | "yaml"
  | "bash"
  | "python"
  | "json"
  | "toml"
  | "caddy"
  | "env"
  | "plain";

export function detectLang(filenameOrHint?: string): CodeLang {
  const s = (filenameOrHint || "").toLowerCase();
  if (s.endsWith(".yml") || s.endsWith(".yaml") || s.includes("compose"))
    return "yaml";
  if (s.endsWith(".json") || s.endsWith(".hujson")) return "json";
  if (s.endsWith(".toml")) return "toml";
  if (s.endsWith(".py") || s === "python") return "python";
  if (s.endsWith(".sh") || s.endsWith(".bash") || s === "sh" || s === "bash")
    return "bash";
  if (s.endsWith(".env")) return "env";
  if (s.includes("caddy")) return "caddy";
  return "plain";
}

function highlightInlineValues(text: string): React.ReactNode {
  if (!text) return null;
  const regex =
    /(\[\[[@\w.:-]+\]\]|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\$\{?[\w]+\}?|#.*$|\b(?:true|false|null)\b|\b\d+(?:\.\d+)?(?:ms|s|m|h|d|MB|GB|%)?\b)/g;

  const nodes: React.ReactNode[] = [];
  let last = 0;
  let match: RegExpExecArray | null;
  let k = 0;
  while ((match = regex.exec(text)) !== null) {
    if (match.index > last) {
      nodes.push(<span key={k++}>{text.slice(last, match.index)}</span>);
    }
    const token = match[0];
    let cls = "";
    if (token.startsWith("[[")) {
      cls = "text-warning font-semibold bg-warning/10 rounded px-0.5";
    } else if (token.startsWith("#")) {
      cls = "text-muted-foreground/80 italic";
    } else if (token.startsWith('"') || token.startsWith("'")) {
      cls = "text-success";
    } else if (token.startsWith("$")) {
      cls = "text-violet-600 dark:text-violet-400";
    } else if (/^(true|false|null)$/.test(token)) {
      cls = "text-violet-600 dark:text-violet-400 font-medium";
    } else {
      cls = "text-amber-600 dark:text-amber-400 font-medium";
    }
    nodes.push(
      <span key={k++} className={cls}>
        {token}
      </span>,
    );
    last = regex.lastIndex;
  }
  if (last < text.length) {
    nodes.push(<span key={k++}>{text.slice(last)}</span>);
  }
  return nodes;
}

function renderTokens(line: string, lang: CodeLang): React.ReactNode {
  if (!line) return "\u00A0";
  const trimmed = line.trimStart();
  if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
    return <span className="text-muted-foreground/80 italic">{line}</span>;
  }
  if (lang === "toml" && /^\[.+\]$/.test(trimmed)) {
    return <span className="text-primary font-semibold">{line}</span>;
  }
  if (lang === "yaml" || lang === "toml" || lang === "env") {
    const m =
      lang === "yaml"
        ? line.match(/^(\s*-?\s*)([\w.-]+)(:)(.*)$/)
        : line.match(/^(\s*)([\w.-]+)(\s*=\s*)(.*)$/);
    if (m) {
      return (
        <>
          <span>{m[1]}</span>
          <span className="text-sky-600 dark:text-sky-400 font-medium">
            {m[2]}
          </span>
          <span className="text-muted-foreground">{m[3]}</span>
          {highlightInlineValues(m[4])}
        </>
      );
    }
  }
  if (lang === "json") {
    const m = line.match(/^(\s*)("[^"]+")(\s*:\s*)(.*)$/);
    if (m) {
      return (
        <>
          <span>{m[1]}</span>
          <span className="text-sky-600 dark:text-sky-400">{m[2]}</span>
          <span className="text-muted-foreground">{m[3]}</span>
          {highlightInlineValues(m[4])}
        </>
      );
    }
  }
  if (lang === "caddy") {
    const m = line.match(/^(\s*)([\w./:*-]+)(.*)$/);
    if (m) {
      return (
        <>
          <span>{m[1]}</span>
          <span className="text-violet-600 dark:text-violet-400 font-medium">
            {m[2]}
          </span>
          {highlightInlineValues(m[3])}
        </>
      );
    }
  }
  return highlightInlineValues(line);
}

/** 轻量只读语法高亮代码块（无外部构建依赖） */
export function CodeBlock({
  code,
  lang,
  filename,
  title,
  firstLine = 1,
  className,
  maxHeightClass = "max-h-[460px]",
  wrap = false,
}: {
  code: string;
  lang?: CodeLang;
  filename?: string;
  title?: string;
  firstLine?: number;
  className?: string;
  maxHeightClass?: string;
  wrap?: boolean;
}) {
  const effectiveLang = lang || detectLang(filename);
  const lines = code.split("\n");
  const lineNumDigits = String(firstLine + Math.max(lines.length - 1, 0)).length;

  return (
    <div
      className={cn(
        "rounded-lg border bg-background overflow-hidden flex flex-col min-w-0 w-full",
        className,
      )}
    >
      {title && (
        <div className="flex items-center justify-between px-3 py-1.5 border-b bg-muted/40 text-meta">
          <span className="font-mono text-muted-foreground">{title}</span>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            className="h-6 px-2 text-meta gap-1"
            onClick={() => {
              navigator.clipboard?.writeText(code);
              toast.success("已复制");
            }}
          >
            <Copy className="size-3" />
            复制
          </Button>
        </div>
      )}
      <div className={cn("overflow-auto min-w-0 w-full font-mono text-meta leading-[1.6]", maxHeightClass)}>
        <div className={cn("p-2.5", wrap ? "w-full" : "w-fit min-w-full")}>
          {lines.map((line, i) => (
            <div key={i} className="flex min-w-0">
              <span
                className="select-none text-right pr-3 text-muted-foreground/50 shrink-0"
                style={{ minWidth: `${lineNumDigits + 1.5}ch` }}
              >
                {firstLine + i}
              </span>
              <span className={wrap ? "min-w-0 flex-1 whitespace-pre-wrap break-all" : "whitespace-pre"}>
                {renderTokens(line, effectiveLang)}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
