import { useEffect, useState, type ReactNode } from "react";
import { ArrowLeftIcon, ArrowUpRightIcon, CheckIcon, CopyIcon } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { api, ApiError } from "@/api";
import { CodeBlock as HighlightCodeBlock } from "@/components/CodeHighlight";
import { Tip } from "@/components/kit";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";
import type { LiveState, NetworkMode, ServerView, ServiceView, Source } from "@/types";

export type Tone = "ok" | "warn" | "bad" | "idle";

/** 现状 → 颜色和文字。 */
/** 服务状态：控制面按优先级挑好的一句话。 */
export function serviceTone(svc?: Pick<ServiceView, "status">): { tone: Tone; text: string } {
  const s = svc?.status;
  if (!s) return { tone: "idle", text: "未知" };
  const seen = (s.actual === "offline" || s.actual === "unknown") && s.observed_at ? ` · ${ago(s.observed_at)}看到` : "";
  return { tone: s.tone ?? "idle", text: (s.summary ?? s.actual ?? "未知") + seen };
}

export function liveTone(live?: LiveState | null): { tone: Tone; text: string } {
  if (!live) return { tone: "idle", text: "未知" };
  switch (live.state) {
    case "running":
      return live.in_sync === false ? { tone: "warn", text: "运行中 · 和配置不一致" } : { tone: "ok", text: "运行中" };
    case "partial":
      return { tone: "warn", text: "部分运行" };
    case "stopped":
      return { tone: "bad", text: "已停止" };
    case "missing":
      return { tone: "bad", text: "未部署" };
    default:
      return { tone: "idle", text: live.error ? "查不到现状" : "未知" };
  }
}

export function serverTone(s: ServerView): Tone {
  return !s.joined ? "idle" : s.online ? "ok" : "bad";
}

export function serverText(s: ServerView): string {
  if (!s.joined) return "未加入";
  if (!s.online) return "离线";
  return s.rtt_ms != null ? `${s.rtt_ms} ms` : "在线";
}

/** 接入方式的显示名。 */
export const MODES: Record<NetworkMode, string> = { tailscale: "Tailscale", lan: "内网直连", public: "仅公网" };

const GB = 1024 ** 3;

/** 磁盘余量，例如 `12.3G / 40G`；剩余不到 10% 或 5G 时 `low`。 */
/** 剩余 / 总量；Docker 存储在另一块盘上时两块都列出来。 */
export function diskText(s: ServerView): { text: string; low: boolean } | null {
  const disks = [
    ["", s.report?.disk],
    ["Docker ", s.report?.docker_disk],
  ].filter((x): x is [string, { total: number; free: number }] => !!x[1]);
  if (disks.length === 0) return null;
  const g = (n: number) => `${(n / GB).toFixed(n < 10 * GB ? 1 : 0)}G`;
  const label = (l: string) => (disks.length > 1 && !l ? "系统 " : l);
  return {
    text: disks.map(([l, d]) => `${label(l)}${g(d.free)} / ${g(d.total)}`).join(" · "),
    low: disks.some(([, d]) => d.free < d.total / 10 || d.free < 5 * GB),
  };
}

const DOT: Record<Tone, string> = {
  ok: "bg-success",
  warn: "bg-warning",
  bad: "bg-destructive",
  idle: "bg-muted-foreground/40",
};

export function Dot({ tone, className }: { tone: Tone; className?: string }) {
  return <span className={cn("inline-block size-2 shrink-0 rounded-full", DOT[tone], className)} />;
}

const BADGE: Record<Tone, string> = {
  ok: "bg-success/10 text-foreground",
  warn: "bg-warning/14 text-foreground",
  bad: "bg-destructive/12 text-destructive",
  idle: "bg-secondary text-muted-foreground",
};

export function StatusBadge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <span
      className={cn(
        "inline-flex max-w-full items-center gap-1.5 px-2 py-0.5 rounded-md text-meta font-medium shrink-0 whitespace-nowrap",
        BADGE[tone],
      )}
    >
      <Dot tone={tone} className="size-1.5" />
      <span className="truncate">{children}</span>
    </span>
  );
}

/** 服务器名：等宽小标签。 */
export function ServerTag({ name, onClick }: { name: string; onClick?: () => void }) {
  return (
    <span
      role={onClick ? "button" : undefined}
      tabIndex={onClick ? 0 : undefined}
      onClick={
        onClick
          ? (e) => {
              e.stopPropagation();
              onClick();
            }
          : undefined
      }
      onKeyDown={
        onClick
          ? (e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                e.stopPropagation();
                onClick();
              }
            }
          : undefined
      }
      className={cn(
        "inline-flex max-w-full items-center rounded-md border px-1.5 py-px font-mono text-meta text-muted-foreground",
        onClick && "cursor-pointer hover:text-foreground hover:border-foreground/30",
      )}
    >
      <span className="truncate" title={name}>{name}</span>
    </span>
  );
}

export function imageOf(s: ServiceView): string {
  return sourceLabel(s.spec.source, "compose");
}

/** 来源的一行说明：镜像名、git 仓库@分支，或本机代码。 */
export function sourceLabel(source: Source, compose = "compose 文件"): string {
  if ("image" in source) return source.image;
  if ("compose" in source) return compose;
  const { git, upload, path } = source.build;
  const sub = path ? ` /${path}` : "";
  if (git) return `${git.repo.replace(/^https:\/\//, "")}@${git.ref}${sub}`;
  return `本机代码 ${upload?.slice(0, 12) ?? ""}${sub}`;
}

/** 先显示首字母，控制面取到图标后再替换。 */
export function Mark({ name, url, className }: { name: string; url?: string; className?: string }) {
  const [icon, setIcon] = useState<{ url: string; src: string } | null>(null);
  useEffect(() => {
    if (!url) return;
    let origin: string;
    try { origin = new URL(url).origin; } catch { return; }
    if (origin === "null") return;
    let active = true;
    api.get<string | null>(`/api/home/favicon?origin=${encodeURIComponent(origin)}`).then((src) => {
      if (active && src) setIcon({ url, src });
    }).catch(() => {});
    return () => { active = false; };
  }, [url]);
  const letter = name.replace(/[^a-z0-9]/gi, "").slice(0, 1).toUpperCase() || "?";
  return (
    <span
      className={cn(
        "grid size-9 shrink-0 place-items-center overflow-hidden rounded-lg border bg-secondary text-xs font-semibold text-foreground",
        className,
      )}
    >
      {icon && icon.url === url ? (
        <img className="size-5 object-contain" src={icon.src} alt="" onError={() => setIcon(null)} />
      ) : (
        letter
      )}
    </span>
  );
}

type Note = "info" | "warn" | "bad" | "ok";

const NOTE: Record<Note, string> = {
  info: "border-border bg-muted/50",
  warn: "border-warning/30 bg-warning/10",
  bad: "border-destructive/30 bg-destructive/10 text-destructive",
  ok: "border-success/30 bg-success/10 text-success",
};

export function Notice({ kind = "info", children, className }: { kind?: Note; children: ReactNode; className?: string }) {
  return <div className={cn("rounded-md border px-3 py-2.5 text-sm", NOTE[kind], className)}>{children}</div>;
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  const body =
    error instanceof ApiError ? error.body : { message: String((error as Error)?.message ?? error), hint: undefined, suggest: [] };
  return (
    <Notice kind="bad">
      {body.message}
      {body.hint && <div className="mt-1 text-foreground/70">{body.hint}</div>}
      {body.suggest?.map((s) => (
        <code className="mt-1.5 block font-mono text-xs text-foreground/70" key={s}>
          $ {s}
        </code>
      ))}
    </Notice>
  );
}

export function PageHeader({ title, description, actions, back, count }: { title: ReactNode; description?: ReactNode; actions?: ReactNode; back?: { to: string; label: string }; count?: number }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        {back && (
          <Link to={back.to} className="mb-3 inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
            <ArrowLeftIcon className="size-3.5" />
            {back.label}
          </Link>
        )}
        <h1 className="flex items-center gap-3 text-2xl font-semibold tracking-tight">
          {title}
          {count != null && <span className="text-base font-normal text-muted-foreground">{count}</span>}
        </h1>
        {description && <div className="mt-1 text-sm text-muted-foreground">{description}</div>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  );
}

export function SectionTitle({ children, count, action }: { children: ReactNode; count?: number; action?: ReactNode }) {
  return (
    <div className="mb-2.5 flex min-h-8 items-center justify-between gap-2">
      <h2 className="flex items-baseline gap-1.5 text-body font-medium text-muted-foreground">
        {children}
        {count != null && <span className="font-normal text-muted-foreground/70">{count}</span>}
      </h2>
      {action}
    </div>
  );
}

export function Empty({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed px-6 py-10 text-center text-sm text-muted-foreground">
      {children}
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}

export function CodeBlock({
  children,
  className,
  lang,
  wrap,
  maxHeightClass,
}: {
  children: ReactNode;
  className?: string;
  lang?: import("@/components/CodeHighlight").CodeLang;
  wrap?: boolean;
  maxHeightClass?: string;
}) {
  if (typeof children === "string") {
    return (
      <HighlightCodeBlock
        code={children}
        lang={lang}
        wrap={wrap}
        maxHeightClass={maxHeightClass}
        className={className}
      />
    );
  }
  return (
    <pre className={cn("max-h-[460px] overflow-auto rounded-lg border bg-background p-2.5 font-mono text-meta leading-[1.6]", className)}>
      {children}
    </pre>
  );
}

/** 卡片墙载入时的占位。 */
export function CardsSkeleton({ count = 3 }: { count?: number }) {
  return (
    <div className="grid grid-cols-[repeat(auto-fill,minmax(260px,1fr))] gap-3">
      {Array.from({ length: count }, (_, i) => (
        <Skeleton key={i} className="h-[104px] rounded-xl" />
      ))}
    </div>
  );
}

export function ago(iso?: string): string {
  if (!iso) return "-";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "刚刚";
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`;
  if (s < 86400) return `${Math.floor(s / 3600)} 小时前`;
  return new Date(iso).toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

/** 复制按钮：点了图标变成对勾，1.5 秒后恢复。不触发外层卡片或行的点击。 */
export function CopyButton({ text, className, label }: { text: string; className?: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <Tip text="复制"><button
      type="button"
      aria-label={label ?? `复制 ${text}`}
      className={cn("inline-flex size-6 shrink-0 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground", className)}
      onClick={async (e) => {
        e.preventDefault();
        e.stopPropagation();
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        } catch {
          toast.error("复制失败，手动选中复制");
        }
      }}
    >
      {done ? <CheckIcon className="size-3.5 text-success" /> : <CopyIcon className="size-3.5" />}
    </button></Tip>
  );
}

/** 地址或域名：点击新标签页打开，旁边带复制。`host:port` 按 http 打开，域名按 https。 */
export function OpenLink({ value, label, className }: { value: string; label?: ReactNode; className?: string }) {
  const href = /^https?:\/\//.test(value) ? value : /^[\d.]+:\d+$|^\[.*\]:\d+$|^localhost:/.test(value) ? `http://${value}` : `https://${value}`;
  return (
    <span className={cn("group/open inline-flex min-w-0 max-w-full items-center gap-0.5 text-primary", className)}>
      <a
        href={href}
        target="_blank"
        rel="noreferrer"
        onClick={(e) => e.stopPropagation()}
        className="inline-flex min-w-0 items-center gap-1 truncate hover:underline underline-offset-2"
      >
        <span className="truncate" title={value}>{label ?? value}</span>
        <ArrowUpRightIcon className="size-3 shrink-0 opacity-80" />
      </a>
      <CopyButton text={value.replace(/^https?:\/\//, "")} className="opacity-0 group-hover/open:opacity-100 focus-visible:opacity-100 transition-opacity" />
    </span>
  );
}

/**
 * 整块可点的卡片或表格行：不用 `<a>` 包住，这样里面的文字能拖选复制。
 * 选中了文字时不跳转；点到里面的链接、按钮交给它们自己；Ctrl/⌘ 点击在新标签页打开。
 * `to` 是站内路径，`href` 是外部地址（总在新标签页打开）。
 */
export function useClickable(): (target: { to?: string; href?: string }) => {
  role: "link";
  tabIndex: number;
  onClick: (e: React.MouseEvent) => void;
  onKeyDown: (e: React.KeyboardEvent) => void;
} {
  const nav = useNavigate();
  return ({ to, href }) => {
    const go = (newTab: boolean) => {
      if (href) window.open(href, "_blank", "noreferrer");
      else if (to) newTab ? window.open(to, "_blank") : nav(to);
    };
    return {
      role: "link",
      tabIndex: 0,
      onClick: (e) => {
        if (window.getSelection()?.toString()) return;
        if ((e.target as HTMLElement).closest("a,button,input,label,[role=menuitem]")) return;
        go(e.metaKey || e.ctrlKey);
      },
      onKeyDown: (e) => {
        if (e.key === "Enter" && e.target === e.currentTarget) go(e.metaKey || e.ctrlKey);
      },
    };
  };
}
