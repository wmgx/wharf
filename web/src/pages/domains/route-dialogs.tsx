import { useState } from "react";
import { CodeEditor } from "@/components/code-editor";
import { Field } from "@/components/fields";
import { TargetFields, sameTarget, targetError, type Target } from "@/components/target-fields";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { useStatus } from "@/status";
import type { RouteInjectSpec } from "@/types.gen";

/** 修改指向：只改详情里的本地状态，由底部“预览改动”统一提交。 */
export function EditTargetDialog({ hostname, target, onSave, onClose }: { hostname: string; target: Target; onSave: (t: Target) => void; onClose: () => void }) {
  const { status } = useStatus();
  const services = status?.services ?? [];
  const [value, setValue] = useState(target);
  const [touched, setTouched] = useState(false);
  const error = targetError(value, services);
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined}>
        <DialogHeader><DialogTitle className="break-all">修改 {hostname} 的指向</DialogTitle></DialogHeader>
        <TargetFields value={value} onChange={(t) => { setValue(t); setTouched(true); }} services={services} idPrefix="edit-target" touched={touched} />
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>取消</Button>
          <Button disabled={!!error || sameTarget(value, target)} onClick={() => { onSave(value); onClose(); }}>确定</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** 修改跳转目标。 */
export function EditRedirectDialog({ hostname, url, onSave, onClose }: { hostname: string; url: string; onSave: (url: string) => void; onClose: () => void }) {
  const [value, setValue] = useState(url);
  const trimmed = value.trim();
  const bad = !/^https?:\/\/\S+$/.test(trimmed);
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined}>
        <DialogHeader><DialogTitle className="break-all">修改 {hostname} 的跳转</DialogTitle></DialogHeader>
        <Field label="跳转到" htmlFor="edit-redirect">
          <Input id="edit-redirect" className="font-mono" autoFocus value={value} onChange={(e) => setValue(e.target.value)} />
          {bad && trimmed !== url && <p className="text-xs text-destructive">以 http:// 或 https:// 开头</p>}
        </Field>
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>取消</Button>
          <Button disabled={bad || trimmed === url} onClick={() => { onSave(trimmed); onClose(); }}>确定</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** 路径要以 / 开头，不能有空白和 {}"#，和后端一致。 */
function pathError(path: string, taken: string[]): string | null {
  if (!path.startsWith("/") || /[\s{}"#]/.test(path)) return "以 / 开头，不能有空格和 {}\"#";
  if (taken.includes(path)) return "已经有这个路径的转发";
  return null;
}

/** 加一条按路径转发。 */
export function AddPathDialog({ taken, onAdd, onClose }: { taken: string[]; onAdd: (path: string, t: Target) => void; onClose: () => void }) {
  const { status } = useStatus();
  const services = status?.services ?? [];
  const [path, setPath] = useState("");
  const [target, setTarget] = useState<Target>({ kind: "service", service: "" });
  const [touched, setTouched] = useState(false);
  const p = path.trim();
  const perr = p ? pathError(p, taken) : null;
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined}>
        <DialogHeader><DialogTitle>加路径转发</DialogTitle></DialogHeader>
        <div className="grid gap-4">
          <Field label="路径" htmlFor="path-rule" help="/ws 只匹配这一个路径，/api/* 匹配它下面的全部">
            <Input id="path-rule" className="font-mono" autoFocus placeholder="/api/*" value={path} onChange={(e) => setPath(e.target.value)} />
            {perr && <p className="text-xs text-destructive">{perr}</p>}
          </Field>
          <TargetFields value={target} onChange={(t) => { setTarget(t); setTouched(true); }} services={services} idPrefix="path-target" touched={touched} />
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>取消</Button>
          <Button disabled={!p || !!perr || !!targetError(target, services)} onClick={() => { onAdd(p, target); onClose(); }}>加上</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** 常用片段。`@m` 插入时换成没用过的匹配器名，同一个片段插两次也不冲突。 */
const SNIPPETS: [string, string, string][] = [
  ["禁止访问路径", "deny", "@m path /admin/*\nrespond @m 403"],
  ["路径只给内网", "outside", "@m {\n\tpath /admin/*\n\tnot remote_ip private_ranges 100.64.0.0/10 fd7a:115c:a1e0::/48\n}\nrespond @m 403"],
  ["只允许这些 IP", "others", "@m not remote_ip 203.0.113.0/24 private_ranges 100.64.0.0/10 fd7a:115c:a1e0::/48\nrespond @m 403"],
  ["安全响应头", "", "header {\n\tStrict-Transport-Security \"max-age=31536000\"\n\tX-Frame-Options SAMEORIGIN\n\tX-Content-Type-Options nosniff\n\tReferrer-Policy strict-origin-when-cross-origin\n}"],
  ["禁止搜索引擎收录", "", "header X-Robots-Tag \"noindex, nofollow\""],
];

function insertSnippet(text: string, base: string, snippet: string): string {
  let name = base;
  for (let i = 2; base && new RegExp(`@${name}\\b`).test(text); i++) name = `${base}${i}`;
  const body = base ? snippet.replaceAll("@m", `@${name}`) : snippet;
  const head = text.trimEnd();
  return `${head}${head ? "\n\n" : ""}${body}\n`;
}

/** 自定义 Caddy 配置，原样插进这个域名的站点块。 */
export function CaddyDialog({ hostname, value, onSave, onClose }: { hostname: string; value: string; onSave: (text: string) => void; onClose: () => void }) {
  const [text, setText] = useState(value);
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-2xl" aria-describedby={undefined}>
        <DialogHeader><DialogTitle className="break-all">{hostname} 的 Caddy 配置</DialogTitle></DialogHeader>
        <Field label="插进站点块的配置" htmlFor="route-caddy" help="下发前用 Caddy 校验，写错了不会生效">
          <CodeEditor id="route-caddy" lang="caddy" className="min-h-64" value={text} onChange={setText} placeholder={"@admin path /admin/*\nrespond @admin 403"} />
        </Field>
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-muted-foreground">插入</span>
          {SNIPPETS.map(([label, base, snippet]) => <Button key={label} variant="outline" size="xs" onClick={() => setText(insertSnippet(text, base, snippet))}>{label}</Button>)}
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>取消</Button>
          <Button disabled={text === value} onClick={() => { onSave(text); onClose(); }}>确定</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function parseInjectPaths(raw: string): string[] {
  return raw
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function injectPathsError(paths: string[]): string | null {
  if (paths.length > 32) return "路径前缀最多 32 条";
  const seen = new Set<string>();
  for (const p of paths) {
    if (
      p.length > 200 ||
      !p.startsWith("/") ||
      p.includes("//") ||
      p.includes("*") ||
      p.includes("?") ||
      /[\s{}"#`\\]/.test(p) ||
      p.split("/").some((seg) => seg === "." || seg === "..")
    ) {
      return `路径前缀 ${p} 不合法`;
    }
    const norm = p === "/" ? "/" : p.replace(/\/+$/, "");
    if (norm === "/_wharf" || norm.startsWith("/_wharf/")) {
      return `不能指向 /_wharf 保留路径：${p}`;
    }
    if (seen.has(norm)) return `路径前缀 ${p} 重复`;
    seen.add(norm);
  }
  return null;
}

const BARE_SECRET_RE = /^[A-Za-z0-9_-]+$/;
const PURE_DIGITS_RE = /^[0-9]+$/;
const VALID_VAR_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;
const ACCOUNT_REF_RE =
  /^account\.([a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?)\.(?:username|password)$/;

function isSecretOrAccountRef(name: string): boolean {
  return BARE_SECRET_RE.test(name) || ACCOUNT_REF_RE.test(name);
}

/** 与后端 parse_placeholder / validate_inject_text 对齐，跳过合法 JS 如 [[0]]。 */
function hasForbiddenInjectPlaceholder(js: string): boolean {
  if (js.includes("[[WHARF_") || js.includes("[[ACME_DNS_")) return true;
  let rest = js;
  while (true) {
    const first = rest.indexOf("[[");
    if (first < 0) return false;
    const endRel = rest.slice(first + 2).indexOf("]]");
    if (endRel < 0) return false;
    const end = first + 2 + endRel;
    const innerStart = first + 1;
    const nested = rest.slice(innerStart, end).lastIndexOf("[[");
    const start = nested >= 0 ? innerStart + nested : first;
    const inner = rest.slice(start + 2, end);
    rest = rest.slice(end + 2);

    if (
      inner.startsWith("@") ||
      inner.startsWith("SELF_PORT:") ||
      (inner.startsWith("var:") && VALID_VAR_RE.test(inner.slice(4)))
    ) {
      continue;
    }
    const colon = inner.indexOf(":");
    if (colon < 0) {
      if (PURE_DIGITS_RE.test(inner)) continue;
      if (isSecretOrAccountRef(inner)) return true;
      continue;
    }
    const prefix = inner.slice(0, colon);
    const name = inner.slice(colon + 1);
    if (prefix === "url" || prefix === "b64" || prefix === "json" || prefix === "FILE") {
      return true;
    }
    if (BARE_SECRET_RE.test(prefix) && isSecretOrAccountRef(name)) {
      return true;
    }
  }
}

function injectJsError(js: string): string | null {
  if (!js.trim()) return null;
  if (new TextEncoder().encode(js).length > 64 * 1024) return "脚本超过 64 KB";
  if (hasForbiddenInjectPlaceholder(js)) {
    return "脚本不能包含密钥或应用账号占位符";
  }
  return null;
}

function normalizeInjectSpec(v: RouteInjectSpec | null): RouteInjectSpec | null {
  if (!v || !v.js.trim()) return null;
  return {
    js: v.js,
    ...(v.paths?.length ? { paths: v.paths } : {}),
    ...(v.auth_only ? { auth_only: true } : {}),
  };
}

/** 路由级自定义网页脚本注入。 */
export function InjectDialog({
  hostname,
  value,
  onSave,
  onClose,
}: {
  hostname: string;
  value: RouteInjectSpec | null;
  onSave: (next: RouteInjectSpec | null) => void;
  onClose: () => void;
}) {
  const [js, setJs] = useState(value?.js ?? "");
  const [pathsText, setPathsText] = useState((value?.paths ?? []).join(", "));
  const [authOnly, setAuthOnly] = useState(!!value?.auth_only);

  const parsedPaths = parseInjectPaths(pathsText);
  const pathsErr = injectPathsError(parsedPaths);
  const jsErr = injectJsError(js);
  const next = normalizeInjectSpec({
    js,
    paths: parsedPaths,
    auth_only: authOnly,
  });
  const unchanged = JSON.stringify(next) === JSON.stringify(normalizeInjectSpec(value));
  const canSave = !!next && !pathsErr && !jsErr && !unchanged;

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-2xl" aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle className="break-all">{hostname} 的网页脚本</DialogTitle>
        </DialogHeader>
        <div className="grid gap-4">
          <Field label="JavaScript 脚本" htmlFor="route-inject-js">
            <CodeEditor
              id="route-inject-js"
              lang="js"
              className="min-h-64"
              value={js}
              onChange={setJs}
              placeholder={"console.log('ready');"}
            />
            {jsErr && <p className="text-xs text-destructive">{jsErr}</p>}
          </Field>
          <Field label="生效路径前缀" htmlFor="route-inject-paths">
            <Input
              id="route-inject-paths"
              className="font-mono"
              placeholder="/login"
              value={pathsText}
              onChange={(e) => setPathsText(e.target.value)}
            />
            {pathsErr && <p className="text-xs text-destructive">{pathsErr}</p>}
          </Field>
          <div className="flex items-center justify-between gap-3">
            <span className="text-sm">仅已过门禁用户注入</span>
            <Switch
              checked={authOnly}
              onCheckedChange={(v) => setAuthOnly(v === true)}
              aria-label="仅已过门禁用户注入"
            />
          </div>
        </div>
        <DialogFooter>
          {value && (
            <Button
              variant="destructive"
              className="mr-auto"
              onClick={() => {
                onSave(null);
                onClose();
              }}
            >
              删除
            </Button>
          )}
          <Button variant="ghost" onClick={onClose}>取消</Button>
          <Button
            disabled={!canSave}
            onClick={() => {
              onSave(next);
              onClose();
            }}
          >
            确定
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
