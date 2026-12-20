import { useEffect, useRef, useState } from "react";
import { RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { ErrorNote, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { Field, KvRows, monoInput } from "@/components/fields";
import { Panel } from "@/components/kit";
import { bytes } from "@/components/metrics";
import { StatusDot, Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useStatus } from "@/status";
import { useShell } from "@/store/shell-store";
import type { ScriptRuntime, TaskRuntime } from "@/types";

export const runtimeLabels = { python: "Python", node: "Node", shell: "Shell" };
const buildLabels = { ok: "已打好", building: "正在打", stale: "要重打", error: "打失败" };
const tones = { ok: "ok", building: "warn", stale: "warn", error: "error" } as const;

function dependencyText({ lang, deps, apt }: TaskRuntime["spec"]) {
  let count = deps.split("\n").filter((line) => line.trim() && !line.trim().startsWith("#")).length;
  if (lang === "node" && deps.trim()) {
    try {
      count = Object.keys(JSON.parse(deps)).length;
    } catch {
      return "依赖格式错误";
    }
  }
  return [count ? count + " 个包" : "", apt.length ? "系统包 " + apt.length : ""].filter(Boolean).join(" · ") || "—";
}

export function RuntimesPanel({ items, loading, onEdit }: {
  items: TaskRuntime[];
  loading: boolean;
  onEdit: (item: TaskRuntime) => void;
}) {
  const { guardedNavigate } = useShell();
  return (
    <DataTable
      fill
      rows={items}
      loading={loading}
      rowKey={(r) => r.name}
      onRowClick={onEdit}
      empty="暂无运行环境"
      cols={[
        {
          key: "name", header: "名称",
          cell: (r) => (
            <span className="flex items-center gap-2">
              <span className="font-mono wrap-anywhere">{r.name}</span>
              {r.built_in && <Tag>内置</Tag>}
            </span>
          ),
        },
        { key: "lang", header: "语言", cell: (r) => runtimeLabels[r.spec.lang] },
        {
          key: "base", header: "基础镜像", show: "hidden xl:table-cell",
          cell: (r) => <span className="font-mono text-meta text-muted-foreground wrap-anywhere">{r.spec.base}</span>,
        },
        { key: "deps", header: "依赖", cell: (r) => <span className="text-muted-foreground">{dependencyText(r.spec)}</span> },
        {
          key: "users", header: "在用",
          cell: (r) => (
            <span className="flex flex-wrap gap-x-2 gap-y-0.5">
              {r.users.length === 0 && <span className="text-muted-foreground">—</span>}
              {r.users.map((t) => (
                <button key={t} type="button" onClick={(event) => {
                  event.stopPropagation();
                  guardedNavigate("/tasks/" + encodeURIComponent(t) + "?tab=settings");
                }} className="cursor-pointer font-mono text-meta wrap-anywhere hover:underline">{t}</button>
              ))}
            </span>
          ),
        },
        {
          key: "builds", header: "各服务器",
          cell: (r) => (
            <span className="flex flex-wrap gap-1.5">
              {Object.keys(r.builds).length === 0 && <span className="text-muted-foreground">还没打过</span>}
              {Object.entries(r.builds).map(([server, build]) => (
                <span key={server} title={buildLabels[build.status]} className="inline-flex items-center gap-1 rounded-md border px-1.5 py-px font-mono text-meta">
                  <StatusDot tone={tones[build.status]} />{server}
                </span>
              ))}
            </span>
          ),
        },
      ]}
    />
  );
}

export function RuntimeDialog({ current, items, refresh, onClose }: {
  current: TaskRuntime | null;
  items: TaskRuntime[];
  refresh: () => Promise<void>;
  onClose: () => void;
}) {
  const { status } = useStatus();
  const source = (lang: ScriptRuntime) => items.find((r) => r.built_in && r.spec.lang === lang)?.spec.base ?? "";
  const [name, setName] = useState(current?.name ?? "");
  const [lang, setLang] = useState<ScriptRuntime>(current?.spec.lang ?? "python");
  const [base, setBase] = useState(current?.spec.base ?? source("python"));
  const [text, setText] = useState(current?.spec.deps ?? "");
  const [packages, setPackages] = useState<{ key: string; value: string }[]>(() =>
    current?.spec.lang === "node" && current.spec.deps.trim()
      ? Object.entries<string>(JSON.parse(current.spec.deps)).map(([key, value]) => ({ key, value }))
      : [],
  );
  const deps = lang === "node"
    ? (packages.length ? JSON.stringify(Object.fromEntries(packages.map(({ key, value }) => [key.trim(), value.trim()]))) : "")
    : text;
  const packageError = packages.some(({ key, value }) => !key.trim() || !value.trim())
    ? "包名和版本号不能为空"
    : new Set(packages.map(({ key }) => key.trim())).size !== packages.length ? "包名重复" : "";
  const [apt, setApt] = useState(current?.spec.apt.join(" ") ?? "");
  const [preview, setPreview] = useState<"save" | "remove" | null>(null);
  const [confirmation, setConfirmation] = useState("");
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>();
  const abort = useRef<AbortController | null>(null);
  useEffect(() => () => abort.current?.abort(), []);
  const latest = current && items.find((r) => r.name === current.name);
  const builtIn = current?.built_in;
  const builds = Object.entries(latest?.builds ?? {});
  const users = latest?.users ?? [];
  const candidates = (status?.servers ?? []).filter((s) => s.online && !latest?.builds[s.name]);
  const spec = { lang, base: base.trim(), deps, apt: apt.split(/[\s,]+/).filter(Boolean) };
  const oldDeps = current?.spec.deps ?? "";
  const original = current?.spec.lang === "node" && oldDeps.trim() ? JSON.stringify(JSON.parse(oldDeps)) : oldDeps;
  const changed = !current || current.spec.base !== spec.base || original !== deps || current.spec.apt.join(" ") !== spec.apt.join(" ");
  const invalid = !current && (!/^[a-z][a-z0-9-]{0,29}[a-z0-9]$/.test(name)
    ? "2–31 位小写字母、数字或短横线，字母开头，短横线不能结尾"
    : items.some((r) => r.name === name) ? "名称已存在" : "");
  const inProgress = busy !== "" || builds.some(([, b]) => b.status === "building");
  const path = `/api/task-runtimes/${encodeURIComponent(name)}`;

  async function rebuild(servers: string[]) {
    if (busy) return;
    const controller = new AbortController();
    abort.current = controller;
    setError(null);
    const errors: string[] = [];
    try {
      for (const server of servers) {
        if (controller.signal.aborted) break;
        setBusy(server);
        try {
          await api.post(`${path}/build/${encodeURIComponent(server)}`, {}, { signal: controller.signal });
        } catch (e) {
          if (!controller.signal.aborted) errors.push(server + " · " + (e as Error).message);
        }
        await refresh();
      }
      if (errors.length) setError(errors.join("，"));
      else if (!controller.signal.aborted) toast.success("运行环境已构建");
    } finally {
      setBusy("");
      setTarget("");
      abort.current = null;
    }
  }

  async function apply() {
    if (busy || !preview) return;
    setBusy("apply");
    setError(null);
    try {
      if (preview === "remove" && current) {
        await api.del(path + "?version=" + current.version + "&confirm=" + encodeURIComponent(confirmation));
      } else {
        await api.put(path, { spec, version: current?.version ?? 0 });
      }
      toast.success(preview === "remove" ? "已删除运行环境" : "已保存运行环境");
      onClose();
    } catch (e) {
      setError(e);
    } finally {
      setBusy("");
      await refresh();
    }
  }

  const removing = preview === "remove";
  const title = removing ? "删除运行环境" : !current ? "新建运行环境" : preview ? "修改运行环境" : "";
  return (
    <Dialog open onOpenChange={(v) => { if (!v && !busy) onClose(); }}>
      <DialogContent aria-describedby={undefined} showCloseButton={!busy} className="sm:max-w-2xl max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            {title}{(current || preview) && <span className="font-mono wrap-anywhere">{name}</span>}
            {builtIn && <Tag>内置</Tag>}
          </DialogTitle>
        </DialogHeader>
        {preview ? (
          <div className="space-y-3 text-body">
            <Panel className="space-y-2 p-4">
              <div className="font-medium">{runtimeLabels[lang]} · {removing ? "删除定义和专用镜像" : "保存运行环境"}</div>
              <div className="font-mono text-meta wrap-anywhere">{current && current.spec.base !== spec.base && current.spec.base + " → "}{spec.base}</div>
              {!removing && (
                <>
                  <div>依赖 · {dependencyText(spec)}</div>
                  {spec.deps.trim() && (
                    <pre className="max-h-44 overflow-auto rounded-md bg-muted p-2 text-meta">
                      {lang === "node" ? packages.map((p) => p.key + "  " + p.value).join("\n") : spec.deps}
                    </pre>
                  )}
                  {spec.apt.length > 0 && <div className="font-mono text-meta wrap-anywhere">{spec.apt.join(" ")}</div>}
                </>
              )}
            </Panel>
            {!removing && <div>{users.length ? users.join("、") + " 下次运行时重建镜像" : "任务首次使用时构建镜像"}</div>}
            {builds.length > 0 && <div>{builds.map(([server]) => server).join("、")}{removing ? " 的专用镜像将被删除" : " 的镜像将标记为要重打"}</div>}
            {removing && (
              <Field label={"输入 " + name + " 确认删除"} htmlFor="runtime-confirm">
                <Input id="runtime-confirm" value={confirmation} onChange={(e) => setConfirmation(e.target.value)} className={monoInput} />
              </Field>
            )}
          </div>
        ) : (
          <div className="space-y-4 text-body">
            <div className="grid grid-cols-1 sm:grid-cols-[minmax(0,1fr)_9rem] gap-3">
              {current ? (
                <Field label="基础镜像" htmlFor="runtime-base">
                  <Input id="runtime-base" value={base} onChange={(e) => setBase(e.target.value)} disabled={builtIn || !!busy} className={monoInput} />
                </Field>
              ) : (
                <Field label="名称" htmlFor="runtime-name" note={name && invalid || undefined}>
                  <Input id="runtime-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="py-data" className={monoInput} />
                </Field>
              )}
              <Field label="语言">
                <AppSelect ariaLabel="语言" className="w-full" value={lang} disabled={!!current}
                  options={Object.entries(runtimeLabels).map(([value, label]) => ({ value, label }))}
                  onValueChange={(value) => {
                    const next = value as ScriptRuntime;
                    setLang(next);
                    setBase(source(next));
                    setText("");
                    setPackages([]);
                  }}
                />
              </Field>
            </div>
            {!current && (
              <Field label="基础镜像" htmlFor="runtime-base">
                <Input id="runtime-base" value={base} onChange={(e) => setBase(e.target.value)} className={monoInput} />
              </Field>
            )}
            {!builtIn && lang === "python" && (
              <Field label="依赖 · requirements.txt" htmlFor="runtime-deps">
                <Textarea id="runtime-deps" rows={6} spellCheck={false} disabled={!!busy} className="min-h-32 font-mono text-xs"
                  value={text} onChange={(e) => setText(e.target.value)} placeholder="pandas==2.2.3" />
              </Field>
            )}
            {!builtIn && lang === "node" && (
              <fieldset disabled={!!busy}>
                <KvRows compact title="依赖 · package.json" rows={packages} onChange={setPackages} addLabel="添加依赖"
                  keyPlaceholder="包名 · zx" valuePlaceholder="版本 · ^8.2.0" emptyText="暂无依赖" />
                {packageError && <div className="text-meta text-destructive">{packageError}</div>}
              </fieldset>
            )}
            {!builtIn && (
              <Field label="系统包" note={lang === "shell" ? "apk" : "apt"} htmlFor="runtime-apt">
                <Input id="runtime-apt" value={apt} disabled={!!busy} onChange={(e) => setApt(e.target.value)} className={monoInput} placeholder={lang === "shell" ? "curl jq" : "libpq5"} />
              </Field>
            )}
            {current && (
              <div>
                <div className="mb-2 flex items-center justify-between">
                  <span className="text-muted-foreground">各服务器</span>
                  {builds.length > 0 && (
                    <Button type="button" variant="ghost" size="sm" className="text-muted-foreground -mr-2"
                      disabled={inProgress || changed} onClick={() => rebuild(builds.map(([server]) => server))}>
                      <RefreshCw className="size-3.5" />全部重打
                    </Button>
                  )}
                </div>
                <Panel className="divide-y">
                  {!builds.length && <div className="px-4 py-2.5 text-muted-foreground">还没打过</div>}
                  {builds.map(([server, b]) => (
                    <div key={server} className="flex items-center gap-3 px-4 py-2">
                      <StatusDot tone={busy === server ? "warn" : tones[b.status]} />
                      <span className="sm:w-28 font-mono wrap-anywhere">{server}</span>
                      <span className="flex-1 text-muted-foreground">
                        {busy === server ? "正在打" : buildLabels[b.status]}
                        {b.size != null && " · " + bytes(b.size)}{b.at && " · " + ago(new Date(b.at).toISOString())}
                      </span>
                      <Button type="button" variant="ghost" size="sm" disabled={inProgress || changed} onClick={() => rebuild([server])}>重打</Button>
                    </div>
                  ))}
                  {candidates.length > 0 && (
                    <div className="flex items-center gap-2 px-4 py-2">
                      <AppSelect value={target} ariaLabel="构建服务器" placeholder="选择服务器" onValueChange={setTarget}
                        className="flex-1" disabled={inProgress || changed} options={candidates.map((s) => ({ value: s.name, label: s.name }))} />
                      <Button type="button" variant="ghost" size="sm" disabled={!target || inProgress || changed} onClick={() => rebuild([target])}>构建</Button>
                    </div>
                  )}
                </Panel>
              </div>
            )}
          </div>
        )}
        <ErrorNote error={error} />
        <DialogFooter className="sm:justify-between">
          {current && !builtIn && !preview ? (
            <Button type="button" variant="ghost" className="text-destructive" disabled={users.length > 0 || inProgress || changed}
              title={users.length ? users.join("、") + " 在用" : undefined}
              onClick={() => { setPreview("remove"); setError(null); setConfirmation(""); }}>
              删除{users.length > 0 && <span className="text-meta text-muted-foreground">{users.length} 个任务在用</span>}
            </Button>
          ) : <span />}
          <span className="flex gap-2">
            {abort.current ? (
              <Button type="button" variant="outline" onClick={() => abort.current?.abort()}>取消构建</Button>
            ) : (
              <Button type="button" variant="outline" disabled={!!busy}
                onClick={() => { if (preview) { setPreview(null); setError(null); } else onClose(); }}>
                {preview ? "返回" : builtIn ? "关闭" : "取消"}
              </Button>
            )}
            {preview ? (
              <Button type="button" variant={removing ? "destructive" : "default"}
                disabled={inProgress || (removing && (confirmation !== name || users.length > 0))} onClick={apply}>
                {busy ? "执行中…" : removing ? "确认删除" : "确认执行"}
              </Button>
            ) : !builtIn && (
              <Button type="button" disabled={inProgress || !changed || !!invalid || !!packageError || !spec.base}
                onClick={() => { setPreview("save"); setError(null); }}>预览后执行</Button>
            )}
          </span>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
