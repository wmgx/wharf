import { ConfirmDialog, Facts } from "@/components/kit";
import { DataTable, type Col } from "@/components/DataTable";
import {
  PencilIcon,
  PlusIcon,
  RotateCcwIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SparklesIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { ago, ErrorNote } from "@/components/common";
import { Field, Segmented } from "@/components/fields";
import { StatusBadge } from "@/components/StatusBits";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Link, useSearchParams } from "react-router-dom";
import { Textarea } from "@/components/ui/textarea";
import { useStatus } from "@/status";
import type { SecretLeakReport, SecretView } from "@/types";

/** 密钥汇总：只写不读。Wharf 自己生成的只显示，不能改删。 */
export function Secrets({
  poll,
  toolbarPrefix,
}: {
  poll?: { data: SecretView[] | null; error: unknown; refresh: () => void };
  toolbarPrefix?: React.ReactNode;
} = {}) {
  const { status } = useStatus();
  const [params, setParams] = useSearchParams();
  const own = usePoll<SecretView[]>(poll ? null : "/api/secrets", 30000);
  const { data, error, refresh } = poll ?? own;
  const [selectedName, setSelectedName] = useState<string | null>(null);
  const [editing, setEditing] = useState<{ name: string; fresh: boolean } | null>(null);
  const [removing, setRemoving] = useState<SecretView | null>(null);
  const [previous, setPrevious] = useState<{ secret: SecretView; rollback: boolean } | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState("");
  const [importMode, setImportMode] = useState<"only_missing" | "overwrite">("only_missing");
  const [importBusy, setImportBusy] = useState(false);
  const [importErr, setImportErr] = useState<unknown>(null);
  const [leakOpen, setLeakOpen] = useState(false);
  const [leakRepo, setLeakRepo] = useState("");
  const [leakBusy, setLeakBusy] = useState(false);
  const [leakErr, setLeakErr] = useState<unknown>(null);
  const [leakReport, setLeakReport] = useState<SecretLeakReport | null>(null);
  const [restrictTarget, setRestrictTarget] = useState<SecretView | null>(null);
  const [restrictServices, setRestrictServices] = useState<string[]>([]);
  const [restrictBusy, setRestrictBusy] = useState(false);
  const [restrictErr, setRestrictErr] = useState<unknown>(null);
  const [search, setSearch] = useState("");
  const [unused, setUnused] = useState(false);
  const query = search.trim().toLowerCase();
  const apps = (data ?? []).filter((x) => !x.system && !x.managed);
  const rows = apps.filter((x) => {
    const refs = [...(x.used_by ?? []), ...(x.other_refs ?? [])];
    return (!unused || !refs.length) && [x.name, ...refs].some((v) => v.toLowerCase().includes(query));
  });
  const active = selectedName ? apps.find((x) => x.name === selectedName) ?? null : null;

  useEffect(() => {
    if (params.get("new") !== "secret") return;
    setEditing({ name: "", fresh: true });
    const next = new URLSearchParams(params);
    next.delete("new");
    setParams(next, { replace: true });
  }, [params, setParams]);

  const remove = async (s: SecretView) => {
    setRemoving(null);
    try {
      await api.del(`/api/secrets/${encodeURIComponent(s.name)}`);
      toast.success(`已删除 ${s.name}`);
      if (selectedName === s.name) setSelectedName(null);
      refresh();
    } catch (e) {
      toast.error(`删除 ${s.name} 失败`, { description: (e as Error).message });
    }
  };

  const runImport = async () => {
    const items: Record<string, string> = {};
    for (const line of importText.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      if (eq <= 0) continue;
      const k = trimmed.slice(0, eq).trim().toUpperCase();
      let v = trimmed.slice(eq + 1);
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
        v = v.slice(1, -1);
      }
      if (k) items[k] = v;
    }
    if (!Object.keys(items).length) {
      toast.error("请输入至少一行 KEY=VALUE");
      return;
    }
    setImportBusy(true);
    setImportErr(null);
    try {
      const res = await api.post<{ created?: string[]; updated?: string[]; skipped?: string[] }>(
        "/api/secrets/import",
        { items, mode: importMode },
      );
      toast.success(
        `导入完成：新增 ${res.created?.length ?? 0}，更新 ${res.updated?.length ?? 0}，跳过 ${res.skipped?.length ?? 0}`,
      );
      setImportOpen(false);
      setImportText("");
      refresh();
    } catch (e) {
      setImportErr(e);
    } finally {
      setImportBusy(false);
    }
  };

  const runLeakCheck = async () => {
    setLeakBusy(true);
    setLeakErr(null);
    setLeakReport(null);
    try {
      const res = await api.post<SecretLeakReport>("/api/secret-leak-check", {
        repo: leakRepo.trim() || null,
      });
      setLeakReport(res);
    } catch (e) {
      setLeakErr(e);
    } finally {
      setLeakBusy(false);
    }
  };

  const saveRestriction = async () => {
    if (!restrictTarget) return;
    setRestrictBusy(true);
    setRestrictErr(null);
    try {
      await api.put(
        `/api/secrets/${encodeURIComponent(restrictTarget.name)}/restriction`,
        restrictServices.length ? restrictServices : null,
      );
      toast.success("已更新使用范围限制");
      setRestrictTarget(null);
      refresh();
    } catch (e) {
      setRestrictErr(e);
    } finally {
      setRestrictBusy(false);
    }
  };

  const changePrevious = async () => {
    if (!previous) return;
    const { secret, rollback } = previous;
    setPrevious(null);
    try {
      if (rollback) {
        const result = await api.post<{ needs_plan: boolean }>(`/api/secrets/${encodeURIComponent(secret.name)}/rollback`, {});
        toast.success(result.needs_plan ? "密钥已回退，待应用变更" : "密钥已回退");
      } else {
        await api.del(`/api/secrets/${encodeURIComponent(secret.name)}/previous`);
        toast.success("已清除旧值");
      }
      refresh();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const cols: Col<SecretView>[] = [
    {
      key: "name",
      header: "名称",
      cell: (x) => <span className="font-mono text-xs font-medium wrap-anywhere">{x.name}</span>,
    },
    {
      key: "refs",
      header: "引用",
      cell: (x) => (
        <span className="flex flex-wrap gap-1.5">
          {x.used_by?.map((u) => (
            <Link
              key={u}
              to={`/services/${encodeURIComponent(u)}`}
              onClick={(e) => e.stopPropagation()}
              className="rounded-md bg-muted px-1.5 py-0.5 text-xs hover:bg-accent"
            >
              {u}
            </Link>
          ))}
          {x.other_refs?.map((ref) => (
            <span className="text-xs text-muted-foreground" key={ref}>{ref}</span>
          ))}
          {!x.used_by?.length && !x.other_refs?.length && (
            <span className="text-xs text-muted-foreground">未引用</span>
          )}
        </span>
      ),
    },
    {
      key: "fingerprint",
      header: "指纹",
      show: "hidden lg:table-cell",
      cell: (x) => <span className="font-mono text-xs text-muted-foreground">{x.fingerprint || "—"}</span>,
    },
    {
      key: "state",
      header: "状态",
      show: "hidden sm:table-cell",
      cell: (x) => (
        <div className="flex flex-wrap items-center gap-1.5">
          {x.has_previous && (
            <Badge variant="secondary" className="font-normal">已留旧值</Badge>
          )}
          {x.allowed_services && (
            <span className="text-xs text-muted-foreground wrap-anywhere">仅限 {x.allowed_services.join("、")}</span>
          )}
          {!x.has_previous && !x.allowed_services && (
            <span className="text-xs text-muted-foreground">正常</span>
          )}
        </div>
      ),
    },
    {
      key: "updated",
      header: "更新时间",
      right: true,
      cell: (x) => <span className="text-xs text-muted-foreground">{ago(x.updated_at)}</span>,
    },
  ];

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        {toolbarPrefix}
        <div className="relative w-full sm:w-64">
          <SearchIcon className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            aria-label="搜索密钥名称或引用对象"
            placeholder="搜索密钥名称或引用对象"
            className="h-8 pl-8 text-body"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        {apps.length > 0 && (
          <label className="inline-flex items-center gap-1.5 text-body text-muted-foreground cursor-pointer select-none whitespace-nowrap px-1">
            <Checkbox checked={unused} onCheckedChange={(v) => setUnused(Boolean(v))} />
            <span>仅未引用</span>
          </label>
        )}
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              setLeakErr(null);
              setLeakOpen(true);
            }}
          >
            <ShieldAlertIcon className="size-3.5" />
            泄露扫描
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              setImportErr(null);
              setImportOpen(true);
            }}
          >
            <UploadIcon className="size-3.5" />
            批量导入
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={() => setEditing({ name: "", fresh: true })}
          >
            <PlusIcon />
            添加密钥
          </Button>
        </div>
      </div>
      <ErrorNote error={error} />
      {data && (
        <DataTable
          fill
          rows={rows}
          rowKey={(x) => x.name}
          cols={cols}
          onRowClick={(x) => setSelectedName(x.name)}
          empty={apps.length ? "没有匹配的密钥" : "还没有应用密钥"}
        />
      )}
      <Sheet open={!!active} onOpenChange={(o) => !o && setSelectedName(null)}>
        <SheetContent className="w-full sm:max-w-md overflow-y-auto overflow-x-hidden p-5">
          {active && (
            <div className="flex flex-col gap-5">
              <SheetHeader className="p-0">
                <SheetTitle className="font-mono text-base break-all">{active.name}</SheetTitle>
              </SheetHeader>
              <Facts
                items={[
                  ["引用语法", <span className="font-mono text-xs">{`[[${active.name}]]`}</span>],
                  ["指纹", <span className="font-mono text-xs">{active.fingerprint || "—"}</span>],
                  [
                    "引用对象",
                    active.used_by?.length || active.other_refs?.length ? (
                      <div className="flex flex-wrap gap-1.5">
                        {active.used_by?.map((u) => (
                          <Link
                            key={u}
                            to={`/services/${encodeURIComponent(u)}`}
                            className="rounded-md bg-muted px-1.5 py-0.5 text-xs hover:bg-accent"
                          >
                            {u}
                          </Link>
                        ))}
                        {active.other_refs?.map((ref) => (
                          <span key={ref} className="text-xs text-muted-foreground">{ref}</span>
                        ))}
                      </div>
                    ) : (
                      <span className="text-muted-foreground">未引用</span>
                    ),
                  ],
                  ...(active.allowed_services
                    ? [["使用范围", `仅限 ${active.allowed_services.join("、")}`] as [string, string]]
                    : []),
                  ...(active.has_previous
                    ? [
                        [
                          "旧值保留",
                          active.prev_expires_at
                            ? `至 ${new Date(active.prev_expires_at).toLocaleString("zh-CN", {
                                month: "2-digit",
                                day: "2-digit",
                                hour: "2-digit",
                                minute: "2-digit",
                              })}`
                            : "已保留",
                        ] as [string, string],
                      ]
                    : []),
                  ["更新时间", ago(active.updated_at)],
                ]}
              />
              <div className="flex flex-wrap items-center gap-2 border-t pt-4">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setEditing({ name: active.name, fresh: false })}
                >
                  <PencilIcon />
                  替换密钥
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setRestrictErr(null);
                    setRestrictServices(active.allowed_services ?? []);
                    setRestrictTarget(active);
                  }}
                >
                  <ShieldCheckIcon />
                  使用范围
                </Button>
                {active.has_previous && (
                  <>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setPrevious({ secret: active, rollback: true })}
                    >
                      <RotateCcwIcon />
                      回退到旧值
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setPrevious({ secret: active, rollback: false })}
                    >
                      清除旧值
                    </Button>
                  </>
                )}
                <Button
                  size="sm"
                  variant="ghost"
                  className="ml-auto text-destructive hover:text-destructive"
                  onClick={() => setRemoving(active)}
                >
                  <Trash2Icon />
                  删除
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
      {editing && (
        <SetSecret
          initial={editing.name}
          fresh={editing.fresh}
          rotate={!editing.fresh}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            refresh();
          }}
        />
      )}
      <ConfirmDialog open={!!previous} title={previous?.rollback ? "回退到旧值？" : "清除旧值？"} confirmText={previous?.rollback ? "回退" : "清除"} onCancel={() => setPrevious(null)} onConfirm={changePrevious} />
      <ConfirmDialog open={!!removing} title={`删除密钥 ${removing?.name}？`} onCancel={() => setRemoving(null)} onConfirm={() => removing && remove(removing)}>{removing?.used_by?.length ? `还在用：${removing.used_by.join("、")}` : null}</ConfirmDialog>

      <Dialog open={importOpen} onOpenChange={setImportOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>批量导入密钥</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-sm">
            <Field label="重名策略">
              <Segmented
                value={importMode}
                onChange={setImportMode}
                options={[
                  ["only_missing", "仅导入缺失"],
                  ["overwrite", "覆盖已有"],
                ]}
              />
            </Field>
            <Field label="KEY=VALUE 内容">
              <Textarea
                rows={7}
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                placeholder={"DB_PASS=...\nAPI_KEY=..."}
                className="font-mono text-xs"
              />
            </Field>
            <ErrorNote error={importErr} />
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => setImportOpen(false)}>取消</Button>
            <Button type="button" disabled={importBusy || !importText.trim()} onClick={() => void runImport()}>
              {importBusy ? "导入中…" : "导入"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={leakOpen} onOpenChange={setLeakOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>公开仓库密钥泄露扫描</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-sm">
            <Field label="GitHub 仓库 URL（可选，留空扫描已绑定公开构建仓）">
              <Input
                value={leakRepo}
                onChange={(e) => setLeakRepo(e.target.value)}
                placeholder="https://github.com/owner/repo"
                className="font-mono text-xs"
              />
            </Field>
            <ErrorNote error={leakErr} />
            {leakReport && (
              <div className="space-y-2 text-xs">
                <div className="flex flex-wrap gap-2">
                  <StatusBadge tone={leakReport.hits.length ? "error" : "ok"} text={leakReport.hits.length ? `命中 ${leakReport.hits.length} 处泄露` : "未发现泄露"} />
                  <span className="text-muted-foreground">已扫描 {leakReport.scanned.length} 处</span>
                </div>
                {leakReport.hits.length > 0 && (
                  <div className="max-h-48 overflow-y-auto divide-y rounded-lg border">
                    {leakReport.hits.map((h, i) => (
                      <div key={i} className="px-3 py-2 font-mono">
                        <div className="text-destructive font-medium">{h.secret}</div>
                        <div className="text-muted-foreground break-all">{h.repo} · {h.file} ({h.commit.slice(0, 8)})</div>
                      </div>
                    ))}
                  </div>
                )}
                {leakReport.failed.length > 0 && (
                  <div className="text-warning">
                    失败 {leakReport.failed.length} 项：{leakReport.failed.map((f) => `${f.repo}: ${f.message}`).join("；")}
                  </div>
                )}
              </div>
            )}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setLeakOpen(false)}>关闭</Button>
            <Button type="button" disabled={leakBusy} onClick={() => void runLeakCheck()}>
              {leakBusy ? "扫描中…" : "开始扫描"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={Boolean(restrictTarget)} onOpenChange={(o) => !o && setRestrictTarget(null)}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>限制允许引用 {restrictTarget?.name} 的服务</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-sm">
            <div className="max-h-60 overflow-y-auto space-y-1.5 rounded-lg border p-3">
              {(status?.services ?? []).map((svc) => (
                <label key={svc.name} className="flex items-center gap-2 cursor-pointer font-mono text-xs">
                  <Checkbox
                    checked={restrictServices.includes(svc.name)}
                    onCheckedChange={(v) =>
                      setRestrictServices((prev) =>
                        v ? [...prev, svc.name] : prev.filter((x) => x !== svc.name),
                      )
                    }
                  />
                  {svc.name}
                </label>
              ))}
            </div>
            <ErrorNote error={restrictErr} />
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => setRestrictTarget(null)}>取消</Button>
            {restrictServices.length > 0 && (
              <Button type="button" variant="outline" disabled={restrictBusy} onClick={() => setRestrictServices([])}>
                清空（不限制）
              </Button>
            )}
            <Button type="button" disabled={restrictBusy} onClick={() => void saveRestriction()}>
              {restrictBusy ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

/** 只在打开时挂载，关掉就丢弃输入的值。 */
export function SetSecret({ initial, fresh, rotate = false, onClose, onSaved }: { initial: string; fresh: boolean; rotate?: boolean; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(initial);
  const [value, setValue] = useState("");
  const [keep, setKeep] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const body = { value, keep_days: keep ? 7 : 0 };
      const result = rotate
        ? await api.post<{ needs_plan: boolean }>(`/api/secrets/${encodeURIComponent(name)}/rotate`, body)
        : await api.put<SecretView>(`/api/secrets/${encodeURIComponent(name)}`, body);
      setValue("");
      toast.success("needs_plan" in result && result.needs_plan ? "密钥已更新，待应用变更" : `已保存 ${name}`);
      onSaved();
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  };

  const generate = async () => {
    if (!name) return;
    setSaving(true);
    setError(null);
    try {
      await api.post(`/api/secrets/${encodeURIComponent(name)}/generate`, {});
      toast.success(`已随机生成并保存 ${name}`);
      onSaved();
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle>{fresh ? "添加密钥" : `替换 ${initial}`}</DialogTitle>
        </DialogHeader>
        <div className="grid gap-4">
          {fresh && (
            <Field label="名称" htmlFor="secret-name" help={<>环境变量里写 [[{name || "名称"}]] 引用</>}>
              <Input id="secret-name" value={name} onChange={(e) => setName(e.target.value.toUpperCase().replace(/[^A-Z0-9_-]/g, ""))} className="font-mono" />
            </Field>
          )}
          <Field label="值" htmlFor="secret-value">
            <Textarea id="secret-value" autoComplete="off" spellCheck={false} value={value} onChange={(e) => setValue(e.target.value)} className="min-h-20 font-mono text-xs" />
          </Field>
          {!fresh && (
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={keep} onChange={(e) => setKeep(e.target.checked)} />
              保留旧值 7 天
            </label>
          )}
          <ErrorNote error={error} />
        </div>
        <DialogFooter>
          {fresh && (
            <Button type="button" variant="outline" disabled={!name || saving} onClick={() => void generate()} className="mr-auto">
              <SparklesIcon className="size-3.5" />
              随机生成并保存
            </Button>
          )}
          <Button variant="ghost" onClick={onClose}>
            取消
          </Button>
          <Button disabled={!name || !value || saving} onClick={save}>
            {saving ? "保存中…" : "保存"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
