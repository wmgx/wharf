import { ConfirmDialog, Facts } from "@/components/kit";
import { DataTable, type Col } from "@/components/DataTable";
import { FilterChip } from "@/components/PageHeader";
import { PencilIcon, PlusIcon, RotateCcwIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { ago, ErrorNote } from "@/components/common";
import { Field } from "@/components/fields";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Link, useSearchParams } from "react-router-dom";
import { Textarea } from "@/components/ui/textarea";
import type { SecretView } from "@/types";

/** 密钥汇总：只写不读。Wharf 自己生成的只显示，不能改删。 */
export function Secrets() {
  const [params, setParams] = useSearchParams();
  const { data, error, refresh } = usePoll<SecretView[]>("/api/secrets", 30000);
  const [selectedName, setSelectedName] = useState<string | null>(null);
  const [editing, setEditing] = useState<{ name: string; fresh: boolean } | null>(null);
  const [removing, setRemoving] = useState<SecretView | null>(null);
  const [previous, setPrevious] = useState<{ secret: SecretView; rollback: boolean } | null>(null);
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
        <div className="relative w-full sm:w-72">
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
          <FilterChip active={unused} onClick={() => setUnused(!unused)}>仅未引用</FilterChip>
        )}
        <Button
          type="button"
          size="sm"
          className="ml-auto"
          onClick={() => setEditing({ name: "", fresh: true })}
        >
          <PlusIcon />
          添加密钥
        </Button>
      </div>
      <ErrorNote error={error} />
      {data && (
        <DataTable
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
