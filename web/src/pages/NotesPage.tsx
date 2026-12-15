import { useEffect, useMemo, useState } from "react";
import { ArchiveIcon, BotIcon, CheckCircle2Icon, PlusIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { ErrorNote, ago } from "@/components/common";
import { EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/fields";
import { ConfirmDialog, Panel } from "@/components/kit";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { ResourceNote } from "@/pages/service/note";
import { useStatus } from "@/status";
import type { BriefView, DecisionView, ErrorHintView, HandoffView, IncidentView } from "@/types";

interface GlobalNoteView {
  note?: string | null;
  has_sealed_note?: boolean;
  updated_at?: string | null;
}

type KbKind = "handoff" | "decision" | "incident" | "hint";
type FilterStatus = "active" | "archived" | "all";

const KIND_LABELS: Record<KbKind, string> = {
  handoff: "交接",
  decision: "决策",
  incident: "事故",
  hint: "排障提示",
};

const KIND_HINTS: Record<KbKind, string> = {
  handoff: "换设备或交给下一位继续跟进时留的进度、卡点与注意项。",
  decision: "为什么这样配置或选型，免得日后忘了当时原因。",
  incident: "线上故障现象、排查出的根因与最终解决方式。",
  hint: "某类报错出现时的快速排查提示与常用修复命令。",
};

const KB_BASE: Record<KbKind, string> = {
  handoff: "/api/kb/handoffs",
  decision: "/api/kb/decisions",
  incident: "/api/kb/incidents",
  hint: "/api/kb/error-hints",
};

export function NotesPage() {
  const { status } = useStatus();
  const [sp, setSp] = useSearchParams();
  const { data: brief } = usePoll<BriefView>("/api/brief", 60000);
  const { data: globalNote } = usePoll<GlobalNoteView>("/api/note", 30000);
  const { data: handoffs, refresh: refHandoffs } = usePoll<HandoffView[]>("/api/kb/handoffs", 30000);
  const { data: decisions, refresh: refDecisions } = usePoll<DecisionView[]>("/api/kb/decisions", 30000);
  const { data: incidents, refresh: refIncidents } = usePoll<IncidentView[]>("/api/kb/incidents", 30000);
  const { data: hints, refresh: refHints, error: hintsError } = usePoll<ErrorHintView[]>(
    "/api/kb/error-hints",
    30000,
  );

  const [kindFilter, setKindFilter] = useState<"all" | KbKind>("all");
  const [statusFilter, setStatusFilter] = useState<FilterStatus>(sp.has("id") ? "all" : "active");
  const [targetFilter, setTargetFilter] = useState("all");
  const [query, setQuery] = useState("");
  const highlightId = sp.get("id");
  const openHandoffs = handoffs?.filter((h) => h.status === "open").length ?? 0;

  const [modal, setModal] = useState<{
    kind: KbKind;
    id?: string;
    target: string;
    // handoff
    summary: string;
    done: string;
    remaining: string;
    caveats: string;
    // decision & incident
    title: string;
    reason: string;
    alternatives: string;
    symptom: string;
    root_cause: string;
    fix: string;
    // error hint
    code: string;
    keyword: string;
    hint: string;
    suggest: string;
  } | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState<{ kind: KbKind; id: string; label: string } | null>(null);

  const refreshKind = (k: KbKind) => {
    if (k === "handoff") refHandoffs();
    else if (k === "decision") refDecisions();
    else if (k === "incident") refIncidents();
    else refHints();
  };

  const openNew = (k: KbKind = "handoff") =>
    setModal({
      kind: k,
      target: "",
      summary: "",
      done: "",
      remaining: "",
      caveats: "",
      title: "",
      reason: "",
      alternatives: "",
      symptom: "",
      root_cause: "",
      fix: "",
      code: "AgentFailed",
      keyword: "",
      hint: "",
      suggest: "",
    });

  useEffect(() => {
    const rawNew = sp.get("new");
    const reqNew = (rawNew === "note" ? "decision" : rawNew) as KbKind | null;
    if (reqNew && ["handoff", "decision", "incident", "hint"].includes(reqNew)) {
      openNew(reqNew);
      const next = new URLSearchParams(sp);
      next.delete("new");
      setSp(next, { replace: true });
    }
  }, [sp, setSp]);

  useEffect(() => {
    if (!highlightId) return;
    setKindFilter("all");
    setStatusFilter("all");
    setQuery("");
  }, [highlightId]);

  const targetChoices = useMemo(() => {
    const out: { value: string; label: string }[] = [{ value: "", label: "集群全局" }];
    for (const s of status?.services ?? []) out.push({ value: `service/${s.name}`, label: `服务 ${s.name}` });
    for (const s of status?.servers ?? []) out.push({ value: `server/${s.name}`, label: `服务器 ${s.name}` });
    for (const r of status?.routes ?? []) out.push({ value: `route/${r.spec.hostname}`, label: `域名 ${r.spec.hostname}` });
    for (const g of status?.gateways ?? []) out.push({ value: `gateway/${g.name}`, label: `入口 ${g.name}` });
    return out;
  }, [status]);

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list: {
      kind: KbKind;
      id: string;
      title: string;
      target?: string | null;
      archived: boolean;
      updated_at: string;
      details: [string, string | null | undefined][];
      raw: HandoffView | DecisionView | IncidentView | ErrorHintView;
    }[] = [];

    for (const h of handoffs ?? []) {
      list.push({
        kind: "handoff",
        id: h.id,
        title: h.summary,
        target: h.target,
        archived: h.status === "done",
        updated_at: h.updated_at,
        details: [["待继续", h.remaining], ["已完成", h.done], ["注意", h.caveats]],
        raw: h,
      });
    }
    for (const d of decisions ?? []) {
      list.push({
        kind: "decision",
        id: d.id,
        title: d.title,
        target: d.target,
        archived: d.status === "archived",
        updated_at: d.updated_at,
        details: [["原因", d.reason], ["备选", d.alternatives]],
        raw: d,
      });
    }
    for (const inc of incidents ?? []) {
      list.push({
        kind: "incident",
        id: inc.id,
        title: inc.title,
        target: inc.target,
        archived: inc.status === "archived",
        updated_at: inc.updated_at,
        details: [["现象", inc.symptom], ["根因", inc.root_cause], ["处置", inc.fix]],
        raw: inc,
      });
    }
    for (const ht of hints ?? []) {
      list.push({
        kind: "hint",
        id: ht.id,
        title: `[${ht.code}] ${ht.keyword}`,
        target: ht.target,
        archived: false,
        updated_at: ht.updated_at,
        details: [["排障", ht.hint], ["建议", ht.suggest]],
        raw: ht,
      });
    }

    return list
      .filter((item) => {
        if (kindFilter !== "all" && item.kind !== kindFilter) return false;
        if (statusFilter === "active" && item.archived) return false;
        if (statusFilter === "archived" && !item.archived) return false;
        if (targetFilter === "__global__" && item.target) return false;
        if (targetFilter !== "all" && targetFilter !== "__global__" && item.target !== targetFilter) return false;
        if (!q) return true;
        return [item.title, item.target, item.raw.actor, ...item.details.map(([, value]) => value)]
          .some((v) => v?.toLowerCase().includes(q));
      })
      .sort((a, b) =>
        Number(b.id === highlightId) - Number(a.id === highlightId)
        || Number(b.kind === "handoff" && !b.archived) - Number(a.kind === "handoff" && !a.archived)
        || Date.parse(b.updated_at) - Date.parse(a.updated_at)
      );
  }, [handoffs, decisions, incidents, hints, kindFilter, statusFilter, targetFilter, query, highlightId]);

  const submitModal = async () => {
    if (!modal) return;
    setSaving(true);
    try {
      const target = modal.target.trim() || null;
      const base = KB_BASE[modal.kind];
      let body: Record<string, unknown>;
      if (modal.kind === "handoff") {
        if (!modal.summary.trim()) return toast.error("请填写交接摘要");
        body = {
          target,
          summary: modal.summary.trim(),
          done: modal.done.trim(),
          remaining: modal.remaining.trim(),
          caveats: modal.caveats.trim(),
        };
      } else if (modal.kind === "decision") {
        if (!modal.title.trim() || !modal.reason.trim()) return toast.error("请填写决策标题与原因");
        body = {
          target,
          title: modal.title.trim(),
          reason: modal.reason.trim(),
          alternatives: modal.alternatives.trim(),
        };
      } else if (modal.kind === "incident") {
        if (!modal.title.trim()) return toast.error("请填写事故标题");
        body = {
          target,
          title: modal.title.trim(),
          symptom: modal.symptom.trim(),
          root_cause: modal.root_cause.trim(),
          fix: modal.fix.trim(),
        };
      } else {
        if (!modal.keyword.trim() || !modal.hint.trim()) return toast.error("请填写匹配关键字与排障提示");
        body = {
          code: modal.code.trim(),
          keyword: modal.keyword.trim(),
          target,
          hint: modal.hint.trim(),
          suggest: modal.suggest.trim() || null,
        };
      }

      if (modal.id) {
        await api.put(`${base}/${encodeURIComponent(modal.id)}`, body);
        toast.success("已更新");
      } else {
        await api.post(base, body);
        toast.success("已添加");
      }
      refreshKind(modal.kind);
      setModal(null);
    } catch (e) {
      toast.error("保存失败", { description: (e as Error).message });
    } finally {
      setSaving(false);
    }
  };

  const toggleArchive = async (item: (typeof rows)[number]) => {
    if (item.kind === "hint") return;
    try {
      const nextStatus =
        item.kind === "handoff"
          ? item.archived
            ? "open"
            : "done"
          : item.archived
            ? "active"
            : "archived";
      await api.put(`${KB_BASE[item.kind]}/${encodeURIComponent(item.id)}`, {
        status: nextStatus,
      });
      toast.success(item.archived ? "已重新打开" : "已归档");
      refreshKind(item.kind);
    } catch (e) {
      toast.error("更新状态失败", { description: (e as Error).message });
    }
  };

  const confirmDelete = async () => {
    if (!deleting) return;
    try {
      await api.del(`${KB_BASE[deleting.kind]}/${encodeURIComponent(deleting.id)}`);
      toast.success("已删除");
      refreshKind(deleting.kind);
      setDeleting(null);
    } catch (e) {
      toast.error("删除失败", { description: (e as Error).message });
    }
  };

  const editItem = (item: (typeof rows)[number]) => {
    const r = item.raw;
    if (item.kind === "handoff") {
      const h = r as HandoffView;
      setModal({
        kind: "handoff",
        id: h.id,
        target: h.target ?? "",
        summary: h.summary,
        done: h.done,
        remaining: h.remaining,
        caveats: h.caveats,
        title: "",
        reason: "",
        alternatives: "",
        symptom: "",
        root_cause: "",
        fix: "",
        code: "",
        keyword: "",
        hint: "",
        suggest: "",
      });
    } else if (item.kind === "decision") {
      const d = r as DecisionView;
      setModal({
        kind: "decision",
        id: d.id,
        target: d.target ?? "",
        summary: "",
        done: "",
        remaining: "",
        caveats: "",
        title: d.title,
        reason: d.reason,
        alternatives: d.alternatives,
        symptom: "",
        root_cause: "",
        fix: "",
        code: "",
        keyword: "",
        hint: "",
        suggest: "",
      });
    } else if (item.kind === "incident") {
      const inc = r as IncidentView;
      setModal({
        kind: "incident",
        id: inc.id,
        target: inc.target ?? "",
        summary: "",
        done: "",
        remaining: "",
        caveats: "",
        title: inc.title,
        reason: "",
        alternatives: "",
        symptom: inc.symptom,
        root_cause: inc.root_cause,
        fix: inc.fix,
        code: "",
        keyword: "",
        hint: "",
        suggest: "",
      });
    } else {
      const ht = r as ErrorHintView;
      setModal({
        kind: "hint",
        id: ht.id,
        target: ht.target ?? "",
        summary: "",
        done: "",
        remaining: "",
        caveats: "",
        title: "",
        reason: "",
        alternatives: "",
        symptom: "",
        root_cause: "",
        fix: "",
        code: ht.code,
        keyword: ht.keyword,
        hint: ht.hint,
        suggest: ht.suggest ?? "",
      });
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="备忘与知识库"
        actions={
          <>
            {openHandoffs > 0 && (
              <Button variant="outline" onClick={() => {
                setKindFilter("handoff");
                setStatusFilter("active");
                setQuery("");
              }}>未完成交接 {openHandoffs}</Button>
            )}
            <Button type="button" variant="outline" size="sm" onClick={() => openNew("handoff")}>
              <PlusIcon className="size-3.5" />
              记交接
            </Button>
            <Button type="button" size="sm" onClick={() => openNew(kindFilter === "all" ? "decision" : kindFilter)}>
              <PlusIcon className="size-3.5" />
              新建记录
            </Button>
          </>
        }
      />

      <Panel className="px-4 py-3 space-y-2 text-body">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 font-medium">
            <BotIcon className="size-3.5 text-primary" />
            <span>
              AI 开局会读到的
              {brief?.handoffs?.length ? `（${brief.handoffs.length} 条）` : ""}
            </span>
          </span>
          <div className="flex items-center gap-3 text-meta text-muted-foreground">
            {openHandoffs > 0 && <span>未关闭交接 {openHandoffs} 条</span>}
            {globalNote?.updated_at && <span>全局备忘 {ago(globalNote.updated_at)}</span>}
          </div>
        </div>
        {(brief?.handoffs?.length ?? 0) > 0 && (
          <div className="divide-y border-t pt-1">
            {(brief?.handoffs ?? []).slice(0, 5).map((h) => (
              <button
                key={h.id}
                type="button"
                onClick={() => {
                  const full = handoffs?.find((x) => x.id === h.id);
                  if (full) {
                    setModal({
                      kind: "handoff",
                      id: full.id,
                      target: full.target ?? "",
                      summary: full.summary,
                      done: full.done,
                      remaining: full.remaining,
                      caveats: full.caveats,
                      title: "",
                      reason: "",
                      alternatives: "",
                      symptom: "",
                      root_cause: "",
                      fix: "",
                      code: "",
                      keyword: "",
                      hint: "",
                      suggest: "",
                    });
                  } else {
                    setKindFilter("handoff");
                    setStatusFilter("active");
                    setQuery("");
                  }
                }}
                className="flex w-full items-center gap-2 py-1.5 text-left text-meta hover:text-foreground transition-colors cursor-pointer"
              >
                <StatusBadge tone="warn" text="交接" />
                <span className="min-w-0 flex-1 truncate font-medium text-foreground">{h.summary}</span>
                <span className="shrink-0 text-muted-foreground">{ago(h.updated_at)}</span>
              </button>
            ))}
          </div>
        )}
        <div className="border-t pt-2">
          <ResourceNote path="/api/note" value={globalNote?.note ?? brief?.global_note ?? undefined} />
        </div>
      </Panel>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-72">
          <SearchIcon className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="搜索标题、目标或正文"
            placeholder="搜索标题、目标或正文…"
            className="h-8 pl-8 text-body"
          />
        </div>
        <AppSelect
          ariaLabel="按类型筛选"
          value={kindFilter}
          onValueChange={(v) => setKindFilter(v as "all" | KbKind)}
          className="w-28"
          options={[
            { value: "all", label: "全部类型" },
            { value: "handoff", label: "交接" },
            { value: "decision", label: "决策" },
            { value: "incident", label: "事故" },
            { value: "hint", label: "排障提示" },
          ]}
        />
        <AppSelect
          ariaLabel="按关联对象筛选"
          value={targetFilter}
          onValueChange={setTargetFilter}
          className="w-36"
          options={[
            { value: "all", label: "全部对象" },
            ...targetChoices.map((c) => ({
              value: c.value || "__global__",
              label: c.label,
            })),
          ]}
        />
        <AppSelect
          ariaLabel="按状态筛选"
          value={statusFilter}
          onValueChange={(v) => setStatusFilter(v as FilterStatus)}
          className="w-28"
          options={[
            { value: "active", label: "进行中" },
            { value: "archived", label: "已归档" },
            { value: "all", label: "全部状态" },
          ]}
        />
      </div>

      <ErrorNote error={hintsError} />

      {rows.length === 0 ? (
        <Panel className="py-10">
          <EmptyState
            title="没有匹配的备忘记录"
            action={
              <Button type="button" variant="outline" size="sm" onClick={() => openNew("handoff")}>
                新建一条
              </Button>
            }
          />
        </Panel>
      ) : (
        <div className="columns-1 md:columns-2 gap-3 [&>*]:mb-3 [&>*]:break-inside-avoid">
          {rows.map((item) => {
            const highlighted = highlightId === item.id;
            const visibleDetails = item.details.filter(([, value]) => Boolean(value));
            return (
              <Card
                key={`${item.kind}-${item.id}`}
                id={`kb-${item.id}`}
                className={`gap-0 p-4 transition-colors ${highlighted ? "ring-2 ring-primary" : ""}`}
              >
                <div className="min-w-0 space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                      <StatusBadge
                        tone={item.kind === "handoff" && !item.archived ? "warn" : "idle"}
                        text={item.archived ? `已归档 · ${KIND_LABELS[item.kind]}` : KIND_LABELS[item.kind]}
                      />
                      {item.target && (
                        <span className="font-mono text-xs text-muted-foreground wrap-anywhere">{item.target}</span>
                      )}
                    </div>
                    <div className="flex items-center gap-0.5 shrink-0 -mt-0.5 -mr-1">
                      <Button type="button" variant="ghost" size="xs" onClick={() => editItem(item)}>
                        编辑
                      </Button>
                      {item.kind !== "hint" && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-xs"
                          aria-label={item.archived ? "重新打开" : "归档"}
                          title={item.archived ? "重新打开" : "归档"}
                          onClick={() => toggleArchive(item)}
                        >
                          {item.kind === "handoff" ? (
                            <CheckCircle2Icon className="size-3.5" />
                          ) : (
                            <ArchiveIcon className="size-3.5" />
                          )}
                        </Button>
                      )}
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-xs"
                        aria-label={`删除 ${item.title}`}
                        onClick={() =>
                          setDeleting({ kind: item.kind, id: item.id, label: item.title })
                        }
                      >
                        <Trash2Icon className="size-3.5 text-muted-foreground" />
                      </Button>
                    </div>
                  </div>
                  <div className="font-medium text-sm text-foreground wrap-anywhere">{item.title}</div>
                  {visibleDetails.length > 0 && (
                    <dl className="grid gap-1.5 text-body">
                      {visibleDetails.map(([name, value]) => (
                        <div key={name} className="grid grid-cols-[3.5em_1fr] gap-2">
                          <dt className="text-muted-foreground shrink-0">{name}</dt>
                          <dd className={`whitespace-pre-wrap wrap-anywhere ${name === "注意" ? "text-warning" : "text-muted-foreground"}`}>{value}</dd>
                        </div>
                      ))}
                    </dl>
                  )}
                </div>
                <div className="mt-3 pt-2.5 border-t flex items-center justify-between gap-2 text-meta text-muted-foreground">
                  <span className="truncate">{item.raw.actor || (item.target ? item.target : "集群全局")}</span>
                  <span className="shrink-0 tabular-nums">{ago(item.updated_at)}</span>
                </div>
              </Card>
            );
          })}
        </div>
      )}

      <Dialog open={Boolean(modal)} onOpenChange={(v) => !v && setModal(null)}>
        <DialogContent className="max-h-[85svh] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>
              {modal ? `${modal.id ? "编辑" : "新建"}${KIND_LABELS[modal.kind]}` : "知识库记录"}
            </DialogTitle>
          </DialogHeader>
          {modal && (
            <div className="space-y-3 text-xs">
              {!modal.id && (
                <div className="space-y-1.5">
                  <div className="grid grid-cols-4 gap-1.5">
                    {(["handoff", "decision", "incident", "hint"] as KbKind[]).map((k) => (
                      <button
                        key={k}
                        type="button"
                        onClick={() => setModal({ ...modal, kind: k })}
                        className={`rounded-lg border px-2 py-2 text-center text-xs transition-colors cursor-pointer ${
                          modal.kind === k
                            ? "border-primary/50 bg-primary/5 font-medium text-foreground"
                            : "text-muted-foreground hover:bg-muted/60 hover:text-foreground"
                        }`}
                      >
                        {KIND_LABELS[k]}
                      </button>
                    ))}
                  </div>
                  <p className="text-[11px] text-muted-foreground">{KIND_HINTS[modal.kind]}</p>
                </div>
              )}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Field label="对象范围">
                  <AppSelect
                    ariaLabel="对象范围"
                    className="w-full"
                    value={
                      !modal.target
                        ? "global"
                        : modal.target.startsWith("service/")
                          ? "service"
                          : modal.target.startsWith("server/")
                            ? "server"
                            : modal.target.startsWith("route/")
                              ? "route"
                              : "gateway"
                    }
                    onValueChange={(scope) => {
                      if (scope === "global") {
                        setModal({ ...modal, target: "" });
                        return;
                      }
                      const first = targetChoices.find((c) => c.value.startsWith(`${scope}/`));
                      setModal({ ...modal, target: first?.value ?? "" });
                    }}
                    options={[
                      { value: "global", label: "集群全局" },
                      ...(status?.services?.length ? [{ value: "service", label: "服务" }] : []),
                      ...(status?.servers?.length ? [{ value: "server", label: "服务器" }] : []),
                      ...(status?.routes?.length ? [{ value: "route", label: "域名" }] : []),
                      ...(status?.gateways?.length ? [{ value: "gateway", label: "入口" }] : []),
                    ]}
                  />
                </Field>
                <Field label="具体对象">
                  <AppSelect
                    ariaLabel="关联对象"
                    className="w-full"
                    disabled={!modal.target}
                    value={modal.target || "__global__"}
                    onValueChange={(v) =>
                      setModal({ ...modal, target: v === "__global__" ? "" : v })
                    }
                    options={
                      !modal.target
                        ? [{ value: "__global__", label: "不绑定具体对象" }]
                        : targetChoices
                            .filter((c) => c.value.startsWith(`${modal.target.split("/")[0]}/`))
                            .map((c) => ({ value: c.value, label: c.label }))
                    }
                  />
                </Field>
              </div>
              {modal.kind === "handoff" && (
                <>
                  <Field label="交接摘要" htmlFor="kb-h-sum">
                    <Input
                      id="kb-h-sum"
                      className="h-8 text-xs"
                      value={modal.summary}
                      onChange={(e) => setModal({ ...modal, summary: e.target.value })}
                    />
                  </Field>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <Field label="已完成事项" htmlFor="kb-h-done">
                      <Textarea
                        id="kb-h-done"
                        rows={2}
                        className="text-xs"
                        value={modal.done}
                        onChange={(e) => setModal({ ...modal, done: e.target.value })}
                      />
                    </Field>
                    <Field label="待完成事项" htmlFor="kb-h-rem">
                      <Textarea
                        id="kb-h-rem"
                        rows={2}
                        className="text-xs"
                        value={modal.remaining}
                        onChange={(e) => setModal({ ...modal, remaining: e.target.value })}
                      />
                    </Field>
                  </div>
                  <Field label="注意事项" htmlFor="kb-h-cav">
                    <Textarea
                      id="kb-h-cav"
                      rows={2}
                      className="text-xs"
                      value={modal.caveats}
                      onChange={(e) => setModal({ ...modal, caveats: e.target.value })}
                    />
                  </Field>
                </>
              )}
              {modal.kind === "decision" && (
                <>
                  <Field label="标题" htmlFor="kb-d-title">
                    <Input
                      id="kb-d-title"
                      className="h-8 text-xs"
                      value={modal.title}
                      onChange={(e) => setModal({ ...modal, title: e.target.value })}
                    />
                  </Field>
                  <Field label="决策原因" htmlFor="kb-d-reason">
                    <Textarea
                      id="kb-d-reason"
                      rows={3}
                      className="text-xs"
                      value={modal.reason}
                      onChange={(e) => setModal({ ...modal, reason: e.target.value })}
                    />
                  </Field>
                  <Field label="备选方案与取舍" htmlFor="kb-d-alt">
                    <Textarea
                      id="kb-d-alt"
                      rows={2}
                      className="text-xs"
                      value={modal.alternatives}
                      onChange={(e) => setModal({ ...modal, alternatives: e.target.value })}
                    />
                  </Field>
                </>
              )}
              {modal.kind === "incident" && (
                <>
                  <Field label="事故标题" htmlFor="kb-i-title">
                    <Input
                      id="kb-i-title"
                      className="h-8 text-xs"
                      value={modal.title}
                      onChange={(e) => setModal({ ...modal, title: e.target.value })}
                    />
                  </Field>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <Field label="现象" htmlFor="kb-i-sym">
                      <Textarea
                        id="kb-i-sym"
                        rows={2}
                        className="text-xs"
                        value={modal.symptom}
                        onChange={(e) => setModal({ ...modal, symptom: e.target.value })}
                      />
                    </Field>
                    <Field label="根因" htmlFor="kb-i-root">
                      <Textarea
                        id="kb-i-root"
                        rows={2}
                        className="text-xs"
                        value={modal.root_cause}
                        onChange={(e) => setModal({ ...modal, root_cause: e.target.value })}
                      />
                    </Field>
                  </div>
                  <Field label="修复措施" htmlFor="kb-i-fix">
                    <Textarea
                      id="kb-i-fix"
                      rows={2}
                      className="text-xs"
                      value={modal.fix}
                      onChange={(e) => setModal({ ...modal, fix: e.target.value })}
                    />
                  </Field>
                </>
              )}
              {modal.kind === "hint" && (
                <>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <Field label="错误码 (ErrorCode)" htmlFor="kb-e-code">
                      <Input
                        id="kb-e-code"
                        value={modal.code}
                        onChange={(e) => setModal({ ...modal, code: e.target.value })}
                        className="h-8 font-mono text-xs"
                      />
                    </Field>
                    <Field label="匹配关键字" htmlFor="kb-e-kw">
                      <Input
                        id="kb-e-kw"
                        className="h-8 text-xs"
                        value={modal.keyword}
                        onChange={(e) => setModal({ ...modal, keyword: e.target.value })}
                      />
                    </Field>
                  </div>
                  <Field label="排障提示" htmlFor="kb-e-hint">
                    <Textarea
                      id="kb-e-hint"
                      rows={2}
                      className="text-xs"
                      value={modal.hint}
                      onChange={(e) => setModal({ ...modal, hint: e.target.value })}
                    />
                  </Field>
                  <Field label="建议命令（可选）" htmlFor="kb-e-sug">
                    <Input
                      id="kb-e-sug"
                      value={modal.suggest}
                      onChange={(e) => setModal({ ...modal, suggest: e.target.value })}
                      className="h-8 font-mono text-xs"
                    />
                  </Field>
                </>
              )}
            </div>
          )}
          <DialogFooter>
            <Button type="button" size="sm" variant="outline" onClick={() => setModal(null)}>
              取消
            </Button>
            <Button type="button" size="sm" disabled={saving} onClick={submitModal}>
              {saving ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(deleting)}
        title={`删除${deleting ? KIND_LABELS[deleting.kind] : ""}记录？`}
        confirmText="删除"
        onCancel={() => setDeleting(null)}
        onConfirm={confirmDelete}
      >
        {deleting?.label}
      </ConfirmDialog>
    </div>
  );
}
