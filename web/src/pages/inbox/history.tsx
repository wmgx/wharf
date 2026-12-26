import { useMemo, useState, type ReactNode } from "react";
import { ArrowRight, ShieldBan } from "lucide-react";
import { usePoll } from "@/api";
import {
  alertDestination,
  AlertOffendersPanel,
  AlertRemediationButtons,
} from "@/components/AlertActions";
import { StatusBadge } from "@/components/common";
import { DataTable, type Col } from "@/components/DataTable";
import { Picker, Segmented } from "@/components/fields";
import { Facts } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Sheet,
  SheetContent,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { useShell } from "@/store/shell-store";
import type { AlertHistoryView, AlertsView } from "@/types";
import { DomainRecheck } from "./domain-recheck";

const clock = (ms: number) =>
  new Date(ms).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });

type StateFilter = "all" | "fire" | "ok";

export function History({ onOpenRule }: { onOpenRule?: (ruleId: string) => void }) {
  const { guardedNavigate } = useShell();
  const [search, setSearch] = useState("");
  const [stateFilter, setStateFilter] = useState<StateFilter>("all");
  const [ruleFilter, setRuleFilter] = useState("");
  const [selected, setSelected] = useState<AlertHistoryView | null>(null);

  const queryPath = useMemo(() => {
    const params = new URLSearchParams();
    params.set("limit", "100");
    if (search.trim()) params.set("q", search.trim());
    if (stateFilter === "fire") params.set("ok", "false");
    if (stateFilter === "ok") params.set("ok", "true");
    if (ruleFilter) params.set("rule", ruleFilter);
    return `/api/alerts/history?${params.toString()}`;
  }, [search, stateFilter, ruleFilter]);

  const { data: v, refresh: refreshAlerts } = usePoll<AlertsView>("/api/alerts", 30000);
  const { data: rows, refresh: refreshHistory } = usePoll<AlertHistoryView[]>(
    queryPath,
    30000,
  );
  const items = rows ?? [];

  const nameOf = (id: string) =>
    id === "daily_digest"
      ? "每日汇总"
      : (v?.rules.find((r) => r.id === id)?.name ??
        v?.notices.find((n) => n.id === id)?.name ??
        id);

  const ruleOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const r of v?.rules ?? []) map.set(r.id, r.name);
    for (const n of v?.notices ?? []) map.set(n.id, n.name);
    for (const h of items) {
      if (!map.has(h.source)) map.set(h.source, nameOf(h.source));
    }
    return [
      { value: "", label: "全部规则" },
      ...[...map.entries()].map(([value, label]) => ({ value, label })),
    ];
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [v?.rules, v?.notices, items]);

  const cols: Col<AlertHistoryView>[] = [
    {
      key: "at",
      header: "时间",
      width: "w-32",
      cell: (h) => (
        <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
          {clock(h.at)}
        </span>
      ),
    },
    {
      key: "state",
      header: "状态",
      width: "w-20",
      cell: (h) => (
        <StatusBadge tone={h.ok ? "ok" : "bad"}>{h.ok ? "恢复" : "告警"}</StatusBadge>
      ),
    },
    {
      key: "title",
      header: "内容",
      cell: (h) => {
        const offenderCount = h.meta?.offenders?.length ?? 0;
        const autoCount = h.meta?.auto_actions?.length ?? 0;
        return (
          <div className="min-w-0 space-y-1 wrap-anywhere">
            <div className="flex flex-wrap items-center gap-1.5">
              <span>{h.title}</span>
              {h.subject && !h.title.includes(h.subject) && (
                <span className="rounded bg-secondary px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                  {h.subject}
                </span>
              )}
              {offenderCount > 0 && (
                <span className="inline-flex items-center gap-1 rounded bg-destructive/10 px-1.5 py-0.5 text-[11px] text-destructive">
                  <ShieldBan className="size-3" />
                  {offenderCount} 个来源 IP
                </span>
              )}
              {autoCount > 0 && (
                <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] text-amber-700 dark:text-amber-300">
                  自动处置 {autoCount}
                </span>
              )}
            </div>
            {h.skipped && (
              <div className="text-xs text-muted-foreground">未发送：{h.skipped}</div>
            )}
          </div>
        );
      },
    },
    {
      key: "source",
      header: "规则",
      right: true,
      cell: (h) => (
        <span className="text-xs text-muted-foreground">{nameOf(h.source)}</span>
      ),
    },
  ];

  const selectedPath = selected
    ? alertDestination(
        selected.source,
        selected.subject,
        v?.custom_rules?.some((c) => c.name === selected.source),
      )
    : null;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          aria-label="搜索告警记录"
          placeholder="搜索标题、对象或来源 IP"
          className="w-64 max-w-full"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <Segmented
          value={stateFilter}
          onChange={setStateFilter}
          options={[
            ["all", "全部"],
            ["fire", "告警"],
            ["ok", "恢复"],
          ]}
        />
        <div className="w-48 max-w-full">
          <Picker
            value={ruleFilter}
            options={ruleOptions}
            onChange={setRuleFilter}
          />
        </div>
      </div>

      <DataTable
        fill
        rows={items}
        rowKey={(h) => `${h.id || h.at}-${h.source}-${h.title}`}
        cols={cols}
        onRowClick={(h) => setSelected(h)}
        empty="最近 14 天没有匹配的告警记录"
      />

      <Sheet open={!!selected} onOpenChange={(o) => !o && setSelected(null)}>
        <SheetContent className="w-full sm:max-w-lg flex flex-col gap-0 p-0">
          {selected && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <div className="flex items-center gap-2 pr-6">
                  <StatusBadge tone={selected.ok ? "ok" : "bad"}>
                    {selected.ok ? "恢复" : "告警"}
                  </StatusBadge>
                  <SheetTitle className="text-base truncate">
                    {nameOf(selected.source)}
                  </SheetTitle>
                </div>
              </SheetHeader>
              <div className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
                <Facts
                  items={[
                    [
                      "时间",
                      <span className="tabular-nums">
                        {new Date(selected.at).toLocaleString("zh-CN")}
                      </span>,
                    ],
                    ...(selected.subject
                      ? [
                          [
                            "对象",
                            <span className="font-mono text-xs wrap-anywhere">
                              {selected.subject}
                            </span>,
                          ] as [string, ReactNode],
                        ]
                      : []),
                    ["内容", <span className="wrap-anywhere">{selected.title}</span>],
                    [
                      "规则",
                      <span className="font-mono text-xs">{selected.source}</span>,
                    ],
                    ...(selected.skipped
                      ? ([["发送状态", `未发送：${selected.skipped}`]] as [
                          string,
                          string,
                        ][])
                      : []),
                  ]}
                />

                {selected.body && (
                  <div className="space-y-1.5">
                    <div className="text-xs font-medium text-muted-foreground">
                      告警详情
                    </div>
                    <pre className="max-h-56 overflow-y-auto rounded-lg border bg-muted/30 p-3 text-xs font-mono whitespace-pre-wrap break-words">
                      {selected.body}
                    </pre>
                  </div>
                )}

                {selected.source === "domain_down" && selected.subject && (
                  <DomainRecheck
                    host={selected.subject}
                    onDone={() => {
                      refreshAlerts();
                      refreshHistory();
                    }}
                  />
                )}

                <AlertOffendersPanel
                  meta={selected.meta}
                  rule={selected.source}
                  subject={selected.subject}
                  open={Boolean(selected)}
                />

                {!selected.ok && (
                  <div className="space-y-1.5 border-t pt-3">
                    <div className="text-xs font-medium text-muted-foreground">
                      快捷处置
                    </div>
                    <AlertRemediationButtons
                      rule={selected.source}
                      ruleName={nameOf(selected.source)}
                      subject={selected.subject}
                      onDone={() => {
                        refreshAlerts();
                        refreshHistory();
                      }}
                    />
                  </div>
                )}
              </div>

              <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-end gap-2">
                {onOpenRule && selected.source !== "daily_digest" && (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      const src = selected.source;
                      setSelected(null);
                      onOpenRule(src);
                    }}
                  >
                    对应规则
                  </Button>
                )}
                {selectedPath && (
                  <Button
                    size="sm"
                    onClick={() => {
                      setSelected(null);
                      guardedNavigate(selectedPath);
                    }}
                  >
                    前往查看
                    <ArrowRight className="size-3.5" />
                  </Button>
                )}
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
