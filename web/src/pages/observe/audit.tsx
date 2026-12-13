import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCwIcon, SearchIcon } from "lucide-react";
import { ApiError, api, usePoll } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { ErrorNote } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Segmented } from "@/components/fields";
import { CursorPagedNav, PagedList } from "@/components/PagedList";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import type { AuditEntry, ShellLog } from "@/types";

type AuditSub = "control" | "shell";
const PAGE_DEFAULT = 50;

const KIND_LABELS: Record<string, string> = {
  "": "全部类别",
  apply: "执行计划",
  service: "服务",
  server: "服务器",
  secret: "密钥",
  route: "域名",
  gateway: "网关",
  task: "定时任务",
  login: "登录与安全",
  system: "系统",
};

function fmtTimeMs(ms: number): string {
  return new Date(ms).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function ObserveAuditPanel() {
  const [sub, setSub] = useState<AuditSub>("control");
  const [kind, setKind] = useState("");
  const [query, setQuery] = useState("");
  const [failedOnly, setFailedOnly] = useState(false);

  const [pageSize, setPageSize] = useState(PAGE_DEFAULT);
  const [cursorStack, setCursorStack] = useState<(number | undefined)[]>([undefined]);
  const [rows, setRows] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [hasNext, setHasNext] = useState(false);

  const currentCursor = cursorStack[cursorStack.length - 1];

  const loadPage = useCallback(async (before?: number, activeKind = kind, limit = pageSize) => {
    setLoading(true);
    setError(null);
    try {
      const qs = new URLSearchParams({ limit: String(limit) });
      if (before != null) qs.set("before", String(before));
      if (activeKind) qs.set("kind", activeKind);
      const data = await api.get<AuditEntry[]>(`/api/audit?${qs.toString()}`);
      setRows(data);
      setHasNext(data.length === limit);
    } catch (e) {
      setError(e);
    } finally {
      setLoading(false);
    }
  }, [kind, pageSize]);

  useEffect(() => {
    if (sub === "control") {
      loadPage(currentCursor, kind, pageSize);
    }
  }, [sub, currentCursor, kind, pageSize, loadPage]);

  const changeKind = (next: string) => {
    setKind(next);
    setCursorStack([undefined]);
  };

  const nextPage = () => {
    const last = rows[rows.length - 1];
    if (!last) return;
    setCursorStack((s) => [...s, last.id]);
  };

  const prevPage = () => {
    setCursorStack((s) => (s.length > 1 ? s.slice(0, -1) : s));
  };

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rows.filter((r) => {
      const ok = r.status == null || r.status < 400;
      if (failedOnly && ok) return false;
      if (!q) return true;
      return `${r.actor} ${r.method} ${r.path} ${r.detail ?? ""} ${r.kind}`
        .toLowerCase()
        .includes(q);
    });
  }, [rows, failedOnly, query]);

  const { data: shellRows, error: shellError } = usePoll<ShellLog[]>(
    sub === "shell" ? "/api/shell-log?limit=100" : null,
    15000,
  );
  const shellForbidden = shellError instanceof ApiError && shellError.status === 403;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Segmented
          value={sub}
          onChange={setSub}
          options={[
            ["control", "控制面操作"],
            ["shell", "宿主机命令记录"],
          ]}
        />

        {sub === "control" && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <div className="relative w-full sm:w-56">
              <SearchIcon className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="筛选操作人、路径或详情…"
                className="h-8 pl-8 text-xs"
              />
            </div>
            <AppSelect
              ariaLabel="筛选审计类别"
              value={kind || "__all__"}
              onValueChange={(v) => changeKind(v === "__all__" ? "" : v)}
              className="w-32"
              options={Object.entries(KIND_LABELS).map(([k, label]) => ({
                value: k || "__all__",
                label,
              }))}
            />
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <Checkbox checked={failedOnly} onCheckedChange={(v) => setFailedOnly(Boolean(v))} />
              <span>仅看失败</span>
            </label>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={loading}
              onClick={() => loadPage(currentCursor, kind)}
            >
              <RefreshCwIcon className="size-3.5" />
              刷新
            </Button>
          </div>
        )}
      </div>

      {sub === "control" && (
        <div className="space-y-3">
          <ErrorNote error={error} />
          <DataTable
            fill
            rows={filtered}
            rowKey={(r) => String(r.id)}
            empty={loading ? "加载中…" : <EmptyState title="当前页没有匹配的审计记录" />}
            cols={[
              {
                key: "time",
                header: "时间",
                cell: (r) => <span className="tabular-nums whitespace-nowrap">{fmtTimeMs(r.at)}</span>,
              },
              {
                key: "actor",
                header: "操作人",
                cell: (r) => <span className="break-all">{r.actor}</span>,
              },
              {
                key: "action",
                header: "请求",
                cell: (r) => (
                  <code className="break-all text-meta">
                    {r.method} {r.path}
                  </code>
                ),
              },
              {
                key: "kind",
                header: "类别",
                show: "hidden lg:table-cell",
                cell: (r) => <span className="text-muted-foreground">{KIND_LABELS[r.kind] ?? r.kind}</span>,
              },
              {
                key: "status",
                header: "结果",
                bare: true,
                cell: (r) => {
                  const ok = r.status == null || r.status < 400;
                  return (
                    <StatusBadge
                      tone={ok ? "ok" : "error"}
                      text={r.status != null ? String(r.status) : ok ? "成功" : "失败"}
                    />
                  );
                },
              },
              {
                key: "detail",
                header: "详情",
                cell: (r) => <span className="break-words text-muted-foreground">{r.detail ?? "-"}</span>,
              },
            ]}
          />
          <CursorPagedNav
            count={rows.length}
            pageSize={pageSize}
            onPageSizeChange={(n) => {
              setPageSize(n);
              setCursorStack([undefined]);
            }}
            hasPrev={cursorStack.length > 1}
            hasMore={hasNext}
            onPrev={prevPage}
            onNext={nextPage}
            pageIndex={cursorStack.length}
          />
        </div>
      )}

      {sub === "shell" && (
        <div className="space-y-3">
          {shellForbidden ? (
            <EmptyState title="需要管理员权限" description="仅管理员会话可查看宿主机命令与终端记录。" />
          ) : (
            <>
              <ErrorNote error={shellError} />
              <PagedList rows={shellRows ?? []}>
                {(items) => (
                  <DataTable
                    fill
                    rows={items}
                    rowKey={(r) => String(r.id)}
                    empty={<EmptyState title="暂无宿主机命令记录" />}
                    cols={[
                      {
                        key: "time",
                        header: "时间",
                        cell: (r) => (
                          <span className="tabular-nums whitespace-nowrap">
                            {new Date(r.at).toLocaleString("zh-CN")}
                          </span>
                        ),
                      },
                      { key: "server", header: "服务器", cell: (r) => <span className="font-mono">{r.server}</span> },
                      { key: "actor", header: "操作人", cell: (r) => r.actor },
                      { key: "kind", header: "来源", cell: (r) => r.kind },
                      {
                        key: "command",
                        header: "命令",
                        cell: (r) => <code className="break-all text-meta">{r.command ?? "-"}</code>,
                      },
                      {
                        key: "exit",
                        header: "结果",
                        right: true,
                        cell: (r) =>
                          r.error ? (
                            <span className="text-destructive text-meta break-words">{r.error}</span>
                          ) : r.exit_code != null ? (
                            <span className="font-mono tabular-nums">exit {r.exit_code}</span>
                          ) : (
                            "-"
                          ),
                      },
                    ]}
                  />
                )}
              </PagedList>
            </>
          )}
        </div>
      )}
    </div>
  );
}
