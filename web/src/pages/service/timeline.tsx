import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "@/api";
import { Empty, ErrorNote } from "@/components/common";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/DataTable";
import { PagedList } from "@/components/PagedList";
import { Skeleton } from "@/components/ui/skeleton";
import type { Timeline } from "@/types";

const KINDS: Record<string, string> = {
  deploy: "部署",
  backup: "备份",
  task: "任务",
  heal: "自动重启",
  oom: "内存超限",
  auto_update: "自动更新",
  alert: "告警",
  op: "操作",
};

export function ServiceTimeline({ name, query }: { name: string; query: string }) {
  const [view, setView] = useState<Timeline>({ items: [], next_before: null });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const version = useRef(0);
  const path = `/api/services/${encodeURIComponent(name)}/timeline?limit=50`;

  useEffect(() => {
    const current = ++version.current;
    setView({ items: [], next_before: null });
    setLoading(true);
    setError(null);
    api.get<Timeline>(path).then((data) => {
      if (version.current === current) setView(data);
    }).catch((e) => {
      if (version.current === current) setError(e);
    }).finally(() => {
      if (version.current === current) setLoading(false);
    });
    return () => { version.current += 1; };
  }, [path]);

  const earlier = async () => {
    const current = version.current;
    setLoading(true);
    setError(null);
    try {
      const data = await api.get<Timeline>(`${path}&before=${view.next_before}`);
      if (version.current === current) {
        setView((previous) => ({ items: [...previous.items, ...data.items], next_before: data.next_before }));
      }
    } catch (e) {
      if (version.current === current) setError(e);
    } finally {
      if (version.current === current) setLoading(false);
    }
  };

  const filtered = useMemo(() => {
    const kw = query.trim().toLowerCase();
    if (!kw) return view.items;
    return view.items.filter((item) => {
      const kindText = KINDS[item.kind] ?? item.kind;
      return `${kindText} ${item.title} ${item.actor ?? ""}`.toLowerCase().includes(kw);
    });
  }, [view.items, query]);

  return (
    <>
      {view.next_before != null && (
        <Button className="sm:ml-auto" variant="outline" size="sm" disabled={loading} onClick={earlier}>
          {loading ? "加载中…" : "加载更早的事件"}
        </Button>
      )}
      <div className="w-full min-w-0 space-y-3">
        <ErrorNote error={error} />
        {filtered.length ? (
          <PagedList rows={filtered} filter={query}>
            {(items) => (
              <DataTable
                rows={items}
                rowKey={(item) => `${item.at}-${item.kind}-${items.indexOf(item)}`}
                cols={[
                  {
                    key: "time",
                    header: "时间",
                    className: "whitespace-nowrap text-muted-foreground tabular-nums",
                    cell: (item) => new Date(item.at).toLocaleString("zh-CN"),
                  },
                  { key: "kind", header: "类型", cell: (item) => KINDS[item.kind] ?? item.kind },
                  {
                    key: "title",
                    header: "事件",
                    cell: (item) => item.kind === "deploy" || item.kind === "backup" ? (
                      <Link className="hover:underline" to={item.kind === "deploy" ? "?tab=history&view=versions" : "?tab=data&sub=backup"}>
                        {item.title}
                      </Link>
                    ) : item.title,
                  },
                  {
                    key: "result",
                    header: "结果",
                    cell: (item) => item.ok == null ? "—" : (
                      <span className={item.ok ? "text-success" : "text-destructive"}>{item.ok ? "成功" : "失败"}</span>
                    ),
                  },
                  { key: "actor", header: "发起人", cell: (item) => item.actor || "—" },
                ]}
              />
            )}
          </PagedList>
        ) : loading ? (
          <Skeleton className="h-40 rounded-xl" />
        ) : !error && <Empty>{query.trim() ? "没有匹配的服务事件" : "暂无服务事件"}</Empty>}
      </div>
    </>
  );
}
