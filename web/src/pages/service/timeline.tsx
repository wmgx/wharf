import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { HistoryIcon, SearchIcon } from "lucide-react";
import { api } from "@/api";
import { ErrorNote } from "@/components/common";
import { PagedList } from "@/components/PagedList";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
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

export function ServiceTimeline({ name }: { name: string }) {
  const [query, setQuery] = useState("");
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
    api
      .get<Timeline>(path)
      .then((data) => {
        if (version.current === current) setView(data);
      })
      .catch((e) => {
        if (version.current === current) setError(e);
      })
      .finally(() => {
        if (version.current === current) setLoading(false);
      });
    return () => {
      version.current += 1;
    };
  }, [path]);

  const earlier = async () => {
    const current = version.current;
    setLoading(true);
    setError(null);
    try {
      const data = await api.get<Timeline>(`${path}&before=${view.next_before}`);
      if (version.current === current) {
        setView((previous) => ({
          items: [...previous.items, ...data.items],
          next_before: data.next_before,
        }));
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
    <Card className="gap-0">
      <CardHeader className="px-5 pt-4 pb-2 flex flex-row flex-wrap items-center justify-between gap-2">
        <CardTitle className="text-title flex items-center gap-1.5">
          <HistoryIcon className="size-4 text-muted-foreground" />
          <span>服务事件时间线</span>
        </CardTitle>
        {view.next_before != null && (
          <Button type="button" variant="ghost" size="xs" disabled={loading} onClick={earlier}>
            {loading ? "加载中…" : "加载更早"}
          </Button>
        )}
      </CardHeader>
      <CardContent className="px-5 pb-4 space-y-3">
        <div className="relative w-full sm:w-72">
          <SearchIcon className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="搜索服务事件"
            placeholder="搜索服务事件"
            className="h-8 pl-8 text-body"
          />
        </div>
        <ErrorNote error={error} />
        {filtered.length ? (
          <PagedList rows={filtered} filter={query}>
            {(items) => (
              <div className="divide-y rounded-lg border text-body">
                {items.map((item, idx) => (
                  <div
                    key={`${item.at}-${item.kind}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5"
                  >
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <Tag>{KINDS[item.kind] ?? item.kind}</Tag>
                      {item.kind === "backup" ? (
                        <Link className="hover:underline" to="?tab=data&sub=backup">
                          {item.title}
                        </Link>
                      ) : (
                        <span className="wrap-anywhere">{item.title}</span>
                      )}
                      {item.ok != null && (
                        <span className={item.ok ? "text-meta text-success" : "text-meta text-destructive"}>
                          {item.ok ? "成功" : "失败"}
                        </span>
                      )}
                    </div>
                    <span className="text-meta text-muted-foreground tabular-nums shrink-0">
                      {new Date(item.at).toLocaleString("zh-CN")}
                      {item.actor ? ` · ${item.actor}` : ""}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </PagedList>
        ) : loading ? (
          <Skeleton className="h-32 rounded-lg" />
        ) : (
          !error && (
            <div className="rounded-lg border px-4 py-3 text-body text-muted-foreground">
              {query.trim() ? "没有匹配的服务事件" : "暂无服务事件"}
            </div>
          )
        )}
      </CardContent>
    </Card>
  );
}
