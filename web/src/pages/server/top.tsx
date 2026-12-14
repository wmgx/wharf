import { useState } from "react";
import { usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ago, Empty, ErrorNote, SectionTitle } from "@/components/common";
import { Picker } from "@/components/fields";
import { Panel } from "@/components/kit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { ServerView } from "@/types";
import type { ImagesView, UsageRow } from "@/types.gen";
import { size } from "./format";

type Sort = "cpu" | "mem" | "net";
const names = { service: "服务", gateway: "网关", agent: "agent" };
const numberCell = "text-right font-mono text-xs";
const amount = (value?: number | null, suffix = "") => value == null ? "-" : `${size(value)}${suffix}`;
const percent = (value?: number | null) => value == null ? "-" : `${value.toFixed(1)}%`;

export function ResourceTop({ servers }: { servers: ServerView[] }) {
  const [server, setServer] = useState("");
  const [sort, setSort] = useState<Sort>("cpu");
  const query = server ? `server=${encodeURIComponent(server)}` : "";
  const { data, error } = usePoll<UsageRow[]>(`/api/metrics/top?${query}`, 30000);
  const by = (row: UsageRow) => sort === "net"
    ? row.net_rx == null || row.net_tx == null ? -1 : row.net_rx + row.net_tx
    : row[sort] ?? -1;
  const rows = (data ?? []).slice().sort((a, b) => by(b) - by(a));
  const header = (label: string, key: Sort, announce = true) => (
    <TableHead className="text-right" aria-sort={announce && sort === key ? "descending" : undefined}>
      <Button size="sm" variant={sort === key ? "secondary" : "ghost"} onClick={() => setSort(key)}>{label}</Button>
    </TableHead>
  );
  return <>
    <SectionTitle action={<Picker value={server} placeholder="全部机器"
      options={[{ value: "", label: "全部机器" }, ...servers.map((s) => ({ value: s.name, label: s.name }))]}
      onChange={setServer} />}>服务</SectionTitle>
    {error ? <ErrorNote error={error} /> : !rows.length ? <Empty>{data ? "没有资源数据" : "读取中…"}</Empty> : (
      <Panel className="overflow-x-auto">
        <Table>
          <TableHeader><TableRow>
            <TableHead>名称</TableHead>
            <TableHead>种类</TableHead>
            <TableHead>机器</TableHead>
            {header("CPU", "cpu")}
            {header("内存", "mem")}
            <TableHead className="text-right">内存上限</TableHead>
            <TableHead className="text-right">占上限</TableHead>
            {header("网络收", "net")}
            {header("网络发", "net", false)}
          </TableRow></TableHeader>
          <TableBody>
            {rows.map((r) => <TableRow key={`${r.server}/${r.kind}/${r.name}`}>
              <TableCell className="font-medium">{r.name}</TableCell>
              <TableCell><Badge variant="secondary">{names[r.kind]}</Badge></TableCell>
              <TableCell>{r.server}</TableCell>
              <TableCell className={numberCell}>{percent(r.cpu)}</TableCell>
              <TableCell className={numberCell}>{amount(r.mem)}</TableCell>
              <TableCell className={numberCell}>{amount(r.memory_limit)}</TableCell>
              <TableCell className={numberCell}>{percent(r.memory_pct)}</TableCell>
              <TableCell className={numberCell}>{amount(r.net_rx, "/s")}</TableCell>
              <TableCell className={numberCell}>{amount(r.net_tx, "/s")}</TableCell>
            </TableRow>)}
          </TableBody>
        </Table>
      </Panel>
    )}
    <ImageTop />
  </>;
}

export function ImageTop({ server }: { server?: string }) {
  const path = server ? `/api/metrics/images?server=${encodeURIComponent(server)}` : "/api/metrics/images";
  const { data, error, refresh } = usePoll<ImagesView>(path, server ? null : 60000);
  const { prune } = useActions();
  const [search, setSearch] = useState("");
  const [unusedOnly, setUnusedOnly] = useState(false);
  const [ascending, setAscending] = useState(false);
  const query = search.trim().toLowerCase();
  const images = data?.rows ?? [];
  // 同一镜像可能有多个标签，只要有一个标签在用，就不能当成未引用。
  const inUse = new Set(images.filter((r) => r.used_by.length).map((r) => `${r.server}/${r.id}`));
  const rows = images
    .filter((r) => !unusedOnly || !inUse.has(`${r.server}/${r.id}`))
    .filter((r) => `${r.image} ${r.server} ${r.used_by.join(" ")}`.toLowerCase().includes(query))
    .sort((a, b) => ascending ? a.size - b.size : b.size - a.size);

  return <>
    {!server && <SectionTitle count={images.length}>镜像</SectionTitle>}
    <div className="mb-3 flex flex-wrap items-center gap-2">
      <Input
        className="min-w-40 flex-1 sm:max-w-64"
        aria-label="搜索镜像或容器"
        placeholder="搜索镜像或容器"
        value={search}
        onChange={(e) => setSearch(e.target.value)}
      />
      <Button size="sm" variant={unusedOnly ? "secondary" : "outline"} aria-pressed={unusedOnly} onClick={() => setUnusedOnly(!unusedOnly)}>
        仅未引用
      </Button>
      <Button variant="ghost" size="sm" onClick={refresh}>刷新</Button>
    </div>
    {error && <ErrorNote error={error} />}
    {Object.entries(data?.errors ?? {}).map(([name, reason]) => (
      <p className="mb-3 text-sm text-muted-foreground wrap-anywhere" key={name}>{name} · {reason}</p>
    ))}
    {Object.entries(data?.unused ?? {}).map(([name, amount]) => (
      <div className="mb-3 flex flex-wrap items-center gap-2" key={name}>
        <span className="text-xs text-muted-foreground">{!server && `${name} · `}未引用镜像占用 {size(amount)}</span>
        {!server && <Button variant="outline" size="sm" onClick={() => prune(name)}>预览磁盘清理</Button>}
      </div>
    ))}
    {!rows.length ? (
      !error && !data?.errors[server ?? ""] && <Empty>{!data ? "查询中…" : images.length ? "没有匹配的镜像" : "没有镜像数据"}</Empty>
    ) : (
      <Table containerClassName="table-scroll table-compact rounded-xl border bg-card">
        <TableHeader><TableRow>
          <TableHead>镜像</TableHead>
          {!server && <TableHead>机器</TableHead>}
          <TableHead>引用容器</TableHead>
          <TableHead className="text-right" aria-sort={ascending ? "ascending" : "descending"}>
            <Button variant="ghost" size="xs" onClick={() => setAscending(!ascending)}>大小 {ascending ? "↑" : "↓"}</Button>
          </TableHead>
          <TableHead className="hidden text-right sm:table-cell">创建时间</TableHead>
        </TableRow></TableHeader>
        <TableBody>{rows.map((r) => <TableRow key={`${r.server}/${r.id}/${r.image}`}>
          <TableCell className="whitespace-normal wrap-anywhere font-mono text-xs">{r.image}</TableCell>
          {!server && <TableCell>{r.server}</TableCell>}
          <TableCell className="whitespace-normal wrap-anywhere text-xs">
            {r.used_by.join("、") || (inUse.has(`${r.server}/${r.id}`) ? "其他标签在用" : "未引用")}
          </TableCell>
          <TableCell className={numberCell}>{size(r.size)}</TableCell>
          <TableCell className="hidden text-right text-xs text-muted-foreground sm:table-cell" title={r.created_at ?? ""}>
            {r.created_at ? ago(r.created_at) : "—"}
          </TableCell>
        </TableRow>)}</TableBody>
      </Table>
    )}
  </>;
}
