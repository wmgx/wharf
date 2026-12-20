import { ChevronRightIcon, RadarIcon } from "lucide-react";
import { Fragment, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api } from "@/api";
import { Dot, MODES, StatusBadge, ago, useClickable } from "@/components/common";
import { Panel, Tip } from "@/components/kit";
import { TailscaleDialog } from "@/components/tailscale-setup";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { NetworkView } from "@/types";
import { AccessControl } from "./access-control";
import { linkState, pairs, type Pair } from "./model";

const order = { bad: 0, warn: 1, idle: 2, ok: 3 };

export function PairTable({ items, server, net }: { items: Pair[]; server?: string; net?: NetworkView }) {
  const showTailnet = net?.servers.some((s) => s.tailnet_ip && s.tailnet_ip !== s.private_ip);
  const tailnet = net && showTailnet ? { ...net, reach: net.tailnet_reach ?? [], links: [] } : null;
  const tailnetNames = new Set(net?.servers.filter((s) => s.tailnet_ip).map((s) => s.name));
  const [params] = useSearchParams();
  const clickable = useClickable();

  return (
    <Panel className="overflow-hidden">
      <Table containerClassName="table-scroll">
        <TableHeader>
          <TableRow>
            <TableHead>{server ? "服务器" : "链路"}</TableHead>
            <TableHead>去</TableHead>
            <TableHead>回</TableHead>
            {tailnet && (
              <>
                <TableHead>组网去</TableHead>
                <TableHead>组网回</TableHead>
              </>
            )}
            <TableHead>状态</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {[...items]
            .sort((x, y) => order[x.tone] - order[y.tone])
            .map((p) => {
              const reverse = server === p.b;
              const from = reverse ? p.b : p.a;
              const to = reverse ? p.a : p.b;
              const forward = reverse ? p.ba : p.ab;
              const back = reverse ? p.ab : p.ba;
              const worst = order[p.ab.tone] <= order[p.ba.tone] ? p.ab : p.ba;
              const next = new URLSearchParams(params);
              next.set("link", `${p.a}~${p.b}`);
              const showPair = tailnet && tailnetNames.has(from) && tailnetNames.has(to);
              const derp = net?.tailnet_relays?.find((r) => r.from === p.a && r.to === p.b);
              const forwardTip = `${from} → ${to}${forward.path === "public" ? ` · 公网${forward.via ? ` (${forward.via})` : ""}` : " · 内网"}`;
              const backTip = `${to} → ${from}${back.path === "public" ? ` · 公网${back.via ? ` (${back.via})` : ""}` : " · 内网"}`;
              return (
                <Fragment key={`${p.a}-${p.b}`}>
                  <TableRow className="cursor-pointer" {...clickable({ to: `?${next}` })}>
                    <TableCell className="font-mono whitespace-nowrap">
                      {server ? to : `${p.a} ⇄ ${p.b}`}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <Tip text={forwardTip}>
                        <span
                          className={
                            forward.tone === "bad"
                              ? "text-destructive"
                              : forward.tone === "warn"
                                ? "text-warning"
                                : ""
                          }
                        >
                          {forward.text}
                          {forward.path === "public" && !forward.unmeasurable && forward.tone !== "idle" && (
                            <span className="ml-1 text-[10px] text-muted-foreground">公网</span>
                          )}
                        </span>
                      </Tip>
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <Tip text={backTip}>
                        <span
                          className={
                            back.tone === "bad"
                              ? "text-destructive"
                              : back.tone === "warn"
                                ? "text-warning"
                                : ""
                          }
                        >
                          {back.text}
                          {back.path === "public" && !back.unmeasurable && back.tone !== "idle" && (
                            <span className="ml-1 text-[10px] text-muted-foreground">公网</span>
                          )}
                        </span>
                      </Tip>
                    </TableCell>
                    {tailnet && (
                      <>
                        <TableCell className="whitespace-nowrap">
                          {showPair ? linkState(from, to, tailnet).text : "-"}
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          {showPair ? linkState(to, from, tailnet).text : "-"}
                        </TableCell>
                      </>
                    )}
                    <TableCell>
                      <StatusBadge tone={p.tone}>{p.tone === "ok" ? "正常" : worst.text}</StatusBadge>
                    </TableCell>
                    <TableCell>
                      <ChevronRightIcon className="size-4" />
                    </TableCell>
                  </TableRow>
                  {(p.relay || derp) && (
                    <TableRow>
                      <TableCell colSpan={tailnet ? 7 : 5} className="text-xs text-muted-foreground">
                        {p.relay && <div>{p.relay}</div>}
                        {derp && <StatusBadge tone="warn">组网走中继 {derp.relay}</StatusBadge>}
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              );
            })}
        </TableBody>
      </Table>
    </Panel>
  );
}

export function Machines({ net, refresh }: { net: NetworkView; refresh: () => void }) {
  const [checking, setChecking] = useState(false);
  const [setup, setSetup] = useState(false);
  const clickable = useClickable();
  const [params, setParams] = useSearchParams();
  const all = pairs(net);
  const bad = all.filter((p) => p.tone === "bad");
  const warning = all.filter((p) => p.tone === "warn");
  const idle = all.filter((p) => p.tone === "idle" && !p.unmeasurable);
  const hasTailnet = net.servers.some((s) => s.tailnet_ip || s.mode === "tailscale");
  const tailnetPairs = all.filter((p) => {
    const a = net.servers.find((s) => s.name === p.a);
    const b = net.servers.find((s) => s.name === p.b);
    return Boolean(a?.tailnet_ip && b?.tailnet_ip);
  });
  const directRatio =
    tailnetPairs.length > 0
      ? Math.round(((tailnetPairs.length - (net.tailnet_relays?.length ?? 0)) / tailnetPairs.length) * 100)
      : 100;
  const descriptions = bad
    .flatMap((p) => [
      [p.a, p.b, p.ab] as const,
      [p.b, p.a, p.ba] as const,
    ])
    .filter(([, , state]) => state.tone === "bad")
    .map(([a, b, state]) => `${a} → ${b} ${state.text}`);
  const tone = bad.length
    ? "bad"
    : warning.length
      ? "warn"
      : idle.length || net.servers.length <= 1
        ? "idle"
        : "ok";
  const text =
    net.servers.length <= 1
      ? "只有一台机器"
      : bad.length
        ? `${bad.length} 条链路有问题`
        : warning.length
          ? `${warning.length} 条链路有丢包`
          : idle.length
            ? `还有 ${idle.length} 条链路没检查过`
            : `${net.servers.length} 台机器之间都能连通`;
  const latest = [
    ...net.reach.map((r) => r.checked_at),
    ...(net.links ?? []).map((l) => l.at),
  ].sort().at(-1);

  const check = async () => {
    setChecking(true);
    try {
      await api.post("/api/network/probe", {});
      refresh();
    } catch {
      toast.error("检查失败");
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="space-y-4">
      <Panel className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
        <div className="min-w-0 flex-1 basis-full sm:basis-0">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-body">
            <span className="inline-flex items-center gap-2 font-medium text-foreground">
              <Dot tone={tone} />
              <span>{text}</span>
            </span>
            {hasTailnet && (
              <Badge variant="secondary" className="text-[11px]">
                Tailscale · 直连 {directRatio}%
              </Badge>
            )}
            <span className="text-meta text-muted-foreground">
              {latest ? `上次检查 ${ago(latest)}` : "还没检查过"}
            </span>
          </div>
          {descriptions.length > 0 && (
            <details className="mt-1 text-meta">
              <summary className="cursor-pointer text-muted-foreground">异常方向 {descriptions.length} 个</summary>
              <ul className="mt-1 max-h-32 overflow-y-auto wrap-anywhere">
                {descriptions.map((item) => <li key={item}>{item}</li>)}
              </ul>
            </details>
          )}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Button variant="outline" size="sm" onClick={() => setSetup(true)}>
            组网设置
          </Button>
          <Button variant="outline" size="sm" disabled={checking} onClick={check}>
            <RadarIcon className="size-3.5" />
            {checking ? "检查中…" : "重新检查"}
          </Button>
        </div>
      </Panel>

      <Card className="gap-0">
        <CardHeader className="px-5 pt-4 pb-3">
          <CardTitle className="text-body font-medium flex items-center gap-2">
            <span>组网节点连通状态</span>
            <span className="text-meta font-normal text-muted-foreground tabular-nums">{net.servers.length}</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="px-5 pb-4 md:p-0">
          {/* 移动端 390px 卡片 */}
          <div className="grid gap-2.5 md:hidden max-h-96 overflow-y-auto">
            {net.servers.map((s) => (
              <Link
                key={s.name}
                to={`/servers/${encodeURIComponent(s.name)}?sub=network`}
                className="block min-w-0 space-y-2 rounded-xl border bg-card p-3 text-xs hover:bg-accent/40"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-sm font-medium wrap-anywhere">{s.name}</span>
                  <span className="inline-flex shrink-0 items-center gap-1.5">
                    <Dot tone={s.online ? "ok" : "idle"} />
                    {s.online ? "在线" : "离线"}
                  </span>
                </div>
                <div className="grid grid-cols-2 gap-2 text-muted-foreground">
                  <div>接入：{MODES[s.mode]}</div>
                  <div className="font-mono break-all">内网：{s.tailnet_ip ?? s.private_ip ?? "-"}</div>
                  <div className="col-span-2 font-mono break-all">公网：{s.public_ip ?? "-"}</div>
                </div>
              </Link>
            ))}
          </div>

          {/* 桌面端表格 */}
          <div className="hidden border-t md:block">
            <Table containerClassName="table-scroll">
              <TableHeader>
                <TableRow>
                  <TableHead>服务器</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>接入模式</TableHead>
                  <TableHead>组网 / 内网 IP</TableHead>
                  <TableHead>公网 IP</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {net.servers.map((s) => {
                  const relayed = net.tailnet_relays?.some((r) => r.from === s.name || r.to === s.name);
                  return (
                    <TableRow
                      key={s.name}
                      className="cursor-pointer"
                      {...clickable({ to: `/servers/${encodeURIComponent(s.name)}?sub=network` })}
                    >
                      <TableCell className="font-mono font-medium">{s.name}</TableCell>
                      <TableCell>
                        <span className="inline-flex items-center gap-2">
                          <Dot tone={s.online ? "ok" : "idle"} />
                          {s.online ? "在线" : "离线"}
                        </span>
                      </TableCell>
                      <TableCell>
                        <span className="inline-flex items-center gap-1.5">
                          <span>{MODES[s.mode]}</span>
                          {!s.configured && <span className="text-xs text-muted-foreground">自动</span>}
                          {relayed && <Badge variant="outline" className="text-[10px]">DERP 中继</Badge>}
                        </span>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{s.tailnet_ip ?? s.private_ip ?? "-"}</TableCell>
                      <TableCell className="font-mono text-xs">{s.public_ip ?? "-"}</TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {/* 横向可滚动链路矩阵 */}
      {net.servers.length > 1 && (
        <Card className="gap-0">
          <CardHeader className="px-5 pt-4 pb-3">
            <CardTitle className="text-body font-medium">节点间延迟</CardTitle>
          </CardHeader>
          <CardContent className="px-5 pb-4 overflow-x-auto">
            <table className="w-full min-w-[480px] text-xs">
              <thead>
                <tr className="border-b text-muted-foreground">
                  <th className="py-1.5 pr-3 text-left font-medium">从 \ 到</th>
                  {net.servers.map((to) => (
                    <th key={to.name} className="px-2 py-1.5 text-center font-mono font-medium">
                      {to.name}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y">
                {net.servers.map((from) => (
                  <tr key={from.name}>
                    <td className="py-2 pr-3 font-mono font-medium">{from.name}</td>
                    {net.servers.map((to) => {
                      if (from.name === to.name) {
                        return (
                          <td key={to.name} className="px-2 py-2 text-center text-muted-foreground">
                            —
                          </td>
                        );
                      }
                      const state = linkState(from.name, to.name, net);
                      const msMatch = state.tone === "ok" ? state.text.match(/^(\d+)\s*ms$/) : null;
                      const highLatency = msMatch ? Number(msMatch[1]) >= 100 : false;
                      const isPublic = state.path === "public" && !state.unmeasurable && state.tone !== "idle";
                      const tip = state.path === "public"
                        ? `${from.name} → ${to.name} · 公网${state.via ? ` (${state.via})` : ""}`
                        : `${from.name} → ${to.name} · 内网`;
                      return (
                        <td key={to.name} className="px-1.5 py-1.5 text-center">
                          <Tip text={tip}>
                            <button
                              type="button"
                              aria-label={`${from.name} 到 ${to.name} · ${state.text}`}
                              onClick={() => {
                                const next = new URLSearchParams(params);
                                next.set("link", `${from.name}~${to.name}`);
                                setParams(next);
                              }}
                              className={`w-full rounded-md px-2 py-1 font-mono transition hover:opacity-80 cursor-pointer ${
                                state.tone === "bad"
                                  ? "bg-destructive/10 text-destructive"
                                  : state.tone === "warn" || highLatency
                                    ? "bg-warning/20 text-warning"
                                    : state.tone === "ok"
                                      ? "bg-success/15 text-success"
                                      : "bg-secondary text-muted-foreground"
                              }`}
                            >
                              <span className="inline-flex items-center justify-center gap-1 whitespace-nowrap">
                                <span>{state.text}</span>
                                {isPublic && <span className="text-[10px] opacity-70">公网</span>}
                              </span>
                            </button>
                          </Tip>
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>
      )}

      <AccessControl />

      <TailscaleDialog open={setup} onClose={() => setSetup(false)} />
    </div>
  );
}
