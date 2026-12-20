import type { Tone } from "@/components/common";
import type { NetworkView, RouteView, Status } from "@/types";

export interface LinkState {
  tone: Tone;
  text: string;
  path?: "private" | "public";
  via?: string;
  unmeasurable?: boolean;
}
export interface Pair {
  a: string;
  b: string;
  ab: LinkState;
  ba: LinkState;
  tone: Tone;
  relay?: string;
  unmeasurable?: boolean;
}
export interface Affected { routes: RouteView[]; deps: [string, string][]; egress: [string, string][] }

export function linkState(from: string, to: string, net: NetworkView): LinkState {
  const fromSrv = net.servers.find((s) => s.name === from);
  const toSrv = net.servers.find((s) => s.name === to);
  const bothPrivate = Boolean(fromSrv?.private_ip && toSrv?.private_ip);
  const reach = net.reach.find((r) => r.from === from && r.to === to);
  const link = net.links?.find((l) => l.from === from && l.to === to);

  if (bothPrivate) {
    if (reach && !reach.stale && !reach.ok) return { tone: "bad", text: "不通", path: "private" };
    if (link && link.loss >= 20) return { tone: "bad", text: `丢包 ${link.loss.toFixed(0)}%`, path: "private" };
    if (link && link.loss > 0) return { tone: "warn", text: `丢包 ${link.loss.toFixed(0)}%`, path: "private" };
    if (link) return { tone: "ok", text: link.ms == null ? "正常" : `${link.ms.toFixed(0)} ms`, path: "private" };
    if (reach && !reach.stale && reach.ok) return { tone: "ok", text: "正常", path: "private" };
    return { tone: "idle", text: reach?.stale ? "结果过期" : "没检查过", path: "private" };
  }

  if (link) {
    if (link.loss >= 20) return { tone: "bad", text: `丢包 ${link.loss.toFixed(0)}%`, path: "public", via: link.via };
    if (link.loss > 0) return { tone: "warn", text: `丢包 ${link.loss.toFixed(0)}%`, path: "public", via: link.via };
    return { tone: "ok", text: link.ms == null ? "正常" : `${link.ms.toFixed(0)} ms`, path: "public", via: link.via };
  }
  const hasAnyLinks = (net.links?.length ?? 0) > 0;
  if (!toSrv?.public_ip || (hasAnyLinks && fromSrv?.online && toSrv?.online)) {
    return { tone: "idle", text: "无入口", path: "public", unmeasurable: true };
  }
  return { tone: "idle", text: "没检查过", path: "public" };
}

export function pairs(net: NetworkView): Pair[] {
  const names = net.servers.map((s) => s.name).sort();
  const order: Tone[] = ["bad", "warn", "idle", "ok"];
  const result: Pair[] = [];
  names.forEach((a, i) => names.slice(i + 1).forEach((b) => {
    const ab = linkState(a, b, net);
    const ba = linkState(b, a, net);
    const relay = net.relays?.find((r) => (r.from === a && r.to === b) || (r.from === b && r.to === a));
    const unmeasurable = Boolean(ab.unmeasurable && ba.unmeasurable);
    const tone = ab.unmeasurable && !ba.unmeasurable
      ? ba.tone
      : ba.unmeasurable && !ab.unmeasurable
        ? ab.tone
        : order.indexOf(ab.tone) <= order.indexOf(ba.tone)
          ? ab.tone
          : ba.tone;
    result.push({
      a,
      b,
      ab,
      ba,
      tone,
      unmeasurable,
      relay: relay ? `${relay.from} → ${relay.to} 经 ${relay.via} 中转，丢包约 ${relay.via_loss.toFixed(0)}%` : undefined,
    });
  }));
  return result;
}

export function affected(a: string, b: string, status: Status): Affected {
  const isPair = (x?: string, y?: string) => (x === a && y === b) || (x === b && y === a);
  const routes = status.routes.filter((r) => r.spec.service && isPair(status.gateways.find((g) => g.name === r.gateway)?.spec.server, status.services.find((s) => s.name === r.spec.service)?.spec.server));
  const deps: [string, string][] = status.services.flatMap((s) => (s.uses ?? []).filter((name) => isPair(s.spec.server, status.services.find((x) => x.name === name)?.spec.server)).map((name): [string, string] => [s.name, name]));
  const egress: [string, string][] = status.servers.filter((s) => isPair(s.name, s.settings.via)).map((s) => [s.name, s.settings.via!]);
  return { routes, deps, egress };
}
