import { useState } from "react";
import { ChevronDownIcon, CircleAlertIcon, InfoIcon, TriangleAlertIcon } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { api } from "@/api";
import { useActions } from "@/components/actions";
import { Row, Rows } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { orderUpgradeTags, serviceImageContainers, upgradeTagLabel } from "@/lib/serviceUpdates";
import { useStatus } from "@/status";
import type { AlertAckView, AlertTarget, Issue } from "@/types";

const clock = (ms: number) => new Date(ms).toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });

export function ackSummary(ack: AlertAckView): string {
  return `已确认 · ${ack.by} · ${clock(ack.at)}${ack.note ? ` · ${ack.note}` : ""}`;
}

export function AckButton({ target, ack, onDone }: { target: AlertTarget; ack?: AlertAckView | null; onDone?: () => void }) {
  const { refresh } = useStatus();
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (busy) return;
    setBusy(true);
    try {
      await api.post("/api/alerts/ack", { rule: target.rule, subject: target.subject, note: note.trim() || undefined });
      setOpen(false);
      setNote("");
      refresh();
      onDone?.();
    } catch (e) {
      toast.error("确认失败", { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const unack = async () => {
    if (busy) return;
    setBusy(true);
    try {
      await api.post("/api/alerts/unack", { rule: target.rule, subject: target.subject });
      refresh();
      onDone?.();
    } catch (e) {
      toast.error("取消确认失败", { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  if (ack) {
    return <Button variant="ghost" size="xs" disabled={busy} onClick={unack}>取消确认</Button>;
  }
  return (
    <>
      <Button variant="outline" size="xs" onClick={() => setOpen(true)}>确认</Button>
      <Dialog open={open} onOpenChange={(o) => { setOpen(o); if (!o) setNote(""); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>确认告警</DialogTitle>
          </DialogHeader>
          <Input
            autoFocus
            maxLength={200}
            placeholder="备注（可选）"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && submit()}
          />
          <DialogFooter>
            <Button variant="ghost" onClick={() => setOpen(false)}>取消</Button>
            <Button disabled={busy} onClick={submit}>{busy ? "处理中…" : "确认"}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

export function useIssues(): Issue[] {
  const status = useStatus().status;
  return [...(status?.issues ?? []), ...(status?.servers.filter((s) => s.agent_outdated).map((s): Issue => ({ code: "agent_outdated", level: "info", subject: { kind: "server", name: s.name }, title: `${s.name} 的 agent 可以升级` })) ?? [])];
}

export function issueCount(issues: Issue[]): number {
  return issues.filter((i) => i.level !== "info").length;
}

export function issueDestination({ code, subject }: Issue) {
  if (code === "pending_server_removal") return { path: "/servers", label: "查看待清理项" };
  if (code === "vendor_token_invalid") return { path: "/security?tab=external-creds", label: "查看厂商账号" };
  if (code === "recovery_low") return { path: "/account", label: "查看登录安全" };
  if (["tailnet_relay", "tailnet_key_expiring", "external_incident", "link_loss"].includes(code)) {
    return { path: "/network", label: "查看网络" };
  }
  const name = encodeURIComponent(subject?.name ?? "");
  switch (subject?.kind) {
    case "server": {
      const path = `/servers/${name}`;
      if (code === "disk_low" || code === "disk_forecast") return { path: path + "?tab=disk", label: "查看磁盘" };
      if (code === "baseline_drift") return { path: path + "?tab=system", label: "查看基线" };
      if (code === "exposed_port") return { path: path + "?tab=procs&sub=exposure", label: "查看端口" };
      if (code === "host_unit_down") return { path: path + "?tab=procs", label: "查看程序" };
      if (code === "mem_forecast") return { path: path + "?sub=metrics", label: "查看监控" };
      return { path, label: "查看服务器" };
    }
    case "service":
      if (["monitor_down", "log_keyword", "port_down", "heartbeat_late", "mem_forecast"].includes(code)) {
        return { path: `/services/${name}?tab=metrics`, label: "查看监控" };
      }
      return { path: `/services/${name}`, label: "查看服务" };
    case "gateway": return { path: `/gateways/${name}`, label: "查看入口" };
    case "edge": return { path: `/edge/${name}`, label: "查看应用" };
    case "task": return { path: `/tasks/${name}?tab=runs`, label: "查看运行记录" };
    case "domain": return { path: `/domains?q=${name}`, label: "查看域名" };
    case "route": return { path: `/domains/${name}`, label: "查看域名" };
    default: return code === "domain_expiring"
      ? { path: "/domains", label: "查看域名" }
      : { path: "/inbox", label: "查看待处理" };
  }
}

export function IssueRow({ issue }: { issue: Issue }) {
  const actions = useActions();
  const nav = useNavigate();
  const { status } = useStatus();
  const Icon = issue.level === "fault" ? CircleAlertIcon : issue.level === "warn" ? TriangleAlertIcon : InfoIcon;
  const color = issue.level === "fault" ? "text-destructive" : issue.level === "warn" ? "text-warning" : "text-muted-foreground";
  const subject = issue.subject;
  const { path, label } = issueDestination(issue);
  const tags = subject ? orderUpgradeTags(status?.updates?.services[subject.name]?.tags) : [];
  const svc = subject?.kind === "service" ? status?.services.find((s) => s.name === subject.name) : undefined;
  const imgContainers = svc ? serviceImageContainers(svc) : null;
  return (
    <Row className="items-start">
      <Icon className={`mt-0.5 size-4 shrink-0 ${color}`} />
      <span className="min-w-0 flex-1 break-all">
        {issue.title}
        {issue.ack && <span className="mt-0.5 block text-xs text-muted-foreground">{ackSummary(issue.ack)}</span>}
      </span>
      {issue.alert && <AckButton target={issue.alert} ack={issue.ack} />}
      {issue.code === "update_available" && subject ? (
        <Button variant="outline" size="xs" onClick={() => actions.plan({ title: `更新 ${subject.name}`, changes: [{ op: "refresh_images", name: subject.name }] })}>更新</Button>
      ) : issue.code === "tag_available" && subject && tags.length === 1 ? (
        <Button variant="outline" size="xs" onClick={() => actions.plan({ title: `${subject.name} 升级到 ${tags[0].tag}`, changes: [{ op: "retag_image", name: subject.name, image: tags[0].image, tag: tags[0].tag }] })}>升级到 {tags[0].tag}</Button>
      ) : issue.code === "tag_available" && subject && tags.length > 1 ? (
        <DropdownMenu modal={false}>
          <DropdownMenuTrigger asChild>
            <Button variant="outline" size="xs" className="gap-1">
              升级版本
              <ChevronDownIcon className="size-3" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-72 text-body">
            {tags.map((t) => {
              const who = imgContainers?.multi ? imgContainers.map.get(t.image) : undefined;
              return (
                <DropdownMenuItem
                  key={`${t.image}:${t.tag}`}
                  className="flex flex-col items-start gap-0.5 py-2"
                  onSelect={() => actions.plan({ title: `${subject.name} 升级到 ${t.tag}`, changes: [{ op: "retag_image", name: subject.name, image: t.image, tag: t.tag }] })}
                >
                  <span className="font-medium">
                    {who?.length ? `${who.join("/")} · ` : ""}升级到 {upgradeTagLabel(t)}
                  </span>
                  <span className="w-full truncate font-mono text-meta text-muted-foreground">{t.image}</span>
                </DropdownMenuItem>
              );
            })}
          </DropdownMenuContent>
        </DropdownMenu>
      ) : issue.code === "agent_outdated" && subject ? (
        <Button variant="outline" size="xs" onClick={() => actions.upgradeAgent(subject.name)}>升级 agent</Button>
      ) : issue.code === "pending_changes" ? (
        <Button variant="outline" size="xs" onClick={() => actions.plan({ title: "执行未完成的改动", changes: [] })}>预览改动</Button>
      ) : issue.code === "pending_server_removal" && subject ? (
        <Button variant="outline" size="xs" className="text-destructive" onClick={() => actions.plan({
          title: `强制移除服务器 ${subject.name} 的残留记录`,
          forceRemove: { kind: "server", name: subject.name },
        })}>预览强制移除</Button>
      ) : (
        <Button variant="outline" size="xs" onClick={() => nav(path)}>{label}</Button>
      )}
    </Row>
  );
}

export function ObjectIssues({ kind, name }: { kind: string; name: string }) {
  const issues = useIssues().filter((i) => i.subject?.kind === kind && i.subject.name === name);
  if (!issues.length) return null;
  const faults = issues.filter((issue) => issue.level === "fault");
  const rest = issues.filter((issue) => issue.level !== "fault");
  return (
    <div className="space-y-2">
      {faults.length > 0 && (
        <Rows>{faults.map((issue) => <IssueRow key={`${issue.code}:${issue.title}`} issue={issue} />)}</Rows>
      )}
      {rest.length > 0 && (
        <details className="rounded-xl border bg-card text-body">
          <summary className="cursor-pointer px-4 py-3">
            待处理 {rest.length} 条
            <span className="ml-3 text-meta text-muted-foreground wrap-anywhere">
              {rest[0].title}{rest.length > 1 && " 等"}
            </span>
          </summary>
          <div className="divide-y border-t">
            {rest.map((issue) => <IssueRow key={`${issue.code}:${issue.title}`} issue={issue} />)}
          </div>
        </details>
      )}
    </div>
  );
}
