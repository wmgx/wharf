import {
  ArrowRightLeftIcon, ArrowUpCircleIcon, ArrowUpRightIcon, CopyIcon, EllipsisIcon, HammerIcon, HistoryIcon, LockIcon, PackageIcon,
  PlayIcon, RefreshCwIcon, RotateCwIcon, ScrollTextIcon, SquareIcon, StarIcon, StarOffIcon, TerminalIcon, Trash2Icon,
  WrenchIcon, type LucideIcon,
} from "lucide-react";
import { toast } from "sonner";
import { api } from "@/api";
import { useNavigate, type NavigateFunction } from "react-router-dom";
import { Tip } from "@/components/kit";
import { useActions, type Actions } from "@/components/actions";
import { canSetPrimaryServiceRoute, isPrimaryServiceRoute } from "@/lib/serviceDomains";
import { orderUpgradeTags } from "@/lib/serviceUpdates";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { useStatus } from "@/status";
import { useShell, type ServicePreset } from "@/store/shell-store";
import type { RouteView, ServerView, ServiceView, Status, TaskView } from "@/types";

export interface OpCtx {
  actions: Actions;
  nav: NavigateFunction;
  status: Status | null;
  setNewService: (preset: ServicePreset | null) => void;
}

export interface Op<T> {
  id: string;
  label: string;
  icon: LucideIcon;
  keywords?: string;
  group: "main" | "more" | "danger";
  show?: (t: T, ctx: OpCtx) => boolean;
  run: (t: T, ctx: OpCtx) => void;
}

export function useOpCtx(): OpCtx {
  return { actions: useActions(), nav: useNavigate(), status: useStatus().status, setNewService: useShell().setNewService };
}

export const serviceOps: Op<ServiceView>[] = [
  { id: "update", label: "更新", icon: ArrowUpCircleIcon, keywords: "更新 升级 update", group: "main", show: (s, c) => !!c.status?.updates?.services[s.name]?.newer, run: (s, c) => c.actions.plan({ title: `更新 ${s.name}`, changes: [{ op: "refresh_images", name: s.name }] }) },
  {
    id: "retag",
    label: "升级到更高版本",
    icon: ArrowUpCircleIcon,
    keywords: "升级 标签 版本 retag",
    group: "main",
    show: (s, c) => !!c.status?.updates?.services[s.name]?.tags?.length,
    run: (s, c) => {
      const tags = orderUpgradeTags(c.status?.updates?.services[s.name]?.tags);
      if (tags.length === 1) {
        const t = tags[0];
        c.actions.plan({ title: `${s.name} 升级到 ${t.tag}`, changes: [{ op: "retag_image", name: s.name, image: t.image, tag: t.tag }] });
      } else {
        c.nav(`/services/${encodeURIComponent(s.name)}?tab=settings&section=svc-sec-source`);
      }
    },
  },
  { id: "start", label: "启动", icon: PlayIcon, keywords: "启动 start", group: "main", show: (s) => !!s.spec.stopped, run: (s, c) => c.actions.setStopped(s, false) },
  { id: "restart", label: "重启", icon: RotateCwIcon, keywords: "重启 restart", group: "main", show: (s) => !s.spec.stopped, run: (s, c) => c.actions.restart(s.name) },
  { id: "logs", label: "看日志", icon: ScrollTextIcon, keywords: "日志 logs", group: "more", run: (s, c) => c.nav(`/services/${encodeURIComponent(s.name)}?tab=logs`) },
  { id: "copy", label: "复制服务", icon: CopyIcon, keywords: "复制 克隆 copy clone", group: "more", run: (s, c) => c.setNewService({ copy: s.name }) },
  { id: "check-update", label: "检查更新", icon: RefreshCwIcon, keywords: "更新 升级 update", group: "more", show: (s, c) => !c.status?.updates?.services[s.name]?.newer && ("image" in s.spec.source || "compose" in s.spec.source || ("build" in s.spec.source && !!s.spec.source.build.git)), run: (s, c) => c.actions.plan({ title: `检查 ${s.name} 的更新`, changes: [{ op: "refresh_images", name: s.name }] }) },
  { id: "repack", label: "更新代码包", icon: PackageIcon, keywords: "代码包 上传", group: "more", show: (s) => "build" in s.spec.source && !s.spec.source.build.git, run: (s, c) => c.nav(`/services/${encodeURIComponent(s.name)}?repack=1`) },
  { id: "rebuild", label: "重新构建", icon: HammerIcon, keywords: "构建 build", group: "more", show: (s) => "build" in s.spec.source, run: (s, c) => c.actions.rebuild(s.name) },
  { id: "redeploy", label: "重新部署", icon: WrenchIcon, keywords: "重新部署 修复 redeploy", group: "more", run: (s, c) => c.actions.redeploy(s) },
  { id: "rollback", label: "回到上一个版本", icon: HistoryIcon, keywords: "回滚 回退 rollback", group: "more", run: (s, c) => c.actions.rollback(s.name) },
  { id: "stop", label: "停止", icon: SquareIcon, keywords: "停止 stop", group: "more", show: (s) => !s.spec.stopped, run: (s, c) => c.actions.setStopped(s, true) },
  { id: "move", label: "迁移到其他服务器", icon: ArrowRightLeftIcon, keywords: "迁移 move", group: "more", run: (s, c) => c.actions.move(s) },
  { id: "remove", label: "删除服务", icon: Trash2Icon, keywords: "删除 remove rm", group: "danger", run: (s, c) => c.actions.remove(s.name) },
];

function planPrimaryDomain(route: RouteView, ctx: OpCtx, enable: boolean) {
  const svc = ctx.status?.services.find((s) => s.name === route.spec.service);
  if (!svc) return;
  ctx.actions.plan({
    title: enable ? `将 ${route.spec.hostname} 设为 ${svc.name} 的主域名` : `取消 ${svc.name} 的主域名`,
    changes: [
      {
        op: "upsert_service",
        name: svc.name,
        spec: {
          ...svc.spec,
          primary_domain: enable ? route.spec.hostname : undefined,
        },
      },
    ],
  });
}

export const routeOps: Op<RouteView>[] = [
  { id: "open", label: "打开", icon: ArrowUpRightIcon, group: "more", run: (r) => window.open(r.url, "_blank", "noreferrer") },
  {
    id: "set-primary",
    label: "设为主域名",
    icon: StarIcon,
    keywords: "主域名 primary",
    group: "more",
    show: (r, c) => canSetPrimaryServiceRoute(r, c.status),
    run: (r, c) => planPrimaryDomain(r, c, true),
  },
  {
    id: "unset-primary",
    label: "取消主域名",
    icon: StarOffIcon,
    keywords: "取消主域名 primary",
    group: "more",
    show: (r, c) => {
      const svc = c.status?.services.find((s) => s.name === r.spec.service);
      return Boolean(svc && isPrimaryServiceRoute(r, svc.spec.primary_domain));
    },
    run: (r, c) => planPrimaryDomain(r, c, false),
  },
  { id: "protection", label: "访问保护", icon: LockIcon, group: "more", run: (r, c) => c.nav(`/domains?protection=${encodeURIComponent(r.spec.hostname)}`) },
  { id: "remove", label: "移除域名", icon: Trash2Icon, group: "danger", run: (r, c) => c.actions.removeRoute(r.spec.hostname) },
];

export const taskOps: Op<TaskView>[] = [
  { id: "run", label: "立即运行", icon: PlayIcon, group: "main", show: (t) => t.spec.kind !== "ping", run: async (t, c) => { try { await api.post(`/api/tasks/${encodeURIComponent(t.name)}/run`, {}); toast.success(`已开始运行 ${t.name}`); window.dispatchEvent(new Event("wharf:tasks")); c.nav(`/tasks/${encodeURIComponent(t.name)}?tab=runs`); } catch (e) { toast.error(`运行 ${t.name} 失败`, { description: (e as Error).message }); } } },
  { id: "disable", label: "停用", icon: SquareIcon, group: "more", show: (t) => t.spec.enabled, run: async (t) => { try { await api.put(`/api/tasks/${encodeURIComponent(t.name)}`, { ...t.spec, enabled: false }); window.dispatchEvent(new Event("wharf:tasks")); toast.success("已保存"); } catch (e) { toast.error("停用失败", { description: (e as Error).message }); } } },
  { id: "enable", label: "启用", icon: PlayIcon, group: "more", show: (t) => !t.spec.enabled, run: async (t) => { try { await api.put(`/api/tasks/${encodeURIComponent(t.name)}`, { ...t.spec, enabled: true }); window.dispatchEvent(new Event("wharf:tasks")); toast.success("已保存"); } catch (e) { toast.error("启用失败", { description: (e as Error).message }); } } },
  { id: "remove", label: "删除任务", icon: Trash2Icon, group: "danger", run: (t, c) => c.actions.removeTask(t.name) },
];

export const serverOps: Op<ServerView>[] = [
  { id: "upgrade-agent", label: "升级 agent", icon: ArrowUpCircleIcon, group: "main", show: (s) => !!s.agent_outdated, run: (s, c) => c.actions.upgradeAgent(s.name) },
  { id: "terminal", label: "打开终端", icon: TerminalIcon, group: "more", show: (s) => !!s.settings.host_terminal && s.online, run: (s, c) => c.nav(`/servers/${encodeURIComponent(s.name)}?tab=terminal`) },
  { id: "prune", label: "预览磁盘清理", icon: Trash2Icon, group: "more", show: (s) => s.online, run: (s, c) => c.actions.prune(s.name) },
];

export function OpMenu<T>({ ops, target, label, size = "icon", variant = "ghost" }: { ops: Op<T>[]; target: T; label: string; size?: "icon" | "icon-sm"; variant?: "ghost" | "outline" }) {
  const ctx = useOpCtx();
  const visible = ops.filter((op) => !op.show || op.show(target, ctx));
  const regular = visible.filter((op) => op.group !== "danger");
  const danger = visible.filter((op) => op.group === "danger");
  if (!visible.length) return null;
  return (
    <DropdownMenu modal={false}>
      <Tip text={label}><DropdownMenuTrigger asChild><Button variant={variant} size={size} className={variant === "ghost" ? "text-muted-foreground" : undefined} aria-label={label}><EllipsisIcon /></Button></DropdownMenuTrigger></Tip>
      <DropdownMenuContent align="end">
        {regular.map((op) => <DropdownMenuItem key={op.id} onSelect={() => op.run(target, ctx)}><op.icon />{op.label}</DropdownMenuItem>)}
        {regular.length > 0 && danger.length > 0 && <DropdownMenuSeparator />}
        {danger.map((op) => <DropdownMenuItem key={op.id} variant="destructive" onSelect={() => op.run(target, ctx)}><op.icon />{op.label}</DropdownMenuItem>)}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

export function OpBar<T>({ ops, target, label }: { ops: Op<T>[]; target: T; label: string }) {
  const ctx = useOpCtx();
  const main = ops.filter((op) => op.group === "main" && (!op.show || op.show(target, ctx)));
  return (
    <>
      {main.map((op, i) => <Button key={op.id} variant={i === 0 && op.id !== "restart" && op.id !== "run" ? "default" : "outline"} onClick={() => op.run(target, ctx)}><op.icon />{op.label}</Button>)}
      <OpMenu ops={ops.filter((op) => op.group !== "main")} target={target} label={label} variant="outline" />
    </>
  );
}
