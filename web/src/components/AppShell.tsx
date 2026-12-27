import React, { useEffect, useRef, useState } from "react";
import { defaultFilter } from "cmdk";
import { useLocation } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowLeftRight,
  Box,
  Clock,
  DownloadIcon,
  Globe,
  HardDrive,
  Home,
  Inbox,
  KeyRound,
  ListTodo,
  Menu,
  Network,
  NotebookPen,
  Package,
  PlayIcon,
  Plus,
  Search,
  Server,
  Settings,
  Shield,
  StickyNote,
  Unlock,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions, useArmed } from "@/components/actions";
import { ActionRunDialog } from "@/components/ActionRunDialog";
import { alertDestination } from "@/components/AlertActions";
import { Notice } from "@/components/common";
import { AppSidebar, type NavItem } from "@/components/AppSidebar";
import { issueDestination, useIssues } from "@/components/issues";
import { StatusDot } from "@/components/StatusBits";
import {
  severityLabel,
  summarizeInbox,
  type ActiveInboxSummaryItem,
} from "@/lib/alertView";
import { canAutoRunAction, searchActions } from "@/lib/serviceActions";
import { serviceRegularRoutes } from "@/lib/serviceDomains";
import { Button } from "@/components/ui/button";
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@/components/ui/command";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Skeleton } from "@/components/ui/skeleton";
import { TooltipProvider } from "@/components/ui/tooltip";
import { useListScroll } from "@/lib/listState";
import { cn } from "@/lib/utils";
import { NewTaskDialog } from "@/pages/tasks/form";
import { runTitle } from "@/pages/observe/runs";
import { useStatus } from "@/status";
import { useShell } from "@/store/shell-store";
import type { ActionCatalog, ActionInfo, ActionListItem, AlertsView, ArmedApplyView, BriefView, Run, TaskView } from "@/types";
import type { VersionView } from "@/components/upgrade";

const ReviewAnnotator = import.meta.env.DEV
  ? React.lazy(() => import("@/components/ReviewAnnotator").then((m) => ({ default: m.ReviewAnnotator })))
  : null;

function exactObject(value: string, query: string) {
  const [kind, name] = value.split(" ", 2);
  return ["服务", "服务器", "域名", "任务", "网关", "边缘"].includes(kind)
    && name?.toLowerCase() === query.trim().toLowerCase();
}

function searchFilter(value: string, query: string, keywords?: string[]) {
  if (exactObject(value, query)) return 1;
  const score = defaultFilter(value, query, keywords);
  return value.startsWith("动作 ") && score > 0 ? Number.MIN_VALUE : score;
}

// cmdk 1.1.1 不能可靠地跨组置顶。只把完全同名的对象组提前，其余交给 cmdk。
function SearchList({ query, children }: { query: string; children: React.ReactNode }) {
  const groups = React.Children.toArray(children);
  const first = groups.findIndex((group) =>
    React.isValidElement<React.ComponentProps<typeof CommandGroup>>(group) && group.type === CommandGroup
    && React.Children.toArray(group.props.children).some((item) =>
      React.isValidElement<React.ComponentProps<typeof CommandItem>>(item) && exactObject(item.props.value ?? "", query)
    )
  );
  if (first > 0) groups.unshift(...groups.splice(first, 1));
  return <CommandList>{groups}</CommandList>;
}

type ActiveAction = { service: string; action: string; autoRun: boolean };

function stopRepeatedEnter(event: React.KeyboardEvent) {
  if (event.key === "Enter" && event.repeat) {
    event.preventDefault();
    event.stopPropagation();
  }
}

function SearchActionDialog({ selection, runnable, onClose }: {
  selection: ActiveAction;
  runnable: boolean;
  onClose: () => void;
}) {
  const { service, action } = selection;
  const [autoRun, setAutoRun] = useState(selection.autoRun);
  const [info, setInfo] = useState<ActionInfo | null>();
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    api.get<ActionCatalog>(`/api/services/${encodeURIComponent(service)}/actions`, { signal, cache: "no-store" })
      .then((catalog) => {
        if (!signal.aborted) setInfo(catalog.actions[action] ?? null);
      })
      .catch(() => { if (!signal.aborted) setInfo(null); });
    return () => controller.abort();
  }, [service, action, autoRun]);

  if (info) {
    return (
      <ActionRunDialog
        service={service} actionName={action} info={info} runnable={runnable} onClose={onClose}
        autoRun={autoRun ? { onChanged: () => {
          setInfo(undefined);
          setAutoRun(false);
        } } : undefined}
      />
    );
  }
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent aria-describedby={undefined} onKeyDownCapture={stopRepeatedEnter}>
        <DialogHeader><DialogTitle>{service} / {action}</DialogTitle></DialogHeader>
        {info === null ? <Notice kind="bad">动作不可用</Notice> : <Skeleton className="h-32 rounded-lg" />}
        <DialogFooter><Button variant="ghost" onClick={onClose}>关闭</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function AppShell({
  username,
  onLogout,
  children,
}: {
  username: string;
  onLogout: () => void;
  children: React.ReactNode;
}) {
  const { status, refresh } = useStatus();
  const actions = useActions();
  const { armed, refreshArmed } = useArmed();
  const {
    activeDraft,
    hasActiveDraft,
    guardedNavigate,
    cmdOpen,
    setCmdOpen,
    setNewService,
  } = useShell();
  const location = useLocation();
  useListScroll();

  const [query, setQuery] = useState("");
  const [actionList, setActionList] = useState<ReturnType<typeof searchActions>>([]);
  const [activeAction, setActiveAction] = useState<ActiveAction | null>(null);
  const actionOpen = useRef(false);
  const [newTaskOpen, setNewTaskOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [resumingSafe, setResumingSafe] = useState(false);
  const issues = useIssues();
  const alerts = usePoll<AlertsView>("/api/alerts", 30000).data;
  const version = usePoll<VersionView>("/api/version", 600000).data;
  const recentRuns = usePoll<Run[]>("/api/runs?limit=5", 5000).data ?? [];
  const tasks = usePoll<TaskView[]>(cmdOpen ? "/api/tasks" : null, 60000).data ?? [];
  const brief = usePoll<BriefView>(cmdOpen ? "/api/brief" : null, 60000).data;

  useEffect(() => {
    if (!cmdOpen) {
      setQuery("");
      setActionList([]);
      return;
    }
    if (activeAction) {
      setCmdOpen(false);
      return;
    }
    const controller = new AbortController();
    const { signal } = controller;
    api.get<ActionListItem[]>("/api/actions", { signal, cache: "no-store" })
      .then((list) => { if (!signal.aborted) setActionList(searchActions(list)); })
      .catch(() => { if (!signal.aborted) setActionList([]); });
    return () => controller.abort();
  }, [cmdOpen, activeAction, setCmdOpen]);

  const jump = (to: string) => {
    setCmdOpen(false);
    guardedNavigate(to);
  };

  const services = status?.services ?? [];
  const serviceByName = new Map(services.map((s) => [s.name, s]));
  const isStopped = (name: string) => {
    const svc = serviceByName.get(name);
    return !svc || !!svc.spec.stopped || svc.status?.actual === "stopped" || svc.status?.actual === "missing";
  };
  const servers = status?.servers ?? [];
  const routes = status?.routes ?? [];
  const gateways = status?.gateways ?? [];
  const edges = status?.edge_apps ?? [];

  const words = query.trim().toLowerCase().split(/\s+/);
  const shortcuts = [
    ...services.flatMap((s) =>
      [
        ["日志", "tab=logs"],
        ["环境变量", "tab=settings&section=svc-sec-env"],
        ["备份", "tab=data"],
        ["终端", "tab=terminal"],
        ["设置", "tab=settings"],
      ].map(([label, args]) => [s.name, label, `/services/${encodeURIComponent(s.name)}?${args}`])
    ),
    ...servers.map((s) => [s.name, "终端", `/servers/${encodeURIComponent(s.name)}?tab=terminal`]),
    ...routes.map((r) => [r.spec.hostname, "证书", `/domains/${encodeURIComponent(r.spec.hostname)}`]),
  ].filter(([name, label]) => words.some((w) => w && label.includes(w)) && words.every((w) => name.includes(w) || label.includes(w)));

  const inboxSummary = summarizeInbox(alerts, issues, routes);
  const alertCount = inboxSummary.attentionEntries.length;
  const hasAlert = alertCount > 0;
  const alertTone: "bad" | "warn" = inboxSummary.urgentCount > 0 ? "bad" : "warn";

  const inboxItemPath = (item: ActiveInboxSummaryItem): string => {
    if (item.alert) {
      const isCustom = alerts?.custom_rules?.some((c) => c.name === item.alert!.rule);
      return alertDestination(item.alert.rule, item.alert.subject, isCustom) ?? "/inbox";
    }
    return item.issue ? issueDestination(item.issue).path : "/inbox";
  };

  const navGroups: { title?: string; items: NavItem[] }[] = [
    {
      items: [
        { id: "home", label: "首页", path: "/", icon: Home, matchPrefix: ["/"] },
        { id: "inbox", label: "待处理", path: "/inbox", icon: Inbox, matchPrefix: ["/inbox"], hasAlert, alertCount, alertTone },
      ],
    },
    {
      title: "应用",
      items: [
        { id: "services", label: "服务", path: "/services", icon: Box, matchPrefix: ["/services", "/edge", "/public-services"] },
        { id: "domains", label: "域名与入口", path: "/domains", icon: Globe, matchPrefix: ["/domains", "/gateways"] },
        { id: "tasks", label: "任务", path: "/tasks", icon: Clock, matchPrefix: ["/tasks"] },
      ],
    },
    {
      title: "机器与数据",
      items: [
        { id: "servers", label: "服务器", path: "/servers", icon: Server, matchPrefix: ["/servers"] },
        { id: "network", label: "网络", path: "/network", icon: Network, matchPrefix: ["/network"] },
        { id: "data", label: "数据与备份", path: "/data", icon: HardDrive, matchPrefix: ["/data"] },
      ],
    },
    {
      title: "观测与系统",
      items: [
        { id: "observe", label: "观测与记录", path: "/observe", icon: Activity, matchPrefix: ["/observe"] },
        { id: "notes", label: "备忘与知识库", path: "/notes", icon: NotebookPen, matchPrefix: ["/notes"] },
        { id: "security", label: "密钥与凭据", path: "/security", icon: Shield, matchPrefix: ["/security"] },
        { id: "system", label: "系统", path: "/system", icon: Settings, matchPrefix: ["/system"], hasDot: Boolean(version?.newer) },
      ],
    },
  ];

  const breadcrumbs = buildBreadcrumbs(location.pathname);
  const isNavActive = (it: NavItem) => {
    if (it.path === "/") return location.pathname === "/";
    return it.matchPrefix.some((p) => location.pathname === p || location.pathname.startsWith(`${p}/`));
  };

  const triggerEmergencyClose = () => {
    actions.plan({
      title: "紧急关门：关闭全部公网入口",
      protection: { action: "close_public" },
    });
  };

  const resumeSafeMode = async () => {
    if (resumingSafe) return;
    setResumingSafe(true);
    try {
      await api.post("/api/core/resume", {});
      refresh();
    } catch (e) {
      toast.error(`恢复失败：${(e as Error).message}`);
    } finally {
      setResumingSafe(false);
    }
  };

  const confirmArmed = async () => {
    try {
      await api.confirmArmed(armed?.run_id);
      refreshArmed();
      refresh();
    } catch (e) {
      toast.error(`确认保留失败：${(e as Error).message}`);
    }
  };

  const rollbackArmed = async () => {
    try {
      await api.rollbackArmed(armed?.run_id, "页面手动回滚");
      refreshArmed();
      refresh();
    } catch (e) {
      toast.error(`回滚失败：${(e as Error).message}`);
    }
  };

  const renderSidebarBody = () => (
    <AppSidebar
      username={username}
      onLogout={onLogout}
      setMobileMenuOpen={setMobileMenuOpen}
      mobileMenuOpen={mobileMenuOpen}
      navGroups={navGroups}
      isNavActive={isNavActive}
      onEmergencyClose={triggerEmergencyClose}
    />
  );

  const running = recentRuns.filter((r) => r.status === "running");
  const finished = recentRuns.filter((r) => r.status !== "running").slice(0, 4);
  const pendingArmed = armed && (armed.status === "pending_confirm" || armed.status === "running" || armed.status === "rolling_back");

  return (
    <TooltipProvider delayDuration={150}>
      <div className="h-screen w-screen overflow-hidden flex bg-background text-foreground">
        {/* Desktop Sidebar */}
        <aside className="hidden lg:block w-56 shrink-0 border-r h-full">{renderSidebarBody()}</aside>

        {/* Mobile Drawer */}
        {mobileMenuOpen && (
          <div className="fixed inset-0 z-50 lg:hidden flex">
            <div className="w-60 max-w-[82vw] h-full border-r shadow-xl">{renderSidebarBody()}</div>
            <div className="flex-1 bg-black/40" onClick={() => setMobileMenuOpen(false)} />
          </div>
        )}

        {/* Right Column */}
        <div className="flex-1 min-w-0 flex flex-col h-full overflow-hidden">
          <header className="h-14 px-3 sm:px-5 border-b bg-card/80 backdrop-blur-sm flex items-center justify-between gap-3 shrink-0">
            <div className="flex items-center gap-2 shrink-0">
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                className="lg:hidden size-10"
                onClick={() => setMobileMenuOpen(true)}
                aria-label="打开菜单"
              >
                <Menu className="size-4" />
              </Button>
              <span className="sm:hidden text-body font-medium truncate max-w-24">
                {navGroups.flatMap((g) => g.items).find(isNavActive)?.label || breadcrumbs[0]?.label || "Wharf"}
              </span>

              <nav aria-label="页面路径" className="hidden sm:flex items-center gap-1.5 text-body min-w-0">
                {breadcrumbs.map((seg, i) => (
                  <span key={seg.label + i} className="inline-flex items-center gap-1.5 min-w-0">
                    {i > 0 && <span className="text-muted-foreground/50">/</span>}
                    {seg.to ? (
                      <button
                        type="button"
                        onClick={() => guardedNavigate(seg.to!)}
                        className="text-muted-foreground hover:text-foreground hover:underline transition-colors cursor-pointer"
                      >
                        {seg.label}
                      </button>
                    ) : (
                      <span className="font-medium text-foreground truncate max-w-[200px]">{seg.label}</span>
                    )}
                  </span>
                ))}
              </nav>
            </div>

            <button
              type="button"
              id="wharf-open-cmd"
              aria-label="全局搜索"
              onClick={() => setCmdOpen(true)}
              className="flex-1 min-w-0 max-w-md max-sm:px-2 lg:max-w-lg h-8 px-3 rounded-lg border bg-background hover:bg-accent/50 text-xs text-muted-foreground flex items-center justify-between gap-2 transition-colors cursor-pointer"
            >
              <span className="flex items-center gap-2 truncate">
                <Search className="size-3.5 shrink-0" />
                <span className="sm:hidden">搜索</span>
                <span className="hidden sm:inline truncate">搜索服务、域名、服务器、任务、备忘…</span>
              </span>
              <kbd className="hidden sm:inline-flex items-center px-1.5 py-0.5 rounded bg-muted font-mono text-[10px]">⌘K</kbd>
            </button>

            <div className="flex items-center gap-2 shrink-0">
              <Popover>
                <PopoverTrigger asChild>
                  <Button type="button" variant="outline" size="xs" aria-label={pendingArmed ? "待确认变更" : "操作记录"} className="gap-1.5">
                    <span
                      className={cn(
                        "size-1.5 rounded-full",
                        pendingArmed ? "bg-warning animate-pulse" : running.length ? "bg-primary animate-pulse" : "bg-success"
                      )}
                    />
                    <span className="hidden sm:inline">{pendingArmed ? "待确认变更" : "操作记录"}</span>
                    <span className="sm:hidden">{pendingArmed ? "确认" : "记录"}</span>
                  </Button>
                </PopoverTrigger>
                <PopoverContent align="end" className="w-80 p-2 text-xs space-y-1.5">
                  <div className="px-2 pt-1 font-semibold">进行中与待确认</div>
                  {running.length === 0 && !pendingArmed ? (
                    <div className="px-2 pb-1 text-muted-foreground">没有进行中或待确认的操作</div>
                  ) : (
                    running.map((r) => {
                      const title = runTitle(r);
                      return (
                        <button
                          key={r.run_id}
                          type="button"
                          onClick={() => actions.view(r.run_id, title)}
                          className="w-full px-2 py-1.5 text-left hover:bg-accent rounded-md cursor-pointer"
                        >
                          <div className="truncate font-medium">{title}</div>
                        </button>
                      );
                    })
                  )}
                  {pendingArmed && armed && <ArmedCard armed={armed} onConfirm={confirmArmed} onRollback={rollbackArmed} />}
                  <div className="px-2 pt-1 flex items-center justify-between border-t">
                    <span className="font-semibold pt-1.5">最近完成</span>
                    <button
                      type="button"
                      onClick={() => guardedNavigate("/observe?tab=runs")}
                      className="text-[11px] text-primary hover:underline cursor-pointer pt-1.5"
                    >
                      全部记录
                    </button>
                  </div>
                  <div className="divide-y">
                    {finished.length === 0 ? (
                      <div className="px-2 py-2 text-muted-foreground">暂无最近执行记录</div>
                    ) : (
                      finished.map((r) => {
                        const title = runTitle(r);
                        return (
                          <button
                            key={r.run_id}
                            type="button"
                            onClick={() => actions.view(r.run_id, title)}
                            className="w-full px-2 py-2 text-left hover:bg-accent rounded-md flex items-start justify-between gap-2 cursor-pointer"
                          >
                            <div className="min-w-0">
                              <div className="font-medium text-foreground truncate">{title}</div>
                              <div className="text-[11px] text-muted-foreground">{r.started_at}</div>
                            </div>
                            <span className={cn("shrink-0 text-meta", r.status === "succeeded" ? "text-success" : r.status === "failed" ? "text-destructive" : "text-muted-foreground")}>
                              {r.status === "succeeded" ? "成功" : r.status === "failed" ? "失败" : "已取消"}
                            </span>
                          </button>
                        );
                      })
                    )}
                  </div>
                </PopoverContent>
              </Popover>

              <DropdownMenu modal={false}>
                <DropdownMenuTrigger asChild>
                  <Button type="button" size="xs" aria-label="新建" variant={hasActiveDraft ? "outline" : "secondary"} className="gap-1">
                    <Plus className="size-3.5" />
                    <span className="hidden sm:inline">新建</span>
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-52 text-body">
                  <DropdownMenuLabel className="text-meta text-muted-foreground font-normal">应用</DropdownMenuLabel>
                  <DropdownMenuItem onSelect={() => setNewService({})}>
                    <Package className="size-3.5 mr-1.5" />
                    部署服务
                  </DropdownMenuItem>
                  <DropdownMenuItem disabled={!services.length} onSelect={() => guardedNavigate("/domains?add=1")}>
                    <Globe className="size-3.5 mr-1.5" />
                    添加域名
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => setNewTaskOpen(true)}>
                    <Clock className="size-3.5 mr-1.5" />
                    新建定时任务
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuLabel className="text-meta text-muted-foreground font-normal">机器与网络</DropdownMenuLabel>
                  <DropdownMenuItem onSelect={() => guardedNavigate("/servers?add=1")}>
                    <Server className="size-3.5 mr-1.5" />
                    接入服务器
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => guardedNavigate("/domains?tab=l4&forward=new")}>
                    <ArrowLeftRight className="size-3.5 mr-1.5" />
                    四层端口转发
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => guardedNavigate("/network?tab=access&sub=leases&new=lease")}>
                    <Unlock className="size-3.5 mr-1.5" />
                    临时放行 IP
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuLabel className="text-meta text-muted-foreground font-normal">记录与凭据</DropdownMenuLabel>
                  <DropdownMenuItem onSelect={() => guardedNavigate("/notes?new=note")}>
                    <StickyNote className="size-3.5 mr-1.5" />
                    记一条知识
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => guardedNavigate("/notes?new=handoff")}>
                    <ListTodo className="size-3.5 mr-1.5" />
                    记一条交接
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => guardedNavigate("/security?tab=secrets&new=secret")}>
                    <KeyRound className="size-3.5 mr-1.5" />
                    新建密钥
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
          </header>

          {status?.safe_mode && (
            <div className="px-4 py-2 border-b text-xs flex flex-wrap items-center justify-between gap-2 shrink-0 bg-warning/10 text-foreground border-warning/30">
              <div className="flex items-center gap-2 font-medium">
                <AlertTriangle className="size-3.5 text-warning" />
                <span>安全模式生效中：已暂停自动执行与写入</span>
              </div>
              <Button type="button" variant="outline" size="xs" disabled={resumingSafe} onClick={resumeSafeMode}>
                {resumingSafe ? "恢复中…" : "恢复正常"}
              </Button>
            </div>
          )}

          <main id="wharf-main-scroll" className="flex-1 overflow-y-auto px-3 sm:px-6">
            <div
              id="wharf-view-root"
              className={cn(
                "max-w-[1380px] mx-auto pt-5 pb-14 has-[.fill-log]:pb-4",
                "has-[>.task-code-page]:h-full has-[>.task-code-page]:pb-4 has-[.settings-file-page]:h-full has-[.settings-file-page]:pb-4"
              )}
            >
              {children}
            </div>
          </main>

          {activeDraft && (activeDraft.count > 0 || activeDraft.extra) && (
            <div
              id="wharf-global-draft-bar"
              className="shrink-0 border-t-2 border-t-primary/30 bg-card shadow-[0_-6px_20px_rgba(0,0,0,0.08)] px-3 sm:px-6 py-3.5 pb-[calc(0.875rem+env(safe-area-inset-bottom,0px))] z-20"
            >
              <div className="max-w-[1380px] mx-auto flex flex-wrap items-center justify-between gap-3 text-sm">
                {activeDraft.count > 0 && (
                  <div className="flex items-center gap-2.5 min-w-0 flex-wrap">
                    <span className="size-2.5 rounded-full bg-primary shrink-0" />
                    <span className="font-medium text-foreground truncate">
                      {activeDraft.objectLabel} 有 <span className="tabular-nums font-semibold">{activeDraft.count}</span> 项待执行改动
                      {activeDraft.sections.length ? `（${activeDraft.sections.join("、")}）` : ""}
                    </span>
                    {activeDraft.showGoEdit && activeDraft.onGoEdit && (
                      <button
                        type="button"
                        id="wharf-gd-go-edit"
                        onClick={activeDraft.onGoEdit}
                        className="text-primary hover:underline cursor-pointer shrink-0 font-medium"
                      >
                        回到编辑
                      </button>
                    )}
                  </div>
                )}
                <div className="flex items-center gap-2 shrink-0 ml-auto">
                  {activeDraft.extra}
                  {activeDraft.count > 0 && (
                    <>
                      <Button type="button" id="wharf-gd-discard" variant="outline" size="sm" onClick={() => activeDraft.onDiscard(false)}>
                        放弃草稿
                      </Button>
                      <Button type="button" id="wharf-gd-preview" size="sm" onClick={activeDraft.onPreview}>
                        预览后执行
                      </Button>
                    </>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {newTaskOpen && <NewTaskDialog onClose={() => setNewTaskOpen(false)} />}

      {/* ⌘K 全局搜索 */}
      <CommandDialog filter={searchFilter} title="全局搜索" description="搜索对象和常用页面" open={cmdOpen && !activeAction} onOpenChange={setCmdOpen}>
        <CommandInput
          value={query} onValueChange={setQuery} onKeyDownCapture={stopRepeatedEnter}
          aria-label="全局搜索" placeholder="搜索服务、域名、服务器、任务、备忘…"
        />
        <SearchList query={query}>
          <CommandEmpty>没有匹配项</CommandEmpty>
          {shortcuts.length > 0 && (
            <CommandGroup heading="直达">
              {shortcuts.map(([name, label, to]) => (
                <CommandItem key={to} value={name + " " + label} keywords={[query]} onSelect={() => jump(to)}>
                  <span className="font-mono">{name}</span>
                  <span className="ml-auto text-muted-foreground">{label} →</span>
                </CommandItem>
              ))}
            </CommandGroup>
          )}
          {inboxSummary.attentionEntries.length > 0 && (
            <CommandGroup heading="待处理">
              {inboxSummary.attentionEntries.slice(0, 8).map((entry) => {
                const key = entry.kind === "group" ? entry.key : entry.item.id;
                const severity = entry.kind === "group" ? entry.severity : entry.item.severity;
                const title = entry.kind === "group" ? entry.title : entry.item.title;
                const targets =
                  entry.kind === "group"
                    ? entry.members.map((m) => m.targetObj).join(" ")
                    : entry.item.targetObj;
                const dest = entry.kind === "group" ? "/inbox" : inboxItemPath(entry.item);
                return (
                  <CommandItem
                    key={key}
                    value={`待处理 告警 ${severityLabel(severity)} ${title} ${targets}`}
                    onSelect={() => jump(dest)}
                  >
                    <StatusDot tone={severity === "error" ? "bad" : "warn"} className="mr-2" />
                    <span className="truncate">{title}</span>
                    <span className="ml-auto pl-2 shrink-0 text-xs text-muted-foreground">
                      {severityLabel(severity)}
                    </span>
                  </CommandItem>
                );
              })}
            </CommandGroup>
          )}
          <CommandGroup heading="服务">
            {services.map((s) => {
              const img = "image" in s.spec.source ? s.spec.source.image : "";
              const svcRoutes = serviceRegularRoutes(status, s);
              const primaryHost = svcRoutes[0]?.spec.hostname;
              return (
                <CommandItem
                  key={s.name}
                  value={`服务 ${s.name} ${s.spec.display_name ?? ""} ${s.spec.group ?? ""} ${img} ${s.spec.server} ${svcRoutes.map((r) => r.spec.hostname).join(" ")}`}
                  onSelect={() => jump(`/services/${encodeURIComponent(s.name)}`)}
                >
                  <Box className="size-3.5 mr-2 shrink-0" />
                  <span className="font-mono">{s.name}</span>
                  {primaryHost && (
                    <span className="ml-2 truncate font-mono text-xs text-muted-foreground">{primaryHost}</span>
                  )}
                  <span className="ml-auto pl-2 shrink-0 text-xs text-muted-foreground">{s.spec.server}</span>
                </CommandItem>
              );
            })}
          </CommandGroup>
          <CommandGroup heading="域名">
            {routes.map((r) => (
              <CommandItem key={r.spec.hostname} value={`域名 ${r.spec.hostname} ${r.spec.service ?? ""} ${r.primary ? "主域名" : ""}`} onSelect={() => jump(`/domains/${encodeURIComponent(r.spec.hostname)}`)}>
                <Globe className="size-3.5 mr-2 shrink-0" />
                <span className="truncate font-mono">{r.spec.hostname}</span>
                {r.primary && <span className="ml-2 shrink-0 text-xs text-primary">主域名</span>}
              </CommandItem>
            ))}
          </CommandGroup>
          <CommandGroup heading="服务器">
            {servers.map((s) => (
              <CommandItem key={s.name} value={`服务器 ${s.name}`} onSelect={() => jump(`/servers/${encodeURIComponent(s.name)}`)}>
                <Server className="size-3.5 mr-2" />
                <span className="font-mono">{s.name}</span>
              </CommandItem>
            ))}
          </CommandGroup>
          <CommandGroup heading="任务">
            {tasks.map((t) => (
              <CommandItem key={t.name} value={`任务 ${t.name} ${t.spec.server}`} onSelect={() => jump(`/tasks/${encodeURIComponent(t.name)}`)}>
                <ListTodo className="size-3.5 mr-2" />
                {t.name}
                <span className="ml-2 text-muted-foreground">{t.spec.server}</span>
              </CommandItem>
            ))}
          </CommandGroup>
          <CommandGroup heading="网关与边缘应用">
            {gateways.map((g) => (
              <CommandItem key={g.name} value={`网关 ${g.name}`} onSelect={() => jump(`/gateways/${encodeURIComponent(g.name)}`)}>
                网关 · {g.name}
              </CommandItem>
            ))}
            {edges.map((e) => (
              <CommandItem key={e.name} value={`边缘 ${e.name}`} onSelect={() => jump(`/edge/${encodeURIComponent(e.name)}`)}>
                边缘应用 · {e.name}
              </CommandItem>
            ))}
          </CommandGroup>
          {brief && (brief.handoffs?.length || brief.decisions?.length || brief.incidents?.length) && (
            <CommandGroup heading="备忘与知识库">
              {(brief.handoffs ?? []).map((h) => (
                <CommandItem key={`h-${h.id}`} value={`交接 ${h.summary}`} onSelect={() => jump(`/notes?id=${encodeURIComponent(h.id)}`)}>
                  <NotebookPen className="size-3.5 mr-2" />
                  <span className="truncate">{h.summary}</span>
                </CommandItem>
              ))}
              {(brief.decisions ?? []).map((d) => (
                <CommandItem key={`d-${d.id}`} value={`决策 ${d.title}`} onSelect={() => jump(`/notes?id=${encodeURIComponent(d.id)}`)}>
                  <NotebookPen className="size-3.5 mr-2" />
                  <span className="truncate">{d.title}</span>
                </CommandItem>
              ))}
              {(brief.incidents ?? []).map((n) => (
                <CommandItem key={`i-${n.id}`} value={`事故 ${n.title}`} onSelect={() => jump(`/notes?id=${encodeURIComponent(n.id)}`)}>
                  <NotebookPen className="size-3.5 mr-2" />
                  <span className="truncate">{n.title}</span>
                </CommandItem>
              ))}
            </CommandGroup>
          )}
          {query.trim() && actionList.length > 0 && (
            <CommandGroup heading="服务动作">
              {actionList.map(({ service, action, value }) => {
                const stopped = isStopped(service);
                const Icon = action.response === "file" ? DownloadIcon : action.has_file_arg ? UploadIcon : PlayIcon;
                return (
                  <CommandItem key={`${service}/${action.name}`} value={value} disabled={stopped}
                    onSelect={() => {
                      if (stopped || actionOpen.current) return;
                      actionOpen.current = true;
                      setCmdOpen(false);
                      setActiveAction({ service, action: action.name, autoRun: canAutoRunAction(action, stopped) });
                    }}
                  >
                    <Icon className="size-3.5 mr-2 shrink-0" />
                    <span className="font-mono truncate">{service}</span>
                    <span className="mx-1 text-muted-foreground">/</span>
                    <span className="font-mono truncate">{action.name}</span>
                    <span className="ml-2 truncate text-xs text-muted-foreground">{action.about}</span>
                    <span className="ml-auto pl-2 shrink-0 text-xs text-muted-foreground">
                      {stopped ? "已停止" : action.effect === "write" ? "修改" : "查询"}
                    </span>
                  </CommandItem>
                );
              })}
            </CommandGroup>
          )}
        </SearchList>
      </CommandDialog>
      {activeAction && (
        <SearchActionDialog
          selection={activeAction}
          runnable={!isStopped(activeAction.service)}
          onClose={() => {
            actionOpen.current = false;
            setActiveAction(null);
          }}
        />
      )}

      <LeaveGuardDialog />
      {ReviewAnnotator && (
        <React.Suspense fallback={null}>
          <ReviewAnnotator />
        </React.Suspense>
      )}
    </TooltipProvider>
  );
}

function buildBreadcrumbs(p: string): { label: string; to?: string }[] {
  const segments: { label: string; to?: string }[] = [];
  if (p === "/") segments.push({ label: "首页" });
  else if (p === "/inbox") segments.push({ label: "待处理" });
  else if (p === "/services") segments.push({ label: "服务" });
  else if (p.startsWith("/services/")) segments.push({ label: "服务", to: "/services" }, { label: decodeURIComponent(p.slice("/services/".length)) });
  else if (p.startsWith("/edge/")) segments.push({ label: "服务", to: "/services" }, { label: `边缘 · ${decodeURIComponent(p.slice("/edge/".length))}` });
  else if (p.startsWith("/public-services/")) segments.push({ label: "公共服务", to: "/services?view=public" }, { label: decodeURIComponent(p.slice("/public-services/".length)) });
  else if (p === "/domains") segments.push({ label: "域名与入口" });
  else if (p.startsWith("/domains/")) segments.push({ label: "域名与入口", to: "/domains" }, { label: decodeURIComponent(p.slice("/domains/".length)) });
  else if (p.startsWith("/gateways/")) segments.push({ label: "域名与入口", to: "/domains?tab=entries" }, { label: decodeURIComponent(p.slice("/gateways/".length)) });
  else if (p === "/tasks") segments.push({ label: "任务" });
  else if (p.startsWith("/tasks/")) segments.push({ label: "任务", to: "/tasks" }, { label: decodeURIComponent(p.slice("/tasks/".length)) });
  else if (p === "/servers") segments.push({ label: "服务器" });
  else if (p.startsWith("/servers/")) segments.push({ label: "服务器", to: "/servers" }, { label: decodeURIComponent(p.slice("/servers/".length).split("/")[0]) });
  else if (p.startsWith("/network")) segments.push({ label: "网络" });
  else if (p.startsWith("/data")) segments.push({ label: "数据与备份" });
  else if (p.startsWith("/notes")) segments.push({ label: "备忘与知识库" });
  else if (p.startsWith("/observe")) segments.push({ label: "观测与记录" });
  else if (p.startsWith("/security")) segments.push({ label: "密钥与凭据" });
  else if (p.startsWith("/account")) segments.push({ label: "账号与登录安全" });
  else if (p.startsWith("/system")) segments.push({ label: "系统" });
  return segments;
}

function ArmedCard({ armed, onConfirm, onRollback }: { armed: ArmedApplyView; onConfirm: () => void; onRollback: () => void }) {
  const [left, setLeft] = useState(armed.remaining_secs ?? 0);
  useEffect(() => {
    setLeft(armed.remaining_secs ?? 0);
    if (armed.status !== "pending_confirm") return;
    const t = window.setInterval(() => setLeft((s) => Math.max(0, s - 1)), 1000);
    return () => window.clearInterval(t);
  }, [armed.remaining_secs, armed.status, armed.run_id]);
  return (
    <div className="rounded-md border border-warning/40 bg-warning/5 p-2.5 space-y-2">
      <div className="font-medium text-foreground truncate">待确认变更 · {armed.run_id}</div>
      <div className="text-[11px] text-muted-foreground">
        {armed.status === "pending_confirm" ? (
          <>
            确认功能正常后点「确认保留」；<span className="tabular-nums text-warning font-medium">{Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}</span> 内未确认将自动回滚
          </>
        ) : armed.status === "rolling_back" ? (
          "正在自动回滚…"
        ) : (
          "带保险变更执行中…"
        )}
      </div>
      {armed.status === "pending_confirm" && (
        <div className="flex gap-2">
          <Button type="button" size="xs" onClick={onConfirm}>确认保留</Button>
          <Button type="button" size="xs" variant="outline" onClick={onRollback}>立即回滚</Button>
        </div>
      )}
    </div>
  );
}

function LeaveGuardDialog() {
  const { pendingLeavePath, activeDraft, cancelLeave, confirmLeaveDiscard, confirmLeavePreview } = useShell();
  return (
    <Dialog open={Boolean(pendingLeavePath && activeDraft)} onOpenChange={(o) => !o && cancelLeave()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>有未提交的改动</DialogTitle>
          <DialogDescription className="text-xs leading-relaxed pt-1">
            {activeDraft?.objectLabel || "当前页面"} 还有 <strong className="text-foreground tabular-nums">{activeDraft?.count || 0}</strong> 项待执行的改动
            {activeDraft?.sections?.length ? `（${activeDraft.sections.join("、")}）` : ""}
          </DialogDescription>
        </DialogHeader>
        <DialogFooter className="flex-wrap gap-2">
          <Button type="button" variant="outline" size="sm" onClick={cancelLeave}>留在此页</Button>
          <Button
            type="button"
            id="wharf-leave-discard"
            variant="outline"
            size="sm"
            className="text-destructive border-destructive/40 hover:bg-destructive/10 hover:text-destructive"
            onClick={confirmLeaveDiscard}
          >
            放弃改动并离开
          </Button>
          <Button type="button" id="wharf-leave-preview" size="sm" onClick={confirmLeavePreview}>预览后执行</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
