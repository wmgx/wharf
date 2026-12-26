import React, { useState } from "react";
import { ChevronsUpDown, Lock, LogOut, Moon, Shield, Sun, X } from "lucide-react";
import { usePoll } from "@/api";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import { useTheme } from "@/theme";
import { cn } from "@/lib/utils";
import type { VersionView } from "@/components/upgrade";

export interface NavItem {
  id: string;
  label: string;
  path: string;
  icon: React.ComponentType<{ className?: string }>;
  matchPrefix: string[];
  hasAlert?: boolean;
  alertCount?: number;
  alertTone?: "bad" | "warn";
  hasDot?: boolean;
}

export function Logo({ className = "size-7" }: { className?: string }) {
  return (
    <span className={cn("size-7 rounded-lg flex items-center justify-center bg-foreground text-background shrink-0 font-bold text-xs", className)}>
      <svg width="15" height="15" viewBox="0 0 16 16" fill="currentColor" aria-hidden>
        <path d="M2 10h12l-2 4H4z" />
        <path d="M7 2h1.5v7H7z" />
        <path d="M8.5 3l4.5 5H8.5z" opacity="0.7" />
      </svg>
    </span>
  );
}

export function AppSidebar({
  username,
  onLogout,
  setMobileMenuOpen,
  mobileMenuOpen,
  navGroups,
  isNavActive,
  onEmergencyClose,
}: {
  username: string;
  onLogout: () => void;
  setMobileMenuOpen: React.Dispatch<React.SetStateAction<boolean>>;
  mobileMenuOpen: boolean;
  navGroups: { title?: string; items: NavItem[] }[];
  isNavActive: (it: NavItem) => boolean;
  onEmergencyClose: () => void;
}) {
  // 桌面与移动端抽屉独立维护头像浮层状态，避免 390px 下拉状态冲突
  const [avatarOpen, setAvatarOpen] = useState(false);
  const { guardedNavigate } = useShell();
  const { status } = useStatus();
  const { theme, setTheme } = useTheme();
  const version = usePoll<VersionView>("/api/version", 600000).data;
  const safeMode = Boolean(status?.safe_mode);
  const coreServer = status?.servers.find((s) => s.online)?.name || "core";

  return (
    <div className="flex flex-col h-full bg-sidebar text-sidebar-foreground">
      <div className="h-14 px-4 flex items-center justify-between border-b shrink-0">
        <button
          type="button"
          onClick={() => {
            setMobileMenuOpen(false);
            guardedNavigate("/");
          }}
          className="flex items-center gap-2.5 text-left cursor-pointer"
        >
          <Logo />
          <div>
            <div className="text-sm font-semibold leading-none">Wharf</div>
            <div className="text-[10px] text-muted-foreground font-mono mt-0.5 truncate max-w-32">
              {version ? `v${version.version} · ${version.build}` : coreServer}
            </div>
          </div>
        </button>
        {mobileMenuOpen && (
          <Button type="button" variant="ghost" size="icon-xs" aria-label="关闭菜单" onClick={() => setMobileMenuOpen(false)}>
            <X className="size-4" />
          </Button>
        )}
      </div>

      <nav className="flex-1 overflow-y-auto px-2.5 py-3 space-y-4">
        {navGroups.map((g, gi) => (
          <div key={gi} className="space-y-0.5">
            {g.title && (
              <div className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                {g.title}
              </div>
            )}
            {g.items.map((it) => {
              const Icon = it.icon;
              const active = isNavActive(it);
              return (
                <button
                  key={it.id}
                  type="button"
                  data-nav={it.path}
                  onClick={() => {
                    setMobileMenuOpen(false);
                    guardedNavigate(it.path);
                  }}
                  className={cn(
                    "w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-xs transition-colors cursor-pointer",
                    active ? "bg-sidebar-accent text-sidebar-accent-foreground font-medium" : "text-muted-foreground hover:bg-sidebar-accent/70 hover:text-foreground"
                  )}
                >
                  <span className="flex items-center gap-2.5 truncate">
                    <Icon className="size-4 shrink-0" />
                    <span className="truncate">{it.label}</span>
                  </span>
                  {it.alertCount && it.alertCount > 0 ? (
                    <span
                      className={cn(
                        "shrink-0 rounded-full px-1.5 py-0.5 text-[11px] font-semibold leading-none tabular-nums",
                        it.alertTone === "warn"
                          ? "bg-warning/15 text-warning"
                          : "bg-destructive/15 text-destructive",
                      )}
                      title={it.alertTone === "warn" ? "有提醒事项待处理" : "有紧急事项待处理"}
                    >
                      {it.alertCount}
                    </span>
                  ) : it.hasAlert ? (
                    <span
                      className={cn(
                        "size-1.5 shrink-0 rounded-full",
                        it.alertTone === "warn" ? "bg-warning" : "bg-destructive",
                      )}
                      title={it.alertTone === "warn" ? "有提醒事项待处理" : "有紧急事项待处理"}
                    />
                  ) : it.hasDot ? (
                    <span className="size-1.5 shrink-0 rounded-full bg-primary" title="有新版本可升级" />
                  ) : null}
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      <div className="p-2.5 border-t shrink-0">
        <Popover open={avatarOpen} onOpenChange={setAvatarOpen}>
          <PopoverTrigger asChild>
            <button
              type="button"
              aria-label="账号与外观菜单"
              className="w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg hover:bg-sidebar-accent text-left cursor-pointer"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <span className="relative size-7 rounded-lg border bg-background text-foreground flex items-center justify-center text-xs font-semibold uppercase shrink-0">
                  {username.slice(0, 1) || "A"}
                  {safeMode && <span className="absolute -top-1 -right-1 size-2.5 rounded-full bg-warning ring-2 ring-sidebar" title="安全模式生效中" />}
                </span>
                <div className="min-w-0">
                  <div className="text-xs font-medium text-foreground truncate">{username}</div>
                  <div className="text-[11px] text-muted-foreground">{safeMode ? "安全模式中" : "管理员"}</div>
                </div>
              </div>
              <ChevronsUpDown className="size-3.5 text-muted-foreground shrink-0" />
            </button>
          </PopoverTrigger>
          <PopoverContent side="top" align="start" sideOffset={8} className="w-60 p-1.5 text-xs">
            <div className="px-2.5 py-1.5 border-b mb-1">
              <div className="font-medium text-foreground">{username} · 管理员</div>
            </div>
            <button
              type="button"
              onClick={() => {
                setAvatarOpen(false);
                setMobileMenuOpen(false);
                guardedNavigate("/account");
              }}
              className="w-full flex items-center gap-2 px-2.5 py-2 rounded-md hover:bg-accent text-foreground cursor-pointer"
            >
              <Shield className="size-3.5 text-muted-foreground" />
              <span>登录与安全</span>
            </button>
            <div className="px-2.5 pt-1.5 pb-2 space-y-2">
              <div className="text-[10px] font-medium text-muted-foreground">外观</div>
              <div className="grid grid-cols-2 rounded-md border bg-background p-0.5">
                {(
                  [
                    ["light", "浅色", Sun],
                    ["dark", "深色", Moon],
                  ] as const
                ).map(([m, label, Icon]) => (
                  <button
                    key={m}
                    type="button"
                    onClick={() => setTheme(m)}
                    className={cn(
                      "inline-flex items-center justify-center gap-1 rounded px-1 py-1 text-[11px] whitespace-nowrap cursor-pointer",
                      theme === m ? "bg-accent text-foreground font-medium" : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    <Icon className="size-3" />
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="my-1 border-t" />
            <div className="px-2.5 pt-1 pb-0.5 text-[10px] font-medium text-muted-foreground">应急操作</div>
            <button
              type="button"
              id="wharf-user-emergency"
              onClick={() => {
                setAvatarOpen(false);
                setMobileMenuOpen(false);
                onEmergencyClose();
              }}
              className="w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-md hover:bg-accent text-destructive cursor-pointer"
            >
              <span className="flex items-center gap-2">
                <Lock className="size-3.5" />
                <span>紧急关门</span>
              </span>
            </button>

            <div className="my-1 border-t" />
            <button
              type="button"
              onClick={() => {
                setAvatarOpen(false);
                setMobileMenuOpen(false);
                onLogout();
              }}
              className="w-full flex items-center gap-2 px-2.5 py-2 rounded-md hover:bg-accent text-muted-foreground hover:text-foreground cursor-pointer"
            >
              <LogOut className="size-3.5" />
              <span>退出登录</span>
            </button>
          </PopoverContent>
        </Popover>
      </div>
    </div>
  );
}
