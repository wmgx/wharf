import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { useLocation, useNavigate } from "react-router-dom";
import { PlusIcon, Trash2Icon, XIcon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import {
  AnchorSettingsLayout,
  SERVER_FORM_SECTION,
  type AnchorSection,
} from "@/components/AnchorSettingsLayout";
import { AppSelect } from "@/components/AppSelect";
import { CodeBlock } from "@/components/CodeHighlight";
import { ErrorNote, MODES, SectionTitle, StatusBadge } from "@/components/common";
import {
  Field,
  KvRows,
  Line,
  Segmented,
  monoInput,
} from "@/components/fields";
import { ConfirmDialog, Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import type { NetProbeReport, NetworkMode, NetworkView, ServerView } from "@/types";
import { EgressFields } from "./egress";
import { isPrivate } from "./format";

export type ServerSettingsDraft = ServerView["settings"] & {
  network_mode?: NetworkMode;
  public_ip?: string;
  lan_addrs?: string[];
  registry_mirrors?: Record<string, string[]>;
  mirrors_only?: boolean;
  build_env?: Record<string, string>;
  git_proxy?: string;
  pull_proxy?: string;
  github_mirror?: string;
  traffic_quota_gb?: number;
  traffic_reset_day?: number;
  renew_at?: string;
};

type MirrorRow = { registry: string; urls: string };
type EnvRow = { key: string; value: string };

const mirrorRowsFrom = (m?: Record<string, string[]>): MirrorRow[] =>
  Object.entries(m ?? {}).map(([registry, urls]) => ({
    registry,
    urls: urls.join(", "),
  }));

const mirrorObjFrom = (rows: MirrorRow[]): Record<string, string[]> => {
  const out: Record<string, string[]> = {};
  for (const r of rows) {
    const reg = r.registry.trim();
    const list = r.urls
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
    if (reg && list.length) out[reg] = list;
  }
  return out;
};

const envRowsFrom = (m?: Record<string, string>): EnvRow[] =>
  Object.entries(m ?? {}).map(([key, value]) => ({ key, value }));

const envObjFrom = (rows: EnvRow[]): Record<string, string> => {
  const out: Record<string, string> = {};
  for (const r of rows) {
    const k = r.key.trim();
    if (k) out[k] = r.value;
  }
  return out;
};

export function SettingsForm({
  server,
  active,
  canRemove,
  draft,
  set,
  dirty,
  resetKey,
}: {
  server: ServerView;
  active: boolean;
  canRemove: boolean;
  draft: ServerSettingsDraft;
  set: (patch: Partial<ServerSettingsDraft>) => void;
  dirty: (keys: (keyof ServerSettingsDraft)[]) => boolean;
  resetKey: number;
}) {
  return (
    <SettingsFields
      key={resetKey}
      server={server}
      active={active}
      canRemove={canRemove}
      draft={draft}
      set={set}
      dirty={dirty}
    />
  );
}

function SettingsFields({
  server,
  active,
  canRemove,
  draft,
  set,
  dirty,
}: {
  server: ServerView;
  active: boolean;
  canRemove: boolean;
  draft: ServerSettingsDraft;
  set: (patch: Partial<ServerSettingsDraft>) => void;
  dirty: (keys: (keyof ServerSettingsDraft)[]) => boolean;
}) {
  const nav = useNavigate();
  const actions = useActions();
  const { hash } = useLocation();

  const [viewMode, setViewMode] = useState<"form" | "json">("form");
  const [mirrorRows, setMirrorRows] = useState<MirrorRow[]>(() =>
    mirrorRowsFrom(draft.registry_mirrors),
  );
  const [buildEnvRows, setBuildEnvRows] = useState<EnvRow[]>(() =>
    envRowsFrom(draft.build_env),
  );
  const [newLan, setNewLan] = useState("");
  const [quota, setQuota] = useState(draft.traffic_quota_gb?.toString() ?? "");
  const [resetDay, setResetDay] = useState(
    draft.traffic_reset_day?.toString() ?? "",
  );
  const [rotatingKey, setRotatingKey] = useState(false);
  const [rotatingBusy, setRotatingBusy] = useState(false);
  const [fingerprint, setFingerprint] = useState<string | null>(null);
  const [removing, setRemoving] = useState(false);

  const [sshOpen, setSshOpen] = useState(false);
  const [sshUser, setSshUser] = useState("root");
  const [sshKeys, setSshKeys] = useState("");
  const [sshDisablePwd, setSshDisablePwd] = useState(false);

  const [fwOpen, setFwOpen] = useState(false);
  const [fwDeny, setFwDeny] = useState("");

  const saved = server.settings as ServerSettingsDraft;
  useEffect(() => {
    if (!dirty(["registry_mirrors"])) setMirrorRows(mirrorRowsFrom(saved.registry_mirrors));
  }, [dirty, saved.registry_mirrors]);
  useEffect(() => {
    if (!dirty(["build_env"])) setBuildEnvRows(envRowsFrom(saved.build_env));
  }, [dirty, saved.build_env]);
  useEffect(() => {
    if (!dirty(["traffic_quota_gb"])) setQuota(saved.traffic_quota_gb?.toString() ?? "");
  }, [dirty, saved.traffic_quota_gb]);
  useEffect(() => {
    if (!dirty(["traffic_reset_day"])) setResetDay(saved.traffic_reset_day?.toString() ?? "");
  }, [dirty, saved.traffic_reset_day]);

  const syncMirrors = (rows: MirrorRow[]) => {
    setMirrorRows(rows);
    set({ registry_mirrors: mirrorObjFrom(rows) });
  };

  const syncBuildEnv = (rows: EnvRow[]) => {
    setBuildEnvRows(rows);
    set({ build_env: envObjFrom(rows) });
  };

  const reportLanIps = (server.report?.lan_ips ?? []).filter(isPrivate);
  const lanList = draft.lan_addrs ?? [];
  const lanSuggest = reportLanIps.filter((ip) => !lanList.includes(ip));
  const addLan = (ip: string) => {
    const clean = ip.trim();
    if (!isPrivate(clean) || lanList.includes(clean)) return;
    set({ lan_addrs: [...lanList, clean] });
    setNewLan("");
  };
  const via = draft.via ?? "";

  const rotateKey = async () => {
    setRotatingBusy(true);
    try {
      const result = await api.post<{ key_fingerprint: string }>(
        `/api/servers/${encodeURIComponent(server.name)}/rotate-key`,
        {},
      );
      setFingerprint(result.key_fingerprint);
      toast.success("通信密钥已轮换");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setRotatingKey(false);
      setRotatingBusy(false);
    }
  };

  const remove = async () => {
    setRemoving(false);
    try {
      await api.del(`/api/servers/${encodeURIComponent(server.name)}`);
      toast.success(`已删除服务器 ${server.name}`);
      nav("/servers");
    } catch (e) {
      toast.error(`删除 ${server.name} 失败`, {
        description: (e as Error).message,
      });
    }
  };

  const { data: network } = usePoll<NetworkView>("/api/network", 30000);
  const detected = network?.servers.find((s) => s.name === server.name);
  const currentMode = detected && !detected.configured ? detected.mode : undefined;

  const [toolsEl, setToolsEl] = useState<HTMLElement | null>(null);
  useEffect(() => {
    if (active) setToolsEl(document.getElementById("detail-tab-tools"));
  }, [active]);

  const topTools =
    active && toolsEl
      ? createPortal(
          <Segmented
            value={viewMode}
            onChange={setViewMode}
            options={[
              ["form", "表单"],
              ["json", "JSON"],
            ]}
          />,
          toolsEl,
        )
      : null;

  if (viewMode === "json") {
    const rawJson = JSON.stringify(draft, null, 2);
    return (
      <>
        {topTools}
        <Panel>
          <div className="flex items-center justify-between border-b px-4 py-2.5 text-body">
            <span className="font-mono text-meta text-muted-foreground">
              {server.name}.json
            </span>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-muted-foreground"
              onClick={() => {
                navigator.clipboard?.writeText(rawJson);
                toast.success("已复制");
              }}
            >
              复制 JSON
            </Button>
          </div>
          <div className="p-3">
            <CodeBlock lang="json" code={rawJson} maxHeightClass="max-h-[70vh]" />
          </div>
        </Panel>
      </>
    );
  }

  const sections: AnchorSection[] = [
    { id: "network", label: "网络", dirty: dirty(["network_mode", "public_ip", "lan_addrs"]) },
    {
      id: "egress",
      label: "访问外网",
      dirty: dirty(["via", "egress", "egress_strict", "git_proxy", "pull_proxy", "github_mirror"]),
    },
    {
      id: "deploy",
      label: "部署与镜像源",
      dirty: dirty(["registry_mirrors", "mirrors_only", "build_env"]),
    },
    {
      id: "traffic",
      label: "流量与续费",
      dirty: dirty(["traffic_quota_gb", "traffic_reset_day", "renew_at"]),
    },
    { id: "agent", label: "Agent 与安全", dirty: dirty(["agent_memory"]) },
    {
      id: "access",
      label: "控制权限",
      dirty: dirty([
        "host_terminal",
        "host_exec",
        "host_docker",
        "host_system",
      ]),
    },
    { id: "danger", label: "危险操作" },
  ];

  const initialSection = hash ? hash.slice(1) : undefined;
  const barAction = server.joined ? (
    <Button
      type="button"
      variant="outline"
      size="xs"
      disabled={!server.key_rotation || !server.online}
      onClick={() => setRotatingKey(true)}
    >
      轮换 Agent 通信密钥
    </Button>
  ) : undefined;

  return (
    <>
      {topTools}
      <AnchorSettingsLayout
        compact
        action={barAction}
        sections={sections}
        initialActive={initialSection}
      >
        <section id="network" className={SERVER_FORM_SECTION}>
          <SectionTitle>网络与地址</SectionTitle>
          <Panel className="divide-y text-body">
            <Line
              label={
                currentMode ? `跨机接入方式（自动检测为 ${MODES[currentMode]}）` : "跨机接入方式"
              }
            >
              <Segmented
                value={draft.network_mode ?? "auto"}
                options={[
                  ["auto", "自动"],
                  ["tailscale", "Tailscale"],
                  ["lan", "内网直连"],
                  ["public", "仅公网"],
                ]}
                onChange={(v) => set({ network_mode: v === "auto" ? undefined : v })}
              />
            </Line>
            <Line label="公网 IP">
              <Input
                id="public-ip"
                value={draft.public_ip ?? ""}
                placeholder={server.public_ip || "自动检测"}
                onChange={(e) => set({ public_ip: e.target.value || undefined })}
                className={cn(monoInput, "w-72 max-w-full")}
              />
            </Line>
            <div className="px-5 py-4 space-y-3">
              <span className="block text-body font-medium">局域网地址</span>
              <div className="flex flex-wrap items-center gap-1.5">
                {lanList.map((ip) => (
                  <span
                    key={ip}
                    className="inline-flex items-center gap-1 h-7 rounded-md border pl-2 pr-1 font-mono text-meta"
                  >
                    {ip}
                    <button
                      type="button"
                      aria-label={`去掉 ${ip}`}
                      onClick={() => {
                        const list = lanList.filter((x) => x !== ip);
                        set({ lan_addrs: list.length ? list : undefined });
                      }}
                      className="text-muted-foreground hover:text-foreground cursor-pointer"
                    >
                      <XIcon className="size-3" />
                    </button>
                  </span>
                ))}
                {lanSuggest.map((ip) => (
                  <button
                    key={ip}
                    type="button"
                    onClick={() => addLan(ip)}
                    className="inline-flex items-center gap-1 h-7 rounded-md border border-dashed px-2 font-mono text-meta text-muted-foreground hover:text-foreground hover:border-foreground/30 cursor-pointer"
                  >
                    <PlusIcon className="size-3" />
                    {ip}
                  </button>
                ))}
                <Input
                  value={newLan}
                  onChange={(e) => setNewLan(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && addLan(newLan)}
                  placeholder="100.64.x.x 回车添加"
                  className={cn(
                    "h-7 w-44 font-mono text-meta",
                    newLan && !isPrivate(newLan) && "border-destructive",
                  )}
                />
              </div>
            </div>
          </Panel>
          <div className="pt-3">
            <ServerProbeCard server={server.name} online={server.online} />
          </div>
        </section>

        <section id="egress" className={SERVER_FORM_SECTION}>
          <SectionTitle>访问外网</SectionTitle>
          <Panel className="divide-y text-body">
            <EgressFields
              server={server.name}
              egress={draft.egress}
              onEgress={(egress) => set({ egress })}
              via={via}
              onVia={(value) => set({ via: value || undefined, egress_strict: value ? draft.egress_strict : undefined })}
            />
            <Line label="拉代码代理">
              {via ? (
                <span className="text-meta text-muted-foreground">
                  跟出口 · 经 {via}
                </span>
              ) : (
                <Input
                  id="git-proxy"
                  value={draft.git_proxy ?? ""}
                  placeholder="直连，或 http://100.64.0.x:8118"
                  onChange={(e) => set({ git_proxy: e.target.value || undefined })}
                  className={cn(monoInput, "w-72 max-w-full")}
                />
              )}
            </Line>
            <Line label="拉镜像代理">
              {via ? (
                <span className="text-meta text-muted-foreground">
                  跟出口 · 经 {via}
                </span>
              ) : (
                <Input
                  id="pull-proxy"
                  value={draft.pull_proxy ?? ""}
                  placeholder="直连，或 http://100.64.0.x:8118"
                  onChange={(e) => set({ pull_proxy: e.target.value || undefined })}
                  className={cn(monoInput, "w-72 max-w-full")}
                />
              )}
            </Line>
            <Line label="GitHub 镜像地址">
              <Input
                id="github-mirror"
                value={draft.github_mirror ?? ""}
                placeholder="https://gh.example.com/[[MIRROR_TOKEN]]"
                onChange={(e) =>
                  set({ github_mirror: e.target.value || undefined })
                }
                className={cn(monoInput, "w-80 sm:w-96 max-w-full")}
              />
            </Line>
          </Panel>
          <div className="pt-3">
            <ServerProbeCard server={server.name} online={server.online} />
          </div>
        </section>

        <section id="deploy" className={SERVER_FORM_SECTION}>
          <SectionTitle>部署与镜像源</SectionTitle>
          <Panel className="divide-y text-body">
            <div className="px-5 py-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-body font-medium">docker 镜像源</span>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-muted-foreground"
                  onClick={() =>
                    syncMirrors([
                      ...mirrorRows,
                      {
                        registry: mirrorRows.some((m) => m.registry === "docker.io")
                          ? "ghcr.io"
                          : "docker.io",
                        urls: "",
                      },
                    ])
                  }
                >
                  <PlusIcon className="size-3.5" />
                  添加镜像源
                </Button>
              </div>
              {mirrorRows.map((m, i) => (
                <div key={i} className="flex items-center gap-2">
                  <Input
                    value={m.registry}
                    onChange={(e) =>
                      syncMirrors(
                        mirrorRows.map((x, j) =>
                          j === i ? { ...x, registry: e.target.value } : x,
                        ),
                      )
                    }
                    placeholder="docker.io"
                    className={cn(monoInput, "w-40 shrink-0")}
                  />
                  <Input
                    value={m.urls}
                    onChange={(e) =>
                      syncMirrors(
                        mirrorRows.map((x, j) =>
                          j === i ? { ...x, urls: e.target.value } : x,
                        ),
                      )
                    }
                    placeholder="mirror1, mirror2"
                    className={monoInput}
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    aria-label="删除"
                    onClick={() =>
                      syncMirrors(mirrorRows.filter((_, j) => j !== i))
                    }
                  >
                    <Trash2Icon className="size-3.5 text-muted-foreground" />
                  </Button>
                </div>
              ))}
              {mirrorRows.length === 0 && (
                <div className="text-meta text-muted-foreground">未配置镜像源</div>
              )}
            </div>
            {mirrorRows.length > 0 && (
              <Line label="只用镜像源，不试原地址">
                <Switch
                  checked={Boolean(draft.mirrors_only)}
                  onCheckedChange={(v) => set({ mirrors_only: v })}
                  aria-label="只用镜像源，不试原地址"
                />
              </Line>
            )}
            <div className="px-5 py-4 space-y-3">
              <KvRows
                title="默认构建参数"
                addLabel="添加变量"
                secretRefs
                actions={
                  <>
                    {(
                      [
                        ["Go 国内镜像", "GOPROXY", "https://goproxy.cn,direct"],
                        [
                          "PyPI 国内镜像",
                          "PIP_INDEX_URL",
                          "https://pypi.tuna.tsinghua.edu.cn/simple",
                        ],
                        [
                          "npm 国内镜像",
                          "NPM_CONFIG_REGISTRY",
                          "https://registry.npmmirror.com",
                        ],
                      ] as const
                    )
                      .filter(
                        ([, key]) => !buildEnvRows.some((e) => e.key === key),
                      )
                      .map(([label, key, value]) => (
                        <button
                          key={key}
                          type="button"
                          onClick={() =>
                            syncBuildEnv([...buildEnvRows, { key, value }])
                          }
                          className="inline-flex items-center gap-1 h-7 rounded-md border border-dashed px-2 text-meta text-muted-foreground hover:text-foreground hover:border-foreground/30 cursor-pointer"
                        >
                          <PlusIcon className="size-3" />
                          {label}
                        </button>
                      ))}
                  </>
                }
                rows={buildEnvRows}
                onChange={syncBuildEnv}
                keyPlaceholder="KEY"
                valuePlaceholder="VALUE"
              />
            </div>
          </Panel>
          <div className="pt-3">
            <ServerProbeCard server={server.name} online={server.online} />
          </div>
        </section>

        <section id="traffic" className={SERVER_FORM_SECTION}>
          <SectionTitle>流量与续费</SectionTitle>
          <Panel className="divide-y text-body">
            <Line label="续费日">
              <Input
                id="renew-at"
                type="date"
                value={draft.renew_at ?? ""}
                onChange={(e) => set({ renew_at: e.target.value || undefined })}
                className={cn(monoInput, "w-44")}
              />
            </Line>
            <Line label="月出站流量 GB">
              <Input
                id="srv-quota"
                inputMode="numeric"
                value={quota}
                placeholder="不限"
                onChange={(e) => {
                  const v = e.target.value;
                  setQuota(v);
                  set({
                    traffic_quota_gb: v.trim() ? Number(v) : undefined,
                  });
                }}
                className={cn(monoInput, "w-44 text-right")}
              />
            </Line>
            <Line label="每月几号重置">
              <AppSelect
                ariaLabel="重置日"
                value={resetDay || "1"}
                disabled={!quota.trim()}
                onValueChange={(v) => {
                  setResetDay(v === "1" ? "" : v);
                  set({ traffic_reset_day: v === "1" ? undefined : Number(v) });
                }}
                className="w-44"
                options={Array.from({ length: 28 }, (_, i) => ({
                  value: String(i + 1),
                  label: `${i + 1} 号`,
                }))}
              />
            </Line>
          </Panel>
          <div className="pt-3">
            <ServerProbeCard server={server.name} online={server.online} />
          </div>
        </section>

        <section id="agent" className={SERVER_FORM_SECTION}>
          <SectionTitle>Agent 与安全操作</SectionTitle>
          <Panel className="divide-y text-body">
            <Line label="Agent 内存上限">
              <Input
                id="agent-memory"
                value={draft.agent_memory ?? ""}
                placeholder="256M"
                onChange={(e) =>
                  set({ agent_memory: e.target.value || undefined })
                }
                className={cn(monoInput, "w-44")}
              />
            </Line>
            {server.joined && (
              <Line label="Agent 公钥指纹">
                <div className="flex items-center gap-3">
                  <code className="font-mono text-meta text-muted-foreground">
                    {fingerprint ?? server.key_fingerprint}
                  </code>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={!server.key_rotation || !server.online}
                    onClick={() => setRotatingKey(true)}
                  >
                    轮换密钥
                  </Button>
                </div>
              </Line>
            )}
            <Line label="SSH 安全配置">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={!server.online}
                onClick={() => setSshOpen(true)}
              >
                配置
              </Button>
            </Line>
            <Line label="宿主机防火墙封禁">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={!server.online}
                onClick={() => setFwOpen(true)}
              >
                配置
              </Button>
            </Line>
          </Panel>
          <div className="pt-3">
            <ServerProbeCard server={server.name} online={server.online} />
          </div>
        </section>

        <section id="access" className={SERVER_FORM_SECTION}>
          <SectionTitle>宿主机控制权限</SectionTitle>
          <Panel className="divide-y text-body">
            <Line label="宿主机终端">
              <Switch
                checked={draft.host_terminal}
                onCheckedChange={(v) => set({ host_terminal: v === true })}
                aria-label="宿主机终端"
              />
            </Line>
            <Line label="宿主机命令与维护">
              <Switch
                checked={draft.host_exec}
                onCheckedChange={(v) => set({ host_exec: v === true })}
                aria-label="宿主机命令与维护"
              />
            </Line>
            <Line label="特权与未纳管容器">
              <Switch
                checked={Boolean(draft.host_docker)}
                onCheckedChange={(v) => set({ host_docker: v === true })}
                aria-label="特权与未纳管容器"
              />
            </Line>
            <Line label="宿主机系统配置">
              <Switch
                checked={Boolean(draft.host_system)}
                onCheckedChange={(v) => set({ host_system: v === true })}
                aria-label="宿主机系统配置"
              />
            </Line>
          </Panel>
          <div className="pt-3">
            <ServerProbeCard server={server.name} online={server.online} />
          </div>
        </section>

        <section id="danger" className={SERVER_FORM_SECTION}>
          <SectionTitle>危险操作</SectionTitle>
          <Panel className="border-destructive/30 divide-y text-body">
            <Line label="从 Wharf 移除服务器">
              <span className="flex items-center gap-3">
                {!canRemove && (
                  <span className="text-meta text-muted-foreground">
                    尚有服务或入口未迁出
                  </span>
                )}
                <Button
                  type="button"
                  variant="destructive"
                  size="sm"
                  disabled={!canRemove}
                  onClick={() => setRemoving(true)}
                >
                  删除服务器
                </Button>
              </span>
            </Line>
            {!server.online && (
              <Line label="离线服务器及关联资源">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="text-destructive"
                  onClick={() => actions.plan({
                    title: `强制移除服务器 ${server.name}`,
                    forceRemove: { kind: "server", name: server.name },
                    then: "/servers",
                  })}
                >
                  预览强制移除
                </Button>
              </Line>
            )}
          </Panel>
          <div className="pt-3">
            <ServerProbeCard server={server.name} online={server.online} />
          </div>
        </section>

        <ConfirmDialog
          open={rotatingKey}
          title="轮换 agent 通信密钥？"
          confirmText="确认轮换"
          busy={rotatingBusy}
          onCancel={() => setRotatingKey(false)}
          onConfirm={rotateKey}
        />

        <ConfirmDialog
          open={removing}
          title={`删除服务器 ${server.name}？`}
          onCancel={() => setRemoving(false)}
          onConfirm={remove}
        >
          只删除控制面记录，这台机器上的 agent 需要手动停掉。
        </ConfirmDialog>

        <Dialog open={sshOpen} onOpenChange={setSshOpen}>
          <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
            <DialogHeader>
              <DialogTitle>SSH 安全配置 · {server.name}</DialogTitle>
              <DialogDescription>
                将写入 authorized_keys 并按需禁用密码登录，未确认将在 3 分钟内自动回滚。
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-3 text-body">
              <Field label="SSH 用户名" htmlFor="srv-ssh-user">
                <Input
                  id="srv-ssh-user"
                  className={monoInput}
                  value={sshUser}
                  onChange={(e) => setSshUser(e.target.value)}
                />
              </Field>
              <Field label="公钥列表（每行一条）" htmlFor="srv-ssh-keys">
                <Textarea
                  id="srv-ssh-keys"
                  className="min-h-24 font-mono text-xs"
                  placeholder="ssh-ed25519 AAAA..."
                  value={sshKeys}
                  onChange={(e) => setSshKeys(e.target.value)}
                />
              </Field>
              <label className="flex items-center gap-2 cursor-pointer">
                <Checkbox
                  checked={sshDisablePwd}
                  onCheckedChange={(v) => setSshDisablePwd(v === true)}
                />
                禁用密码登录（PasswordAuthentication no）
              </label>
            </div>
            <DialogFooter>
              <Button type="button" variant="ghost" onClick={() => setSshOpen(false)}>
                取消
              </Button>
              <Button
                type="button"
                disabled={!sshUser.trim()}
                onClick={() => {
                  setSshOpen(false);
                  actions.plan({
                    title: `配置 ${server.name} SSH 密钥`,
                    protection: {
                      action: "ssh",
                      server: server.name,
                      user: sshUser.trim(),
                      public_keys: sshKeys
                        .split("\n")
                        .map((l) => l.trim())
                        .filter(Boolean),
                      disable_password: sshDisablePwd,
                    },
                  });
                }}
              >
                预览计划
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        <Dialog open={fwOpen} onOpenChange={setFwOpen}>
          <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
            <DialogHeader>
              <DialogTitle>宿主机防火墙入站封禁 · {server.name}</DialogTitle>
              <DialogDescription>
                替换入站封禁来源 IP/CIDR 列表（留空清除）；失去连接将在 3 分钟内自动回滚。
              </DialogDescription>
            </DialogHeader>
            <Field label="禁止入站的 IP 或 CIDR（每行一条）" htmlFor="srv-fw-deny">
              <Textarea
                id="srv-fw-deny"
                className="min-h-24 font-mono text-xs"
                placeholder="203.0.113.0/24"
                value={fwDeny}
                onChange={(e) => setFwDeny(e.target.value)}
              />
            </Field>
            <DialogFooter>
              <Button type="button" variant="ghost" onClick={() => setFwOpen(false)}>
                取消
              </Button>
              <Button
                type="button"
                onClick={() => {
                  setFwOpen(false);
                  actions.plan({
                    title: `更新 ${server.name} 防火墙入站规则`,
                    protection: {
                      action: "firewall",
                      server: server.name,
                      deny: fwDeny
                        .split(/[\s,]+/)
                        .map((x) => x.trim())
                        .filter(Boolean),
                    },
                  });
                }}
              >
                预览计划
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </AnchorSettingsLayout>
    </>
  );
}

function ServerProbeCard({ server, online }: { server: string; online: boolean }) {
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<NetProbeReport | null>(null);
  const [err, setErr] = useState<unknown>(null);

  const run = async () => {
    const t = target.trim();
    if (!t) return;
    setBusy(true);
    setErr(null);
    try {
      setRes(
        await api.post<NetProbeReport>(
          `/api/servers/${encodeURIComponent(server)}/probe`,
          { target: t },
        ),
      );
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-2">
      <SectionTitle>从该节点发起网络探测</SectionTitle>
      <Panel className="space-y-3 p-4">
        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void run();
          }}
        >
          <Input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="https://example.com 或 host:port"
            className="min-w-56 flex-1 font-mono text-xs"
          />
          <Button type="submit" size="sm" variant="outline" disabled={!online || busy || !target.trim()}>
            {busy ? "探测中…" : "发起探测"}
          </Button>
        </form>
        <ErrorNote error={err} />
        {res && (
          <div className="flex flex-wrap items-center gap-2 text-body">
            <StatusBadge tone={res.ok ? "ok" : "bad"}>
              {res.ok ? "可达" : "失败"}
            </StatusBadge>
            <span className="font-mono">{res.target}</span>
            <span className="text-muted-foreground tabular-nums">{res.elapsed_ms} ms</span>
            {(res.hint || res.error?.detail) && (
              <span className="text-muted-foreground">{res.hint ?? res.error?.detail}</span>
            )}
          </div>
        )}
      </Panel>
    </div>
  );
}
