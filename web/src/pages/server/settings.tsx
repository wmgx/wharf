import { useEffect, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import {
  AnchorSettingsLayout,
  SERVER_FORM_SECTION,
  type AnchorSection,
} from "@/components/AnchorSettingsLayout";
import { CodeEditor } from "@/components/code-editor";
import { MODES } from "@/components/common";
import { Field, Segmented, formatEnv, parseEnv } from "@/components/fields";
import { ConfirmDialog, Panel, SaveBar, useDraft } from "@/components/kit";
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
import { Textarea } from "@/components/ui/textarea";
import type { NetworkMode, NetworkView, ServerView } from "@/types";
import { EgressFields } from "./egress";
import { isPrivate, mirrorsText, parseMirrors } from "./format";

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

export function SettingsForm({
  server,
  canRemove,
  draft,
  set,
  dirty,
  resetKey,
}: {
  server: ServerView;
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
      canRemove={canRemove}
      draft={draft}
      set={set}
      dirty={dirty}
    />
  );
}

function SettingsFields({
  server,
  canRemove,
  draft,
  set,
  dirty,
}: {
  server: ServerView;
  canRemove: boolean;
  draft: ServerSettingsDraft;
  set: (patch: Partial<ServerSettingsDraft>) => void;
  dirty: (keys: (keyof ServerSettingsDraft)[]) => boolean;
}) {
  const nav = useNavigate();
  const actions = useActions();
  const { hash } = useLocation();

  const [mirrors, setMirrors] = useState(mirrorsText(draft.registry_mirrors));
  const [buildEnv, setBuildEnv] = useState(formatEnv(draft.build_env));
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
    if (!dirty(["registry_mirrors"])) setMirrors(mirrorsText(saved.registry_mirrors));
  }, [dirty, saved.registry_mirrors]);
  useEffect(() => {
    if (!dirty(["build_env"])) setBuildEnv(formatEnv(saved.build_env));
  }, [dirty, saved.build_env]);
  useEffect(() => {
    if (!dirty(["traffic_quota_gb"])) setQuota(saved.traffic_quota_gb?.toString() ?? "");
  }, [dirty, saved.traffic_quota_gb]);
  useEffect(() => {
    if (!dirty(["traffic_reset_day"])) setResetDay(saved.traffic_reset_day?.toString() ?? "");
  }, [dirty, saved.traffic_reset_day]);

  const lanChoices = [
    ...new Set([
      ...(server.report?.lan_ips ?? []).filter(isPrivate),
      ...(draft.lan_addrs ?? []),
    ]),
  ];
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

  const sections: AnchorSection[] = [
    { id: "network", label: "网络", dirty: dirty(["public_ip", "lan_addrs"]) },
    {
      id: "egress",
      label: "访问外网",
      dirty: dirty(["via", "egress", "git_proxy", "pull_proxy", "github_mirror"]),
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

  return (
    <AnchorSettingsLayout sections={sections} initialActive={initialSection}>
      <section id="network" className={SERVER_FORM_SECTION}>
        <h2 className="text-body font-medium text-muted-foreground mb-2.5">网络</h2>
        <Panel className="grid gap-4 p-4">
          <div>
            <Button
              type="button"
              variant="outline"
              onClick={() =>
                nav(`/servers/${encodeURIComponent(server.name)}?tab=network`)
              }
            >
              修改跨机接入方式
            </Button>
          </div>
          <Field
            label="公网 IP"
            htmlFor="public-ip"
            help={`留空使用自动探测值${server.public_ip ? `（当前 ${server.public_ip}）` : ""}`}
          >
            <Input
              id="public-ip"
              value={draft.public_ip ?? ""}
              placeholder="自动探测"
              onChange={(e) => set({ public_ip: e.target.value || undefined })}
            />
          </Field>
          <Field
            label="局域网访问"
            help="勾选后服务端口也将绑定到所选内网地址，改动后这台机器上的服务会重建容器。"
          >
            {lanChoices.length ? (
              <div className="grid gap-2">
                {lanChoices.map((ip) => (
                  <label
                    key={ip}
                    className="flex items-center gap-2.5 font-mono text-sm cursor-pointer"
                  >
                    <Checkbox
                      checked={(draft.lan_addrs ?? []).includes(ip)}
                      onCheckedChange={(v) => {
                        const list =
                          v === true
                            ? [...(draft.lan_addrs ?? []), ip]
                            : (draft.lan_addrs ?? []).filter((x) => x !== ip);
                        set({ lan_addrs: list.length ? list : undefined });
                      }}
                    />
                    {ip}
                  </label>
                ))}
              </div>
            ) : (
              <span className="text-sm text-muted-foreground">
                agent 未发现私网地址
              </span>
            )}
          </Field>
        </Panel>
      </section>

      <section id="egress" className={SERVER_FORM_SECTION}>
        <h2 className="text-body font-medium text-muted-foreground mb-2.5">访问外网</h2>
        <Panel className="grid gap-4 p-4">
          <EgressFields
            server={server.name}
            egress={draft.egress}
            onEgress={(egress) => set({ egress })}
            via={via}
            onVia={(value) => set({ via: value || undefined })}
          />
          <details
            open={
              Boolean(draft.git_proxy || draft.pull_proxy || draft.github_mirror) ||
              undefined
            }
          >
            <summary className="cursor-pointer text-sm">手动代理</summary>
            <div className="mt-3 grid gap-4">
              <Field
                label="拉代码代理"
                htmlFor="git-proxy"
                help={
                  via
                    ? `已设置经 ${via} 访问外网，此项不生效。`
                    : "仅用于 git 拉取。"
                }
              >
                <Input
                  id="git-proxy"
                  disabled={Boolean(via)}
                  value={draft.git_proxy ?? ""}
                  placeholder="http://100.64.0.x:8118"
                  onChange={(e) =>
                    set({ git_proxy: e.target.value || undefined })
                  }
                />
              </Field>
              <Field
                label="拉镜像代理"
                htmlFor="pull-proxy"
                help={
                  via
                    ? `已设置经 ${via} 访问外网，此项不生效。`
                    : "写入 dockerd 配置，应用时会重启 dockerd。"
                }
              >
                <Input
                  id="pull-proxy"
                  disabled={Boolean(via)}
                  value={draft.pull_proxy ?? ""}
                  placeholder="http://100.64.0.x:8118"
                  onChange={(e) =>
                    set({ pull_proxy: e.target.value || undefined })
                  }
                />
              </Field>
              <Field
                label="GitHub 镜像地址"
                htmlFor="github-mirror"
                help="拉取代码时替换 https://github.com/，支持 [[密钥名]] 引用。"
              >
                <Input
                  id="github-mirror"
                  value={draft.github_mirror ?? ""}
                  placeholder="https://gh.example.com/[[MIRROR_TOKEN]]"
                  onChange={(e) =>
                    set({ github_mirror: e.target.value || undefined })
                  }
                />
              </Field>
            </div>
          </details>
        </Panel>
      </section>

      <section id="deploy" className={SERVER_FORM_SECTION}>
        <h2 className="text-body font-medium text-muted-foreground mb-2.5">部署与镜像源</h2>
        <Panel className="grid gap-4 p-4">
          <Field
            label="镜像加速源"
            htmlFor="mirrors"
            help="每行一个仓库，例如 docker.io=mirror1,mirror2"
          >
            <Textarea
              id="mirrors"
              rows={3}
              className="font-mono text-xs"
              value={mirrors}
              onChange={(e) => {
                setMirrors(e.target.value);
                set({ registry_mirrors: parseMirrors(e.target.value) });
              }}
            />
          </Field>
          <label className="flex items-center gap-2 text-sm cursor-pointer">
            <Checkbox
              checked={Boolean(draft.mirrors_only)}
              onCheckedChange={(v) => set({ mirrors_only: v === true })}
            />
            配置了加速源时不再直连原镜像仓库
          </label>
          <Field
            label="默认构建参数"
            htmlFor="build-env"
            help="每行 KEY=VALUE，传给内置模板（如 PIP_INDEX_URL、GOPROXY）"
          >
            <CodeEditor
              id="build-env"
              lang="env"
              className="min-h-16"
              value={buildEnv}
              onChange={(value) => {
                setBuildEnv(value);
                set({ build_env: parseEnv(value) });
              }}
            />
          </Field>
        </Panel>
      </section>

      <section id="traffic" className={SERVER_FORM_SECTION}>
        <h2 className="text-body font-medium text-muted-foreground mb-2.5">流量与续费</h2>
        <Panel className="grid gap-4 p-4 sm:grid-cols-3">
          <Field label="每月流量额度（GB）" htmlFor="srv-quota">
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
            />
          </Field>
          <Field label="重置日（1-28）" htmlFor="srv-reset-day">
            <Input
              id="srv-reset-day"
              inputMode="numeric"
              value={resetDay}
              placeholder="1"
              onChange={(e) => {
                const v = e.target.value;
                setResetDay(v);
                set({
                  traffic_reset_day: v.trim() ? Number(v) : undefined,
                });
              }}
            />
          </Field>
          <Field label="续费日" htmlFor="renew-at">
            <Input
              id="renew-at"
              type="date"
              value={draft.renew_at ?? ""}
              onChange={(e) => set({ renew_at: e.target.value || undefined })}
            />
          </Field>
        </Panel>
      </section>

      <section id="agent" className={SERVER_FORM_SECTION}>
        <h2 className="text-body font-medium text-muted-foreground mb-2.5">Agent 与安全操作</h2>
        <Panel className="grid gap-4 p-4">
          <Field
            label="Agent 内存上限"
            htmlFor="agent-memory"
            help="例如 256M、1G，none 表示不限制"
          >
            <Input
              id="agent-memory"
              value={draft.agent_memory ?? ""}
              placeholder="256M"
              onChange={(e) =>
                set({ agent_memory: e.target.value || undefined })
              }
            />
          </Field>

          {server.joined && (
            <div className="flex flex-wrap items-center gap-3 border-t pt-3">
              <div className="flex-1 text-sm">
                Agent 公钥指纹{" "}
                <code className="font-mono text-xs">
                  {fingerprint ?? server.key_fingerprint}
                </code>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={!server.key_rotation || !server.online}
                onClick={() => setRotatingKey(true)}
              >
                轮换通信密钥
              </Button>
            </div>
          )}

          <div className="flex flex-wrap gap-2 border-t pt-3">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={!server.online}
              onClick={() => setSshOpen(true)}
            >
              SSH 安全配置（带自动回滚保险）
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={!server.online}
              onClick={() => setFwOpen(true)}
            >
              宿主机防火墙封禁（带自动回滚保险）
            </Button>
          </div>
        </Panel>
      </section>

      <section id="access" className={SERVER_FORM_SECTION}>
        <h2 className="text-body font-medium text-muted-foreground mb-2.5">宿主机控制权限</h2>
        <Panel className="grid gap-3 p-4">
          <label className="flex items-start gap-2 text-sm cursor-pointer">
            <Checkbox
              checked={draft.host_terminal}
              onCheckedChange={(v) => set({ host_terminal: v === true })}
            />
            <span>
              宿主机终端
              <span className="block text-xs text-muted-foreground">
                允许从页面打开这台机器的交互式终端。
              </span>
            </span>
          </label>
          <label className="flex items-start gap-2 text-sm cursor-pointer">
            <Checkbox
              checked={draft.host_exec}
              onCheckedChange={(v) => set({ host_exec: v === true })}
            />
            <span>
              宿主机命令与维护
              <span className="block text-xs text-muted-foreground">
                允许执行宿主机命令、打包目录、安装 apt 更新与运行宿主机任务。
              </span>
            </span>
          </label>
          <label className="flex items-start gap-2 text-sm cursor-pointer">
            <Checkbox
              checked={Boolean(draft.host_docker)}
              onCheckedChange={(v) => set({ host_docker: v === true })}
            />
            <span>
              特权与未纳管容器
              <span className="block text-xs text-muted-foreground">
                允许管理未纳管容器、修改网关镜像与本地四层转发。
              </span>
            </span>
          </label>
          <label className="flex items-start gap-2 text-sm cursor-pointer">
            <Checkbox
              checked={Boolean(draft.host_system)}
              onCheckedChange={(v) => set({ host_system: v === true })}
            />
            <span>
              宿主机系统配置
              <span className="block text-xs text-muted-foreground">
                允许修改服务器基线、代理、Tailscale 与 systemd 单元启停。
              </span>
            </span>
          </label>
        </Panel>
      </section>

      <section id="danger" className={SERVER_FORM_SECTION}>
        <h2 className="text-body font-medium text-muted-foreground mb-2.5">危险操作</h2>
        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-destructive/30 p-4">
          <div className="grid flex-1 gap-0.5 text-sm">
            <span className="font-medium">从 Wharf 移除服务器</span>
            <span className="text-xs text-muted-foreground">
              {canRemove
                ? "只删除控制面登记记录，机器上的 agent 进程需自行停止。"
                : "这台机器上还有服务或入口，请先迁移或删除。"}
            </span>
          </div>
          <Button
            type="button"
            variant="destructive"
            size="sm"
            disabled={!canRemove}
            onClick={() => setRemoving(true)}
          >
            删除服务器
          </Button>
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
              将写入 authorized_keys 并按需禁用密码登录，执行后进入 3 分钟确认窗口，未确认将自动回滚。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3 text-body">
            <Field label="SSH 用户名" htmlFor="srv-ssh-user">
              <Input
                id="srv-ssh-user"
                className="font-mono"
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
              替换 Wharf 管理的入站封禁来源 IP/CIDR 列表（留空清除封禁）；执行后若失去连接将在 3 分钟内自动回滚。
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
  );
}

export function NetworkSettings({ server }: { server: ServerView }) {
  const { draft, set, reset, dirty } = useDraft(
    server.settings as ServerSettingsDraft,
  );
  const actions = useActions();
  const { data: network } = usePoll<NetworkView>("/api/network", 30000);
  const detected = network?.servers.find((s) => s.name === server.name);
  const currentMode =
    detected && !detected.configured ? detected.mode : undefined;
  return (
    <div className="mt-4">
      <Panel className="p-4">
        <Field
          label="接入方式"
          help={`跨机互联优先路径${currentMode ? `（当前自动检测为 ${MODES[currentMode]}）` : ""}`}
        >
          <div className="max-w-full overflow-x-auto">
            <Segmented
              value={draft.network_mode ?? "auto"}
              options={[
                ["auto", "自动"],
                ["tailscale", "Tailscale"],
                ["lan", "内网直连"],
                ["public", "仅公网"],
              ]}
              onChange={(v) =>
                set({ network_mode: v === "auto" ? undefined : v })
              }
            />
          </div>
        </Field>
      </Panel>
      <SaveBar
        changed={dirty(["network_mode"]) ? ["接入方式"] : []}
        onReset={reset}
        onSubmit={() =>
          actions.plan({
            title: `设置 ${server.name} 接入方式`,
            changes: [
              {
                op: "update_server",
                name: server.name,
                settings: {
                  ...server.settings,
                  network_mode: draft.network_mode,
                },
              },
            ],
          })
        }
      />
    </div>
  );
}
