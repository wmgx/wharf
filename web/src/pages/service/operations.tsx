import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { ago } from "@/components/common";
import { Field } from "@/components/fields";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { isSelectablePrimaryRoute, serviceRegularRoutes } from "@/lib/serviceDomains";
import { useStatus } from "@/status";
import type {
  DeployHookView,
  RepairView,
  SecretView,
  ServiceView,
} from "@/types";

export function QuickRenameGroupDialog({
  svc,
  open,
  onClose,
}: {
  svc: ServiceView;
  open: boolean;
  onClose: () => void;
}) {
  const actions = useActions();
  const { status } = useStatus();
  const [displayName, setDisplayName] = useState(svc.spec.display_name ?? "");
  const [group, setGroup] = useState(svc.spec.group ?? "");
  const [hidden, setHidden] = useState(Boolean(svc.spec.hidden));
  const [primaryDomain, setPrimaryDomain] = useState(svc.spec.primary_domain ?? "");
  const domainChoices = serviceRegularRoutes(status, svc).filter(isSelectablePrimaryRoute);

  useEffect(() => {
    if (!open) return;
    setDisplayName(svc.spec.display_name ?? "");
    setGroup(svc.spec.group ?? "");
    setHidden(Boolean(svc.spec.hidden));
    setPrimaryDomain(svc.spec.primary_domain ?? "");
  }, [open, svc.spec.display_name, svc.spec.group, svc.spec.hidden, svc.spec.primary_domain]);

  const submit = () => {
    onClose();
    actions.plan({
      title: `修改 ${svc.name} 的展示信息`,
      changes: [
        {
          op: "upsert_service",
          name: svc.name,
          spec: {
            ...svc.spec,
            display_name: displayName.trim() || undefined,
            group: group.trim() || undefined,
            hidden: hidden || undefined,
            primary_domain: primaryDomain.trim() || undefined,
          },
        },
      ],
    });
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined} className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>改名与分组 · {svc.name}</DialogTitle>
        </DialogHeader>
        <div className="grid gap-3 text-body">
          <Field label="展示名称" htmlFor="svc-quick-display">
            <Input
              id="svc-quick-display"
              value={displayName}
              placeholder={svc.name}
              onChange={(e) => setDisplayName(e.target.value)}
            />
          </Field>
          <Field label="服务组" htmlFor="svc-quick-group">
            <Input
              id="svc-quick-group"
              value={group}
              placeholder="例如 core / apps，留空取消分组"
              onChange={(e) => setGroup(e.target.value)}
            />
          </Field>
          {(domainChoices.length > 1 || Boolean(primaryDomain)) && (
            <Field label="主域名" htmlFor="svc-quick-primary-domain">
              <AppSelect
                id="svc-quick-primary-domain"
                ariaLabel="主域名"
                value={primaryDomain || "__none__"}
                onValueChange={(v) => setPrimaryDomain(v === "__none__" ? "" : v)}
                options={[
                  { value: "__none__", label: "默认（首个域名）" },
                  ...domainChoices.map((r) => ({
                    value: r.spec.hostname,
                    label: r.spec.hostname,
                  })),
                ]}
              />
            </Field>
          )}
          <label className="flex items-center gap-2 text-body cursor-pointer">
            <Checkbox
              checked={hidden}
              onCheckedChange={(v) => setHidden(v === true)}
            />
            在首页默认折叠隐藏
          </label>
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" onClick={onClose}>
            取消
          </Button>
          <Button type="button" onClick={submit}>
            预览改动
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function ServiceDeployHookDialog({
  svc,
  open,
  onClose,
}: {
  svc: ServiceView;
  open: boolean;
  onClose: () => void;
}) {
  const path = `/api/services/${encodeURIComponent(svc.name)}/deploy-hook`;
  const { data, error, refresh } = usePoll<DeployHookView>(
    open ? path : null,
    15000,
  );
  const { data: secrets } = usePoll<SecretView[]>(
    open ? "/api/secrets" : null,
    60000,
  );

  const [enabled, setEnabled] = useState(true);
  const [secret, setSecret] = useState("__none__");
  const [rotate, setRotate] = useState(false);
  const [releasedUrl, setReleasedUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!data) return;
    setEnabled(data.configured ? data.enabled : true);
    setSecret(data.secret || "__none__");
    setRotate(false);
  }, [data]);

  useEffect(() => {
    if (!open) setReleasedUrl(null);
  }, [open]);

  const eligibleSecrets = (secrets ?? []).filter(
    (s) =>
      !/^(WHARF_|OIDC_|ACME_DNS_|NOTIFY_URL_|PUBSVC_)/.test(s.name) &&
      (!s.allowed_services?.length || s.allowed_services.includes(svc.name)),
  );

  const save = async () => {
    setBusy(true);
    try {
      const nextSecret = secret === "__none__" ? "" : secret;
      const res = await api.put<DeployHookView>(path, {
        enabled,
        rotate,
        secret: nextSecret,
      });
      if (res.url) setReleasedUrl(res.url);
      setRotate(false);
      refresh();
      toast.success("已更新部署 Webhook");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    setBusy(true);
    try {
      await api.del(path);
      setReleasedUrl(null);
      refresh();
      toast.success("已删除部署 Webhook");
      onClose();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>部署 Webhook · {svc.name}</DialogTitle>
        </DialogHeader>
        {!data && !error ? (
          <Skeleton className="h-36 rounded-lg" />
        ) : error ? (
          <p className="text-body text-destructive">{String(error)}</p>
        ) : (
          <div className="space-y-3 text-body">
            {data?.branch && (
              <div className="text-meta text-muted-foreground">
                跟踪引用：<span className="font-mono text-foreground">{data.branch}</span>
              </div>
            )}
            <label className="flex items-center gap-2 cursor-pointer">
              <Switch checked={enabled} onCheckedChange={setEnabled} />
              <span>启用部署 Webhook</span>
            </label>
            <Field label="签名校验密钥">
              <AppSelect
                ariaLabel="签名密钥"
                value={secret}
                onValueChange={setSecret}
                options={[
                  { value: "__none__", label: "免签名校验" },
                  ...eligibleSecrets.map((s) => ({
                    value: s.name,
                    label: s.name,
                  })),
                ]}
              />
            </Field>
            {data?.configured && (
              <>
                <label className="flex items-center gap-2 cursor-pointer">
                  <Switch checked={rotate} onCheckedChange={setRotate} />
                  <span>轮换触发地址（旧地址将立即失效）</span>
                </label>
                {data.url_preview && !releasedUrl && (
                  <Field label="当前触发地址（脱敏）">
                    <Input readOnly className="font-mono text-xs" value={data.url_preview} />
                  </Field>
                )}
              </>
            )}
            {releasedUrl && (
              <Field label="完整触发地址（仅本次显示，请立即保存）">
                <div className="flex items-center gap-2">
                  <Input readOnly className="font-mono text-xs" value={releasedUrl} />
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      navigator.clipboard?.writeText(releasedUrl);
                      toast.success("已复制地址");
                    }}
                  >
                    复制
                  </Button>
                </div>
              </Field>
            )}
            {data?.last_triggered_at && (
              <div className="rounded-md border bg-muted/30 p-2.5 text-meta text-muted-foreground">
                最近触发：{ago(data.last_triggered_at)}
                {data.last_status ? ` · ${data.last_status}` : ""}
                {data.last_commit ? ` · ${data.last_commit.slice(0, 8)}` : ""}
                {data.last_error ? ` · ${data.last_error}` : ""}
              </div>
            )}
          </div>
        )}
        <DialogFooter className="sm:justify-between">
          <div>
            {data?.configured && (
              <Button
                type="button"
                variant="destructive"
                size="sm"
                disabled={busy}
                onClick={remove}
              >
                删除 Webhook
              </Button>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" size="sm" onClick={onClose}>
              关闭
            </Button>
            <Button type="button" size="sm" disabled={busy || !data} onClick={save}>
              {busy ? "保存中…" : data?.configured ? "保存改动" : "生成 Webhook"}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function ServiceRepairDialog({
  svc,
  open,
  onClose,
}: {
  svc: ServiceView;
  open: boolean;
  onClose: () => void;
}) {
  const path = `/api/services/${encodeURIComponent(svc.name)}/repair`;
  const { data, error, refresh } = usePoll<RepairView>(
    open ? path : null,
    5000,
  );
  const [command, setCommand] = useState("");
  const [timeoutSecs, setTimeoutSecs] = useState("60");
  const [busy, setBusy] = useState(false);
  const [output, setOutput] = useState<{
    stdout?: string;
    stderr?: string;
    exit_code: number;
  } | null>(null);

  const active =
    data?.phase === "repair" || data?.phase === "repair_starting";

  const callRepair = async (
    body:
      | { action: "start" }
      | { action: "exit" }
      | { action: "exec"; command: string; timeout_secs?: number },
  ) => {
    setBusy(true);
    try {
      const res = await api.post<RepairView>(path, body);
      if (res.execution) setOutput(res.execution);
      refresh();
      if (body.action === "start") toast.success("已进入修复模式");
      if (body.action === "exit") toast.success("已退出修复模式");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined} className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>服务修复会话 · {svc.name}</DialogTitle>
        </DialogHeader>
        {!data && !error ? (
          <Skeleton className="h-32 rounded-lg" />
        ) : error ? (
          <p className="text-body text-destructive">{String(error)}</p>
        ) : (
          <div className="space-y-3 text-body">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/30 p-3">
              <div>
                <div className="font-medium">
                  {active ? "修复会话进行中" : "当前未处于修复模式"}
                </div>
                <div className="text-meta text-muted-foreground">
                  {active && data?.expires_ms
                    ? `租约截止 ${new Date(data.expires_ms).toLocaleTimeString("zh-CN")}`
                    : "仅在服务已停止且托管数据可独占时可启动修复"}
                </div>
              </div>
              {active ? (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() => callRepair({ action: "exit" })}
                >
                  退出修复
                </Button>
              ) : (
                <Button
                  type="button"
                  size="sm"
                  disabled={busy || !svc.spec.stopped}
                  onClick={() => callRepair({ action: "start" })}
                >
                  进入修复模式
                </Button>
              )}
            </div>

            {active && (
              <>
                <Field label="在修复环境中执行命令" htmlFor="svc-repair-cmd">
                  <Textarea
                    id="svc-repair-cmd"
                    className="min-h-20 font-mono text-xs"
                    placeholder="ls -la /data"
                    value={command}
                    onChange={(e) => setCommand(e.target.value)}
                  />
                </Field>
                <div className="flex items-end gap-2">
                  <div className="w-28">
                    <Field label="超时（秒）" htmlFor="svc-repair-timeout">
                      <Input
                        id="svc-repair-timeout"
                        type="number"
                        min={1}
                        max={600}
                        value={timeoutSecs}
                        onChange={(e) => setTimeoutSecs(e.target.value)}
                      />
                    </Field>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    disabled={busy || !command.trim()}
                    onClick={() =>
                      callRepair({
                        action: "exec",
                        command: command.trim(),
                        timeout_secs: Math.max(1, Number(timeoutSecs) || 60),
                      })
                    }
                  >
                    执行命令
                  </Button>
                </div>
                {output && (
                  <pre className="max-h-56 overflow-auto rounded-lg border bg-terminal p-3 font-mono text-xs text-terminal-foreground whitespace-pre-wrap break-all">
                    {`exit ${output.exit_code}\n`}
                    {output.stdout || ""}
                    {output.stderr ? `\n[stderr]\n${output.stderr}` : ""}
                  </pre>
                )}
              </>
            )}
          </div>
        )}
        <DialogFooter>
          <Button type="button" variant="outline" size="sm" onClick={onClose}>
            关闭
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
