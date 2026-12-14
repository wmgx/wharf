import { useMemo, useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { Field, Segmented } from "@/components/fields";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { toName } from "@/lib/serviceFields";
import { useStatus } from "@/status";
import type { PublicServiceView, VarView } from "@/types";

type PubKind = "postgres" | "redis" | "s3" | "smtp" | "llm";
type SourceMode = "service" | "external";

const KIND_OPTIONS: [PubKind, string][] = [
  ["postgres", "Postgres"],
  ["redis", "Redis"],
  ["s3", "S3 存储"],
  ["smtp", "SMTP 邮件"],
  ["llm", "LLM 出口"],
];

export function NewPublicServiceDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated?: (pub: PublicServiceView) => void;
}) {
  const { status } = useStatus();
  const { data: secrets } = usePoll<VarView[]>(open ? "/api/secrets" : null, 60000);
  const services = status?.services ?? [];

  const [kind, setKind] = useState<PubKind>("postgres");
  const [name, setName] = useState("");
  const [sourceMode, setSourceMode] = useState<SourceMode>("service");
  const [service, setService] = useState(services[0]?.name ?? "");
  const [port, setPort] = useState("");
  const [note, setNote] = useState("");

  // Postgres
  const [pgUser, setPgUser] = useState("postgres");
  const [pgDb, setPgDb] = useState("postgres");
  const [pgPrefix, setPgPrefix] = useState("wharf_");
  const [pgPassSecret, setPgPassSecret] = useState("");

  // Redis
  const [redisUser, setRedisUser] = useState("");
  const [redisPassSecret, setRedisPassSecret] = useState("");

  // S3
  const [s3Endpoint, setS3Endpoint] = useState("");
  const [s3Region, setS3Region] = useState("us-east-1");
  const [s3Prefix, setS3Prefix] = useState("wharf-");
  const [s3AkSecret, setS3AkSecret] = useState("");
  const [s3SkSecret, setS3SkSecret] = useState("");

  // SMTP
  const [smtpHost, setSmtpHost] = useState("");
  const [smtpPort, setSmtpPort] = useState("587");
  const [smtpFromDomain, setSmtpFromDomain] = useState("");
  const [smtpUsername, setSmtpUsername] = useState("");
  const [smtpPassSecret, setSmtpPassSecret] = useState("");

  // LLM
  const [llmEndpoint, setLlmEndpoint] = useState("");
  const [llmMode, setLlmMode] = useState<"litellm" | "one_api">("litellm");
  const [llmTokenSecret, setLlmTokenSecret] = useState("");

  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState("");

  const availableSecrets = useMemo(
    () =>
      (secrets ?? [])
        .filter((s) => !s.name.startsWith("PUBSVC_"))
        .map((s) => ({ value: s.name, label: s.name })),
    [secrets],
  );
  const secretOptions = useMemo(
    () => [{ value: "__none__", label: "不指定密钥" }, ...availableSecrets],
    [availableSecrets],
  );
  const requiredSecretOptions = availableSecrets;

  const pickedService = services.find((s) => s.name === (service || services[0]?.name));
  const portOptions = useMemo(
    () => [
      { value: "__auto__", label: "默认端口" },
      ...(pickedService?.spec.ports ?? []).map((p) => ({
        value: p.name,
        label: `${p.name} (${p.container ?? p.host ?? "-"})`,
      })),
    ],
    [pickedService],
  );

  const serviceOnlyKind = kind === "postgres" || kind === "redis";
  const effectiveSourceMode: SourceMode = serviceOnlyKind ? "service" : sourceMode;

  const submit = async () => {
    setFormError("");
    const clean = toName(name);
    if (!clean) {
      const msg = "请填写有效的公共服务名称（小写字母、数字和短横线）";
      setFormError(msg);
      toast.error(msg);
      return;
    }
    const targetService = service || services[0]?.name || "";
    if (effectiveSourceMode === "service" && !targetService) {
      const msg = "请选择一个已有 Wharf 服务作为提供方";
      setFormError(msg);
      toast.error(msg);
      return;
    }

    let config: Record<string, unknown>;
    if (kind === "postgres") {
      config = {
        kind: "postgres",
        admin_user: pgUser.trim() || "postgres",
        admin_db: pgDb.trim() || "postgres",
        db_prefix: pgPrefix.trim() || "wharf_",
        ...(pgPassSecret && pgPassSecret !== "__none__" ? { admin_password_secret: pgPassSecret } : {}),
      };
    } else if (kind === "redis") {
      config = {
        kind: "redis",
        ...(redisUser.trim() ? { admin_user: redisUser.trim() } : {}),
        ...(redisPassSecret && redisPassSecret !== "__none__" ? { admin_password_secret: redisPassSecret } : {}),
      };
    } else if (kind === "s3") {
      if (effectiveSourceMode === "external" && !s3Endpoint.trim()) {
        const msg = "外部 S3 提供方需填写 Endpoint 地址";
        setFormError(msg);
        toast.error(msg);
        return;
      }
      if (!s3AkSecret || s3AkSecret === "__none__" || !s3SkSecret || s3SkSecret === "__none__") {
        const msg = "S3（SigV4 模式）必须指定 Access Key 密钥与 Secret Key 密钥名称";
        setFormError(msg);
        toast.error(msg);
        return;
      }
      config = {
        kind: "s3",
        ...(s3Endpoint.trim() ? { endpoint: s3Endpoint.trim() } : {}),
        region: s3Region.trim() || "us-east-1",
        bucket_prefix: s3Prefix.trim() || "wharf-",
        access_key_secret: s3AkSecret,
        secret_key_secret: s3SkSecret,
      };
    } else if (kind === "smtp") {
      if (effectiveSourceMode === "external" && !smtpHost.trim()) {
        const msg = "外部 SMTP 提供方需填写 Host";
        setFormError(msg);
        toast.error(msg);
        return;
      }
      const parsedPort = smtpPort.trim() ? Number(smtpPort.trim()) : undefined;
      config = {
        kind: "smtp",
        ...(smtpHost.trim() ? { host: smtpHost.trim() } : {}),
        ...(parsedPort && Number.isInteger(parsedPort) ? { port: parsedPort } : {}),
        ...(smtpFromDomain.trim() ? { from_domain: smtpFromDomain.trim() } : {}),
        ...(smtpUsername.trim() ? { username: smtpUsername.trim() } : {}),
        ...(smtpPassSecret && smtpPassSecret !== "__none__" ? { password_secret: smtpPassSecret } : {}),
      };
    } else {
      if (!llmTokenSecret || llmTokenSecret === "__none__") {
        const msg = "LLM 提供方需选择管理员 Token 密钥名";
        setFormError(msg);
        toast.error(msg);
        return;
      }
      if (effectiveSourceMode === "external" && !llmEndpoint.trim()) {
        const msg = "外部 LLM 提供方需填写 Endpoint 地址";
        setFormError(msg);
        toast.error(msg);
        return;
      }
      config = {
        kind: "llm",
        admin_mode: llmMode,
        admin_token_secret: llmTokenSecret,
        ...(llmEndpoint.trim() ? { endpoint: llmEndpoint.trim() } : {}),
      };
    }

    setBusy(true);
    try {
      const created = await api.post<PublicServiceView>("/api/public-services", {
        name: clean,
        source:
          effectiveSourceMode === "service"
            ? {
                type: "service",
                service: targetService,
                ...(port && port !== "__auto__" ? { port } : {}),
              }
            : { type: "external" },
        config,
        note: note.trim(),
      });
      toast.success(`已登记公共服务 ${created.name}`);
      onCreated?.(created);
      onOpenChange(false);
    } catch (e) {
      toast.error(`登记公共服务失败`, { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent aria-describedby={undefined} className="flex max-h-[min(86dvh,42rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-xl">
        <DialogHeader className="shrink-0 border-b px-5 py-3 pr-12 text-left">
          <DialogTitle>登记公共服务</DialogTitle>
        </DialogHeader>
        <DialogBody className="space-y-4 overflow-y-auto px-5 py-4 text-body">
          <div className="space-y-2">
            <span className="text-sm font-medium">服务类型</span>
            <div className="overflow-x-auto no-scrollbar">
              <Segmented<PubKind>
                value={kind}
                options={KIND_OPTIONS}
                onChange={(next) => {
                  setKind(next);
                  setFormError("");
                }}
              />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="提供方标识" htmlFor="new-pub-name">
              <Input
                id="new-pub-name"
                className="font-mono"
                placeholder={`例如 shared-${kind}`}
                value={name}
                onChange={(e) => setName(toName(e.target.value))}
              />
            </Field>
            <Field label="提供方来源">
              {serviceOnlyKind ? (
                <div className="h-9 flex items-center rounded-md border bg-muted/40 px-3 text-meta text-muted-foreground">
                  Wharf 服务实例
                </div>
              ) : (
                <Segmented<SourceMode>
                  value={effectiveSourceMode}
                  options={[
                    ["service", "Wharf 服务"],
                    ["external", "外部托管"],
                  ]}
                  onChange={setSourceMode}
                />
              )}
            </Field>
          </div>

          {effectiveSourceMode === "service" && (
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="关联服务">
                <AppSelect
                  ariaLabel="关联服务"
                  searchable
                  placeholder={services.length ? "选择服务" : "暂无服务"}
                  value={service || services[0]?.name || ""}
                  onValueChange={(v) => {
                    setService(v);
                    setPort("");
                  }}
                  options={services.map((s) => ({
                    value: s.name,
                    label: s.name,
                    hint: s.spec.server,
                  }))}
                />
              </Field>
              <Field label="端口名">
                <AppSelect
                  ariaLabel="端口名"
                  value={port || "__auto__"}
                  onValueChange={(v) => setPort(v === "__auto__" ? "" : v)}
                  options={portOptions}
                />
              </Field>
            </div>
          )}

          {kind === "postgres" && (
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="管理员用户名">
                <Input className="font-mono" value={pgUser} onChange={(e) => setPgUser(e.target.value)} />
              </Field>
              <Field label="维护库名">
                <Input className="font-mono" value={pgDb} onChange={(e) => setPgDb(e.target.value)} />
              </Field>
              <Field label="子库前缀">
                <Input className="font-mono" value={pgPrefix} onChange={(e) => setPgPrefix(e.target.value)} />
              </Field>
              <Field label="管理员密码密钥（可选）">
                <AppSelect ariaLabel="管理员密码密钥" value={pgPassSecret || "__none__"} onValueChange={setPgPassSecret} options={secretOptions} />
              </Field>
            </div>
          )}

          {kind === "redis" && (
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="管理员用户名（可选）">
                <Input className="font-mono" placeholder="default" value={redisUser} onChange={(e) => setRedisUser(e.target.value)} />
              </Field>
              <Field label="管理员密码密钥（可选）">
                <AppSelect ariaLabel="管理员密码密钥" value={redisPassSecret || "__none__"} onValueChange={setRedisPassSecret} options={secretOptions} />
              </Field>
            </div>
          )}

          {kind === "s3" && (
            <div className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={effectiveSourceMode === "external" ? "Endpoint 地址（必填）" : "Endpoint 覆盖（可选）"}>
                  <Input className="font-mono" placeholder="https://s3.example.com" value={s3Endpoint} onChange={(e) => { setS3Endpoint(e.target.value); setFormError(""); }} />
                </Field>
                <Field label="Region">
                  <Input className="font-mono" value={s3Region} onChange={(e) => setS3Region(e.target.value)} />
                </Field>
                <Field label="桶名前缀">
                  <Input className="font-mono" value={s3Prefix} onChange={(e) => setS3Prefix(e.target.value)} />
                </Field>
                <Field label="Access Key 密钥（必填）">
                  <AppSelect
                    ariaLabel="Access Key 密钥"
                    placeholder={requiredSecretOptions.length ? "选择密钥名" : "请先在「密钥与凭据」新增密钥"}
                    value={s3AkSecret}
                    onValueChange={(v) => { setS3AkSecret(v); setFormError(""); }}
                    options={requiredSecretOptions}
                  />
                </Field>
                <Field label="Secret Key 密钥（必填）">
                  <AppSelect
                    ariaLabel="Secret Key 密钥"
                    placeholder={requiredSecretOptions.length ? "选择密钥名" : "请先在「密钥与凭据」新增密钥"}
                    value={s3SkSecret}
                    onValueChange={(v) => { setS3SkSecret(v); setFormError(""); }}
                    options={requiredSecretOptions}
                  />
                </Field>
              </div>
              <p className="text-xs text-muted-foreground">
                S3（SigV4）须引用已保存的 Access Key / Secret Key 密钥名称，不接收或传输明文凭据。
              </p>
            </div>
          )}

          {kind === "smtp" && (
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label={effectiveSourceMode === "external" ? "SMTP Host" : "Host 覆盖（可选）"}>
                <Input className="font-mono" placeholder="smtp.example.com" value={smtpHost} onChange={(e) => setSmtpHost(e.target.value)} />
              </Field>
              <Field label="SMTP 端口">
                <Input type="number" className="font-mono" value={smtpPort} onChange={(e) => setSmtpPort(e.target.value)} />
              </Field>
              <Field label="默认发信域名（可选）">
                <Input className="font-mono" placeholder="mail.example.com" value={smtpFromDomain} onChange={(e) => setSmtpFromDomain(e.target.value)} />
              </Field>
              <Field label="共享账号用户名（可选）">
                <Input className="font-mono" value={smtpUsername} onChange={(e) => setSmtpUsername(e.target.value)} />
              </Field>
              <Field label="发信密码密钥（可选）">
                <AppSelect ariaLabel="发信密码密钥" value={smtpPassSecret || "__none__"} onValueChange={setSmtpPassSecret} options={secretOptions} />
              </Field>
            </div>
          )}

          {kind === "llm" && (
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="接口类型">
                <AppSelect
                  ariaLabel="接口类型"
                  value={llmMode}
                  onValueChange={(v) => setLlmMode(v as "litellm" | "one_api")}
                  options={[
                    { value: "litellm", label: "LiteLLM Proxy" },
                    { value: "one_api", label: "one-api / New API" },
                  ]}
                />
              </Field>
              <Field label="管理员 Token 密钥（必填）">
                <AppSelect
                  ariaLabel="管理员 Token 密钥"
                  placeholder={requiredSecretOptions.length ? "选择密钥名" : "请先在「密钥与凭据」新增密钥"}
                  value={llmTokenSecret}
                  onValueChange={(v) => { setLlmTokenSecret(v); setFormError(""); }}
                  options={requiredSecretOptions}
                />
              </Field>
              <Field label={effectiveSourceMode === "external" ? "Endpoint 地址" : "Endpoint 覆盖（可选）"}>
                <Input className="font-mono" placeholder="https://llm.example.com" value={llmEndpoint} onChange={(e) => setLlmEndpoint(e.target.value)} />
              </Field>
            </div>
          )}

          <Field label="备注（可选）" htmlFor="new-pub-note">
            <Textarea
              id="new-pub-note"
              rows={2}
              placeholder="用途或隔离说明"
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </Field>
        </DialogBody>
        {formError && (
          <div role="alert" className="mx-5 mb-2 shrink-0 rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs text-destructive">
            {formError}
          </div>
        )}
        <DialogFooter className="shrink-0 flex-row justify-end gap-2 border-t px-5 py-2.5">
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button type="button" disabled={busy} onClick={() => void submit()}>
            {busy ? "登记中…" : "登记"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
