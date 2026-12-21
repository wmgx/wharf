import { useState } from "react";
import { useActions } from "@/components/actions";
import { AuthFields, authReady, saveAuth } from "@/components/basic-auth";
import { toast } from "sonner";
import { EntryField, useEntry } from "@/components/entry";
import { DomainChips, Field, Picker } from "@/components/fields";
import { TargetFields, targetError, type Target } from "@/components/target-fields";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { isSelectablePrimaryRoute, serviceRegularRoutes } from "@/lib/serviceDomains";
import { useStatus } from "@/status";
import type { Change } from "@/types";

/** 加域名。给了 service 就固定给它加；不给时先选服务（域名页用）。 */
export function AddRoute({ service: fixed, open, onClose, onRedirect }: { service?: string; open: boolean; onClose: () => void; onRedirect?: () => void }) {
  const { status } = useStatus();
  const actions = useActions();
  const [hostname, setHostname] = useState("");
  const [target, setTarget] = useState<Target>({ kind: "service", service: fixed ?? "" });
  const [touched, setTouched] = useState(false);
  const services = status?.services ?? [];
  // 固定服务时只选端口；服务换了（同一个对话框用于别的服务）按新服务算。
  const picked: Target = fixed ? { kind: "service", service: fixed, port: target.kind === "service" && target.service === fixed ? target.port : undefined } : target;
  const service = picked.kind === "service" ? picked.service : "";
  const ports = (services.find((s) => s.name === service)?.spec.ports ?? []).filter((p) => !p.udp);
  const current: Target = picked.kind === "service" && ports.length > 1 && !picked.port ? { ...picked, port: ports[0].name } : picked;
  const targetSvc = services.find((s) => s.name === service);
  const existingRouteCount = targetSvc
    ? serviceRegularRoutes(status, targetSvc).filter(isSelectablePrimaryRoute).length
    : 0;
  const server = targetSvc?.spec.server ?? "";
  const entry = useEntry(server);
  const [protection, setProtection] = useState("gate");
  const [tunnel, setTunnel] = useState(false);
  const [internalWanted, setInternal] = useState(false);
  const [setPrimary, setSetPrimary] = useState(false);
  const canSetPrimary = Boolean(targetSvc && existingRouteCount > 0 && !hostname.trim().includes("*"));
  const internal = internalWanted && !entry.tunnel;
  const auth = protection === "basic" && !entry.tunnel;
  const [user, setUser] = useState("admin");
  const [password, setPassword] = useState("");
  const suffixes = [...new Set(status?.routes.map((r) => r.spec.hostname.split(".").slice(1).join(".")).filter(Boolean))];
  const submit = async () => {
    const host = hostname.trim().toLowerCase();
    if (auth) {
      try {
        await saveAuth(host, user, password);
      } catch (e) {
        toast.error("登录账号保存失败", { description: (e as Error).message });
        return;
      }
    }
    setPassword("");
    onClose();
    setHostname("");
    setTarget({ kind: "service", service: fixed ?? "" });
    setTouched(false);
    setProtection("gate");
    setTunnel(false);
    setInternal(false);
    setSetPrimary(false);
    const { gateway, changes } = entry.resolve();
    const nextChanges: Change[] = [
      ...changes,
      { op: "upsert_route", spec: { hostname: host, ...(current.kind === "service" ? { service: current.service, port: current.port } : { service: "", upstream: current.upstream.trim() }), gateway, internal: internal || undefined, auth: auth || undefined, sso: protection === "gate" && !entry.tunnel ? { mode: "gate" } : undefined, link: tunnel ? "tunnel" : undefined } },
    ];
    if (canSetPrimary && setPrimary && targetSvc) {
      nextChanges.push({
        op: "upsert_service",
        name: targetSvc.name,
        spec: { ...targetSvc.spec, primary_domain: host },
      });
    }
    actions.plan({
      title: "加域名",
      changes: nextChanges,
    });
  };
  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle>{fixed ? `给 ${fixed} 加域名` : "加域名"}</DialogTitle>
        </DialogHeader>
        <div className="grid gap-4">
          <TargetFields value={current} onChange={(t) => { setTarget(t); setTouched(true); }} services={services} idPrefix="route" fixedService={fixed} touched={touched} />
          <Field label="域名" htmlFor="hostname">
            <Input id="hostname" autoFocus value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="app.example.com" />
            {!hostname && service && <DomainChips suggestions={suffixes.map((s) => `${service}.${s}`)} onPick={setHostname} />}
          </Field>
          <EntryField entry={entry} />
          {entry.tunnel ? <p className="text-sm text-muted-foreground">隧道入口暂不支持访问保护</p> : <Field label="访问保护"><Picker value={protection} onChange={setProtection} options={[{ value: "gate", label: "门禁（用 Wharf 登录，推荐）" }, { value: "basic", label: "账号密码" }, { value: "none", label: "不保护" }]} /></Field>}
          {auth && <AuthFields user={user} password={password} onUser={setUser} onPassword={setPassword} />}
            <label className={`mt-3 flex items-center gap-2.5 text-sm ${entry.tunnel ? "text-muted-foreground" : "cursor-pointer"}`}>
              <Checkbox checked={internal} disabled={entry.tunnel} onCheckedChange={(v) => setInternal(v === true)} />
              只在内网访问
              {entry.tunnel && <span className="text-xs text-muted-foreground">隧道入口不支持</span>}
            </label>
          {canSetPrimary && (
            <label className="flex cursor-pointer items-center gap-2.5 text-sm">
              <Checkbox checked={setPrimary} onCheckedChange={(v) => setSetPrimary(v === true)} />
              设为主域名
            </label>
          )}
          <details>
            <summary className="cursor-pointer text-sm text-muted-foreground">更多</summary>
            <label className="mt-3 flex cursor-pointer items-center gap-2.5 text-sm">
              <Checkbox checked={tunnel} onCheckedChange={(v) => setTunnel(v === true)} />
              总是走反向隧道
              <span className="text-xs text-muted-foreground">默认自动：能直连就直连</span>
            </label>

          </details>
        </div>
        <DialogFooter className={onRedirect ? "sm:justify-between" : undefined}>
          {onRedirect && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-muted-foreground mr-auto"
              onClick={() => {
                onClose();
                onRedirect();
              }}
            >
              改为加跳转…
            </Button>
          )}
          <div className="flex items-center gap-2">
            <Button variant="ghost" onClick={onClose}>
              取消
            </Button>
            <Button disabled={!!targetError(current, services) || !hostname.trim() || !entry.ready || (auth && !authReady(user, password))} onClick={submit}>
              预览改动
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

