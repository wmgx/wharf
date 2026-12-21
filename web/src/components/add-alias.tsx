import { useState } from "react";
import { toast } from "sonner";
import { useActions } from "@/components/actions";
import { AuthFields, authReady, saveAuth } from "@/components/basic-auth";
import { DomainChips, Field } from "@/components/fields";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useStatus } from "@/status";
import type { Change, RouteView } from "@/types";

export function AddAlias({ route, open, onClose }: { route: RouteView; open: boolean; onClose: () => void }) {
  const actions = useActions();
  const { status } = useStatus();
  const [hostname, setHostname] = useState("");
  const [user, setUser] = useState("admin");
  const [password, setPassword] = useState("");
  const [setPrimary, setSetPrimary] = useState(false);
  const host = hostname.trim().toLowerCase();
  const original = route.spec.hostname;
  const targetSvc = route.spec.service ? status?.services.find((s) => s.name === route.spec.service) : undefined;
  const canSetPrimary = Boolean(targetSvc && !host.includes("*"));
  const submit = async () => {
    if (route.spec.auth) {
      try {
        await saveAuth(host, user, password);
      } catch (e) {
        toast.error("登录账号保存失败", { description: (e as Error).message });
        return;
      }
    }
    const { expires_at: _, ...rest } = route.spec;
    const planChanges: Change[] = [{ op: "upsert_route", spec: { ...rest, hostname: host } }];
    if (canSetPrimary && setPrimary && targetSvc) {
      planChanges.push({
        op: "upsert_service",
        name: targetSvc.name,
        spec: { ...targetSvc.spec, primary_domain: host },
      });
    }
    actions.plan({ title: `给 ${original} 加别名`, changes: planChanges });
    onClose();
    setHostname("");
    setPassword("");
    setSetPrimary(false);
  };
  return <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
    <DialogContent aria-describedby={undefined}>
      <DialogHeader><DialogTitle>给 {original} 加别名</DialogTitle></DialogHeader>
      <div className="grid gap-4">
        <Field label="域名" htmlFor="alias-hostname">
          <Input id="alias-hostname" autoFocus value={hostname} onChange={(e) => setHostname(e.target.value)} />
          <DomainChips suggestions={[original.startsWith("www.") ? original.slice(4) : `www.${original}`]} onPick={setHostname} />
        </Field>
        {canSetPrimary && (
          <label className="flex cursor-pointer items-center gap-2.5 text-sm">
            <Checkbox checked={setPrimary} onCheckedChange={(v) => setSetPrimary(v === true)} />
            设为主域名
          </label>
        )}
        {route.spec.auth && <AuthFields user={user} password={password} onUser={setUser} onPassword={setPassword} />}
      </div>
      <DialogFooter>
        <Button variant="ghost" onClick={onClose}>取消</Button>
        <Button disabled={!host || host === original || (!!route.spec.auth && !authReady(user, password))} onClick={submit}>预览改动</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}
