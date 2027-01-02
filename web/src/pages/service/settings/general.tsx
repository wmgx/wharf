import { FORM_SECTION } from "@/components/AnchorSettingsLayout";
import { AppSelect } from "@/components/AppSelect";
import { SectionTitle } from "@/components/common";
import { Field, Line, monoInput } from "@/components/fields";
import { Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { isSelectablePrimaryRoute, serviceRegularRoutes } from "@/lib/serviceDomains";
import { cn } from "@/lib/utils";
import type { ServiceSpec, ServiceView, Status } from "@/types";
import type { Actions } from "@/components/actions";

export const BasicSection = ({
  svc, draft, set, status,
}: {
  svc: ServiceView;
  draft: ServiceSpec;
  set: (p: Partial<ServiceSpec>) => void;
  status: Status | null;
}) => (
  <section id="svc-sec-basic" className={FORM_SECTION}>
    <SectionTitle>基础信息</SectionTitle>
    <Panel className="divide-y text-body">
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-5">
        <Field label="展示名称" htmlFor="svc-display-name">
          <Input
            id="svc-display-name"
            className="h-8 text-body"
            placeholder={svc.name}
            value={draft.display_name ?? ""}
            onChange={(e) =>
              set({ display_name: e.target.value || undefined })
            }
          />
        </Field>
        <Field label="服务组" htmlFor="svc-group">
          <Input
            id="svc-group"
            className="h-8 text-body"
            placeholder="apps"
            value={draft.group ?? ""}
            onChange={(e) => set({ group: e.target.value || undefined })}
          />
        </Field>
      </div>
      <Line label="在首页默认隐藏">
        <Switch
          checked={Boolean(draft.hidden)}
          onCheckedChange={(v) => set({ hidden: v ? true : undefined })}
          aria-label="在首页默认隐藏"
        />
      </Line>
      {(() => {
        const domainChoices = serviceRegularRoutes(status, svc).filter(isSelectablePrimaryRoute);
        if (domainChoices.length < 2 && !draft.primary_domain) return null;
        return (
          <Line label="主域名">
            <AppSelect
              ariaLabel="主域名"
              className="w-60"
              value={draft.primary_domain ?? "__none__"}
              onValueChange={(v) => set({ primary_domain: v === "__none__" ? undefined : v })}
              options={[
                { value: "__none__", label: "默认（首个域名）" },
                ...domainChoices.map((r) => ({
                  value: r.spec.hostname,
                  label: r.spec.hostname,
                })),
              ]}
            />
          </Line>
        );
      })()}
    </Panel>
  </section>
);

export const AdvancedSection = ({
  draft, set,
}: {
  draft: ServiceSpec;
  set: (p: Partial<ServiceSpec>) => void;
}) => (
  <section id="svc-sec-adv" className={FORM_SECTION}>
    <SectionTitle>高级</SectionTitle>
    <Panel className="divide-y text-body">
      <div className="p-5">
        <Field label="部署前初始化命令（init_cmd）" htmlFor="service-init-cmd">
          <Input
            id="service-init-cmd"
            className={monoInput}
            placeholder="alembic upgrade head"
            value={draft.init_cmd ?? ""}
            onChange={(e) => set({ init_cmd: e.target.value || undefined })}
          />
        </Field>
      </div>
      <Line label="启动等待超时秒数">
        <Input
          id="service-start-timeout"
          type="number"
          min={5}
          placeholder="120"
          className={cn(monoInput, "w-28 text-right")}
          value={draft.start_timeout_secs?.toString() ?? ""}
          onChange={(e) =>
            set({
              start_timeout_secs: e.target.value
                ? Number(e.target.value)
                : undefined,
            })
          }
        />
      </Line>
      <Line label="优雅停机等待秒数">
        <Input
          id="service-stop-grace"
          type="number"
          min={1}
          max={600}
          placeholder="默认"
          className={cn(monoInput, "w-28 text-right")}
          value={draft.stop_grace_secs?.toString() ?? ""}
          onChange={(e) =>
            set({
              stop_grace_secs: e.target.value
                ? Number(e.target.value)
                : undefined,
            })
          }
        />
      </Line>
      <Line label="允许引用自身运行信息">
        <Switch
          checked={Boolean(draft.self_refs)}
          onCheckedChange={(v) => set({ self_refs: v ? true : undefined })}
          aria-label="允许引用自身运行信息"
        />
      </Line>
    </Panel>
  </section>
);

export const DangerSection = ({
  svc, actions,
}: {
  svc: ServiceView;
  actions: Actions;
}) => (
  <section id="svc-sec-danger" className={FORM_SECTION}>
    <SectionTitle>危险操作</SectionTitle>
    <Panel className="border-destructive/30 divide-y text-body">
      <Line label={svc.spec.stopped ? "启动服务" : "停止服务"}>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => actions.setStopped(svc, !svc.spec.stopped)}
        >
          {svc.spec.stopped ? "启动" : "停止"}
        </Button>
      </Line>
      <Line label="迁移到其他服务器">
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => actions.move(svc)}
        >
          迁移
        </Button>
      </Line>
      <Line label="删除服务">
        <Button
          type="button"
          variant="destructive"
          size="sm"
          onClick={() => actions.remove(svc.name)}
        >
          删除
        </Button>
      </Line>
    </Panel>
  </section>
);
