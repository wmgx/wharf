import { PlusIcon, RefreshCwIcon, WebhookIcon } from "lucide-react";
import { FORM_SECTION } from "@/components/AnchorSettingsLayout";
import { CodeBlock } from "@/components/CodeHighlight";
import { ErrorNote } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/fields";
import { Facts } from "@/components/kit";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import type { EventWebhookView } from "@/types";

export type WebhookDraft = {
  name: string;
  url: string;
  kinds: string;
  secret: string;
  enabled: boolean;
  fresh: boolean;
};

export const WebhookPanel = ({
  hooks,
  hookError,
  setHookModal,
  setSelectedHook,
}: {
  hooks: EventWebhookView[] | null;
  hookError: unknown;
  setHookModal: (draft: WebhookDraft | null) => void;
  setSelectedHook: (hook: EventWebhookView) => void;
}) => (
  <section id="sys-sec-webhooks" className={FORM_SECTION}>
    <Card className="gap-0">
      <CardHeader className="px-4 pt-4 pb-3 flex flex-row items-center justify-between gap-2">
        <CardTitle className="text-body font-medium">
          事件推送（{hooks?.length ?? 0}）
        </CardTitle>
        <Button
          type="button"
          size="sm"
          onClick={() =>
            setHookModal({
              name: "",
              url: "",
              kinds: "",
              secret: "",
              enabled: true,
              fresh: true,
            })
          }
        >
          <PlusIcon className="size-3.5" />
          添加 Webhook
        </Button>
      </CardHeader>
      <CardContent className="p-0 border-t">
        <ErrorNote error={hookError} />
        <DataTable
          rows={hooks ?? []}
          rowKey={(h) => h.name}
          onRowClick={(h) => setSelectedHook(h)}
          empty={<EmptyState title="暂无事件 Webhook" />}
          cols={[
            {
              key: "name",
              header: "名称",
              cell: (h) => (
                <div className="flex items-center gap-2 font-mono font-medium">
                  <WebhookIcon className="size-3.5 text-muted-foreground" />
                  {h.name}
                </div>
              ),
            },
            { key: "url", header: "目标", cell: (h) => <span className="font-mono text-xs break-all">{h.url}</span> },
            {
              key: "status",
              header: "状态",
              bare: true,
              cell: (h) => (
                <StatusBadge
                  tone={!h.enabled ? "idle" : h.last_error ? "error" : "ok"}
                  text={!h.enabled ? "停用" : h.last_error ? "失败" : "启用"}
                />
              ),
            },
          ]}
        />
      </CardContent>
    </Card>
  </section>
);

export const PrometheusPanel = ({
  promLoading,
  loadProm,
  promText,
}: {
  promLoading: boolean;
  loadProm: () => Promise<void>;
  promText: string;
}) => (
  <section id="sys-sec-prom" className={FORM_SECTION}>
    <Card className="gap-0">
      <CardHeader className="px-4 pt-4 pb-3 flex flex-row items-center justify-between gap-2">
        <CardTitle className="text-body font-medium">Prometheus 指标预览（/api/metrics/prometheus）</CardTitle>
        <Button type="button" variant="outline" size="xs" disabled={promLoading} onClick={() => void loadProm()}>
          <RefreshCwIcon className={promLoading ? "size-3 animate-spin" : "size-3"} />
          刷新
        </Button>
      </CardHeader>
      <CardContent className="px-4 pb-4">
        <CodeBlock lang="plain" code={promText || "# 加载中…"} maxHeightClass="max-h-48" />
      </CardContent>
    </Card>
  </section>
);

export const WebhookSheet = ({
  selectedHook,
  setSelectedHook,
  removeHook,
  testHook,
}: {
  selectedHook: EventWebhookView | null;
  setSelectedHook: (hook: EventWebhookView | null) => void;
  removeHook: (name: string) => Promise<void>;
  testHook: (name: string) => Promise<void>;
}) => (
  <Sheet open={Boolean(selectedHook)} onOpenChange={(o) => !o && setSelectedHook(null)}>
    <SheetContent className="w-full sm:max-w-md flex flex-col gap-0 p-0">
      {selectedHook && (
        <>
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle className="font-mono pr-6">{selectedHook.name}</SheetTitle>
          </SheetHeader>
          <div className="flex-1 overflow-y-auto px-5 py-4">
            <Facts
              items={[
                ["目标 URL", <span className="font-mono text-xs break-all">{selectedHook.url}</span>],
                [
                  "状态",
                  <StatusBadge
                    tone={!selectedHook.enabled ? "idle" : selectedHook.last_error ? "error" : "ok"}
                    text={!selectedHook.enabled ? "停用" : selectedHook.last_error ? "失败" : "启用"}
                  />,
                ],
                ["最近错误", selectedHook.last_error],
              ]}
            />
          </div>
          <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between">
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={() => {
                const n = selectedHook.name;
                setSelectedHook(null);
                void removeHook(n);
              }}
            >
              删除订阅
            </Button>
            <Button
              type="button"
              size="sm"
              onClick={() => {
                const n = selectedHook.name;
                setSelectedHook(null);
                void testHook(n);
              }}
            >
              发送测试
            </Button>
          </SheetFooter>
        </>
      )}
    </SheetContent>
  </Sheet>
);

export const WebhookDialog = ({
  hookModal,
  setHookModal,
  hookBusy,
  saveHook,
}: {
  hookModal: WebhookDraft | null;
  setHookModal: (draft: WebhookDraft | null) => void;
  hookBusy: boolean;
  saveHook: () => Promise<void>;
}) => (
  <Dialog open={Boolean(hookModal)} onOpenChange={(o) => !o && setHookModal(null)}>
    <DialogContent className="sm:max-w-md">
      <DialogHeader>
        <DialogTitle>配置事件 Webhook</DialogTitle>
      </DialogHeader>
      {hookModal && (
        <div className="space-y-3 text-sm">
          <Field label="名称" htmlFor="wh-name">
            <Input
              id="wh-name"
              disabled={!hookModal.fresh}
              value={hookModal.name}
              onChange={(e) => setHookModal({ ...hookModal, name: e.target.value })}
              className="font-mono"
            />
          </Field>
          <Field label="接收地址 (URL)" htmlFor="wh-url">
            <Input
              id="wh-url"
              value={hookModal.url}
              onChange={(e) => setHookModal({ ...hookModal, url: e.target.value })}
              placeholder="https://example.com/webhook"
              className="font-mono"
            />
          </Field>
          <Field label="事件类型过滤（逗号分隔，空表示全部）" htmlFor="wh-kinds">
            <Input
              id="wh-kinds"
              value={hookModal.kinds}
              onChange={(e) => setHookModal({ ...hookModal, kinds: e.target.value })}
              placeholder="apply.*,alert.*"
              className="font-mono"
            />
          </Field>
          <Field label="签名密钥（可选）" htmlFor="wh-sec">
            <Input
              id="wh-sec"
              type="password"
              value={hookModal.secret}
              onChange={(e) => setHookModal({ ...hookModal, secret: e.target.value })}
            />
          </Field>
          <label className="flex items-center gap-2 text-xs">
            <Checkbox
              checked={hookModal.enabled}
              onCheckedChange={(v) => setHookModal({ ...hookModal, enabled: v === true })}
            />
            启用投递
          </label>
        </div>
      )}
      <DialogFooter>
        <Button type="button" variant="outline" size="sm" onClick={() => setHookModal(null)}>
          取消
        </Button>
        <Button type="button" size="sm" disabled={hookBusy} onClick={() => void saveHook()}>
          {hookBusy ? "保存中…" : "保存"}
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
);
