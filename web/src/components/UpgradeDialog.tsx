import { useEffect, useMemo, useState } from "react";
import { UploadIcon } from "lucide-react";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  SOURCE_IMAGE_KEY,
  buildBatchUpgradeItems,
  buildUpgradeChanges,
  type ServiceUpgradeItem,
} from "@/lib/serviceUpdates";
import type { Change, ServiceView, VersionCheck } from "@/types";

export function UpgradeDialog({
  open,
  onOpenChange,
  services,
  updates,
  title,
  onApplied,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  services: ServiceView[];
  updates?: Record<string, VersionCheck> | null;
  title?: string;
  onApplied?: () => void;
}) {
  const actions = useActions();

  const items = useMemo(
    () => (open ? buildBatchUpgradeItems(services, updates) : []),
    [open, services, updates],
  );

  const groups = useMemo(() => {
    const map = new Map<string, { service: string; displayName: string; server?: string; items: ServiceUpgradeItem[] }>();
    for (const item of items) {
      let g = map.get(item.service);
      if (!g) {
        g = {
          service: item.service,
          displayName: item.serviceDisplayName,
          server: item.server,
          items: [],
        };
        map.set(item.service, g);
      }
      g.items.push(item);
    }
    return Array.from(map.values());
  }, [items]);

  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [selectedOpt, setSelectedOpt] = useState<Record<string, string>>({});

  useEffect(() => {
    if (!open) return;
    setChecked(new Set(items.filter((i) => i.defaultChecked).map((i) => i.key)));
    const next: Record<string, string> = {};
    for (const i of items) next[i.key] = i.defaultOption;
    setSelectedOpt(next);
  }, [open, items]);

  const toggleItem = (key: string, next: boolean) => {
    setChecked((prev) => {
      const s = new Set(prev);
      if (next) s.add(key);
      else s.delete(key);
      return s;
    });
  };

  const toggleGroup = (groupItems: ServiceUpgradeItem[], next: boolean) => {
    setChecked((prev) => {
      const s = new Set(prev);
      for (const it of groupItems) {
        if (next) s.add(it.key);
        else s.delete(it.key);
      }
      return s;
    });
  };

  const selectedCount = items.filter((i) => checked.has(i.key)).length;
  const selectedServices = new Set(
    items.filter((i) => checked.has(i.key)).map((i) => i.service),
  );
  const hasMajor = items.some((i) => i.majorOnly);

  const submit = () => {
    const changes = buildUpgradeChanges(items, checked, selectedOpt) as Change[];
    if (!changes.length) return;
    const planTitle =
      selectedServices.size === 1
        ? `升级 ${Array.from(selectedServices)[0]}`
        : `批量升级 ${selectedServices.size} 个服务`;
    onOpenChange(false);
    actions.plan({
      title: title ?? planTitle,
      changes,
      onApplied,
    });
  };

  const dialogTitle =
    title ??
    (groups.length === 1 ? `升级 ${groups[0].displayName}` : `批量升级（${groups.length} 个服务）`);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-xl max-h-[85vh] flex flex-col gap-0 p-0 overflow-hidden">
        <DialogHeader className="px-5 pt-5 pb-3 border-b shrink-0">
          <DialogTitle>{dialogTitle}</DialogTitle>
        </DialogHeader>

        {items.length > 1 && (
          <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-2.5 border-b bg-muted/30 text-meta shrink-0">
            <span className="tabular-nums text-muted-foreground">
              已选 {selectedCount} / {items.length} 项
            </span>
            <div className="flex items-center gap-1.5">
              {hasMajor && (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  onClick={() =>
                    setChecked(new Set(items.filter((i) => i.defaultChecked).map((i) => i.key)))
                  }
                >
                  仅选非大版本
                </Button>
              )}
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => setChecked(new Set(items.map((i) => i.key)))}
              >
                全选
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => setChecked(new Set())}
              >
                清空
              </Button>
            </div>
          </div>
        )}

        <div className="flex-1 min-h-0 overflow-y-auto divide-y">
          {items.length === 0 ? (
            <div className="px-5 py-8 text-center text-body text-muted-foreground">
              当前没有可升级的镜像
            </div>
          ) : (
            groups.map((group) => {
              const allChecked = group.items.every((i) => checked.has(i.key));
              const someChecked = !allChecked && group.items.some((i) => checked.has(i.key));
              return (
                <div key={group.service} className="divide-y">
                  {groups.length > 1 && (
                    <div className="flex items-center justify-between gap-2 px-5 py-2 bg-muted/20 text-body">
                      <label className="flex items-center gap-2.5 min-w-0 cursor-pointer">
                        <Checkbox
                          checked={allChecked ? true : someChecked ? "indeterminate" : false}
                          onCheckedChange={(v) => toggleGroup(group.items, v === true)}
                          aria-label={`选择服务 ${group.displayName}`}
                        />
                        <span className="font-medium truncate">{group.displayName}</span>
                        {group.displayName !== group.service && (
                          <span className="font-mono text-meta text-muted-foreground truncate">
                            {group.service}
                          </span>
                        )}
                      </label>
                      {group.server && (
                        <span className="font-mono text-meta text-muted-foreground shrink-0">
                          {group.server}
                        </span>
                      )}
                    </div>
                  )}

                  {group.items.map((item) => {
                    const isChecked = checked.has(item.key);
                    const curValue = selectedOpt[item.key] ?? item.defaultOption;
                    const curOpt =
                      item.options.find((o) => o.value === curValue) ?? item.options[0];
                    const hasContainers = item.containers.length > 0;
                    return (
                      <div
                        key={item.key}
                        className="flex flex-wrap sm:flex-nowrap items-center justify-between gap-3 px-5 py-3 text-body"
                      >
                        <label className="flex items-start gap-2.5 min-w-0 flex-1 cursor-pointer">
                          <Checkbox
                            className="mt-0.5"
                            checked={isChecked}
                            onCheckedChange={(v) => toggleItem(item.key, v === true)}
                            aria-label={`选择 ${hasContainers ? item.containers.join("/") : item.image}`}
                          />
                          <div className="min-w-0 flex-1">
                            {hasContainers ? (
                              <>
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-medium">{item.containers.join(" / ")}</span>
                                  {curOpt?.major && <Tag tone="danger">大版本</Tag>}
                                </div>
                                <div
                                  className="font-mono text-meta text-muted-foreground truncate"
                                  title={item.image}
                                >
                                  {item.image}
                                </div>
                              </>
                            ) : (
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span
                                  className="font-mono text-meta break-all"
                                  title={item.image}
                                >
                                  {item.image === SOURCE_IMAGE_KEY ? item.serviceDisplayName : item.image}
                                </span>
                                {curOpt?.major && <Tag tone="danger">大版本</Tag>}
                              </div>
                            )}
                          </div>
                        </label>

                        <div className="shrink-0 pl-6 sm:pl-0">
                          {item.options.length === 1 ? (
                            <Tag tone={curOpt.major ? "danger" : "info"}>
                              {curOpt.kind === "refresh" ? curOpt.label : `→ ${curOpt.label}`}
                            </Tag>
                          ) : (
                            <AppSelect
                              ariaLabel={`选择 ${hasContainers ? item.containers.join("/") : item.image} 目标版本`}
                              value={curValue}
                              onValueChange={(v) => {
                                setSelectedOpt((prev) => ({ ...prev, [item.key]: v }));
                                if (!isChecked) toggleItem(item.key, true);
                              }}
                              className="w-44"
                              options={item.options.map((o) => ({
                                value: o.value,
                                label: o.kind === "refresh" ? o.label : `→ ${o.label}`,
                              }))}
                            />
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              );
            })
          )}
        </div>

        <DialogFooter className="px-5 py-3 border-t bg-background shrink-0">
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button
            type="button"
            disabled={selectedCount === 0}
            className="gap-1.5"
            onClick={submit}
          >
            <UploadIcon className="size-3.5" />
            预览计划{selectedCount > 0 ? `（${selectedCount}）` : ""}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
