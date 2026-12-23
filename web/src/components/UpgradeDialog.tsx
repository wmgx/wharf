import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { BellOffIcon, Loader2Icon, UploadIcon } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/api";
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
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import {
  SOURCE_IMAGE_KEY,
  buildBatchUpgradeItems,
  buildIgnoredUpgradeEntries,
  buildUpgradeChanges,
  directImageIgnoreScope,
  filterServiceUpdateByIgnore,
  isConfigOnlyServicePlan,
  serviceCheckableImages,
  setContainerImageIgnore,
  setServiceWideIgnore,
  setUpdateIgnoreRule,
  wholeServiceIgnoreScope,
  type IgnoredUpgradeEntry,
  type ServiceUpdateLike,
  type ServiceUpgradeItem,
  type UpdateIgnoreRule,
} from "@/lib/serviceUpdates";
import { useStatus } from "@/status";
import type {
  Change,
  ServiceSpec,
  ServiceView,
  UpdateIgnoreScope,
  VersionCheck,
} from "@/types";

interface IgnoreMenuOption {
  key: string;
  label: string;
  separatorBefore?: boolean;
  onSelect: () => void;
}

/** 弹窗内专用的忽略菜单：挂载到当前 Dialog 容器内，避免被外层 Dialog 的 pointer-events/焦点锁拦截点击。 */
function IgnoreMenu({
  label,
  busy,
  disabled,
  iconOnly,
  ariaLabel,
  items,
}: {
  label?: string;
  busy: boolean;
  disabled: boolean;
  iconOnly?: boolean;
  ariaLabel: string;
  items: IgnoreMenuOption[];
}) {
  const triggerRef = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);

  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        if (disabled) return;
        setOpen(next);
      }}
    >
      <PopoverTrigger asChild>
        <Button
          ref={triggerRef}
          type="button"
          variant="ghost"
          size={iconOnly ? "icon-xs" : "xs"}
          className="text-muted-foreground"
          disabled={disabled}
          aria-label={ariaLabel}
          title={iconOnly ? "忽略更新" : undefined}
        >
          {busy ? (
            <Loader2Icon className={iconOnly ? "size-3.5 animate-spin" : "size-3 animate-spin"} />
          ) : (
            <BellOffIcon className={iconOnly ? "size-3.5" : "size-3"} />
          )}
          {!iconOnly && label}
        </Button>
      </PopoverTrigger>
      <PopoverContent
        container={triggerRef.current?.closest<HTMLElement>('[role="dialog"]')}
        align="end"
        sideOffset={4}
        className="w-auto min-w-36 p-1 pointer-events-auto"
      >
        <div role="menu" className="flex flex-col">
          {items.map((item) => (
            <Fragment key={item.key}>
              {item.separatorBefore && <div className="my-1 -mx-1 h-px bg-border" />}
              <button
                type="button"
                role="menuitem"
                className="flex w-full items-center rounded-sm px-2.5 py-1.5 text-left text-sm text-popover-foreground hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:outline-none cursor-pointer whitespace-nowrap"
                onClick={() => {
                  setOpen(false);
                  item.onSelect();
                }}
              >
                {item.label}
              </button>
            </Fragment>
          ))}
        </div>
      </PopoverContent>
    </Popover>
  );
}

const EMPTY_SERVICES: ServiceView[] = [];
const EMPTY_ITEMS: ServiceUpgradeItem[] = [];
const EMPTY_IGNORED: IgnoredUpgradeEntry[] = [];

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
  const { status, refresh } = useStatus();
  const statusRef = useRef(status);
  statusRef.current = status;

  const [optimisticIgnores, setOptimisticIgnores] = useState<
    Record<string, UpdateIgnoreRule[] | undefined>
  >({});
  const optimisticRef = useRef(optimisticIgnores);
  optimisticRef.current = optimisticIgnores;

  useEffect(() => {
    if (!status?.services || Object.keys(optimisticIgnores).length === 0) return;
    setOptimisticIgnores((prev) => {
      let changed = false;
      const next = { ...prev };
      for (const name of Object.keys(prev)) {
        const cur = status.services.find((s) => s.name === name);
        if (!cur) continue;
        if (JSON.stringify(cur.spec.update_ignore ?? []) === JSON.stringify(prev[name] ?? [])) {
          delete next[name];
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [status?.services, optimisticIgnores]);

  const liveServices = useMemo(() => {
    if (!open || services.length === 0) return EMPTY_SERVICES;
    return services.map((s) => {
      const latest = status?.services.find((cur) => cur.name === s.name) ?? s;
      if (!Object.hasOwn(optimisticIgnores, latest.name)) return latest;
      return {
        ...latest,
        spec: { ...latest.spec, update_ignore: optimisticIgnores[latest.name] },
      };
    });
  }, [open, services, status?.services, optimisticIgnores]);
  const liveServiceMap = useMemo(
    () => new Map(liveServices.map((s) => [s.name, s])),
    [liveServices],
  );

  const effectiveUpdates = useMemo(() => {
    const base = updates ?? status?.updates?.services;
    if (!base) return base;
    if (Object.keys(optimisticIgnores).length === 0) return base;
    const next: Record<string, ServiceUpdateLike> = { ...base };
    for (const svc of liveServices) {
      if (!Object.hasOwn(optimisticIgnores, svc.name)) continue;
      const cur = base[svc.name];
      if (!cur) continue;
      const filtered = filterServiceUpdateByIgnore(svc, cur, optimisticIgnores[svc.name]);
      if (filtered) next[svc.name] = filtered;
    }
    return next;
  }, [updates, status?.updates?.services, liveServices, optimisticIgnores]);

  const items = useMemo(
    () => (open ? buildBatchUpgradeItems(liveServices, effectiveUpdates) : EMPTY_ITEMS),
    [open, liveServices, effectiveUpdates],
  );
  const ignoredEntries = useMemo(
    () => (open ? buildIgnoredUpgradeEntries(liveServices) : EMPTY_IGNORED),
    [open, liveServices],
  );

  const groups = useMemo(() => {
    const map = new Map<
      string,
      { service: string; displayName: string; server?: string; items: ServiceUpgradeItem[] }
    >();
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
  const [ignoringKey, setIgnoringKey] = useState<string | null>(null);
  const wasOpenRef = useRef(false);
  const seenKeysRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      if (seenKeysRef.current.size > 0) seenKeysRef.current = new Set();
      // 保持空对象引用稳定，避免关闭态下触发无休止重渲染饿死路由切换。
      setOptimisticIgnores((prev) => (Object.keys(prev).length === 0 ? prev : {}));
      return;
    }
    const freshOpen = !wasOpenRef.current;
    wasOpenRef.current = true;
    if (freshOpen) {
      seenKeysRef.current = new Set(items.map((i) => i.key));
      setChecked(new Set(items.filter((i) => i.defaultChecked).map((i) => i.key)));
      const next: Record<string, string> = {};
      for (const i of items) next[i.key] = i.defaultOption;
      setSelectedOpt(next);
      return;
    }
    const itemByKey = new Map(items.map((i) => [i.key, i]));
    const prevSeen = seenKeysRef.current;
    setChecked((prev) => {
      const next = new Set<string>();
      for (const it of items) {
        if (prevSeen.has(it.key)) {
          if (prev.has(it.key)) next.add(it.key);
        } else if (it.defaultChecked) {
          next.add(it.key);
        }
      }
      return next;
    });
    setSelectedOpt((prev) => {
      const next: Record<string, string> = {};
      for (const it of items) {
        const chosen = prev[it.key];
        next[it.key] =
          chosen && it.options.some((o) => o.value === chosen) ? chosen : it.defaultOption;
      }
      return next;
    });
    seenKeysRef.current = new Set(itemByKey.keys());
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

  const latestServiceSpec = (serviceName: string, fallback?: ServiceView): ServiceView | undefined => {
    const base =
      statusRef.current?.services.find((s) => s.name === serviceName) ??
      liveServiceMap.get(serviceName) ??
      fallback;
    if (!base) return undefined;
    if (!Object.hasOwn(optimisticRef.current, serviceName)) return base;
    return {
      ...base,
      spec: { ...base.spec, update_ignore: optimisticRef.current[serviceName] },
    };
  };

  const persistSpec = async (
    serviceName: string,
    spec: ServiceSpec,
    fallbackTitle: string,
  ): Promise<boolean> => {
    const changes: Change[] = [{ op: "upsert_service", name: serviceName, spec }];
    const plan = await api.plan(changes);
    if (plan.items.length) {
      if (!isConfigOnlyServicePlan(plan, serviceName)) {
        onOpenChange(false);
        actions.plan({ title: fallbackTitle, changes });
        return false;
      }
      await api.apply(plan.plan_id, []);
    }
    setOptimisticIgnores((prev) => ({ ...prev, [serviceName]: spec.update_ignore }));
    await refresh();
    return true;
  };

  const ignoreTarget = async (opts: {
    busyKey: string;
    serviceName: string;
    label: string;
    scope: UpdateIgnoreScope;
    image?: string;
  }) => {
    if (ignoringKey) return;
    const latestSvc = latestServiceSpec(opts.serviceName);
    if (!latestSvc) return;
    const allImages = serviceCheckableImages(latestSvc).map((e) => e.image);
    const prevScope = opts.image
      ? directImageIgnoreScope(latestSvc.spec.update_ignore, opts.image, allImages)
      : wholeServiceIgnoreScope(latestSvc.spec.update_ignore, latestSvc.spec.source, allImages);
    const nextRules = opts.image
      ? setContainerImageIgnore(latestSvc.spec.update_ignore, opts.image, allImages, opts.scope)
      : setServiceWideIgnore(
          latestSvc.spec.update_ignore,
          latestSvc.spec.source,
          opts.scope,
          allImages,
        );
    const nextSpec: ServiceSpec = { ...latestSvc.spec, update_ignore: nextRules };
    const scopeLabel = opts.scope === "all" ? "全部更新" : "大版本更新";
    setIgnoringKey(opts.busyKey);
    try {
      const applied = await persistSpec(
        opts.serviceName,
        nextSpec,
        `忽略 ${opts.label} ${scopeLabel}`,
      );
      if (!applied) return;
      toast.success(`已忽略 ${opts.label} ${scopeLabel}`, {
        action: {
          label: "撤销",
          onClick: () => {
            const cur = latestServiceSpec(opts.serviceName, latestSvc);
            if (!cur) return;
            const curImages = serviceCheckableImages(cur).map((e) => e.image);
            const undoRules = opts.image
              ? setContainerImageIgnore(cur.spec.update_ignore, opts.image, curImages, prevScope)
              : setServiceWideIgnore(
                  cur.spec.update_ignore,
                  cur.spec.source,
                  prevScope,
                  curImages,
                );
            void persistSpec(
              opts.serviceName,
              { ...cur.spec, update_ignore: undoRules },
              `撤销忽略 ${opts.label}`,
            )
              .then((ok) => {
                if (ok) toast.success(`已撤销忽略 ${opts.label}`);
              })
              .catch((e) => {
                toast.error(`撤销忽略失败：${(e as Error).message}`);
              });
          },
        },
      });
    } catch (e) {
      toast.error(`设置忽略失败：${(e as Error).message}`);
    } finally {
      setIgnoringKey(null);
    }
  };

  const restoreIgnore = async (entry: IgnoredUpgradeEntry) => {
    if (ignoringKey) return;
    const latestSvc = latestServiceSpec(entry.service);
    if (!latestSvc) return;
    const nextRules = setUpdateIgnoreRule(
      latestSvc.spec.update_ignore,
      entry.ruleImage,
      null,
    );
    const nextSpec: ServiceSpec = { ...latestSvc.spec, update_ignore: nextRules };
    const busyKey = `restore:${entry.key}`;
    const label =
      entry.containers.length > 0
        ? entry.containers.join("/")
        : entry.ruleImage === "*"
          ? entry.serviceDisplayName
          : entry.ruleImage;
    setIgnoringKey(busyKey);
    try {
      const applied = await persistSpec(entry.service, nextSpec, `解除忽略 ${label}`);
      if (!applied) return;
      toast.success(`已解除 ${label} 忽略`);
    } catch (e) {
      toast.error(`解除忽略失败：${(e as Error).message}`);
    } finally {
      setIgnoringKey(null);
    }
  };

  const selectedCount = items.filter((i) => checked.has(i.key)).length;
  const selectedServices = new Set(
    items.filter((i) => checked.has(i.key)).map((i) => i.service),
  );
  const hasMajor = items.some((i) => i.majorOnly);
  const singleGroup = groups.length === 1 ? groups[0] : null;
  const singleGroupSvc = singleGroup ? liveServiceMap.get(singleGroup.service) : undefined;
  const singleGroupIsBuild = Boolean(singleGroupSvc && "build" in singleGroupSvc.spec.source);
  const singleGroupHasMajor = Boolean(
    singleGroup?.items.some((i) => i.options.some((o) => o.major)),
  );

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
    (groups.length === 1
      ? `升级 ${groups[0].displayName}`
      : groups.length > 1
        ? `批量升级（${groups.length} 个服务）`
        : liveServices.length === 1
          ? `升级 ${liveServices[0].spec.display_name || liveServices[0].name}`
          : "升级服务");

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
              {singleGroup && (
                <IgnoreMenu
                  label="忽略整服务"
                  busy={ignoringKey === `svc:${singleGroup.service}`}
                  disabled={Boolean(ignoringKey)}
                  ariaLabel={`忽略服务 ${singleGroup.displayName} 的更新`}
                  items={[
                    ...(!singleGroupIsBuild && singleGroupHasMajor
                      ? [
                          {
                            key: "major",
                            label: "忽略此服务大版本",
                            onSelect: () =>
                              void ignoreTarget({
                                busyKey: `svc:${singleGroup.service}`,
                                serviceName: singleGroup.service,
                                label: singleGroup.displayName,
                                scope: "major",
                              }),
                          },
                        ]
                      : []),
                    {
                      key: "all",
                      label: singleGroupIsBuild ? "忽略此服务更新" : "忽略此服务全部更新",
                      onSelect: () =>
                        void ignoreTarget({
                          busyKey: `svc:${singleGroup.service}`,
                          serviceName: singleGroup.service,
                          label: singleGroup.displayName,
                          scope: "all",
                        }),
                    },
                  ]}
                />
              )}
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
              const groupSvc = liveServiceMap.get(group.service);
              const groupIsBuild = Boolean(groupSvc && "build" in groupSvc.spec.source);
              const groupHasMajor = group.items.some((i) => i.options.some((o) => o.major));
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
                      <div className="flex items-center gap-2 shrink-0">
                        {group.server && (
                          <span className="font-mono text-meta text-muted-foreground">
                            {group.server}
                          </span>
                        )}
                        <IgnoreMenu
                          label="忽略"
                          busy={ignoringKey === `svc:${group.service}`}
                          disabled={Boolean(ignoringKey)}
                          ariaLabel={`忽略服务 ${group.displayName} 的更新`}
                          items={[
                            ...(!groupIsBuild && groupHasMajor
                              ? [
                                  {
                                    key: "major",
                                    label: "忽略此服务大版本",
                                    onSelect: () =>
                                      void ignoreTarget({
                                        busyKey: `svc:${group.service}`,
                                        serviceName: group.service,
                                        label: group.displayName,
                                        scope: "major",
                                      }),
                                  },
                                ]
                              : []),
                            {
                              key: "all",
                              label: groupIsBuild ? "忽略此服务更新" : "忽略此服务全部更新",
                              onSelect: () =>
                                void ignoreTarget({
                                  busyKey: `svc:${group.service}`,
                                  serviceName: group.service,
                                  label: group.displayName,
                                  scope: "all",
                                }),
                            },
                          ]}
                        />
                      </div>
                    </div>
                  )}

                  {group.items.map((item) => {
                    const isChecked = checked.has(item.key);
                    const curValue = selectedOpt[item.key] ?? item.defaultOption;
                    const curOpt =
                      item.options.find((o) => o.value === curValue) ?? item.options[0];
                    const hasContainers = item.containers.length > 0;
                    const itemHasMajor = item.options.some((o) => o.major);
                    const showRowIgnore = hasContainers || groups.length === 1;
                    const itemLabel = hasContainers
                      ? item.containers.join("/")
                      : item.serviceDisplayName;
                    const rowBusy =
                      ignoringKey === item.key || ignoringKey === `svc:${item.service}`;
                    const rowIgnoreItems: IgnoreMenuOption[] = [
                      ...(!groupIsBuild && itemHasMajor
                        ? [
                            {
                              key: "major",
                              label: "忽略大版本",
                              onSelect: () =>
                                void ignoreTarget({
                                  busyKey: item.key,
                                  serviceName: item.service,
                                  label: itemLabel,
                                  scope: "major",
                                  image: hasContainers ? item.image : undefined,
                                }),
                            },
                          ]
                        : []),
                      {
                        key: "all",
                        label: hasContainers
                          ? "忽略此容器更新"
                          : groupIsBuild
                            ? "忽略此服务更新"
                            : "忽略此服务全部更新",
                        onSelect: () =>
                          void ignoreTarget({
                            busyKey: item.key,
                            serviceName: item.service,
                            label: itemLabel,
                            scope: "all",
                            image: hasContainers ? item.image : undefined,
                          }),
                      },
                      ...(groups.length === 1 && items.length === 1 && hasContainers
                        ? [
                            {
                              key: "whole",
                              label: "忽略整个服务",
                              separatorBefore: true,
                              onSelect: () =>
                                void ignoreTarget({
                                  busyKey: `svc:${item.service}`,
                                  serviceName: item.service,
                                  label: group.displayName,
                                  scope: "all",
                                }),
                            },
                          ]
                        : []),
                    ];
                    return (
                      <div
                        key={item.key}
                        className={`flex flex-wrap sm:flex-nowrap items-center justify-between gap-3 px-5 py-3 text-body transition-opacity ${rowBusy ? "opacity-60" : ""}`}
                      >
                        <label className="flex items-start gap-2.5 min-w-0 flex-1 cursor-pointer">
                          <Checkbox
                            className="mt-0.5"
                            checked={isChecked}
                            disabled={rowBusy}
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
                                  {item.image === SOURCE_IMAGE_KEY
                                    ? item.serviceDisplayName
                                    : item.image}
                                </span>
                                {curOpt?.major && <Tag tone="danger">大版本</Tag>}
                              </div>
                            )}
                          </div>
                        </label>

                        <div className="flex items-center gap-1.5 shrink-0 pl-6 sm:pl-0">
                          {item.options.length === 1 ? (
                            <Tag tone={curOpt.major ? "danger" : "info"}>
                              {curOpt.kind === "refresh"
                                ? curOpt.label
                                : `→ ${curOpt.tag ?? curOpt.label}`}
                            </Tag>
                          ) : (
                            <AppSelect
                              ariaLabel={`选择 ${hasContainers ? item.containers.join("/") : item.image} 目标版本`}
                              value={curValue}
                              disabled={rowBusy}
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

                          {showRowIgnore && (
                            <IgnoreMenu
                              iconOnly
                              busy={ignoringKey === item.key}
                              disabled={Boolean(ignoringKey)}
                              ariaLabel={`忽略 ${itemLabel} 更新`}
                              items={rowIgnoreItems}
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

          {ignoredEntries.length > 0 && (
            <div className="divide-y">
              <div className="px-5 py-2 bg-muted/30 text-meta text-muted-foreground">
                已忽略（{ignoredEntries.length}）
              </div>
              {ignoredEntries.map((entry) => {
                const busyKey = `restore:${entry.key}`;
                const rowBusy = ignoringKey === busyKey;
                const multiServices = liveServices.length > 1;
                const primaryLabel =
                  entry.ruleImage === "*"
                    ? multiServices
                      ? entry.serviceDisplayName
                      : "整个服务"
                    : entry.containers.length > 0
                      ? multiServices
                        ? `${entry.serviceDisplayName} · ${entry.containers.join(" / ")}`
                        : entry.containers.join(" / ")
                      : multiServices
                        ? `${entry.serviceDisplayName} · ${entry.ruleImage}`
                        : entry.ruleImage;
                const subImage =
                  entry.ruleImage === "*"
                    ? undefined
                    : entry.matchedImages.length > 0
                      ? entry.matchedImages.join("、")
                      : entry.containers.length > 0
                        ? entry.ruleImage
                        : undefined;
                return (
                  <div
                    key={entry.key}
                    className={`flex items-center justify-between gap-3 px-5 py-2.5 text-body transition-opacity ${rowBusy ? "opacity-60" : ""}`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={
                            entry.containers.length > 0 || entry.ruleImage === "*"
                              ? "font-medium truncate"
                              : "font-mono text-meta break-all"
                          }
                        >
                          {primaryLabel}
                        </span>
                        <Tag>{entry.scope === "all" ? "忽略全部" : "忽略大版本"}</Tag>
                      </div>
                      {subImage && subImage !== primaryLabel && (
                        <div
                          className="font-mono text-meta text-muted-foreground truncate"
                          title={subImage}
                        >
                          {subImage}
                        </div>
                      )}
                    </div>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      className="shrink-0 text-muted-foreground"
                      disabled={Boolean(ignoringKey)}
                      onClick={() => void restoreIgnore(entry)}
                    >
                      {rowBusy && <Loader2Icon className="size-3 animate-spin" />}
                      解除
                    </Button>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <DialogFooter className="px-5 py-3 border-t bg-background shrink-0">
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button
            type="button"
            disabled={selectedCount === 0 || Boolean(ignoringKey)}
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
