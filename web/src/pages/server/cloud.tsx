import { CloudIcon, PlusIcon, RefreshCwIcon } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "@/api";
import { useStatus } from "@/status";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { Empty, ErrorNote, Notice, SectionTitle } from "@/components/common";
import { Field, Segmented, toName } from "@/components/fields";
import { Facts, Panel } from "@/components/kit";
import { StatusBadge, Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";
import type { AccountView, CloudAddress, CloudInstance, CloudInventory, CloudOptions } from "@/types";

type InstanceFilter = "all" | "linked" | "unlinked";

const AUTO_ADDRESS = "__auto__";

/** 从 GCP zone 去掉最后一截得到 region，例如 us-central1-a -> us-central1。 */
function zoneToRegion(zone: string): string {
  const idx = zone.lastIndexOf("-");
  return idx > 0 ? zone.slice(0, idx) : zone;
}

// 只在打开、切换和手动刷新时查询云 API。页面切换时丢弃上次的结果。
function useCloudQuery<T>(path: string | null) {
  const [revision, reload] = useState(0);
  const [result, setResult] = useState<{ path: string; revision: number; data?: T; error?: unknown }>();
  useEffect(() => {
    if (!path) return;
    const ctrl = new AbortController();
    api.get<T>(path, { signal: ctrl.signal }).then(
      (data) => { if (!ctrl.signal.aborted) setResult({ path, revision, data }); },
      (error) => { if (!ctrl.signal.aborted) setResult({ path, revision, error }); },
    );
    return () => ctrl.abort();
  }, [path, revision]);
  const current = result?.path === path ? result : null;
  return {
    data: current?.data,
    error: current?.error,
    loading: Boolean(path && current?.revision !== revision),
    refresh: () => reload((n) => n + 1),
  };
}

function instanceStatusBadge(status: string): { tone: "ok" | "warn" | "bad" | "idle"; text: string } {
  const s = status.toUpperCase();
  if (s === "RUNNING") return { tone: "ok", text: "运行中" };
  if (s === "STAGING" || s === "PROVISIONING" || s === "STOPPING" || s === "REPAIRING") {
    return { tone: "warn", text: status };
  }
  if (s === "TERMINATED" || s === "STOPPED" || s === "SUSPENDED") {
    return { tone: "idle", text: "已停止" };
  }
  return { tone: "idle", text: status };
}

function addressStatusBadge(status: string): { tone: "ok" | "idle"; text: string } {
  const s = status.toUpperCase();
  if (s === "RESERVED") return { tone: "ok", text: "空闲" };
  if (s === "IN_USE") return { tone: "idle", text: "使用中" };
  return { tone: "idle", text: status };
}

export function CloudServers({ focusServer }: { focusServer?: string }) {
  const { status } = useStatus();
  const [params] = useSearchParams();
  const [choice, setSelectedAccount] = useState(params.get("account") ?? "");
  const [filter, setFilter] = useState<InstanceFilter>("all");
  const [rotating, setRotating] = useState<CloudInstance | null>(null);
  const [creating, setCreating] = useState(false);
  const { data, error: accountsError, loading: accountsLoading, refresh: loadAccounts } =
    useCloudQuery<AccountView[]>("/api/accounts?all=true");
  const accounts = data?.filter((a) => a.kind === "gcp");
  const focusProject = status?.servers.find((s) => s.name === focusServer)?.report?.gcp?.project;
  const activeAccount = choice
    ? accounts?.find((a) => a.name === choice)
    : accounts?.find((a) => a.project === focusProject) ?? accounts?.[0];
  const selectedAccount = activeAccount?.name ?? "";
  const { data: inventory, error: invError, loading: invLoading, refresh: loadInventory } =
    useCloudQuery<CloudInventory>(selectedAccount ? `/api/accounts/${encodeURIComponent(selectedAccount)}/cloud` : null);

  const counts = useMemo(() => {
    const all = inventory?.instances ?? [];
    const linked = all.filter((i) => Boolean(i.server)).length;
    return { all: all.length, linked, unlinked: all.length - linked };
  }, [inventory]);

  const visibleInstances = useMemo(() => {
    const list = (inventory?.instances ?? []).filter((inst) => {
      if (filter === "linked") return Boolean(inst.server);
      if (filter === "unlinked") return !inst.server;
      return true;
    });
    if (!focusServer) return list;
    return [...list].sort((a, b) => Number(b.server === focusServer) - Number(a.server === focusServer));
  }, [inventory, filter, focusServer]);

  const focusMatched = useMemo(
    () => Boolean(focusServer && inventory?.instances.some((i) => i.server === focusServer)),
    [focusServer, inventory],
  );

  const addresses = inventory?.addresses ?? [];
  const reservedCount = useMemo(
    () => addresses.filter((a) => a.status.toUpperCase() === "RESERVED").length,
    [addresses],
  );

  if (accountsLoading && !accounts) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-10 rounded-lg" />
        <Skeleton className="h-56 rounded-xl" />
      </div>
    );
  }

  if (accountsError) {
    return (
      <div className="space-y-3">
        <SectionTitle>云服务器</SectionTitle>
        <ErrorNote error={accountsError} />
        <Button type="button" size="sm" variant="outline" onClick={loadAccounts}>
          <RefreshCwIcon className="size-3.5" />
          重试
        </Button>
      </div>
    );
  }

  if (!accounts || accounts.length === 0) {
    return (
      <div className="space-y-4">
        <SectionTitle>云服务器</SectionTitle>
        <Empty
          action={
            <Button asChild size="sm">
              <Link to="/security?tab=external-creds&add=gcp">去添加 GCP 账号</Link>
            </Button>
          }
        >
          还没有 GCP 账号
        </Empty>
      </div>
    );
  }

  if (!activeAccount) {
    return (
      <Empty action={<Button onClick={() => setSelectedAccount("")}>查看其他账号</Button>}>
        找不到指定的 GCP 账号
      </Empty>
    );
  }

  const projectName = inventory?.project || activeAccount.project || "";

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <CloudIcon className="size-4 text-muted-foreground shrink-0" />
          <h1 className="text-page font-semibold tracking-tight">云服务器</h1>
          {accounts.length > 1 ? (
            <AppSelect
              ariaLabel="选择 GCP 账号"
              className="h-8 min-w-36 font-mono"
              value={selectedAccount}
              options={accounts.map((a) => ({
                value: a.name,
                label: a.name,
                hint: a.project ?? undefined,
              }))}
              onValueChange={(next) => {
                setRotating(null);
                setCreating(false);
                setSelectedAccount(next);
              }}
            />
          ) : (
            <Tag>{selectedAccount}</Tag>
          )}
          {projectName && <span className="font-mono text-meta text-muted-foreground">{projectName}</span>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={invLoading || !selectedAccount}
            onClick={loadInventory}
          >
            <RefreshCwIcon className={cn("size-3.5", invLoading && "animate-spin")} />
            刷新
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={!selectedAccount}
            onClick={() => {
              setSelectedAccount(selectedAccount);
              setCreating(true);
            }}
          >
            <PlusIcon className="size-3.5" />
            新建机器
          </Button>
        </div>
      </div>

      <ErrorNote error={invError} />

      {focusServer && inventory && !focusMatched && (
        <Notice>
          账号 <span className="font-mono">{selectedAccount}</span> 未匹配到服务器{" "}
          <span className="font-mono">{focusServer}</span>
        </Notice>
      )}

      <div className="space-y-3">
        <SectionTitle
          action={
            inventory && (
              <Segmented
                value={filter}
                onChange={setFilter}
                options={[
                  ["all", `全部 (${counts.all})`],
                  ["linked", `已关联 (${counts.linked})`],
                  ["unlinked", `未关联 (${counts.unlinked})`],
                ]}
              />
            )
          }
        >
          实例
        </SectionTitle>

        {invLoading && !inventory ? (
          <Skeleton className="h-44 rounded-xl" />
        ) : !inventory ? null : visibleInstances.length === 0 ? (
          <Empty>没有匹配的云实例</Empty>
        ) : (
          <Panel className="overflow-x-auto">
            <Table className="max-sm:block">
              <TableHeader className="max-sm:hidden">
                <TableRow>
                  <TableHead>实例</TableHead>
                  <TableHead>关联机器</TableHead>
                  <TableHead>公网 IP</TableHead>
                  <TableHead>可用区 / 机型</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody className="max-sm:block max-sm:[&_td]:p-0 max-sm:[&_td]:whitespace-normal max-sm:[&_td]:break-all">
                {visibleInstances.map((inst) => {
                  const badge = instanceStatusBadge(inst.status);
                  const focused = Boolean(focusServer && inst.server === focusServer);
                  const canRotate = Boolean(inst.server && !inst.blocked);
                  return (
                    <TableRow
                      key={`${inst.zone}/${inst.id}`}
                      className={cn("max-sm:grid max-sm:grid-cols-[minmax(0,1fr)_auto] max-sm:gap-2 max-sm:p-3", focused && "bg-accent/50")}
                    >
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-medium">{inst.name}</span>
                          <StatusBadge tone={badge.tone} text={badge.text} />
                        </div>
                      </TableCell>
                      <TableCell className="max-sm:text-right">
                        {inst.server ? (
                          <Link
                            to={`/servers/${encodeURIComponent(inst.server)}`}
                            className="font-mono text-primary hover:underline"
                          >
                            {inst.server}
                          </Link>
                        ) : (
                          <span className="text-xs text-muted-foreground">未关联</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="font-mono text-xs">{inst.ip || "—"}</div>
                        {(inst.static_name || inst.ip || inst.tier) && (
                          <div className="mt-0.5 flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
                            {inst.static_name ? (
                              <span>静态 · {inst.static_name}</span>
                            ) : inst.ip ? (
                              <span>临时</span>
                            ) : null}
                            {inst.tier && <span>· {inst.tier}</span>}
                          </div>
                        )}
                      </TableCell>
                      <TableCell className="max-sm:col-start-1 max-sm:row-start-3 max-sm:flex max-sm:gap-2 max-sm:text-muted-foreground">
                        <div className="font-mono text-xs">{inst.zone}</div>
                        <div className="font-mono text-[11px] text-muted-foreground">{inst.machine_type}</div>
                      </TableCell>
                      <TableCell className="text-right max-sm:col-start-2 max-sm:row-start-2 max-sm:row-span-2 max-sm:max-w-28 max-sm:self-center">
                        {canRotate ? (
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            onClick={() => {
                              setSelectedAccount(selectedAccount);
                              setRotating(inst);
                            }}
                          >
                            换 IP
                          </Button>
                        ) : inst.server && inst.blocked ? (
                          <span className="text-xs text-muted-foreground">{inst.blocked}</span>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </Panel>
        )}
      </div>

      <div className="space-y-3">
        <SectionTitle>
          静态地址{inventory ? `（空闲 ${reservedCount} / 共 ${addresses.length}）` : ""}
        </SectionTitle>
        {invLoading && !inventory ? (
          <Skeleton className="h-32 rounded-xl" />
        ) : !inventory ? null : addresses.length === 0 ? (
          <Empty>无静态地址</Empty>
        ) : (
          <Panel className="overflow-x-auto">
            <Table className="max-sm:block">
              <TableHeader className="max-sm:hidden">
                <TableRow>
                  <TableHead>名称</TableHead>
                  <TableHead>IP</TableHead>
                  <TableHead>区域</TableHead>
                  <TableHead>层级</TableHead>
                  <TableHead className="text-right">状态</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody className="max-sm:block max-sm:[&_td]:p-0 max-sm:[&_td]:whitespace-normal max-sm:[&_td]:break-all">
                {addresses.map((addr) => {
                  const badge = addressStatusBadge(addr.status);
                  return (
                    <TableRow key={`${addr.region}/${addr.name}`} className="max-sm:grid max-sm:grid-cols-[1fr_1fr_auto] max-sm:gap-2 max-sm:p-3">
                      <TableCell className="font-mono font-medium max-sm:col-span-2">{addr.name}</TableCell>
                      <TableCell className="font-mono text-xs">{addr.ip}</TableCell>
                      <TableCell className="font-mono text-xs">{addr.region}</TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground max-sm:text-right">{addr.tier}</TableCell>
                      <TableCell className="text-right max-sm:row-start-1 max-sm:col-start-3">
                        <StatusBadge tone={badge.tone} text={badge.text} />
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </Panel>
        )}
      </div>

      {rotating && (
        <RotateIpDialog
          account={selectedAccount}
          instance={rotating}
          addresses={addresses}
          onClose={() => setRotating(null)}
          onSettled={loadInventory}
        />
      )}

      {creating && selectedAccount && (
        <CreateCloudServerDialog
          account={selectedAccount}
          project={projectName}
          onClose={() => setCreating(false)}
          onSettled={loadInventory}
        />
      )}
    </div>
  );
}

function RotateIpDialog({
  account,
  instance,
  addresses,
  onClose,
  onSettled,
}: {
  account: string;
  instance: CloudInstance;
  addresses: CloudAddress[];
  onClose: () => void;
  onSettled: () => void;
}) {
  const actions = useActions();
  const region = zoneToRegion(instance.zone);
  const candidates = useMemo(
    () =>
      addresses.filter(
        (a) =>
          a.status.toUpperCase() === "RESERVED" &&
          a.region === region &&
          (!instance.tier || a.tier === instance.tier),
      ),
    [addresses, region, instance.tier],
  );
  const [choice, setChoice] = useState(AUTO_ADDRESS);

  const options = useMemo(
    () => [
      { value: AUTO_ADDRESS, label: "自动新申请静态 IPv4", hint: `${region}${instance.tier ? ` · ${instance.tier}` : ""}` },
      ...candidates.map((a) => ({
        value: a.name,
        label: `${a.name} · ${a.ip}`,
        hint: `${a.region} · ${a.tier} · 空闲`,
      })),
    ],
    [candidates, region, instance.tier],
  );

  const submit = () => {
    const address = choice === AUTO_ADDRESS ? undefined : choice;
    onClose();
    actions.plan({
      title: `更换 ${instance.server ?? instance.name} 公网 IPv4`,
      cloud: {
        action: "rotate_ip",
        account,
        zone: instance.zone,
        instance: instance.name,
        ...(address ? { address } : {}),
      },
      onSettled,
    });
  };

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>更换静态公网 IPv4</DialogTitle>
        </DialogHeader>
        <div className="grid gap-4">
          <Facts
            items={[
              ["关联机器", <span className="font-mono text-xs">{instance.server || "—"}</span>],
              ["云实例", <span className="font-mono text-xs">{instance.name}</span>],
              ["可用区 / 区域", <span className="font-mono text-xs">{instance.zone} · {region}</span>],
              [
                "当前 IP",
                <span className="font-mono text-xs">
                  {instance.ip || "—"}
                  {instance.static_name ? `（静态 · ${instance.static_name}）` : instance.ip ? "（临时）" : ""}
                </span>,
              ],
              ...(instance.tier
                ? ([["网络层级", <span className="font-mono text-xs">{instance.tier}</span>]] as [string, ReactNode][])
                : []),
            ]}
          />
          <Field
            label="目标地址"
            htmlFor="cloud-rotate-addr"
            help={
              candidates.length === 0
                ? `${region} 无同层级空闲静态地址，将自动申请`
                : `${region} 可复用 ${candidates.length} 个空闲静态地址`
            }
          >
            <AppSelect
              id="cloud-rotate-addr"
              className="w-full font-mono"
              value={choice}
              options={options}
              onValueChange={setChoice}
            />
          </Field>
          <Notice kind="warn">
            换绑时会短暂断网。原地址将作为静态 IP 保留，可能继续计费。
          </Notice>
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" onClick={onClose}>
            取消
          </Button>
          <Button type="button" onClick={submit}>
            预览计划
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function CreateCloudServerDialog({
  account,
  project,
  onClose,
  onSettled,
}: {
  account: string;
  project: string;
  onClose: () => void;
  onSettled: () => void;
}) {
  const actions = useActions();
  const [name, setName] = useState("");
  const [zone, setZone] = useState("");
  const [typeChoice, setMachineType] = useState("");
  const [subnetChoice, setSubnet] = useState("");
  const path = `/api/accounts/${encodeURIComponent(account)}/cloud/options`;
  const { data: catalog, loading: zonesLoading, error: zonesError, refresh: loadZones } = useCloudQuery<CloudOptions>(path);
  const { data: options, loading: zoneOptsLoading, error: zoneOptsError, refresh: loadZoneOptions } =
    useCloudQuery<CloudOptions>(zone ? `${path}?zone=${encodeURIComponent(zone)}` : null);
  const zones = catalog?.zones ?? [];
  const machineTypes = options?.machine_types ?? [];
  const subnets = options?.subnets ?? [];
  const machineType = machineTypes.includes(typeChoice) ? typeChoice : "";
  const subnet = subnets.includes(subnetChoice) ? subnetChoice : subnets.length === 1 ? subnets[0] : "";

  const vmName = name.trim();
  const validName = /^[a-z](?:[a-z0-9-]{0,46}[a-z0-9])?$/.test(vmName);
  const canSubmit = Boolean(
    validName &&
      zone &&
      machineType &&
      subnet &&
      !zonesLoading &&
      !zoneOptsLoading &&
      !zonesError &&
      !zoneOptsError,
  );

  const submit = () => {
    if (!canSubmit) return;
    onClose();
    actions.plan({
      title: `新建云服务器 ${vmName}`,
      cloud: {
        action: "create",
        account,
        zone,
        name: vmName,
        machine_type: machineType,
        subnet,
      },
      onSettled,
    });
  };

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>新建云服务器</DialogTitle>
        </DialogHeader>
        <div className="grid gap-4">
          <Facts
            items={[
              ["GCP 账号", <span className="font-mono text-xs">{account}{project ? ` · ${project}` : ""}</span>],
              ["系统与磁盘", "Debian 12 · 20GB 平衡盘"],
              ["公网与接入", "临时公网 IPv4 · 安装 Docker 与 Agent 自动接入"],
              ["费用", "按厂商计费"],
            ]}
          />

          <Field label="实例名称" htmlFor="cloud-create-name">
            <Input
              id="cloud-create-name"
              className="font-mono"
              value={name}
              maxLength={48}
              aria-invalid={Boolean(vmName && !validName)}
              placeholder="小写字母开头，可含数字和短横线"
              onChange={(e) => setName(toName(e.target.value))}
            />
          </Field>

          <Field label="可用区" htmlFor="cloud-create-zone">
            <AppSelect
              id="cloud-create-zone"
              className="w-full font-mono"
              searchable
              disabled={zonesLoading || zones.length === 0}
              placeholder={zonesLoading ? "读取可用区…" : "选择可用区"}
              value={zone}
              options={zones.map((z) => ({ value: z, label: z }))}
              onValueChange={(next) => {
                setZone(next);
                setMachineType("");
                setSubnet("");
              }}
            />
          </Field>

          {zonesError != null && (
            <div className="space-y-2">
              <ErrorNote error={zonesError} />
              <Button type="button" size="xs" variant="outline" onClick={loadZones}>
                重试读取可用区
              </Button>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label="机型" htmlFor="cloud-create-type">
              <AppSelect
                id="cloud-create-type"
                className="w-full font-mono"
                searchable
                disabled={!zone || zoneOptsLoading || machineTypes.length === 0}
                placeholder={!zone ? "先选可用区" : zoneOptsLoading ? "读取中…" : machineTypes.length ? "选择机型" : "无可用机型"}
                value={machineType}
                options={machineTypes.map((m) => ({ value: m, label: m }))}
                onValueChange={setMachineType}
              />
            </Field>
            <Field label="子网" htmlFor="cloud-create-subnet">
              <AppSelect
                id="cloud-create-subnet"
                className="w-full font-mono"
                disabled={!zone || zoneOptsLoading || subnets.length === 0}
                placeholder={!zone ? "先选可用区" : zoneOptsLoading ? "读取中…" : subnets.length ? "选择子网" : "无可用子网"}
                value={subnet}
                options={subnets.map((s) => ({ value: s, label: s }))}
                onValueChange={setSubnet}
              />
            </Field>
          </div>

          {zoneOptsError != null && (
            <div className="space-y-2">
              <ErrorNote error={zoneOptsError} />
              <Button type="button" size="xs" variant="outline" onClick={loadZoneOptions}>
                重试读取规格
              </Button>
            </div>
          )}
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" onClick={onClose}>
            取消
          </Button>
          <Button type="button" disabled={!canSubmit} onClick={submit}>
            预览计划
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
