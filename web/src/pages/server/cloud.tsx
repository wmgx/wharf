import { ArrowRightLeftIcon, ChevronRightIcon, CloudIcon, RefreshCwIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { CreatePrice, MachinePrice, RotatePrice } from "@/components/CloudPrice";
import { ErrorNote, Notice } from "@/components/common";
import { Field, Segmented, toName } from "@/components/fields";
import { Facts } from "@/components/kit";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { dollars, hours, idlePrice, locationName, machineNames, month, priceDate, priceRegions, quote, regionOf } from "@/lib/gcpPricing";
import type { AccountView, CloudAddress, CloudInstance, CloudInventory, CloudOptions, CloudPlanAction, ServerView } from "@/types";
import type { GcpIdentity } from "@/types.gen";

const accountsPath = "/api/accounts?all=true";
const cloudPath = (name: string) => `/api/accounts/${encodeURIComponent(name)}/cloud`;
const accountPage = "/security?tab=external-creds";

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
  const current = result?.path === path && result?.revision === revision ? result : null;
  return {
    data: current?.data,
    error: current?.error,
    loading: Boolean(path && !current),
    refresh: () => reload((n) => n + 1),
  };
}

function Retry({ error, refresh }: { error: unknown; refresh: () => void }) {
  return (
    <div className="space-y-2">
      <ErrorNote error={error} />
      <Button type="button" variant="outline" size="xs" onClick={refresh}><RefreshCwIcon />重试</Button>
    </div>
  );
}

export function GoogleServer({ server, identity }: { server: ServerView; identity: GcpIdentity }) {
  const accounts = useCloudQuery<AccountView[]>(accountsPath);
  const account = accounts.data?.find((a) => a.kind === "gcp" && a.project === identity.project);
  const inventory = useCloudQuery<CloudInventory>(account ? cloudPath(account.name) : null);
  const [rotate, setRotate] = useState<string>();
  const data = inventory.data;
  const instance = data?.project === identity.project
    ? data.instances.find((i) => i.server === server.name && i.id === identity.id && i.zone === identity.zone)
    : undefined;
  const machine = instance?.machine_type ?? server.report?.gcp_machine_type;
  const ip = instance ? instance.ip : server.public_ip ?? server.report?.public_ip;
  const issue = instance?.blocked ?? (data && !instance ? "未匹配到云实例" : null);
  const query = accounts.error ? accounts : inventory;
  const target = account ? `account=${encodeURIComponent(account.name)}` : `project=${encodeURIComponent(identity.project)}`;
  let ipStatus = "Agent 已识别";
  if (accounts.loading || inventory.loading) ipStatus = "正在核对实例…";
  else if (account) ipStatus = instance ? "无公网地址" : "身份待核对";
  if (instance?.ip) {
    ipStatus = [instance.static_name ? "静态地址" : "临时地址", instance.tier === "PREMIUM" ? "Premium" : instance.tier].filter(Boolean).join(" · ");
  }
  return (
    <Card className="overflow-hidden">
      <div className="flex items-center justify-between gap-3 px-4 py-4 sm:px-5">
        <div className="min-w-0 space-y-1">
          <div className="text-meta text-muted-foreground">公网 IPv4</div>
          <div className="font-mono text-lg font-semibold tracking-tight wrap-anywhere">{ip || "—"}</div>
          <div className="text-meta text-muted-foreground">{ipStatus}</div>
        </div>
        {issue ? (
          <span className="max-w-[48%] text-meta text-right text-muted-foreground">{issue}</span>
        ) : instance?.ip && (
          <Button size="sm" variant="outline" onClick={() => setRotate("")}>
            <ArrowRightLeftIcon />更换 IP
          </Button>
        )}
      </div>
      {query.error != null && <div className="px-5 pb-3"><Retry {...query} /></div>}
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-t bg-muted/25 px-4 py-2.5 sm:px-5 text-meta">
        <div className="flex flex-wrap gap-x-3 gap-y-1 text-muted-foreground">
          <span>{locationName(identity.zone)}{machine && ` · ${machine}`}</span>
          {machine && <MachinePrice zone={identity.zone} machine={machine} />}
        </div>
        <Link className="inline-flex max-w-full items-center gap-1.5 text-primary hover:underline" to={`${accountPage}&${target}`}>
          <CloudIcon className="size-4 shrink-0" />
          <span className="truncate">Google Cloud{account ? ` · ${account.name}` : accounts.data ? " · 关联账号" : ""}</span>
          <ChevronRightIcon className="size-3.5 shrink-0" />
        </Link>
      </div>
      {rotate != null && account && data && instance && !issue && (
        <RotateIp
          account={account.name}
          instance={instance}
          addresses={data.addresses}
          initial={rotate}
          onClose={() => setRotate(undefined)}
          onBack={setRotate}
          onSettled={inventory.refresh}
        />
      )}
    </Card>
  );
}

function RotateIp({ account, instance, addresses, initial, onClose, onBack, onSettled }: {
  account: string;
  instance: CloudInstance;
  addresses: CloudAddress[];
  initial: string;
  onClose: () => void;
  onBack: (choice: string) => void;
  onSettled: () => void;
}) {
  const actions = useActions();
  const region = regionOf(instance.zone);
  const candidates = addresses.filter((a) =>
    a.region === region && a.status === "RESERVED" && a.tier === instance.tier && a.ip !== instance.ip,
  );
  const [choice, setChoice] = useState(initial || (candidates.length ? "" : "__new__"));
  const reuse = candidates.find((a) => a.name === choice);
  const valid = !!reuse || choice === "__new__";
  const submit = () => {
    if (!valid) return;
    onClose();
    actions.plan({
      title: `更换 ${instance.server} 公网 IPv4`,
      cloud: {
        action: "rotate_ip", account, zone: instance.zone, instance: instance.name,
        ...(reuse ? { address: reuse.name } : {}),
      },
      back: () => onBack(choice),
      onSettled,
    });
  };
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent aria-describedby={undefined} className="w-full gap-0 sm:max-w-md">
        <SheetHeader className="border-b px-5 py-4"><SheetTitle>更换公网 IPv4</SheetTitle></SheetHeader>
        <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-5">
          <Facts items={[
            ["服务器", instance.server],
            ["当前地址", `${instance.ip} · ${instance.static_name ? "静态" : "临时"}`],
            ["区域与网络", [locationName(region), instance.tier].filter(Boolean).join(" · ")],
          ]} />
          <Field label="目标地址" htmlFor="cloud-rotate-addr">
            <AppSelect
              id="cloud-rotate-addr"
              className="w-full h-10"
              value={choice}
              placeholder="复用空闲地址或新申请"
              options={[
                ...candidates.map((a) => ({ value: a.name, label: `${a.ip} · 复用空闲地址`, hint: a.name })),
                { value: "__new__", label: "新申请静态 IPv4" },
              ]}
              onValueChange={setChoice}
            />
          </Field>
          {valid && <RotatePrice zone={instance.zone} reuse={!!reuse} />}
          <Notice kind="warn">换绑会短暂断网。原地址保留为静态 IP，闲置时仍计费。</Notice>
        </div>
        <SheetFooter className="flex-row justify-end border-t px-5">
          <Button variant="ghost" onClick={onClose}>取消</Button>
          <Button disabled={!valid} onClick={submit}>预览计划</Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}

export type CreateDraft = Extract<CloudPlanAction, { action: "create" }>;

export function CreateCloudServer({ account, current, draft, onBack, onClose }: {
  account?: string;
  current?: GcpIdentity | null;
  draft?: CreateDraft;
  onBack: (draft: CreateDraft) => void;
  onClose: () => void;
}) {
  const actions = useActions();
  const [params] = useSearchParams();
  const accounts = useCloudQuery<AccountView[]>(accountsPath);
  const choices = accounts.data?.filter((a) => a.kind === "gcp") ?? [];
  const [picked, setPicked] = useState(draft?.account ?? account);
  const selected = picked ? choices.find((a) => a.name === picked)
    : choices.find((a) => a.project === current?.project) ?? choices[0];
  const preview = !choices.length;
  const [name, setName] = useState(draft?.name ?? "");
  const [zoneChoice, setZone] = useState(draft?.zone);
  const requestedRegion = params.get("region");
  const here = requestedRegion || regionOf(current?.zone ?? "");
  const [region, setRegion] = useState(priceRegions.includes(here) ? here : "asia-southeast1");
  const [machine, setMachine] = useState(draft?.machine_type ?? params.get("machine") ?? "e2-small");
  const [net, setNet] = useState(draft?.subnet ?? "");
  const path = selected ? cloudPath(selected.name) + "/options" : null;
  const catalog = useCloudQuery<CloudOptions>(path);
  const zones = catalog.data?.zones ?? [];
  const preferred = zoneChoice ?? (requestedRegion
    ? zones.find((z) => regionOf(z) === requestedRegion) ?? ""
    : current && selected?.project === current.project ? current.zone : "");
  const zone = zones.includes(preferred) ? preferred : "";
  const options = useCloudQuery<CloudOptions>(zone ? `${path}?zone=${encodeURIComponent(zone)}` : null);
  const subnets = options.data?.subnets ?? [];
  const subnet = subnets.includes(net) ? net : subnets.length === 1 ? subnets[0] : "";
  const location = preview ? region : zone;
  const types = (preview ? machineNames : options.data?.machine_types ?? [])
    .map((value) => ({ value, ...quote(location, value) }))
    .filter((m) => !preview || m.vm != null)
    .sort((a, b) => (a.total ?? Infinity) - (b.total ?? Infinity));
  const spec = types.find((m) => m.value === machine);
  const validName = /^[a-z](?:[a-z0-9-]{0,46}[a-z0-9])?$/.test(name);
  const canSubmit = !!(selected && zone && spec && subnet && validName);
  const submit = () => {
    if (!canSubmit || !selected) return;
    const cloud: CreateDraft = { action: "create", account: selected.name, name, zone, machine_type: machine, subnet };
    onClose();
    actions.plan({
      title: `新建云服务器 ${name}`,
      cloud,
      back: () => onBack(cloud),
      then: `/servers/${encodeURIComponent(name)}`,
    });
  };

  if (accounts.loading) return <Skeleton className="h-36 m-5 rounded-lg" />;
  if (accounts.error) return <div className="p-5"><Retry {...accounts} /></div>;
  return (
    <>
      <div className="min-h-0 flex-1 overflow-y-auto p-5 space-y-4">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-body">
          <CloudIcon className="size-4 text-primary" />
          <span className="font-medium">Google Cloud</span>
          <span className="min-w-0 text-meta text-muted-foreground wrap-anywhere">
            {preview ? "价格试算 · 未关联账号" : selected && [choices.length === 1 && selected.name, selected.project].filter(Boolean).join(" / ")}
          </span>
        </div>
        {(choices.length > 1 || (!preview && !selected)) && (
          <Field label="厂商账号" htmlFor="cloud-create-account">
            <AppSelect
              id="cloud-create-account" className="w-full h-10" value={selected?.name ?? ""}
              options={choices.map((a) => ({ value: a.name, label: a.name, hint: a.project ?? undefined }))}
              onValueChange={(v) => { setPicked(v); setZone(""); setNet(""); }}
            />
          </Field>
        )}
        {!preview && (
          <Field label="服务器名称" htmlFor="cloud-create-name" help={name && !validName ? "名称须以字母开头，不能以短横线结尾" : undefined}>
            <Input id="cloud-create-name" value={name} maxLength={48} aria-invalid={!!name && !validName}
              className="font-mono h-10" placeholder="server-2" onChange={(e) => setName(toName(e.target.value))} />
          </Field>
        )}
        <Field label={preview ? "地区" : "可用区"} htmlFor="cloud-create-zone">
          <AppSelect
            id="cloud-create-zone" className="w-full h-10" searchable value={location}
            disabled={!preview && !zones.length}
            placeholder={catalog.loading ? "读取可用区…" : !selected ? "先选账号" : !zones.length ? "无可用区" : "选择可用区"}
            contentClassName="w-[var(--radix-popover-trigger-width)] max-w-none"
            options={(preview ? priceRegions : zones).map((z) => {
              const estimate = preview ? quote(z, machine).total : null;
              return { value: z, label: locationName(z), hint: estimate == null ? undefined : `${dollars(estimate)}/月` };
            })}
            onValueChange={(v) => {
              if (preview) setRegion(v);
              else { setZone(v); setNet(""); }
            }}
          />
        </Field>
        {catalog.error != null && <Retry {...catalog} />}
        <Field label="机型" htmlFor="cloud-create-type" note={spec?.cpu && (
          <>{spec.cpu} vCPU{/^e2-(micro|small|medium)$/.test(machine) && "（共享）"} · {spec.memory} GiB</>
        )}>
          <AppSelect
            id="cloud-create-type" className="w-full h-10" searchable value={spec?.value ?? ""}
            contentClassName="w-[var(--radix-popover-trigger-width)] max-w-none"
            disabled={!types.length}
            placeholder={!location ? "先选可用区" : options.loading ? "读取中…" : !types.length ? "无可用机型" : "选择机型"}
            options={types.map(({ value, total, memory }) => ({
              value, label: value,
              hint: [total != null ? `整机 ${dollars(total)}/月` : "暂无报价", memory && `${memory} GiB`].filter(Boolean).join(" · "),
            }))}
            onValueChange={setMachine}
          />
        </Field>
        {options.error != null && <Retry {...options} />}
        {options.data && subnets.length !== 1 && (
          <Field label="子网" htmlFor="cloud-create-subnet">
            <AppSelect id="cloud-create-subnet" className="w-full h-10" value={subnet} disabled={!subnets.length}
              placeholder={subnets.length ? "选择子网" : "无可用子网"}
              options={subnets.map((s) => ({ value: s, label: s }))} onValueChange={setNet} />
          </Field>
        )}
        <div className="text-meta text-muted-foreground wrap-anywhere">
          Debian 12 · 20 GiB 均衡盘 · 临时公网 IPv4{subnets.length === 1 && ` · ${subnet} 子网`}
        </div>
        {spec && <CreatePrice zone={location} machine={machine} />}
      </div>
      <SheetFooter className="flex-row justify-end border-t px-5">
        <Button variant="ghost" onClick={onClose}>取消</Button>
        {preview ? (
          <Button asChild>
            <Link to={`${accountPage}&${new URLSearchParams({ add: "gcp", from: "create", region, machine })}`}>
              关联 Google Cloud 账号
            </Link>
          </Button>
        ) : (
          <Button disabled={!canSubmit} onClick={submit}>预览计划</Button>
        )}
      </SheetFooter>
    </>
  );
}

export function AccountInventory({ account }: { account: string }) {
  const inventory = useCloudQuery<CloudInventory>(cloudPath(account));
  const [tab, setTab] = useState("instances");
  const [linked, setLinked] = useState<"all" | "linked" | "unlinked">("all");
  if (inventory.error) return <Retry {...inventory} />;
  if (!inventory.data) return <Skeleton className="h-36 rounded-lg" />;
  const { instances, addresses } = inventory.data;
  const mixed = instances.some((i) => i.server) && instances.some((i) => !i.server);
  const visible = !mixed || linked === "all" ? instances : instances.filter((i) => !!i.server === (linked === "linked"));
  const idle = addresses.filter((a) => a.status === "RESERVED");
  return (
    <Tabs value={tab} onValueChange={setTab} className="gap-3 text-body">
      <TabsList>
        <TabsTrigger value="instances">实例 {instances.length}</TabsTrigger>
        <TabsTrigger value="addresses">静态 IP {addresses.length}</TabsTrigger>
        <Button variant="ghost" size="icon-sm" className="ml-auto" aria-label="刷新云资源" onClick={inventory.refresh}><RefreshCwIcon /></Button>
      </TabsList>
      <TabsContent value="instances">
        {mixed && (
          <Segmented value={linked} onChange={setLinked} options={[["all", "全部"], ["linked", "已接入"], ["unlinked", "未接入"]]} />
        )}
        <div className="divide-y">
          {!visible.length && <p className="text-muted-foreground">暂无实例</p>}
          {visible.map((vm) => (
            <div key={vm.id} className="py-3 space-y-1.5 wrap-anywhere">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-medium">{vm.name}</span>
                {vm.status === "RUNNING" ? <StatusBadge tone="ok" text="运行中" /> :
                  <StatusBadge tone="idle" text={vm.status === "TERMINATED" ? "已停止" : vm.status} />}
              </div>
              <div className="text-meta text-muted-foreground">{vm.zone} · {vm.machine_type} · {vm.ip ?? "无公网 IP"}</div>
              <div className="flex flex-wrap items-center justify-between gap-1 text-meta text-muted-foreground">
                <MachinePrice zone={vm.zone} machine={vm.machine_type} />
                {vm.server ? (
                  <Link className="inline-flex items-center gap-1 text-primary" to={`/servers/${encodeURIComponent(vm.server)}`}>
                    {vm.server}<ChevronRightIcon className="size-3" />
                  </Link>
                ) : <span>未接入</span>}
              </div>
            </div>
          ))}
        </div>
      </TabsContent>
      <TabsContent value="addresses">
        <div className="divide-y">
          <div className="pb-2 text-meta text-muted-foreground">{addresses.length ? `空闲 ${idle.length} 个` : "暂无静态 IP"}</div>
          {addresses.map((addr) => {
            const free = addr.status === "RESERVED";
            const rate = idlePrice(addr.region);
            return (
              <div key={addr.region + "/" + addr.name} className="space-y-1.5 py-3 wrap-anywhere">
                <div className="flex flex-wrap items-center justify-between gap-1">
                  <span className="font-mono">{addr.ip}</span>
                  <span className={free ? "text-warning" : "text-muted-foreground"}>
                    {free ? `空闲 · ${rate == null ? "暂无报价" : dollars(month(rate)) + "/月"}` : addr.status === "IN_USE" ? "使用中" : addr.status}
                  </span>
                </div>
                <div className="text-meta text-muted-foreground">{addr.name} · {addr.region} · {addr.tier}</div>
              </div>
            );
          })}
        </div>
      </TabsContent>
      <div className="text-meta text-muted-foreground">{priceDate} 公开价快照 · USD · 每月 {hours} 小时{tab === "instances" && " · 不含磁盘和网络"}</div>
    </Tabs>
  );
}
