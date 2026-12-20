import { dollars, hours, idlePrice, month, priceDate, quote } from "@/lib/gcpPricing";

const network = "https://cloud.google.com/vpc/network-pricing#ipaddress";
const disk = "https://cloud.google.com/compute/disks-image-pricing";
const source = (machine: string) => "https://cloud.google.com/products/compute/pricing/" +
  (/^c2d?-/.test(machine) ? "compute-optimized" : "general-purpose");

export function MachinePrice({ zone, machine }: { zone: string; machine: string }) {
  const { vm } = quote(zone, machine);
  return (
    <a href={source(machine)} target="_blank" rel="noreferrer"
      className="hover:text-primary tabular-nums" title={`Google Cloud · ${priceDate} · ${hours} 小时，不含磁盘和网络`}>
      机型参考价 {vm == null ? "暂无" : `${dollars(month(vm))}/月`}
    </a>
  );
}

export function CreatePrice({ zone, machine }: { zone: string; machine: string }) {
  const price = quote(zone, machine);
  const parts = [
    { label: machine, value: price.vm == null ? null : month(price.vm), href: source(machine) },
    { label: "20 GiB 均衡盘", value: price.disk, href: disk },
    { label: "公网 IPv4", value: price.ip, href: network },
  ];
  return (
    <div className="rounded-xl border bg-muted/25 text-body tabular-nums" aria-live="polite">
      <div className="flex items-center justify-between gap-2 px-4 py-3">
        <div>
          <div className="text-meta text-muted-foreground">整机预估 · USD</div>
          <div className="mt-0.5 text-lg font-semibold tracking-tight">
            {price.total == null ? "暂无完整报价" : <>{dollars(price.total)}<span className="text-body font-normal text-muted-foreground"> / 月</span></>}
          </div>
        </div>
        {price.total != null && <div className="text-muted-foreground">{dollars(price.total / hours, 4)} / 小时</div>}
      </div>
      <dl className="mx-4 space-y-1.5 border-t py-3">
        {parts.map(({ label, value, href }) => (
          <div key={label} className="flex justify-between gap-3">
            <dt className="min-w-0 truncate text-muted-foreground">
              <a href={href} target="_blank" rel="noreferrer" className="hover:text-primary hover:underline">{label}</a>
            </dt>
            <dd>{value == null ? "暂无报价" : dollars(value)}</dd>
          </div>
        ))}
      </dl>
      <div className="border-t px-4 py-2.5 text-meta leading-relaxed text-muted-foreground">
        {priceDate} 公开价快照 · 每月 {hours} 小时<br />
        未计流量、税费、折扣和免费额度
      </div>
    </div>
  );
}

export function RotatePrice({ zone, reuse }: { zone: string; reuse: boolean }) {
  const idle = idlePrice(zone);
  return (
    <div className="space-y-1.5 rounded-xl border bg-muted/25 px-4 py-3 text-body tabular-nums" aria-live="polite">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span>IP 费用变化</span>
        <strong>{reuse ? "预计不变" : idle == null ? "暂无报价" : `约 +${dollars(month(idle))}/月`}</strong>
      </div>
      <div className="text-meta leading-relaxed text-muted-foreground">
        {reuse ? "复用空闲 IP，原 IP 转为空闲" : "新申请静态 IP，原 IP 保留并转为空闲"}
        {idle != null && <div>闲置单价 {dollars(idle, 5).replace(/0+$/, "")}/小时 · {dollars(month(idle))}/月</div>}
        <a href={network} target="_blank" rel="noreferrer" className="hover:text-primary">{priceDate} 公开价快照 · USD · 每月 {hours} 小时</a>
      </div>
    </div>
  );
}
