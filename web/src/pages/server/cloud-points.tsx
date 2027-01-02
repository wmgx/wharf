import { usePoll } from "@/api";
import { Notice } from "@/components/common";
import type { AccountView } from "@/types";
import type { CloudPermissions, CloudPoint } from "@/types.gen";

export const cloudPoints: { id: CloudPoint; name: string; description: string }[] = [
  { id: "power", name: "开关机", description: "开机、关机和重启云服务器。" },
  { id: "firewall", name: "改防火墙", description: "新增、修改和删除云端入站规则。" },
  { id: "ip", name: "换公网 IP", description: "保留和更换实例公网 IPv4。" },
  { id: "create", name: "买机器", description: "新建并自动接入云服务器。" },
];
export const gcpPoints: CloudPoint[] = ["power", "firewall", "ip", "create"];
export const aliyunPoints: CloudPoint[] = ["power", "firewall"];

export function pointName(id: CloudPoint) {
  return cloudPoints.find((p) => p.id === id)?.name ?? id;
}

export function normalizePoints(
  points: readonly CloudPoint[],
  available: readonly CloudPoint[],
): CloudPoint[] {
  return cloudPoints
    .map((p) => p.id)
    .filter((id) => available.includes(id) && points.includes(id));
}

export function addPoint(
  current: readonly CloudPoint[] | undefined,
  point: CloudPoint,
  available: readonly CloudPoint[],
): CloudPoint[] {
  return normalizePoints([...(current ?? []), point], available);
}

export function formatGranted(granted: readonly CloudPoint[]) {
  const names = cloudPoints.filter((p) => granted.includes(p.id)).map((p) => p.name);
  return ["查看", ...names].join("、");
}

export function useCloudPermissions(account?: AccountView) {
  const path = account?.kind === "gcp" || account?.kind === "aliyun"
    ? `/api/accounts/${encodeURIComponent(account.name)}/permissions`
    : null;
  const result = usePoll<CloudPermissions>(path, null);
  const granted = result.error ? undefined : result.data?.granted;
  return {
    ...result,
    granted,
    available: result.error ? undefined : result.data?.available,
    extraPolicies: result.error ? undefined : result.data?.extra_policies,
    has: (point: CloudPoint) => Boolean(granted?.includes(point)),
    label: granted ? formatGranted(granted) : result.error ? "权限未知" : "查询中…",
  };
}

export function PointPicker({
  available,
  selected,
  current,
  viewDescription,
  onChange,
}: {
  available: readonly CloudPoint[];
  selected: CloudPoint[];
  current?: readonly CloudPoint[];
  viewDescription: string;
  onChange: (next: CloudPoint[]) => void;
}) {
  const toggle = (id: CloudPoint) => {
    const next = selected.includes(id) ? selected.filter((p) => p !== id) : [...selected, id];
    onChange(normalizePoints(next, available));
  };
  const revoked = (current ?? []).filter((p) => available.includes(p) && !selected.includes(p));
  return (
    <>
      <fieldset className="min-w-0 space-y-2">
        <legend className="text-body font-medium">权限</legend>
        <label className="flex items-start gap-2 text-body text-muted-foreground">
          <input type="checkbox" className="mt-1 accent-primary" checked disabled />
          <span><strong className="font-medium text-foreground">查看</strong> · {viewDescription}</span>
        </label>
        {cloudPoints.filter((p) => available.includes(p.id)).map(({ id, name, description }) => (
          <label key={id} className="flex cursor-pointer items-start gap-2 text-body">
            <input
              type="checkbox"
              className="mt-1 accent-primary"
              checked={selected.includes(id)}
              onChange={() => toggle(id)}
            />
            <span><strong className="font-medium">{name}</strong> · {description}</span>
          </label>
        ))}
      </fieldset>
      {revoked.length > 0 && (
        <Notice kind="warn">将收回：{revoked.map(pointName).join("、")}</Notice>
      )}
    </>
  );
}
