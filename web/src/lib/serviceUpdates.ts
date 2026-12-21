export const REFRESH_TARGET = "__refresh__";
export const SOURCE_IMAGE_KEY = "__source__";

export interface UpgradeTag {
  image: string;
  tag: string;
  major?: boolean;
}

export interface ServiceUpdateLike {
  newer?: boolean;
  newer_images?: string[];
  tags?: UpgradeTag[];
  error?: string | null;
}

export interface ServiceLike {
  name: string;
  spec: {
    display_name?: string | null;
    server?: string | null;
    source: object;
  };
  containers?: { service?: string; image?: string }[];
}

export interface UpgradeTargetOption {
  /** `"__refresh__"` 表示同标签更新；否则为目标标签名。 */
  value: string;
  kind: "refresh" | "retag";
  label: string;
  tag?: string;
  major?: boolean;
}

export interface ServiceUpgradeItem {
  key: string;
  service: string;
  serviceDisplayName: string;
  server?: string;
  image: string;
  /** 多容器服务里的容器名列表；单容器服务为空数组。 */
  containers: string[];
  hasDigestUpdate: boolean;
  options: UpgradeTargetOption[];
  defaultOption: string;
  /** 同标签更新或存在同大版本升级时默认勾选；仅剩大版本升级时默认不勾选。 */
  defaultChecked: boolean;
  majorOnly: boolean;
}

export type UpgradeChange =
  | { op: "refresh_images"; name: string; image?: string }
  | { op: "retag_image"; name: string; image: string; tag: string };

function tagNumericParts(tag: string): number[] | null {
  const cleaned = tag.replace(/^v/i, "");
  const m = cleaned.match(/^(\d+(?:\.\d+)*)/);
  if (!m) return null;
  return m[1].split(".").map((n) => Number(n));
}

/** 版本号降序比较：优先按前缀数字段降序，再按字典序降序。 */
export function compareTagDesc(a: string, b: string): number {
  const pa = tagNumericParts(a);
  const pb = tagNumericParts(b);
  if (pa && pb) {
    const len = Math.max(pa.length, pb.length);
    for (let i = 0; i < len; i++) {
      const da = pa[i] ?? 0;
      const db = pb[i] ?? 0;
      if (da !== db) return db - da;
    }
  }
  return b.localeCompare(a);
}

/** 可升级标签排序：同大版本升级排在前面，大版本排在后面；同一镜像的多个标签按版本号降序。 */
export function orderUpgradeTags<T extends UpgradeTag>(tags?: readonly T[] | null): T[] {
  if (!tags?.length) return [];
  const imageOrder = new Map<string, number>();
  for (const t of tags) {
    if (!imageOrder.has(t.image)) imageOrder.set(t.image, imageOrder.size);
  }
  const sortGroup = (list: T[]) =>
    [...list].sort((a, b) => {
      if (a.image === b.image) return compareTagDesc(a.tag, b.tag);
      return (imageOrder.get(a.image) ?? 0) - (imageOrder.get(b.image) ?? 0);
    });
  const regular: T[] = [];
  const major: T[] = [];
  for (const t of tags) {
    if (t.major) major.push(t);
    else regular.push(t);
  }
  return [...sortGroup(regular), ...sortGroup(major)];
}

/** 筛出某个具体镜像对应的可升级标签（同大版本优先，版本降序）。 */
export function upgradeTagsForImage<T extends UpgradeTag>(
  tags: readonly T[] | null | undefined,
  image: string,
): T[] {
  if (!tags?.length) return [];
  return orderUpgradeTags(tags.filter((t) => t.image === image));
}

/** 列表标签文案：单个直接显示目标版本，多个显示数量。 */
export function serviceTagBadgeText(tags?: readonly UpgradeTag[] | null): string | null {
  if (!tags?.length) return null;
  const ordered = orderUpgradeTags(tags);
  return ordered.length === 1 ? `可升 ${ordered[0].tag}` : `可升 ${ordered.length} 项`;
}

/** 悬停提示文案：列出全部可升级镜像与目标版本。 */
export function serviceTagTooltip(tags?: readonly UpgradeTag[] | null): string | undefined {
  const ordered = orderUpgradeTags(tags);
  if (!ordered.length) return undefined;
  return ordered
    .map((t) => `${t.image} → ${t.tag}${t.major ? "（大版本）" : ""}`)
    .join("；");
}

/** 升级菜单项里的版本文案。 */
export function upgradeTagLabel(tag: UpgradeTag): string {
  return `${tag.tag}${tag.major ? "（大版本）" : ""}`;
}

/** 轻量静态提取 Compose `services:` 下各容器名与 `image:` 映射（无外部依赖，便于单测）。 */
export function extractComposeServiceImages(content?: string | null): { service: string; image: string }[] {
  if (!content) return [];
  const lines = content.split(/\r?\n/);
  const out: { service: string; image: string }[] = [];
  let inServices = false;
  let serviceIndent: number | null = null;
  let currentService: string | null = null;

  for (const rawLine of lines) {
    const line = rawLine.replace(/\s+#.*$/, "");
    if (!line.trim() || line.trim().startsWith("#")) continue;
    const indent = line.length - line.trimStart().length;
    const trimmed = line.trim();

    if (indent === 0) {
      inServices = /^services\s*:\s*$/.test(trimmed);
      serviceIndent = null;
      currentService = null;
      continue;
    }
    if (!inServices) continue;

    if (serviceIndent === null) {
      const m = trimmed.match(/^([A-Za-z0-9_.-]+)\s*:/);
      if (m) {
        serviceIndent = indent;
        currentService = m[1];
      }
      continue;
    }

    if (indent === serviceIndent) {
      const m = trimmed.match(/^([A-Za-z0-9_.-]+)\s*:/);
      currentService = m ? m[1] : null;
      continue;
    }

    if (indent > serviceIndent && currentService) {
      const m = trimmed.match(/^image\s*:\s*(.+)$/);
      if (m) {
        const val = m[1].trim().replace(/^['"]|['"]$/g, "").trim();
        if (val) out.push({ service: currentService, image: val });
      }
    }
  }
  return out;
}

/** 提取服务中每个镜像对应的容器名列表，并判断该服务是否为多容器服务。 */
export function serviceImageContainers(
  svc: ServiceLike,
  composeImages?: readonly { service: string; image: string }[],
): { map: Map<string, string[]>; multi: boolean } {
  const map = new Map<string, string[]>();
  const allContainers = new Set<string>();
  const add = (image: string | undefined, container: string | undefined) => {
    const img = image?.trim();
    const name = container?.trim();
    if (!name) return;
    allContainers.add(name);
    if (!img) return;
    const list = map.get(img) ?? [];
    if (!list.includes(name)) {
      list.push(name);
      map.set(img, list);
    }
  };

  if (composeImages?.length) {
    for (const entry of composeImages) add(entry.image, entry.service);
  } else {
    const src = svc.spec.source as { compose?: { content?: string | null } };
    if (src.compose?.content) {
      for (const entry of extractComposeServiceImages(src.compose.content)) {
        add(entry.image, entry.service);
      }
    }
  }

  for (const c of svc.containers ?? []) {
    add(c.image, c.service);
  }

  const multi = allContainers.size > 1 || (svc.containers?.length ?? 0) > 1;
  return { map, multi };
}

/** 构造单个服务的所有可升级条目（按镜像聚合，多容器服务附带容器名）。 */
export function buildServiceUpgradeItems(
  svc: ServiceLike,
  upd?: ServiceUpdateLike | null,
  composeImages?: readonly { service: string; image: string }[],
): ServiceUpgradeItem[] {
  if (!upd || (!upd.newer && !upd.tags?.length)) return [];

  const displayName = svc.spec.display_name || svc.name;
  const { map, multi } = serviceImageContainers(svc, composeImages);
  const newerSet = new Set(upd.newer_images ?? []);
  const orderedTags = orderUpgradeTags(upd.tags);

  const tagsByImage = new Map<string, UpgradeTag[]>();
  for (const t of orderedTags) {
    const list = tagsByImage.get(t.image) ?? [];
    list.push(t);
    tagsByImage.set(t.image, list);
  }

  // 兜底：单镜像或 Git 构建来源可能只有 upd.newer=true 而无 newer_images。
  const items: ServiceUpgradeItem[] = [];
  const src = svc.spec.source as { image?: string; build?: unknown };
  if (upd.newer && newerSet.size === 0) {
    if (typeof src.image === "string" && src.image) {
      newerSet.add(src.image);
    } else {
      const label = src.build !== undefined ? "拉取最新代码并构建" : "同标签更新";
      items.push({
        key: `${svc.name}::${SOURCE_IMAGE_KEY}`,
        service: svc.name,
        serviceDisplayName: displayName,
        server: svc.spec.server ?? undefined,
        image: SOURCE_IMAGE_KEY,
        containers: [],
        hasDigestUpdate: true,
        options: [{ value: REFRESH_TARGET, kind: "refresh", label }],
        defaultOption: REFRESH_TARGET,
        defaultChecked: true,
        majorOnly: false,
      });
    }
  }

  const imageList: string[] = [];
  const pushImage = (img: string) => {
    if (!imageList.includes(img)) imageList.push(img);
  };
  for (const img of map.keys()) {
    if (newerSet.has(img) || tagsByImage.has(img)) pushImage(img);
  }
  for (const t of orderedTags) pushImage(t.image);
  for (const img of newerSet) pushImage(img);

  for (const image of imageList) {
    const hasDigest = newerSet.has(image);
    const imgTags = tagsByImage.get(image) ?? [];
    const regularTags = imgTags.filter((t) => !t.major);
    const majorTags = imgTags.filter((t) => t.major);

    const options: UpgradeTargetOption[] = [
      ...regularTags.map((t) => ({
        value: t.tag,
        kind: "retag" as const,
        label: upgradeTagLabel(t),
        tag: t.tag,
        major: false,
      })),
      ...(hasDigest
        ? [{ value: REFRESH_TARGET, kind: "refresh" as const, label: "同标签更新" }]
        : []),
      ...majorTags.map((t) => ({
        value: t.tag,
        kind: "retag" as const,
        label: upgradeTagLabel(t),
        tag: t.tag,
        major: true,
      })),
    ];
    if (!options.length) continue;

    const majorOnly = !hasDigest && regularTags.length === 0;
    const defaultOption = options[0].value;
    items.push({
      key: `${svc.name}::${image}`,
      service: svc.name,
      serviceDisplayName: displayName,
      server: svc.spec.server ?? undefined,
      image,
      containers: multi ? (map.get(image) ?? []) : [],
      hasDigestUpdate: hasDigest,
      options,
      defaultOption,
      defaultChecked: !majorOnly,
      majorOnly,
    });
  }

  // 非大版本条目排前，仅大版本条目排后，方便勾选。
  return [
    ...items.filter((i) => !i.majorOnly),
    ...items.filter((i) => i.majorOnly),
  ];
}

/** 跨多个服务构造可升级条目。 */
export function buildBatchUpgradeItems(
  services: readonly ServiceLike[],
  updates?: Record<string, ServiceUpdateLike> | null,
): ServiceUpgradeItem[] {
  if (!updates) return [];
  const out: ServiceUpgradeItem[] = [];
  for (const svc of services) {
    out.push(...buildServiceUpgradeItems(svc, updates[svc.name]));
  }
  return out;
}

/** 根据用户勾选和目标选择，生成提交给 `/api/plan` 的变更列表。 */
export function buildUpgradeChanges(
  items: readonly ServiceUpgradeItem[],
  checkedKeys: ReadonlySet<string>,
  selectedOptions: Readonly<Record<string, string>>,
): UpgradeChange[] {
  const changes: UpgradeChange[] = [];
  for (const item of items) {
    if (!checkedKeys.has(item.key)) continue;
    const chosen = selectedOptions[item.key] ?? item.defaultOption;
    const opt = item.options.find((o) => o.value === chosen) ?? item.options[0];
    if (!opt) continue;
    if (opt.kind === "retag" && opt.tag) {
      changes.push({
        op: "retag_image",
        name: item.service,
        image: item.image,
        tag: opt.tag,
      });
    } else if (item.image === SOURCE_IMAGE_KEY) {
      changes.push({ op: "refresh_images", name: item.service });
    } else {
      changes.push({ op: "refresh_images", name: item.service, image: item.image });
    }
  }
  return changes;
}

/** 格式化单条可升级项的目标摘要。 */
export function formatUpgradeItemBrief(item: ServiceUpgradeItem): string {
  const opt = item.options[0];
  const target = opt.kind === "refresh" ? opt.label : `→ ${opt.label}`;
  if (item.containers.length > 0) {
    return `${item.containers.join("/")} ${target}`;
  }
  return target;
}

/** 服务列表与顶栏使用的更新徽章及悬停详情（多容器服务标出容器名）。 */
export function serviceUpdateBadge(
  items: readonly ServiceUpgradeItem[],
): { text: string; tooltip: string } | null {
  if (!items.length) return null;
  const tooltip = items
    .map((item) => {
      const who =
        item.containers.length > 0
          ? `${item.containers.join("/")}（${item.image}）`
          : item.image === SOURCE_IMAGE_KEY
            ? item.serviceDisplayName
            : item.image;
      const targets = item.options
        .map((o) => (o.kind === "refresh" ? o.label : `→ ${o.label}`))
        .join(" / ");
      return `${who}：${targets}`;
    })
    .join("；");

  if (items.length === 1) {
    const it = items[0];
    const opt = it.options[0];
    if (it.containers.length > 0) {
      const who = it.containers.join("/");
      const text = opt.kind === "refresh" ? `${who} 新版本` : `${who} 可升 ${opt.tag}`;
      return { text, tooltip };
    }
    const text = opt.kind === "refresh" ? "新版本" : `可升 ${opt.tag}`;
    return { text, tooltip };
  }

  const containerNames = items
    .flatMap((it) => it.containers)
    .filter((v, i, arr) => arr.indexOf(v) === i);
  if (containerNames.length > 0) {
    const head = containerNames.slice(0, 2).join("、");
    const text =
      items.length > 2 || containerNames.length > 2
        ? `${head} 等 ${items.length} 项`
        : `${head} 可升`;
    return { text, tooltip };
  }
  return { text: `可升 ${items.length} 项`, tooltip };
}

/** 服务概览「版本检查」行的明细文案。 */
export function serviceOverviewUpdateText(items: readonly ServiceUpgradeItem[]): string {
  if (!items.length) return "已是最新";
  return items.map(formatUpgradeItemBrief).join(" · ");
}
