export interface UpgradeTag {
  image: string;
  tag: string;
  major?: boolean;
}

/** 可升级标签排序：同大版本升级排在前面，大版本排在后面，保持同组原有顺序。 */
export function orderUpgradeTags<T extends UpgradeTag>(tags?: readonly T[] | null): T[] {
  if (!tags?.length) return [];
  const regular: T[] = [];
  const major: T[] = [];
  for (const t of tags) {
    if (t.major) major.push(t);
    else regular.push(t);
  }
  return [...regular, ...major];
}

/** 筛出某个具体镜像对应的可升级标签（同大版本优先）。 */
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
