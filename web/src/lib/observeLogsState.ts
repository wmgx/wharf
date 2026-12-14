/**
 * 多服务观测日志的选择与响应隔离纯逻辑：
 * 1) 区分「首次无参访问」与「用户主动清空」，清空最后一项后保持空选；
 * 2) 查询参数空串显式保留 `services=`，防止清空或刷新后重新自动选前两个；
 * 3) 按当前选择组合 key 严格隔离响应缓存，切换组合或失败时绝不展示旧组合日志。
 */
export function resolveSelectedServices(params: {
  querySvcs: string | null;
  allServiceNames: string[];
  prevSelected: string[];
  initialized: boolean;
  max?: number;
}): { selected: string[]; initialized: boolean } {
  const { querySvcs, allServiceNames, prevSelected, initialized, max = 10 } = params;
  const available = new Set(allServiceNames);

  if (querySvcs !== null) {
    const requested = querySvcs
      .split(",")
      .map((x) => x.trim())
      .filter((x) => x && available.has(x));
    return {
      selected: [...new Set(requested)].slice(0, max),
      initialized: true,
    };
  }

  if (!initialized) {
    return {
      selected: allServiceNames.slice(0, 2),
      initialized: true,
    };
  }

  const kept = prevSelected.filter((n) => available.has(n));
  return { selected: kept, initialized: true };
}

/** 序列化 URL `services` 参数：空数组返回空串并由调用方保留 `services=`，不删除键。 */
export function buildServicesQueryParam(next: string[]): string {
  return next.join(",");
}

export function selectionKeyOf(selected: string[], tail: number): string {
  return `${selected.join(",")}|${tail}`;
}

export function getVisibleMultiLogs<T>(
  cache: { key: string; data: T } | null,
  currentKey: string,
): T | null {
  if (!cache || cache.key !== currentKey) return null;
  return cache.data;
}
