export type EnvRow = { key: string; value: string };

export const envRowsFrom = (env?: Record<string, string>): EnvRow[] =>
  Object.entries(env ?? {}).map(([key, value]) => ({ key, value }));

export const envObjFrom = (rows: EnvRow[]): Record<string, string> => {
  const out: Record<string, string> = {};
  for (const r of rows) {
    const k = r.key.trim();
    if (k) out[k] = r.value;
  }
  return out;
};

export const portNum = (v: string) => (v === "" ? undefined : Number(v));

export const parsedNum = (v: string) => (v.trim() ? Number(v) : undefined);
