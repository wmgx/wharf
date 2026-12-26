import type { ActionArg, ActionCatalog, Effect } from "../types";

export interface ActionArgRow {
  name: string;
  required: boolean;
  position: number | null;
  about: string;
}

export interface ActionDisplayRow {
  name: string;
  about: string;
  effect: Effect;
  args: ActionArgRow[];
}

export function hasBoundActions(spec: { actions?: { set?: string } | null } | null | undefined): boolean {
  return Boolean(spec?.actions?.set);
}

export function actionEffectLabel(effect: Effect): { text: string; tone: "neutral" | "info" } {
  return effect === "write"
    ? { text: "修改", tone: "info" }
    : { text: "查询", tone: "neutral" };
}

export function sortedActionArgs(args: Record<string, ActionArg> | null | undefined): ActionArgRow[] {
  return Object.entries(args ?? {})
    .map(([name, arg]) => ({
      name,
      required: Boolean(arg.required),
      position: arg.position ?? null,
      about: arg.about ?? "",
    }))
    .sort((a, b) => {
      const posA = a.position ?? Number.MAX_SAFE_INTEGER;
      const posB = b.position ?? Number.MAX_SAFE_INTEGER;
      if (posA !== posB) return posA - posB;
      if (a.required !== b.required) return a.required ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
}

export function catalogActions(catalog: ActionCatalog | null | undefined): ActionDisplayRow[] {
  return Object.entries(catalog?.actions ?? {}).map(([name, info]) => ({
    name,
    about: info.about ?? "",
    effect: info.effect,
    args: sortedActionArgs(info.args),
  }));
}
