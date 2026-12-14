import { composePorts, parseCompose } from "@/lib/compose";
import { formatEnv, toName } from "@/lib/serviceFields";
import type { PortSpec, RecipeView, ServiceSpec, VolumeSpec } from "@/types";

export type ServicePresetField =
  | "kind"
  | "image"
  | "compose"
  | "ports"
  | "envText"
  | "name"
  | "displayName"
  | "group"
  | "volumes"
  | "limits";

export interface RecipePresetPatch {
  kind: "image" | "compose";
  image?: string;
  compose?: string;
  ports?: PortSpec[];
  envText?: string;
  name?: string;
  displayName?: string;
  group?: string;
  volumes?: VolumeSpec[];
  limits?: ServiceSpec["limits"];
}

export type RecipeResolveResult =
  | { status: "custom" }
  | { status: "loading" }
  | { status: "missing" }
  | { status: "ready"; patch: RecipePresetPatch };

const BUILTIN_SPECS: Record<string, { spec: Partial<ServiceSpec>; name: string }> = {
  "builtin:nginx": {
    name: "nginx",
    spec: {
      source: { image: "nginx:alpine" },
      ports: [{ name: "http", container: 80 }],
    },
  },
  "builtin:redis": {
    name: "redis",
    spec: {
      source: { image: "redis:7-alpine" },
      ports: [{ name: "redis", container: 6379 }],
    },
  },
};

/** 兼容简化别名（例如 URL 传入 ?recipe=nginx 或 ?recipe=redis）。 */
export function normalizeRecipeId(raw?: string): string {
  if (!raw || raw === "__picker__") return "custom";
  if (raw === "nginx") return "builtin:nginx";
  if (raw === "redis") return "builtin:redis";
  return raw;
}

/**
 * 解析配方预填补丁，严格跳过用户已手动编辑过的字段，避免异步返回覆盖用户输入。
 */
export function resolveRecipePatch(
  rawRecipeId: string,
  recipes: RecipeView[] | null | undefined,
  editedFields: ReadonlySet<ServicePresetField>,
): RecipeResolveResult {
  const recipeId = normalizeRecipeId(rawRecipeId);
  if (recipeId === "custom") return { status: "custom" };

  let name = "";
  let spec: Partial<ServiceSpec> | undefined;

  if (recipeId in BUILTIN_SPECS) {
    name = BUILTIN_SPECS[recipeId].name;
    spec = BUILTIN_SPECS[recipeId].spec;
  } else {
    if (!recipes) return { status: "loading" };
    const found = recipes.find((r) => r.name === recipeId);
    if (!found) return { status: "missing" };
    name = found.name;
    spec = found.spec;
  }

  const source = spec?.source;
  const patch: RecipePresetPatch = {
    kind: source && "compose" in source ? "compose" : "image",
  };

  if (source && "image" in source && !editedFields.has("image")) {
    patch.image = source.image;
  }
  if (source && "compose" in source && !editedFields.has("compose")) {
    const text = source.compose.content ?? "";
    patch.compose = text;
    if (!editedFields.has("ports")) {
      patch.ports = spec?.ports?.length ? spec.ports : composePorts(parseCompose(text));
    }
  } else if (!editedFields.has("ports") && spec?.ports?.length) {
    patch.ports = spec.ports;
  }

  if (!editedFields.has("envText") && spec?.env) {
    patch.envText = formatEnv(spec.env);
  }
  if (!editedFields.has("name") && name) {
    patch.name = toName(name);
  }
  if (!editedFields.has("displayName") && spec?.display_name) {
    patch.displayName = spec.display_name;
  }
  if (!editedFields.has("group") && spec?.group) {
    patch.group = spec.group;
  }
  if (!editedFields.has("volumes") && spec?.volumes?.length) {
    patch.volumes = spec.volumes;
  }
  if (!editedFields.has("limits") && spec?.limits !== undefined) {
    patch.limits = spec.limits;
  }

  return { status: "ready", patch };
}
