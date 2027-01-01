import type { AccountView } from "@/types";

export function accountLabel(account: AccountView | string, accounts?: AccountView[] | null): string {
  const a = typeof account === "string" ? accounts?.find((item) => item.name === account) : account;
  if (!a) return "—";
  if (a.display_name) return a.display_name;
  if (a.kind === "aliyun") return "阿里云";
  if (a.kind !== "gcp") return a.name;
  const project = a.project_number || a.project;
  const multiple = accounts?.some((other) => other.kind === "gcp" && !other.display_name && other.name !== a.name);
  return multiple && project ? `Google Cloud · ${project}` : "Google Cloud";
}
