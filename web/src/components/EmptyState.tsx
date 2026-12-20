import type { ReactNode } from "react";
import { ArrowLeft } from "lucide-react";

export function BackLink({
  label,
  onClick,
}: {
  label: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="inline-flex items-center gap-1 text-meta text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
    >
      <ArrowLeft className="size-3.5" />
      <span>{label}</span>
    </button>
  );
}

/** 空状态：只写标题或少量原因/动作，不写引导提示语 */
export function EmptyState({
  title,
  hint,
  description,
  action,
}: {
  title: string;
  hint?: string;
  description?: string;
  action?: ReactNode;
}) {
  const sub = hint ?? description;
  return (
    <div data-empty-state className="flex flex-col items-center gap-1.5 px-4 py-6 text-center">
      <div className="text-sm font-medium text-foreground">{title}</div>
      {sub && <div className="max-w-sm text-xs text-muted-foreground">{sub}</div>}
      {action && <div className="pt-2">{action}</div>}
    </div>
  );
}
