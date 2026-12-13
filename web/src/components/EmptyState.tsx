import type { ReactNode } from "react";

/** 空状态：只写标题或少量原因/动作，不写引导提示语 */
export function EmptyState({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) {
  return (
    <div data-empty-state className="flex flex-col items-center gap-1.5 px-4 py-6 text-center">
      <div className="text-body text-muted-foreground">{title}</div>
      {hint && <div className="max-w-sm text-xs text-muted-foreground">{hint}</div>}
      {action && <div className="pt-2">{action}</div>}
    </div>
  );
}
