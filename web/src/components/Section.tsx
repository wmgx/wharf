import type React from "react";
import { SectionTitle } from "@/components/common";
import { Panel } from "@/components/kit";

/**
 * 详情页里的一个区块：标题 + 数量 + 右侧一个轻按钮，下面是分隔线隔开的行。
 * 空的时候只显示一行灰字，不撑高。
 */
export function Section({
  title,
  count,
  action,
  emptyText,
  isEmpty,
  children,
}: {
  title: React.ReactNode;
  count?: number;
  action?: React.ReactNode;
  emptyText?: string;
  isEmpty?: boolean;
  children?: React.ReactNode;
}) {
  return (
    <section>
      <SectionTitle count={count} action={action}>
        {title}
      </SectionTitle>
      <Panel>
        {isEmpty ? (
          <div className="px-4 py-3.5 text-body text-muted-foreground">{emptyText}</div>
        ) : (
          <div className="divide-y text-body">{children}</div>
        )}
      </Panel>
    </section>
  );
}

/** 区块里的一行：左边主信息 + 次要信息，右边一个操作 */
export function SectionRow({
  primary,
  secondary,
  aside,
  onClick,
}: {
  primary: React.ReactNode;
  secondary?: React.ReactNode;
  aside?: React.ReactNode;
  onClick?: () => void;
}) {
  return (
    <div
      onClick={onClick}
      className={
        "flex items-center justify-between gap-3 px-4 py-3" +
        (onClick ? " cursor-pointer hover:bg-accent/50 transition-colors" : "")
      }
    >
      <div className="min-w-0">
        <div className="flex items-center gap-2 min-w-0">{primary}</div>
        {secondary && (
          <div className="text-meta text-muted-foreground truncate mt-0.5">{secondary}</div>
        )}
      </div>
      {aside && (
        <div className="shrink-0 flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
          {aside}
        </div>
      )}
    </div>
  );
}
