import type { ReactNode } from "react";
import { usePoll } from "@/api";
import { CodeBlock, ErrorNote, Notice, SectionTitle } from "@/components/common";
import type { AclView } from "@/types";

export function AccessControl({ children }: { children: ReactNode }) {
  const { data: acl, error } = usePoll<AclView>("/api/network/acl", 60000);
  return <>
    <SectionTitle>访问控制</SectionTitle>
    <ErrorNote error={error} />
    {acl && (acl.raw != null
      ? <>
        {acl.status && acl.status !== "正常" && <Notice kind="warn">{acl.status}</Notice>}
        <details className="rounded-xl border bg-card p-4 text-body">
          <summary className="cursor-pointer">访问控制配置{acl.status === "正常" && " · 正常"}</summary>
          <div className="mt-3"><CodeBlock>{acl.raw}</CodeBlock></div>
        </details>
      </>
      : (acl.status || acl.hint) ? (
        <Notice kind="warn">
          {acl.status}
          {acl.hint && <div>{acl.hint}</div>}
        </Notice>
      ) : (
        <div className="rounded-xl border bg-card px-4 py-3 text-body text-muted-foreground">
          暂无访问控制配置
        </div>
      ))}
    {children}
  </>;
}
