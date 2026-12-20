import { ShieldCheckIcon } from "lucide-react";
import { usePoll } from "@/api";
import { CodeBlock, ErrorNote, Notice } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { AclView } from "@/types";

export function AccessControl() {
  const { data: acl, error } = usePoll<AclView>("/api/network/acl", 60000);
  return (
    <Card className="gap-0">
      <CardHeader className="px-5 pt-4 pb-3 flex flex-row flex-wrap items-center justify-between gap-2">
        <CardTitle className="text-body font-medium flex items-center gap-2">
          <ShieldCheckIcon className="size-4 text-muted-foreground" />
          <span>组网 ACL 策略</span>
        </CardTitle>
        {acl?.status && (
          <Badge variant={acl.status === "正常" ? "secondary" : "outline"} className="text-[11px]">
            {acl.status}
          </Badge>
        )}
      </CardHeader>
      <CardContent className="px-5 pb-4 space-y-3">
        <ErrorNote error={error} />
        {acl && acl.raw != null ? (
          <>
            {acl.status && acl.status !== "正常" && <Notice kind="warn">{acl.status}</Notice>}
            <CodeBlock lang="json" maxHeightClass="max-h-72">
              {acl.raw}
            </CodeBlock>
          </>
        ) : acl && (acl.status || acl.hint) ? (
          <Notice kind="warn">
            {acl.status}
            {acl.hint && <div>{acl.hint}</div>}
          </Notice>
        ) : (
          <div className="text-body text-muted-foreground">暂无组网 ACL 策略配置</div>
        )}
      </CardContent>
    </Card>
  );
}
