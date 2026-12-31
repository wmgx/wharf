import { CloudIcon, DownloadIcon } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ago } from "@/components/common";
import { Rows } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { KIND_NAME, edgeSourceLabel, edgeTask, edgeTone, projectOf } from "@/lib/edge";
import { accountLabel } from "@/lib/accountLabel";
import { useStatus } from "@/status";
import { HintRow } from "./containers";
import type { AccountView, EdgeProjectView } from "@/types";

export { KIND_NAME, edgeSourceLabel, edgeTask, edgeTone, projectOf };

/** 服务页下方：厂商账号里还没纳管的 Workers / Pages，每个账号一行提示。 */
export function EdgeList() {
  const { status } = useStatus();
  const actions = useActions();
  const unmanaged = status?.edge_unmanaged ?? [];
  const { data: accounts } = usePoll<AccountView[]>(unmanaged.length ? "/api/accounts" : null, 60000);
  const [params, setParams] = useSearchParams();
  const [picked, setAccount] = useState<string | null>(null);
  // 从"新建 → 导入 Workers / Pages"进来（?edge=1）：打开第一个有未纳管项目的账号。
  const account = params.get("edge") === "1" ? (unmanaged[0]?.account ?? null) : picked;
  if (unmanaged.length === 0) return null;
  const importOne = (p: EdgeProjectView) =>
    actions.plan({ title: `导入 ${p.project}`, changes: [{ op: "import_edge_app", name: p.project, spec: { account: p.account, kind: p.kind } }] });
  const byAccount = new Map<string, EdgeProjectView[]>();
  for (const p of unmanaged) byAccount.set(p.account, [...(byAccount.get(p.account) ?? []), p]);
  const list = account ? (byAccount.get(account) ?? []) : [];
  const closeAccount = () => {
    setAccount(null);
    if (params.has("edge")) {
      const next = new URLSearchParams(params);
      next.delete("edge");
      setParams(next, { replace: true });
    }
  };
  return (
    <>
      <Rows>
        {[...byAccount].map(([acc, group]) => (
          <HintRow key={acc} icon={<CloudIcon className="size-4" />} label={accountLabel(acc, accounts)} text={`${group.length} 个 Workers / Pages 未纳管`} onClick={() => setAccount(acc)} />
        ))}
      </Rows>
      <Dialog open={!!account} onOpenChange={(o) => !o && closeAccount()}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>{account && accountLabel(account, accounts)} 里未纳管的 Workers / Pages</DialogTitle>
          </DialogHeader>
          <div className="grid max-h-[60vh] gap-1.5 overflow-y-auto">
            {list.map((p) => (
              <div key={`${p.kind}/${p.project}`} className="flex items-center gap-3 rounded-lg border px-3 py-2">
                <CloudIcon className="size-4 shrink-0 text-muted-foreground" />
                <div className="grid min-w-0 flex-1 gap-0.5">
                  <div className="flex items-center gap-2 text-sm font-medium">
                    {p.project}
                    <Badge variant="outline">{KIND_NAME[p.kind]}</Badge>
                  </div>
                  <div className="truncate font-mono text-xs text-muted-foreground">
                    {[p.url?.replace(/^https:\/\//, ""), p.modified_at && `${ago(p.modified_at)}更新`].filter(Boolean).join(" · ")}
                  </div>
                </div>
                <Button
                  variant="outline"
                  size="xs"
                  onClick={() => {
                    closeAccount();
                    importOne(p);
                  }}
                >
                  <DownloadIcon />
                  导入
                </Button>
              </div>
            ))}
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}

/** 从「没纳管的」Popover 打开的 Cloudflare Workers / Pages 列表与导入弹窗。 */
export function EdgeListDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const { status } = useStatus();
  const actions = useActions();
  const unmanaged = status?.edge_unmanaged ?? [];
  const { data: accounts } = usePoll<AccountView[]>(unmanaged.length ? "/api/accounts" : null, 60000);
  const importOne = (p: EdgeProjectView) => {
    onOpenChange(false);
    actions.plan({
      title: `导入 ${p.project}`,
      changes: [{ op: "import_edge_app", name: p.project, spec: { account: p.account, kind: p.kind } }],
    });
  };
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent aria-describedby={undefined} className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>未纳管的 Workers / Pages</DialogTitle>
        </DialogHeader>
        <div className="grid max-h-[60vh] gap-1.5 overflow-y-auto">
          {unmanaged.length === 0 ? (
            <div className="py-8 text-center text-sm text-muted-foreground">
              当前没有发现未纳管的 Cloudflare Workers / Pages 项目。
            </div>
          ) : (
            unmanaged.map((p) => (
              <div key={`${p.account}:${p.kind}/${p.project}`} className="flex items-center gap-3 rounded-lg border px-3 py-2">
                <CloudIcon className="size-4 shrink-0 text-muted-foreground" />
                <div className="grid min-w-0 flex-1 gap-0.5">
                  <div className="flex items-center gap-2 text-sm font-medium">
                    <span className="truncate">{p.project}</span>
                    <Badge variant="outline">{KIND_NAME[p.kind]}</Badge>
                    <Badge variant="secondary" className="font-mono text-[11px]">{accountLabel(p.account, accounts)}</Badge>
                  </div>
                  <div className="truncate font-mono text-xs text-muted-foreground">
                    {[p.url?.replace(/^https:\/\//, ""), p.modified_at && `${ago(p.modified_at)}更新`].filter(Boolean).join(" · ")}
                  </div>
                </div>
                <Button variant="outline" size="xs" onClick={() => importOne(p)}>
                  <DownloadIcon />
                  导入
                </Button>
              </div>
            ))
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
