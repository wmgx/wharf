import { useState } from "react";
import { AlertTriangleIcon, DownloadIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/api";
import { CodeBlock } from "@/components/CodeHighlight";
import { Field } from "@/components/fields";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import type { CoreStatusView } from "@/types";

export function SyncAndEmergencyTab({
  coreStatus,
  refreshCoreStatus,
}: {
  coreStatus: CoreStatusView | null;
  refreshCoreStatus: () => void;
}) {
  const [bundleOpen, setBundleOpen] = useState<"export" | "import" | null>(null);
  const [bundlePass, setBundlePass] = useState("");
  const [bundleText, setBundleText] = useState("");
  const [bundleBusy, setBundleBusy] = useState(false);
  const [previewJson, setPreviewJson] = useState<string | null>(null);
  const [resuming, setResuming] = useState(false);

  const loadWorldPreview = async () => {
    try {
      const data = await api.get<unknown>("/api/export");
      setPreviewJson(JSON.stringify(data, null, 2));
    } catch (e) {
      toast.error("读取配置失败", { description: (e as Error).message });
    }
  };

  const downloadWorld = async () => {
    try {
      const data = await api.get<unknown>("/api/export");
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `wharf-export-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      toast.error("导出失败", { description: (e as Error).message });
    }
  };

  const exportBundle = async () => {
    if (bundlePass.length < 12) {
      toast.error("加密口令至少 12 个字符");
      return;
    }
    setBundleBusy(true);
    try {
      const res = await api.post<{ bundle: unknown; summary: { services: string[]; secret_names: string[] } }>(
        "/api/export/bundle",
        { passphrase: bundlePass, services: [] },
      );
      const blob = new Blob([JSON.stringify(res.bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `wharf-bundle-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      toast.success(`已导出配置包（${res.summary.services.length} 服务，${res.summary.secret_names.length} 密钥）`);
      setBundleOpen(null);
      setBundlePass("");
    } catch (e) {
      toast.error("导出配置包失败", { description: (e as Error).message });
    } finally {
      setBundleBusy(false);
    }
  };

  const importBundle = async () => {
    if (!bundleText.trim() || !bundlePass) return;
    setBundleBusy(true);
    try {
      const parsed = JSON.parse(bundleText);
      const res = await api.post<{ secrets?: { created?: string[]; updated?: string[]; skipped?: string[] }; plan?: { plan_id?: string } }>(
        "/api/import/bundle",
        { bundle: parsed, passphrase: bundlePass, mode: "only_missing" },
      );
      toast.success(`已导入（密钥新增 ${res.secrets?.created?.length ?? 0}，计划 ${res.plan?.plan_id ?? "-"}）`);
      setBundleOpen(null);
      setBundlePass("");
      setBundleText("");
    } catch (e) {
      toast.error("导入配置包失败", { description: (e as Error).message });
    } finally {
      setBundleBusy(false);
    }
  };

  const resumeNormal = async () => {
    setResuming(true);
    try {
      await api.post("/api/core/resume", {});
      toast.success("已退出安全模式，恢复自动运维");
      refreshCoreStatus();
    } catch (e) {
      toast.error("恢复失败", { description: (e as Error).message });
    } finally {
      setResuming(false);
    }
  };

  const safeMode = Boolean(coreStatus?.safe_mode);

  return (
    <div className="space-y-4">
      <Card className="gap-0">
        <CardHeader className="px-4 pt-4 pb-3 flex flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-body font-medium">集群配置导出与迁移包</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={() => void loadWorldPreview()}>
              预览配置 JSON
            </Button>
            <Button type="button" variant="outline" size="sm" onClick={() => { setBundlePass(""); setBundleOpen("export"); }}>
              导出加密包
            </Button>
            <Button type="button" variant="outline" size="sm" onClick={() => { setBundlePass(""); setBundleText(""); setBundleOpen("import"); }}>
              导入加密包
            </Button>
            <Button type="button" variant="outline" size="sm" onClick={() => void downloadWorld()}>
              <DownloadIcon className="size-3.5" />
              导出 JSON
            </Button>
          </div>
        </CardHeader>
        <CardContent className="px-4 pb-4 space-y-3">
          {previewJson ? (
            <CodeBlock lang="json" code={previewJson} maxHeightClass="max-h-72" />
          ) : (
            <div className="text-xs text-muted-foreground">
              支持导出加密便携包用于跨控制面迁移，或随时查看当前全量配置快照。
            </div>
          )}
        </CardContent>
      </Card>

      <Card className={safeMode ? "gap-0 border-destructive/50 bg-destructive/5" : "gap-0 border-destructive/25"}>
        <CardHeader className="px-4 pt-4 pb-2 flex flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-body font-medium flex items-center gap-1.5 text-destructive">
            {safeMode ? <AlertTriangleIcon className="size-4" /> : <ShieldAlertIcon className="size-4" />}
            <span>应急安全模式</span>
          </CardTitle>
          <StatusBadge tone={safeMode ? "bad" : "ok"} text={safeMode ? "安全模式生效中" : "正常运行"} />
        </CardHeader>
        <CardContent className="px-4 pb-4 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="text-muted-foreground">
            {safeMode
              ? "当前已暂停自动清理、自动备份、自愈、主备切换、自动更新与告警外发。"
              : "若从历史快照恢复控制面或发生异常，系统会进入安全模式暂停全部自动巡检与切换。"}
          </div>
          {safeMode && (
            <Button type="button" size="sm" variant="destructive" disabled={resuming} onClick={() => void resumeNormal()}>
              {resuming ? "恢复中…" : "退出安全模式并恢复"}
            </Button>
          )}
        </CardContent>
      </Card>

      <Dialog open={Boolean(bundleOpen)} onOpenChange={(o) => !o && setBundleOpen(null)}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{bundleOpen === "export" ? "导出加密配置包" : "导入加密配置包"}</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-sm">
            {bundleOpen === "import" && (
              <Field label="加密包 JSON">
                <Textarea
                  rows={6}
                  value={bundleText}
                  onChange={(e) => setBundleText(e.target.value)}
                  placeholder="粘贴 wharf-bundle JSON 内容"
                  className="font-mono text-xs"
                />
              </Field>
            )}
            <Field label={bundleOpen === "export" ? "设置加密口令（至少 12 位）" : "解密口令"}>
              <Input type="password" value={bundlePass} onChange={(e) => setBundlePass(e.target.value)} />
            </Field>
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" size="sm" onClick={() => setBundleOpen(null)}>
              取消
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={bundleBusy || !bundlePass}
              onClick={() => void (bundleOpen === "export" ? exportBundle() : importBundle())}
            >
              {bundleBusy ? "处理中…" : bundleOpen === "export" ? "导出下载" : "开始导入"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
