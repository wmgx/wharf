import { PlusIcon } from "lucide-react";
import { FORM_SECTION } from "@/components/AnchorSettingsLayout";
import { AppSelect } from "@/components/AppSelect";
import { CodeEditor } from "@/components/code-editor";
import { SectionTitle } from "@/components/common";
import { KvRows } from "@/components/fields";
import { Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import type { ServiceSpec } from "@/types";
import { ConfigFiles, filePathOk } from "../config-files";
import type { ComposeInfo } from "@/components/compose";
import type { FileSpec } from "@/types.gen";
import type { Dispatch, SetStateAction } from "react";
import type { EnvMode, EnvRow } from "./helpers";

export const EnvironmentSection = ({
  draft, set, isCompose, composeInfo, envMode, setEnvMode, envRows, envText, syncEnvRows,
  syncEnvText,
}: {
  draft: ServiceSpec;
  set: (p: Partial<ServiceSpec>) => void;
  isCompose: boolean;
  composeInfo: ComposeInfo;
  envMode: EnvMode;
  setEnvMode: Dispatch<SetStateAction<EnvMode>>;
  envRows: EnvRow[];
  envText: string;
  syncEnvRows: (rows: EnvRow[]) => void;
  syncEnvText: (text: string) => void;
}) => (
  <section id="svc-sec-env" className={FORM_SECTION}>
    <SectionTitle
      action={
        <span className="inline-flex flex-wrap items-center gap-2">
          {isCompose && composeInfo.services.length > 1 ? (
            <span className="inline-flex items-center gap-1.5 text-body text-muted-foreground">
              加到
              <AppSelect
                ariaLabel="作用的容器"
                value={draft.container ?? "__none__"}
                onValueChange={(v) => set({ container: v === "__none__" ? undefined : v })}
                className="w-32"
                options={[
                  { value: "__none__", label: "默认容器" },
                  ...composeInfo.services.map((c) => ({ value: c, label: c })),
                ]}
              />
            </span>
          ) : null}
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="text-muted-foreground"
            onClick={() => setEnvMode((m) => (m === "kv" ? "text" : "kv"))}
          >
            {envMode === "kv" ? "粘贴 .env" : "逐行编辑"}
          </Button>
          {envMode === "kv" && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-muted-foreground"
              onClick={() => syncEnvRows([...envRows, { key: "", value: "" }])}
            >
              <PlusIcon className="size-3.5" />
              添加变量
            </Button>
          )}
        </span>
      }
    >
      环境变量
    </SectionTitle>
    <Panel className="divide-y text-body">
      <div className="p-5 space-y-2">
        {envMode === "kv" ? (
          <KvRows
            rows={envRows}
            onChange={syncEnvRows}
            keyPlaceholder="KEY"
            valuePlaceholder="值，或输入 [[ 引用"
            secretRefs
            addLabel=""
            emptyText="还没有环境变量"
          />
        ) : (
          <div className="space-y-1.5">
            <label className="sr-only" htmlFor="service-env">
              环境变量
            </label>
            <CodeEditor
              id="service-env"
              lang="env"
              secrets
              className="min-h-32"
              placeholder={"KEY=value\nTOKEN=[[MY_SECRET]]"}
              value={envText}
              onChange={syncEnvText}
            />
          </div>
        )}
      </div>
    </Panel>
  </section>
);

export const FilesSection = ({
  set, files, cfgIdx, setCfgIdx,
}: {
  set: (p: Partial<ServiceSpec>) => void;
  files: FileSpec[];
  cfgIdx: number;
  setCfgIdx: (idx: number) => void;
}) => (
  <section id="svc-sec-files" className={FORM_SECTION}>
    <SectionTitle
      action={
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="text-muted-foreground"
          onClick={() => {
            const next = [...files, { path: "/etc/app/config.yaml", content: "" }];
            set({ files: next });
            setCfgIdx(next.length - 1);
          }}
        >
          <PlusIcon className="size-3.5" />
          文件
        </Button>
      }
    >
      配置文件
    </SectionTitle>
    <ConfigFiles
      files={files}
      selectedIdx={cfgIdx}
      onSelectIdx={setCfgIdx}
      onChange={(next) => set({ files: next.length ? next : undefined })}
    />
    {!files.every((f) => filePathOk(f.path)) && (
      <p className="mt-2 text-meta text-destructive">
        配置文件路径必须为容器内绝对路径且不能重复
      </p>
    )}
  </section>
);
