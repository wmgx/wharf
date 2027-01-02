import { FORM_SECTION } from "@/components/AnchorSettingsLayout";
import { SectionTitle } from "@/components/common";
import { LimitsFields, Segmented } from "@/components/fields";
import { Panel } from "@/components/kit";
import { bytes } from "@/components/metrics";
import { Button } from "@/components/ui/button";
import type { ComposeInfo } from "@/components/compose";
import type { ComponentUsage } from "@/types.gen";

type LimitInputs = { memory: string; cpu: string; pids: string };

export const LimitsSection = ({
  isCompose, composeInfo, component, setSelectedComponent, setLimitText, usage, peakMemBytes,
  peakCpuPct, fillSuggestedLimits, inputs, updateLimits,
}: {
  isCompose: boolean;
  composeInfo: ComposeInfo;
  component: string;
  setSelectedComponent: (v: string) => void;
  setLimitText: (value: null) => void;
  usage: ComponentUsage | undefined;
  peakMemBytes: number;
  peakCpuPct: number;
  fillSuggestedLimits: () => void;
  inputs: LimitInputs;
  updateLimits: (field: keyof LimitInputs, value: string) => void;
}) => (
  <section id="svc-sec-limits" className={FORM_SECTION}>
    <SectionTitle
      action={
        <span className="inline-flex flex-wrap items-center gap-2">
          {isCompose && composeInfo.services.length > 1 && (
            <Segmented
              value={component}
              onChange={(v) => {
                setSelectedComponent(v);
                setLimitText(null);
              }}
              options={composeInfo.services.map((c) => [c, c] as [string, string])}
            />
          )}
          {((isCompose && usage?.memory_peak) || peakMemBytes > 0) && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-muted-foreground"
              onClick={fillSuggestedLimits}
            >
              按近 7 天峰值填充
            </Button>
          )}
        </span>
      }
    >
      资源上限
    </SectionTitle>
    <Panel className="p-5">
      <LimitsFields
        value={inputs}
        disabled={isCompose && !component}
        onChange={updateLimits}
        peakMem={
          isCompose
            ? usage?.memory_peak != null
              ? bytes(usage.memory_peak)
              : undefined
            : peakMemBytes > 0
              ? bytes(peakMemBytes)
              : undefined
        }
        peakCpu={
          isCompose
            ? usage?.cpu_peak != null
              ? `${usage.cpu_peak.toFixed(1)}%`
              : undefined
            : peakCpuPct > 0
              ? `${peakCpuPct.toFixed(1)}%`
              : undefined
        }
      />
    </Panel>
  </section>
);
