import React, { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { AppSelect } from "@/components/AppSelect";
import { cn } from "@/lib/utils";

const SETTINGS_SCROLL =
  "scroll-mt-[calc(var(--sticky-head-h,0px)+4.5rem)] md:scroll-mt-[calc(var(--sticky-head-h,0px)+1.5rem)]";
export const SETTINGS_FRAME =
  "mx-auto w-full max-w-[1220px] space-y-4 px-1 md:px-3 lg:px-5";
export const SETTINGS_FILE_FRAME = cn(
  SETTINGS_FRAME,
  "settings-file-page flex min-h-40 flex-1 flex-col",
);
export const FORM_SECTION = cn(SETTINGS_SCROLL, "max-w-[760px]");
export const SERVER_FORM_SECTION =
  "max-w-[760px] scroll-mt-[calc(var(--sticky-head-h,0px)+1.5rem)]";
export const WIDE_SECTION = cn(SETTINGS_SCROLL, "max-w-[980px]");

export interface AnchorSection {
  id: string;
  label: string;
  dirty?: boolean;
}

interface AnchorSettingsLayoutProps {
  sections: AnchorSection[];
  initialActive?: string;
  directorySide?: "left" | "right";
  mobileDirectoryTarget?: HTMLElement | null;
  action?: React.ReactNode;
  children: React.ReactNode;
}

/** 左侧粘性目录 + 移动端顶部下拉 + 真实 ScrollSpy 滚动同步高亮 */
export function AnchorSettingsLayout({
  sections,
  initialActive,
  directorySide = "left",
  mobileDirectoryTarget,
  action,
  children,
}: AnchorSettingsLayoutProps) {
  const [activeId, setActiveId] = useState("");
  const lockUntilRef = useRef(0);
  const barRef = useRef<HTMLDivElement>(null);
  const mobileJump = useRef("");
  const right = directorySide === "right";

  useEffect(() => {
    const bar = barRef.current;
    const item = bar?.querySelector('[data-anchor-active="1"]');
    if (!bar || !item || bar.scrollWidth <= bar.clientWidth) return;
    const bounds = bar.getBoundingClientRect();
    const selected = item.getBoundingClientRect();
    if (selected.left < bounds.left) bar.scrollLeft += selected.left - bounds.left;
    else if (selected.right > bounds.right)
      bar.scrollLeft += selected.right - bounds.right;
  }, [activeId]);

  useEffect(() => {
    if (initialActive && sections.some((s) => s.id === initialActive)) {
      const el = document.getElementById(initialActive);
      const scroller = document.getElementById("wharf-main-scroll");
      if (scroller && scroller.scrollHeight > scroller.clientHeight + 32) {
        setActiveId(initialActive);
      }
      if (el) {
        const timer = window.setTimeout(
          () => el.scrollIntoView({ behavior: "instant", block: "start" }),
          60,
        );
        return () => window.clearTimeout(timer);
      }
    }
  }, [initialActive]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const scroller = document.getElementById("wharf-main-scroll");
    if (!scroller || sections.length === 0) return;

    const computeActive = () => {
      if (Date.now() < lockUntilRef.current) return;
      const scrollable = scroller.scrollHeight > scroller.clientHeight + 32;
      if (!scrollable) {
        setActiveId("");
        return;
      }
      const scrollerRect = scroller.getBoundingClientRect();
      if (
        scroller.scrollTop > 16 &&
        scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 24
      ) {
        setActiveId(sections[sections.length - 1].id);
        return;
      }
      const headH =
        parseFloat(
          getComputedStyle(scroller).getPropertyValue("--sticky-head-h"),
        ) || 0;
      const barHeight = barRef.current?.offsetHeight || 0;
      const triggerY = scrollerRect.top + headH + Math.max(40, barHeight + 24);
      let current = sections[0].id;
      for (const sec of sections) {
        const el = document.getElementById(sec.id);
        if (!el) continue;
        const rect = el.getBoundingClientRect();
        if (rect.top <= triggerY) {
          current = sec.id;
        }
      }
      setActiveId(current);
    };

    computeActive();
    scroller.addEventListener("scroll", computeActive, { passive: true });
    window.addEventListener("resize", computeActive);
    const ro = new ResizeObserver(computeActive);
    ro.observe(scroller);
    return () => {
      scroller.removeEventListener("scroll", computeActive);
      window.removeEventListener("resize", computeActive);
      ro.disconnect();
    };
  }, [sections]);

  const jumpTo = (id: string) => {
    const scroller = document.getElementById("wharf-main-scroll");
    const scrollable = Boolean(scroller && scroller.scrollHeight > scroller.clientHeight + 32);
    const el = document.getElementById(id);
    if (!scrollable && el) {
      el.classList.add("ring-2", "ring-primary/40", "rounded-xl", "transition-shadow");
      window.setTimeout(() => {
        el.classList.remove("ring-2", "ring-primary/40", "rounded-xl", "transition-shadow");
      }, 900);
      return;
    }
    setActiveId(id);
    lockUntilRef.current = Date.now() + 450;
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  };

  const mobileBar = (
    <div
      ref={barRef}
      data-anchor-bar="1"
      className={cn(
        "flex items-center gap-2 pb-1 text-meta",
        mobileDirectoryTarget
          ? "justify-between"
          : "md:hidden sticky top-[var(--sticky-head-h,0px)] z-10 -mx-1 bg-background/95 px-1 py-1.5 backdrop-blur-xs border-b",
      )}
    >
      <div className={cn("min-w-0", mobileDirectoryTarget ? "w-44" : "flex-1")}>
        <AppSelect
          ariaLabel="目录"
          placeholder="目录"
          value={mobileJump.current ? activeId : ""}
          options={sections.map((sec) => ({
            value: sec.id,
            label: sec.label,
            hint: sec.dirty ? "已修改" : undefined,
          }))}
          onValueChange={(value) => {
            mobileJump.current = value;
            jumpTo(value);
          }}
        />
      </div>
      {action}
    </div>
  );

  return (
    <div className="mx-auto w-full max-w-[1040px] space-y-3 pt-2">
      {mobileDirectoryTarget
        ? createPortal(mobileBar, mobileDirectoryTarget)
        : mobileBar}

      <div className="flex flex-col md:flex-row gap-6 items-start">
        <aside
          className={cn(
            "hidden md:block shrink-0 w-44 sticky top-[calc(var(--sticky-head-h,0px)+1rem)]",
            right && "md:order-2",
          )}
        >
          <div className="mb-1.5 flex items-center justify-between gap-2 px-2">
            <div className="text-[11px] font-medium text-muted-foreground">
              设置目录
            </div>
            {action}
          </div>
          <nav className="space-y-0.5">
            {sections.map((sec) => {
              const active = activeId === sec.id;
              return (
                <button
                  key={sec.id}
                  type="button"
                  onClick={() => jumpTo(sec.id)}
                  className={cn(
                    "w-full text-left px-2.5 py-1.5 rounded-lg text-xs flex items-center justify-between gap-2 transition-colors cursor-pointer",
                    active
                      ? "bg-accent text-foreground font-medium"
                      : "text-muted-foreground hover:text-foreground hover:bg-accent/70",
                  )}
                >
                  <span className="truncate">{sec.label}</span>
                  {sec.dirty && (
                    <span className="size-1.5 rounded-full bg-primary shrink-0" />
                  )}
                </button>
              );
            })}
          </nav>
        </aside>

        <div className="flex-1 min-w-0 space-y-6 w-full">{children}</div>
      </div>
    </div>
  );
}
