import React, { useLayoutEffect, useRef } from "react";

/**
 * 详情页/列表页的页头 + 页签：滚动时吸在顶部。
 * 把自己的高度写进 --sticky-head-h，设置页的目录和锚点滚动据此避让。
 */
export function StickyHead({ children }: { children: React.ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const el = ref.current;
    const scroller = document.getElementById("wharf-main-scroll");
    if (!el || !scroller) return;
    const apply = () => scroller.style.setProperty("--sticky-head-h", `${el.offsetHeight}px`);
    apply();
    const ro = new ResizeObserver(apply);
    ro.observe(el);
    return () => {
      ro.disconnect();
      scroller.style.removeProperty("--sticky-head-h");
    };
  }, []);

  return (
    <div ref={ref} className="sticky top-0 z-20 -mt-3 pt-3 pb-1 bg-background space-y-4">
      {children}
    </div>
  );
}
