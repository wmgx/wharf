import { useLayoutEffect, useState } from "react";
import { useLocation } from "react-router-dom";

// 只在本次浏览中保留列表视图，不把搜索词写入持久存储。
const state = new Map<string, unknown>();
export function useListState<T>(key: string, initial: T) {
  const { pathname, search } = useLocation();
  const id = pathname + search + ":" + key;
  const [value, setValue] = useState<T>(() => (state.has(id) ? (state.get(id) as T) : initial));
  useLayoutEffect(() => {
    state.set(id, value);
  }, [id, value]);
  return [value, setValue] as const;
}

export function useListScroll() {
  const { pathname, search } = useLocation();
  useLayoutEffect(() => {
    const main = document.getElementById("wharf-main-scroll");
    const view = document.getElementById("wharf-view-root");
    if (!main || !view) return;
    // 用内容起点计算可用空间，滚动列表本身不会改变高度。
    const measure = () => {
      const bottom = main.getBoundingClientRect().top + main.clientHeight - main.scrollTop
        - parseFloat(getComputedStyle(view).paddingBottom);
      for (const box of view.querySelectorAll<HTMLElement>(".table-scroll:not(.table-compact), .fill-log")) {
        if (box.closest(".paged-list")) continue;
        if (!box.offsetWidth || !box.parentElement) continue;
        // 把同一容器里的批量操作条、日志行数和边框留出来。
        const rect = box.getBoundingClientRect();
        const reserved = box.parentElement.getBoundingClientRect().bottom - rect.bottom;
        const space = bottom - rect.top - reserved;
        box.style.setProperty("--available-height", `${Math.floor(space)}px`);
      }
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(main);
    observer.observe(view);
    return () => observer.disconnect();
  }, [pathname, search]);

  useLayoutEffect(() => {
    const main = document.getElementById("wharf-main-scroll");
    if (!main) return;
    const list = ["/services", "/domains", "/tasks", "/inbox", "/data"].includes(pathname);
    const key = pathname + search + ":scroll";
    const saved = state.get(key) as number[] | undefined;
    const elements = [main, ...main.querySelectorAll<HTMLElement>(".overflow-y-auto, .table-scroll")];
    elements.forEach((el, i) => {
      el.scrollTop = saved?.[i] ?? 0;
    });
    if (!list) return;
    const focusKey = key + ":focus";
    const previous = state.get(focusKey);
    if (previous) {
      const rows = main.querySelectorAll<HTMLElement>("[data-list-key]");
      Array.from(rows)
        .find((row) => row.dataset.listKey === previous && row.offsetWidth)
        ?.focus({ preventScroll: true });
      state.delete(focusKey);
    }
    const remember = (event: Event) => {
      if (!(event.target instanceof Element)) return;
      const row = event.target.closest<HTMLElement>("[data-list-key]");
      if (row) state.set(focusKey, row.dataset.listKey);
      else state.delete(focusKey);
    };
    main.addEventListener("click", remember, true);
    main.addEventListener("focusin", remember);
    return () => {
      state.set(
        key,
        elements.map((el) => el.scrollTop),
      );
      main.removeEventListener("click", remember, true);
      main.removeEventListener("focusin", remember);
    };
  }, [pathname, search]);
}
