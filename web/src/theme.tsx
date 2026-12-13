import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

export type Theme = "light" | "dark";

const THEME_KEY = "wharf.theme";
const LEGACY_KEY = "wharf-ui-appearance";

function initialTheme(): Theme {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "light" || saved === "dark") return saved;
    const legacy = JSON.parse(localStorage.getItem(LEGACY_KEY) || "{}") as { mode?: string };
    if (legacy.mode === "light" || legacy.mode === "dark") return legacy.mode;
  } catch {
    // 隐私模式读不到时按系统明暗定初值。
  }
  return typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";
}

const Ctx = createContext<{
  theme: Theme;
  setTheme: (next: Theme) => void;
  toggle: () => void;
}>({
  theme: "light",
  setTheme: () => {},
  toggle: () => {},
});

export const useTheme = () => useContext(Ctx);

/** 仅浅色/深色两档：首次按系统明暗定初值，之后只认用户选择。 */
export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<Theme>(initialTheme);
  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    document.documentElement.style.colorScheme = theme;
  }, [theme]);
  const setTheme = (next: Theme) => {
    setThemeState(next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      // 只在本次页面里生效。
    }
  };
  const toggle = () => setTheme(theme === "light" ? "dark" : "light");
  return <Ctx.Provider value={{ theme, setTheme, toggle }}>{children}</Ctx.Provider>;
}
