import { createContext, useContext } from "react";
import type { ApiError } from "./api";
import type { Status } from "./types";

interface StatusCtx {
  status: Status | null;
  error: ApiError | null;
  refresh: () => Promise<void> | void;
}

export const StatusContext = createContext<StatusCtx>({
  status: null,
  error: null,
  refresh: () => {},
});

/** 全局状态：每 5 秒拉一次 /api/status，各页面共用。 */
export const useStatus = () => useContext(StatusContext);
