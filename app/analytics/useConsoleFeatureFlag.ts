"use client";

import { useEffect, useSyncExternalStore } from "react";
import { getConsoleFlag, recordConsoleFlagExposure, subscribeToConsoleFlags } from "./browser";
import type { ConsoleFeatureFlag } from "./privacy";

const serverSnapshot = () => undefined;

export function useConsoleFeatureFlag(key: ConsoleFeatureFlag, fallback: boolean): boolean {
  const value = useSyncExternalStore(subscribeToConsoleFlags, () => getConsoleFlag(key), serverSnapshot);
  useEffect(() => {
    if (value !== undefined) recordConsoleFlagExposure(key);
  }, [key, value]);
  return value ?? fallback;
}
