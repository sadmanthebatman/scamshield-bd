"use client";
import { useEffect, useState } from "react";
import { api } from "./api";

/** Loads a path. Keeps the old data on screen while a new path loads. */
export function useApi<T>(path: string) {
  const [state, setState] = useState<{ path?: string; data?: T; error?: string }>({});
  useEffect(() => {
    let current = true;
    api<T>(path).then(
      (data) => current && setState({ path, data }),
      (e: Error) => current && setState({ path, error: e.message }),
    );
    return () => { current = false; };
  }, [path]);
  return { ...state, loading: state.path !== path };
}
