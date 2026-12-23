import { useEffect, useState } from "react";

export type ResolvedTheme = "light" | "dark";

function prefersDark(): boolean {
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

/** Resolves the persisted theme preference against the OS color scheme. */
export function useResolvedTheme(preference: string): ResolvedTheme {
  const [systemDark, setSystemDark] = useState(prefersDark);

  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (event: MediaQueryListEvent) => setSystemDark(event.matches);
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, []);

  if (preference === "light" || preference === "dark") return preference;
  return systemDark ? "dark" : "light";
}
