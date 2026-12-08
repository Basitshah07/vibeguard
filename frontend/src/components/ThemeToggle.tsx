"use client";
import { useEffect, useState } from "react";

/**
 * Light/dark theme toggle.
 * - Persists the choice in localStorage under "vibeguard-theme".
 * - Light is the default; "dark" adds the `dark` class to <html>
 *   (Tailwind darkMode: "class"). The inline script in layout.tsx
 *   applies the saved choice before first paint to avoid a flash.
 */
export default function ThemeToggle() {
  const [dark, setDark] = useState(false);

  useEffect(() => {
    setDark(document.documentElement.classList.contains("dark"));
  }, []);

  function toggle() {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
    try {
      localStorage.setItem("vibeguard-theme", next ? "dark" : "light");
    } catch {
      /* storage unavailable (private mode) — theme still applies for the session */
    }
  }

  return (
    <button
      type="button"
      onClick={toggle}
      aria-label={dark ? "Switch to light theme" : "Switch to dark theme"}
      title={dark ? "Switch to light theme" : "Switch to dark theme"}
      className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-300 bg-white text-base text-slate-700 shadow-sm transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:shadow-none dark:hover:bg-slate-800"
    >
      {dark ? "☀" : "☾"}
    </button>
  );
}
