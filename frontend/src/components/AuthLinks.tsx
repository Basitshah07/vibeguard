"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { clearToken, getToken } from "@/lib/api";

/**
 * Header auth actions.
 * - No stored token: "Log in" link + a prominent "Register" button, so the
 *   auth pages are always reachable from anywhere (previously the header had
 *   no link to them at all and users could be stranded on an error page).
 * - Stored token: a "Log out" button that clears the token and goes to /login.
 * Re-checks on every route change and on cross-tab storage events.
 */
export default function AuthLinks() {
  const pathname = usePathname();
  const router = useRouter();
  const [loggedIn, setLoggedIn] = useState(false);

  useEffect(() => {
    const check = () => setLoggedIn(!!getToken());
    check();
    window.addEventListener("storage", check);
    return () => window.removeEventListener("storage", check);
  }, [pathname]);

  function logout() {
    clearToken();
    setLoggedIn(false);
    router.push("/login");
    router.refresh();
  }

  if (loggedIn) {
    return (
      <button
        type="button"
        onClick={logout}
        className="rounded-lg border border-slate-300 px-3.5 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
      >
        Log out
      </button>
    );
  }

  return (
    <div className="flex items-center gap-2">
      <Link
        href="/login"
        className="rounded-lg px-3.5 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-100 hover:text-slate-900 dark:text-slate-200 dark:hover:bg-slate-800 dark:hover:text-white"
      >
        Log in
      </Link>
      <Link
        href="/register"
        className="rounded-lg bg-gradient-to-r from-indigo-600 to-violet-600 px-3.5 py-2 text-sm font-medium text-white shadow-sm shadow-indigo-600/20 transition hover:shadow-md hover:brightness-110"
      >
        Register
      </Link>
    </div>
  );
}
