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
        className="rounded-[4px] border border-[#cfc2a6] px-3.5 py-2 text-sm font-semibold transition hover:border-[#b3352b] hover:text-[#b3352b] dark:border-[#3a2f26]"
      >
        Log out
      </button>
    );
  }

  return (
    <div className="flex items-center gap-2">
      <Link
        href="/login"
        className="rounded-[4px] px-3.5 py-2 text-sm font-semibold transition hover:text-[#b3352b]"
      >
        Log in
      </Link>
      <Link
        href="/register"
        className="rounded-[4px] bg-[#b3352b] px-3.5 py-2 text-sm font-bold text-[#fffdf7] shadow-sm transition hover:bg-[#8f2a22]"
      >
        Register
      </Link>
    </div>
  );
}
