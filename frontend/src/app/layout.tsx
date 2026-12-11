import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";
import ThemeToggle from "@/components/ThemeToggle";
import AuthLinks from "@/components/AuthLinks";

const DESCRIPTION =
  "VibeGuard scans your website, Git repository or uploaded code for leaked secrets, vulnerable dependencies and risky patterns — then explains every finding in plain language with a 0–100 security score and a downloadable PDF report.";

export const metadata: Metadata = {
  title: "VibeGuard — Build with AI. Review with VibeGuard. Deploy with greater confidence.",
  description: DESCRIPTION,
  openGraph: {
    title: "VibeGuard — AI-Assisted Application Security",
    description: DESCRIPTION,
    type: "website",
  },
  twitter: {
    card: "summary",
    title: "VibeGuard — AI-Assisted Application Security",
    description: DESCRIPTION,
  },
};

// Runs before first paint: applies the saved theme so there is no flash
// of the wrong theme on load. Light is the default.
const themeInitScript = `(function(){try{var t=localStorage.getItem("vibeguard-theme");if(t==="dark"){document.documentElement.classList.add("dark");}}catch(e){}})();`;

function ShieldMark() {
  return (
    <svg viewBox="0 0 24 24" className="h-6 w-6 shrink-0" aria-hidden="true">
      <defs>
        <linearGradient id="vg-logo-grad" x1="0" y1="0" x2="24" y2="24" gradientUnits="userSpaceOnUse">
          <stop stopColor="#4f46e5" />
          <stop offset="1" stopColor="#7c3aed" />
        </linearGradient>
      </defs>
      <path fill="url(#vg-logo-grad)" d="M12 2.5 5 5v6c0 4.6 3 8.4 7 10.5C16 19.4 19 15.6 19 11V5l-7-2.5Z" />
      <path d="m9 11.6 2.1 2.1L15.3 9.5" fill="none" stroke="#fff" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeInitScript }} />
      </head>
      <body>
        <header className="sticky top-0 z-40 border-b border-slate-200 bg-white/75 shadow-sm backdrop-blur transition-colors dark:border-slate-800 dark:bg-slate-950/75 dark:shadow-none">
          <div className="mx-auto flex max-w-6xl items-start justify-between gap-4 px-6 py-4">
            <div>
              <Link href="/" className="flex items-center gap-2">
                <ShieldMark />
                <span className="bg-gradient-to-r from-indigo-600 to-violet-600 bg-clip-text text-lg font-bold tracking-tight text-transparent dark:from-indigo-400 dark:to-violet-400">
                  VibeGuard
                </span>
                <span className="ml-1 hidden text-sm text-slate-600 dark:text-slate-400 lg:inline">
                  Build with AI. Review with VibeGuard. Deploy with greater confidence.
                </span>
              </Link>
              <nav className="mt-2 flex gap-4 text-sm text-slate-700 dark:text-slate-300">
                <a className="transition hover:text-slate-900 dark:hover:text-white" href="/dashboard">Dashboard</a>
                <a className="transition hover:text-slate-900 dark:hover:text-white" href="/projects">Projects</a>
                <a className="transition hover:text-slate-900 dark:hover:text-white" href="/projects/new">New project</a>
                <a className="transition hover:text-slate-900 dark:hover:text-white" href="/scans">Scan history</a>
              </nav>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <AuthLinks />
              <ThemeToggle />
            </div>
          </div>
        </header>

        <main className="mx-auto max-w-6xl px-6 py-8">{children}</main>

        <footer className="mt-8 border-t border-slate-200 transition-colors dark:border-slate-800">
          <div className="mx-auto flex max-w-6xl flex-col gap-4 px-6 py-8 text-sm sm:flex-row sm:items-start sm:justify-between">
            <div>
              <p className="flex items-center gap-2 font-semibold">
                <ShieldMark />
                <span className="bg-gradient-to-r from-indigo-600 to-violet-600 bg-clip-text text-transparent dark:from-indigo-400 dark:to-violet-400">VibeGuard</span>
              </p>
              <p className="mt-1.5 max-w-sm text-slate-600 dark:text-slate-400">
                AI-assisted application security &amp; pre-deployment vulnerability assessment —
                find the problems before your users do.
              </p>
              <p className="mt-3 text-xs text-slate-500">
                Responsible use: only scan applications you own or have permission to test.
                A clean scan is not a guarantee that an application is completely secure.
              </p>
            </div>
            <nav className="flex shrink-0 flex-col gap-1.5 text-slate-700 dark:text-slate-300">
              <a className="transition hover:text-slate-900 dark:hover:text-white" href="/dashboard">Dashboard</a>
              <a className="transition hover:text-slate-900 dark:hover:text-white" href="/projects">Projects</a>
              <a className="transition hover:text-slate-900 dark:hover:text-white" href="/scans">Scan history</a>
            </nav>
          </div>
        </footer>
      </body>
    </html>
  );
}
