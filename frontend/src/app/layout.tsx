import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";
import ThemeToggle from "@/components/ThemeToggle";
import AuthLinks from "@/components/AuthLinks";

const DESCRIPTION =
  "VibeGuard scans your website, Git repository or uploaded code for leaked secrets, vulnerable dependencies and risky patterns — then explains every finding in plain language with a 0–100 security score and a downloadable PDF report.";

export const metadata: Metadata = {
  title: "VibeGuard — Zero leaked keys. Plain-language fixes. Deploy with confidence.",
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

/* Brick-red square logo mark with a white shield check. */
function ShieldMark() {
  return (
    <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-[4px] bg-[#b3352b] shadow-sm">
      <svg viewBox="0 0 24 24" className="h-5 w-5" aria-hidden="true">
        <path fill="#fffdf7" d="M12 2.5 5 5v6c0 4.6 3 8.4 7 10.5C16 19.4 19 15.6 19 11V5l-7-2.5Z" opacity="0.95" />
        <path d="m9 11.6 2.1 2.1L15.3 9.5" fill="none" stroke="#b3352b" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </span>
  );
}

const NAV = [
  { href: "/dashboard", label: "Dashboard" },
  { href: "/projects", label: "Projects" },
  { href: "/projects/new", label: "New project" },
  { href: "/scans", label: "Scan history" },
];

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeInitScript }} />
      </head>
      <body>
        <header className="sticky top-0 z-40 border-b border-[#ddd2bd] bg-[#faf5ea]/90 backdrop-blur transition-colors dark:border-[#3a2f26] dark:bg-[#171310]/90">
          <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-x-4 gap-y-2 px-6 py-3">
            <Link href="/" className="flex items-center gap-2.5">
              <ShieldMark />
              <span className="text-lg font-extrabold tracking-tight text-[#211a15] dark:text-[#f3ead9]">
                VibeGuard
              </span>
              <span className="mt-0.5 hidden font-mono text-[10px] uppercase tracking-[0.18em] text-[#8a7a63] md:inline">
                Pre-flight security
              </span>
            </Link>
            <nav className="order-3 flex w-full gap-5 font-mono text-[11px] uppercase tracking-[0.14em] text-[#5c4f3d] dark:text-[#c9b995] sm:order-none sm:w-auto">
              {NAV.map((n) => (
                <a key={n.href} className="transition hover:text-[#b3352b]" href={n.href}>{n.label}</a>
              ))}
            </nav>
            <div className="flex shrink-0 items-center gap-2">
              <AuthLinks />
              <ThemeToggle />
            </div>
          </div>
        </header>

        <main className="mx-auto max-w-6xl px-6 py-8">{children}</main>

        <footer className="mt-8 border-t border-[#ddd2bd] transition-colors dark:border-[#3a2f26]">
          <div className="mx-auto flex max-w-6xl flex-col gap-4 px-6 py-8 text-sm sm:flex-row sm:items-start sm:justify-between">
            <div>
              <p className="flex items-center gap-2.5 font-extrabold tracking-tight">
                <ShieldMark />
                <span>VibeGuard</span>
              </p>
              <p className="mt-2 max-w-sm text-[#5c4f3d] dark:text-[#c9b995]">
                AI-assisted application security &amp; pre-deployment vulnerability assessment —
                find the problems before your users do.
              </p>
              <p className="mt-3 font-mono text-[11px] uppercase tracking-[0.12em] text-[#8a7a63]">
                Responsible use: only scan apps you own or have permission to test.
              </p>
            </div>
            <nav className="flex shrink-0 flex-col gap-1.5 font-mono text-[11px] uppercase tracking-[0.14em] text-[#5c4f3d] dark:text-[#c9b995]">
              <a className="transition hover:text-[#b3352b]" href="/dashboard">Dashboard</a>
              <a className="transition hover:text-[#b3352b]" href="/projects">Projects</a>
              <a className="transition hover:text-[#b3352b]" href="/scans">Scan history</a>
            </nav>
          </div>
        </footer>
      </body>
    </html>
  );
}
