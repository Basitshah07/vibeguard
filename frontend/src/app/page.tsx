"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { getToken } from "@/lib/api";

/*
  Landing page — "paper & ink" editorial redesign (v3).
  Cream panels, hairline warm borders, brick-red accents, mono uppercase
  labels and audit-report style cards, modelled on a printed security
  report. All product claims below match what VibeGuard actually does:
  URL / Git / ZIP submission, secrets, code patterns, OSV dependencies,
  website headers & TLS, cookies, exposed files, 0–100 score, PDF report.
*/

const PANEL =
  "rounded-md border border-[#cfc2a6] bg-[#fffdf7] shadow-[0_1px_0_#e7dcc4] dark:border-[#3a2f26] dark:bg-[#1e1813] dark:shadow-none";
const LABEL = "font-mono text-[10px] uppercase tracking-[0.18em] text-[#8a7a63]";
const SQUARE = "inline-block h-2 w-2 shrink-0 bg-[#b3352b]";

function PanelHead({ title, right }: { title: string; right?: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="flex items-center gap-2 text-[15px] font-bold tracking-tight">
        <span className={SQUARE} /> {title}
      </h3>
      {right}
    </div>
  );
}

function StatusChip({ text, tone }: { text: string; tone: "crit" | "high" | "med" | "pass" }) {
  const tones = {
    crit: "bg-[#b3352b] text-[#fffdf7]",
    high: "bg-[#c96a1e] text-[#fffdf7]",
    med: "bg-[#e8dcc0] text-[#7a5b14] dark:bg-[#3a2f26] dark:text-[#e3c878]",
    pass: "bg-[#5c7a3a] text-[#fffdf7]",
  } as const;
  return (
    <span className={`rounded-[3px] px-1.5 py-0.5 font-mono text-[10px] font-bold tracking-wider ${tones[tone]}`}>
      {text}
    </span>
  );
}

const AUDIT_ROWS = [
  { name: "Secrets & key hygiene", chip: <StatusChip text="2 CRIT" tone="crit" /> },
  { name: "Code patterns · SQLi / XSS / eval", chip: <StatusChip text="1 HIGH" tone="high" /> },
  { name: "Dependencies · OSV database", chip: <StatusChip text="3 MED" tone="med" /> },
  { name: "Website headers & TLS", chip: <StatusChip text="PASS" tone="pass" /> },
  { name: "Cookies & session flags", chip: <StatusChip text="PASS" tone="pass" /> },
  { name: "Exposed files · .env / .git", chip: <StatusChip text="PASS" tone="pass" /> },
];

const SAMPLES = ["Exposed .env", "SQL injection", "Leaked API key", "Missing CSP"];

const WAYS = [
  { n: "01", name: "URL", text: "Live website checks — HTTPS & TLS, headers, cookies, exposed files." },
  { n: "02", name: "GIT", text: "Link a public repository — full source, secrets & dependency scan." },
  { n: "03", name: "ZIP", text: "Upload your code as a ZIP (up to 50 MB) — scanned, never executed." },
];

const OUTPUT_STEPS = [
  { n: "STEP 01", title: "Map surface", text: "Inspects routes, bundles, dependencies and live responses." },
  { n: "STEP 02", title: "Rank risk", text: "Flags what actually blocks a safe launch, separately from noise." },
  { n: "STEP 03", title: "Ship safely", text: "Follow the fix guide, re-scan in a minute, watch the score climb." },
];

const FEATURES = [
  { n: "01", title: "Source-code scan", text: "Static checks for SQL injection, XSS, unsafe commands, weak crypto and more across Python, JavaScript, TypeScript, Java and PHP." },
  { n: "02", title: "Secret detection", text: "Finds leaked API keys, tokens, passwords and private keys in your code — and masks them everywhere, even in reports." },
  { n: "03", title: "Dependency check", text: "Reads your package files and checks every pinned library against the OSV vulnerability database, with fix guidance." },
  { n: "04", title: "Website scan", text: "Safe, read-only checks of your live site: HTTPS & TLS, security headers, cookie flags and publicly exposed files." },
  { n: "05", title: "Plain-language explanations", text: "Every finding explained twice: in simple words for beginners, and in technical depth — with impact and how to fix it." },
  { n: "06", title: "PDF reports & history", text: "Download a professional security report for every scan, and compare scans over time to see what is new, fixed or still open." },
];

const SEVERITIES = [
  { label: "Critical", pts: "−25 pts", tone: "crit" as const },
  { label: "High", pts: "−10 pts", tone: "high" as const },
  { label: "Medium", pts: "−4 pts", tone: "med" as const },
  { label: "Low", pts: "−1 pt", tone: "pass" as const },
];

const STACK = ["Cursor", "Bolt", "Replit", "Next.js", "Python", "Node.js"];

export default function Home() {
  const router = useRouter();
  const [ready, setReady] = useState(false);

  useEffect(() => {
    if (getToken()) { router.replace("/dashboard"); return; }
    setReady(true);
  }, [router]);

  if (!ready) return <p className="font-mono text-xs uppercase tracking-[0.18em] text-[#8a7a63]">Loading VibeGuard…</p>;

  return (
    <div className="space-y-5 pb-4">
      {/* ── Status strip ─────────────────────────────────── */}
      <div className="animate-fade-up flex justify-center pt-2">
        <p className="inline-flex flex-wrap items-center justify-center gap-x-2 gap-y-1 rounded-full border border-[#cfc2a6] bg-[#fffdf7] px-4 py-1.5 font-mono text-[10px] uppercase tracking-[0.18em] text-[#5c4f3d] dark:border-[#3a2f26] dark:bg-[#1e1813] dark:text-[#c9b995]">
          <span className="inline-block h-1.5 w-1.5 rounded-full bg-[#5c7a3a]" />
          Engine online · 6 production checks · Score 0–100
        </p>
      </div>

      {/* ── Hero ─────────────────────────────────────────── */}
      <section className="animate-fade-up animation-delay-100 pt-4 text-center">
        <h1 className="mx-auto max-w-3xl text-4xl font-extrabold leading-[1.05] tracking-tight sm:text-[3.4rem]">
          Zero leaked keys.{" "}
          <span className="text-[#b3352b]">Plain-language fixes.</span>{" "}
          Production-ready in minutes.
        </h1>
        <p className="mx-auto mt-4 max-w-2xl text-[15px] leading-relaxed text-[#5c4f3d] dark:text-[#c9b995]">
          Your AI coding assistant shipped the app fast. VibeGuard audits your live URL
          or repository for exposed secrets, risky code patterns and missing website
          protections — then tells you exactly how to fix each one.
        </p>
      </section>

      {/* ── Audit bar ────────────────────────────────────── */}
      <section className="animate-fade-up animation-delay-200 mx-auto max-w-3xl">
        <div className={`${PANEL} flex flex-col gap-2 p-2 sm:flex-row sm:items-center`}>
          <p className="flex flex-1 items-center gap-2 px-2 font-mono text-[13px] text-[#8a7a63]">
            <span className="text-[#b3352b]">⌁</span> https://your-app.vercel.app
          </p>
          <Link href="/register"
            className="rounded-[4px] bg-[#b3352b] px-5 py-2.5 text-center text-sm font-bold text-[#fffdf7] shadow-sm transition hover:bg-[#8f2a22]">
            Run Free Audit
          </Link>
        </div>
        <p className="mt-2.5 flex flex-wrap items-center justify-center gap-x-2 gap-y-1.5 font-mono text-[10px] uppercase tracking-[0.14em] text-[#8a7a63]">
          What it catches:
          {SAMPLES.map((s) => (
            <span key={s} className="rounded-[3px] border border-[#ddd2bd] bg-[#fffdf7] px-1.5 py-0.5 text-[#5c4f3d] dark:border-[#3a2f26] dark:bg-[#1e1813] dark:text-[#c9b995]">{s}</span>
          ))}
        </p>
      </section>

      {/* ── Inspector + Audit score ──────────────────────── */}
      <section className="grid gap-5 pt-2 lg:grid-cols-5">
        <article className={`${PANEL} animate-fade-up animation-delay-200 p-5 lg:col-span-3`}>
          <PanelHead
            title="Live Vulnerability Inspector"
            right={<span className="flex items-center gap-2"><span className={LABEL}>Critical</span><StatusChip text="VG-101" tone="crit" /></span>}
          />
          <p className="mt-1.5 text-[13px] text-[#5c4f3d] dark:text-[#c9b995]">
            User input is glued straight into a SQL query in your login route.
          </p>
          <div className="mt-3 flex flex-wrap gap-1.5">
            {["Exposed Key", "SQL Injection", "Missing Header"].map((t, i) => (
              <span key={t} className={`rounded-[3px] border px-2 py-1 font-mono text-[10px] uppercase tracking-wider ${i === 1 ? "border-[#b3352b] bg-[#b3352b]/10 font-bold text-[#b3352b]" : "border-[#ddd2bd] text-[#8a7a63] dark:border-[#3a2f26]"}`}>{t}</span>
            ))}
          </div>
          <div className="mt-3 grid gap-3 md:grid-cols-2">
            <div className="overflow-hidden rounded-[4px] bg-[#241d18] text-[#f3ead9]">
              <p className="flex items-center justify-between border-b border-[#f3ead9]/15 px-3 py-1.5 font-mono text-[9px] uppercase tracking-[0.16em] text-[#c9b995]">
                routes/users.py:14 <span className="text-[#e0655a]">Raw scanner output</span>
              </p>
              <pre className="overflow-x-auto p-3 font-mono text-[11px] leading-relaxed">{`query = "SELECT * FROM users
  WHERE id = " + user_id
# string-built SQL — injectable`}</pre>
            </div>
            <div className="overflow-hidden rounded-[4px] border border-[#ddd2bd] bg-[#faf5ea] dark:border-[#3a2f26] dark:bg-[#171310]">
              <p className="flex items-center justify-between border-b border-[#ddd2bd] px-3 py-1.5 font-mono text-[9px] uppercase tracking-[0.16em] text-[#8a7a63] dark:border-[#3a2f26]">
                VibeGuard explains <span className="font-bold text-[#b3352b]">+ the fix</span>
              </p>
              <div className="p-3 text-[12px] leading-relaxed">
                <p>An attacker types SQL into the <span className="font-mono">id</span> field and reads your whole users table.</p>
                <p className="mt-2 font-mono text-[11px] text-[#5c4f3d] dark:text-[#c9b995]">
                  Fix: cursor.execute(<br />&nbsp;&nbsp;"…WHERE id = %s", (user_id,))
                </p>
              </div>
            </div>
          </div>
          <p className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[#e7dcc4] pt-3 text-[12px] dark:border-[#3a2f26]">
            <span><span className="font-bold text-[#b3352b]">✕</span> <span className="text-[#5c4f3d] dark:text-[#c9b995]">Fix guide ready for every finding — simple words first, technical depth when you want it.</span></span>
            <Link href="/register" className="font-mono text-[10px] font-bold uppercase tracking-[0.14em] text-[#b3352b] hover:underline">Try it free →</Link>
          </p>
        </article>

        <article className={`${PANEL} animate-fade-up animation-delay-300 p-5 lg:col-span-2`}>
          <PanelHead title="6-Engine Audit" right={<span className={LABEL}>Per scan</span>} />
          <p className="mt-3 flex items-baseline gap-1">
            <span className="text-6xl font-extrabold tracking-tight">64</span>
            <span className="font-mono text-xs text-[#8a7a63]">/100</span>
          </p>
          <ul className="mt-4 divide-y divide-[#e7dcc4] dark:divide-[#3a2f26]">
            {AUDIT_ROWS.map((r) => (
              <li key={r.name} className="flex items-center justify-between gap-2 py-2 text-[13px]">
                <span>{r.name}</span>{r.chip}
              </li>
            ))}
          </ul>
          <p className="mt-3 font-mono text-[10px] uppercase tracking-[0.14em] text-[#8a7a63]">
            Example report — your score is computed live.
          </p>
        </article>
      </section>

      {/* ── Ways in + Output ─────────────────────────────── */}
      <section className="grid gap-5 lg:grid-cols-2">
        <article className={`${PANEL} animate-fade-up p-5`}>
          <PanelHead title="Three Ways In" right={<span className={LABEL}>No rewrites needed</span>} />
          <ul className="mt-3 space-y-3">
            {WAYS.map((w) => (
              <li key={w.n} className="flex gap-3">
                <span className="font-mono text-[11px] font-bold text-[#b3352b]">{w.n}</span>
                <p className="text-[13px] leading-relaxed">
                  <span className="font-mono text-[11px] font-bold uppercase tracking-wider">{w.name}</span>
                  <span className="text-[#5c4f3d] dark:text-[#c9b995]"> — {w.text}</span>
                </p>
              </li>
            ))}
          </ul>
          <p className="mt-4 border-t border-[#e7dcc4] pt-3 font-mono text-[10px] uppercase tracking-[0.14em] text-[#8a7a63] dark:border-[#3a2f26]">
            Works with any stack your AI editor writes in.
          </p>
        </article>

        <article className={`${PANEL} animate-fade-up animation-delay-100 p-5`}>
          <PanelHead title="Two-Layer Output: Report + Fix Guide" right={<span className={LABEL}>PDF included</span>} />
          <p className="mt-2 text-[13px] leading-relaxed text-[#5c4f3d] dark:text-[#c9b995]">
            Other scanners hand you a 40-page pile of warnings. VibeGuard ranks what
            actually blocks launch and generates an exact, plain-language fix for
            each issue in place.
          </p>
          <div className="mt-4 grid gap-3 sm:grid-cols-3">
            {OUTPUT_STEPS.map((s) => (
              <div key={s.n} className="rounded-[4px] border border-[#ddd2bd] bg-[#faf5ea] p-3 dark:border-[#3a2f26] dark:bg-[#171310]">
                <p className="font-mono text-[9px] font-bold uppercase tracking-[0.16em] text-[#b3352b]">{s.n}</p>
                <p className="mt-1 text-[13px] font-bold">{s.title}</p>
                <p className="mt-0.5 text-[11.5px] leading-snug text-[#5c4f3d] dark:text-[#c9b995]">{s.text}</p>
              </div>
            ))}
          </div>
        </article>
      </section>

      {/* ── Features ─────────────────────────────────────── */}
      <section className="pt-4">
        <h2 className="flex items-center gap-2 text-xl font-extrabold tracking-tight">
          <span className={SQUARE} /> Everything checked, in one scan
        </h2>
        <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map((f) => (
            <article key={f.n} className={`${PANEL} p-5 transition duration-300 hover:-translate-y-0.5`}>
              <p className="font-mono text-[11px] font-bold text-[#b3352b]">{f.n}</p>
              <h3 className="mt-2 font-bold tracking-tight">{f.title}</h3>
              <p className="mt-1 text-[13px] leading-relaxed text-[#5c4f3d] dark:text-[#c9b995]">{f.text}</p>
            </article>
          ))}
        </div>
      </section>

      {/* ── Score explainer ──────────────────────────────── */}
      <section className={`${PANEL} p-5`}>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-md">
            <h2 className="flex items-center gap-2 font-extrabold tracking-tight"><span className={SQUARE} /> One score. Zero jargon.</h2>
            <p className="mt-1.5 text-[13px] leading-relaxed text-[#5c4f3d] dark:text-[#c9b995]">
              Every scan produces a security score from 0 to 100. Findings pull the
              score down by severity, weighted by scanner confidence — so you always
              know what to fix first.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {SEVERITIES.map((s) => (
              <span key={s.label} className="flex items-center gap-2 rounded-[4px] border border-[#ddd2bd] bg-[#faf5ea] px-2.5 py-1.5 text-xs font-semibold dark:border-[#3a2f26] dark:bg-[#171310]">
                {s.label} <StatusChip text={s.pts} tone={s.tone} />
              </span>
            ))}
          </div>
        </div>
        <div className="mt-4 h-2.5 overflow-hidden rounded-full bg-gradient-to-r from-[#b3352b] via-[#b07d2b] to-[#5c7a3a]" />
        <div className="mt-1.5 flex justify-between font-mono text-[10px] uppercase tracking-[0.12em] text-[#8a7a63]">
          <span>0 — serious problems</span><span>100 — nothing found by the checks that ran</span>
        </div>
      </section>

      {/* ── Bottom strip ─────────────────────────────────── */}
      <section className="animate-fade-up border-t border-[#cfc2a6] pt-5 dark:border-[#3a2f26]">
        <p className={LABEL}>Built for AI-first stacks</p>
        <div className="mt-2 flex flex-wrap items-end justify-between gap-3">
          <h2 className="max-w-xl text-2xl font-extrabold leading-tight tracking-tight sm:text-3xl">
            Free for developers, students &amp; indie hackers.{" "}
            <span className="text-[#b3352b]">Scan before you ship.</span>
          </h2>
          <div className="flex flex-wrap gap-1.5">
            {STACK.map((s) => (
              <span key={s} className="rounded-[3px] border border-[#cfc2a6] bg-[#fffdf7] px-2 py-1 font-mono text-[10px] font-bold uppercase tracking-wider dark:border-[#3a2f26] dark:bg-[#1e1813]">{s}</span>
            ))}
          </div>
        </div>
        <div className="mt-5 flex flex-wrap gap-3">
          <Link href="/register" className="rounded-[4px] bg-[#b3352b] px-6 py-3 text-sm font-bold text-[#fffdf7] shadow-sm transition hover:bg-[#8f2a22]">
            Start scanning free
          </Link>
          <Link href="/login" className="rounded-[4px] border border-[#cfc2a6] bg-[#fffdf7] px-6 py-3 text-sm font-bold transition hover:border-[#b3352b] hover:text-[#b3352b] dark:border-[#3a2f26] dark:bg-[#1e1813]">
            Log in
          </Link>
        </div>
        <p className="mt-3 font-mono text-[10px] uppercase tracking-[0.14em] text-[#8a7a63]">
          No credit card. Safe, read-only scans — your code is never executed.
        </p>
      </section>
    </div>
  );
}
