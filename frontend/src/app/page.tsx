"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { getToken } from "@/lib/api";

/* Small inline SVG icons (stroke style, no emoji). */
function Icon({ d, circles }: { d: string[]; circles?: { cx: number; cy: number; r: number }[] }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"
      strokeLinecap="round" strokeLinejoin="round" className="h-6 w-6" aria-hidden="true">
      {circles?.map((c, i) => <circle key={i} cx={c.cx} cy={c.cy} r={c.r} />)}
      {d.map((p, i) => <path key={i} d={p} />)}
    </svg>
  );
}

const FEATURES = [
  {
    title: "Source-code scan",
    text: "Static checks for SQL injection, XSS, unsafe commands, weak crypto and more across Python, JavaScript, TypeScript, Java and PHP.",
    icon: <Icon d={["m8 7-5 5 5 5", "m16 7 5 5-5 5"]} />,
    chip: "bg-indigo-100 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300",
  },
  {
    title: "Secret detection",
    text: "Finds leaked API keys, tokens, passwords and private keys in your code — and masks them everywhere, even in reports.",
    icon: <Icon d={["m15.5 13.5 4.7 4.7a2.1 2.1 0 0 1-3 3l-4.7-4.7", "M8.5 15.5a5 5 0 1 1 7-7 5 5 0 0 1-7 7Z"]} circles={[{ cx: 8.5, cy: 15.5, r: 5 }]} />,
    chip: "bg-violet-100 text-violet-700 dark:bg-violet-950 dark:text-violet-300",
  },
  {
    title: "Dependency check",
    text: "Reads your package files and checks every pinned library against the OSV vulnerability database, with fix guidance.",
    icon: <Icon d={["M12 3 4 7v10l8 4 8-4V7l-8-4Z", "M4 7l8 4 8-4", "M12 11v10"]} />,
    chip: "bg-sky-100 text-sky-700 dark:bg-sky-950 dark:text-sky-300",
  },
  {
    title: "Website scan",
    text: "Safe, read-only checks of your live site: HTTPS & TLS, security headers, cookie flags and publicly exposed files.",
    icon: <Icon d={["M2.5 12h19M2.5 12c2.5-5.5 5.7-8.5 9.5-8.5s7 3 9.5 8.5c-2.5 5.5-5.7 8.5-9.5 8.5s-7-3-9.5-8.5Z", "M12 2.8v18.4"]} circles={[{ cx: 12, cy: 12, r: 9.5 }]} />,
    chip: "bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300",
  },
  {
    title: "Plain-language explanations",
    text: "Every finding explained twice: in simple words for beginners, and in technical depth — with impact and how to fix it.",
    icon: <Icon d={["M21 12a8 8 0 0 1-8 8H4l2.3-2.9A8 8 0 1 1 21 12Z", "M8.5 10.5h7", "M8.5 13.5h4"]} />,
    chip: "bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-300",
  },
  {
    title: "PDF reports & history",
    text: "Download a professional security report for every scan, and compare scans over time to see what is new, fixed or still open.",
    icon: <Icon d={["M7 3h7l4 4v14H7V3Z", "M14 3v4h4", "M9.5 12h5", "M9.5 15.5h5"]} />,
    chip: "bg-rose-100 text-rose-700 dark:bg-rose-950 dark:text-rose-300",
  },
];

const STEPS = [
  { n: "1", title: "Submit your app", text: "Paste a website URL, link a public Git repository, or upload a ZIP of your code. You confirm it is yours to scan." },
  { n: "2", title: "VibeGuard scans it", text: "Built-in engines check your code, secrets, dependencies and live website settings — safely and read-only." },
  { n: "3", title: "Fix with confidence", text: "Get a 0–100 score, plain-language explanations and a PDF report. Re-scan to prove the fixes worked." },
];

const SEVERITIES = [
  { label: "Critical", pts: "−25 pts", cls: "bg-red-100 text-red-700 border-red-200 dark:bg-red-950 dark:text-red-300 dark:border-red-800" },
  { label: "High", pts: "−10 pts", cls: "bg-orange-100 text-orange-700 border-orange-200 dark:bg-orange-950 dark:text-orange-300 dark:border-orange-800" },
  { label: "Medium", pts: "−4 pts", cls: "bg-yellow-100 text-yellow-800 border-yellow-200 dark:bg-yellow-950 dark:text-yellow-200 dark:border-yellow-800" },
  { label: "Low", pts: "−1 pt", cls: "bg-sky-100 text-sky-700 border-sky-200 dark:bg-sky-950 dark:text-sky-300 dark:border-sky-800" },
];

export default function Home() {
  const router = useRouter();
  const [ready, setReady] = useState(false);

  useEffect(() => {
    if (getToken()) { router.replace("/dashboard"); return; }
    setReady(true);
  }, [router]);

  if (!ready) return <p className="text-slate-600 dark:text-slate-400">Loading VibeGuard…</p>;

  return (
    <div className="space-y-20 pb-4">
      {/* ── Hero ─────────────────────────────────────────── */}
      <section className="relative overflow-hidden pt-10 text-center sm:pt-14">
        {/* slow, subtle animated glow behind the hero */}
        <div aria-hidden="true" className="pointer-events-none absolute inset-x-0 -top-24 -z-10 flex justify-center">
          <div className="h-72 w-[42rem] max-w-full animate-pulse-glow rounded-full bg-gradient-to-r from-indigo-400/25 via-violet-400/25 to-indigo-400/25 blur-3xl dark:from-indigo-500/20 dark:via-violet-500/20 dark:to-indigo-500/20" />
        </div>

        <p className="animate-fade-up inline-flex items-center gap-2 rounded-full border border-indigo-200 bg-indigo-50 px-3 py-1 text-xs font-medium text-indigo-700 dark:border-indigo-800 dark:bg-indigo-950/60 dark:text-indigo-300">
          AI-assisted application security · Pre-deployment checks
        </p>
        <h1 className="animate-fade-up animation-delay-100 mx-auto mt-5 max-w-3xl text-4xl font-extrabold leading-tight tracking-tight sm:text-5xl">
          Build with AI.{" "}
          <span className="bg-gradient-to-r from-indigo-600 to-violet-600 bg-clip-text text-transparent dark:from-indigo-400 dark:to-violet-400">
            Review with VibeGuard.
          </span>{" "}
          Deploy with greater confidence.
        </h1>
        <p className="animate-fade-up animation-delay-200 mx-auto mt-5 max-w-2xl text-base text-slate-600 dark:text-slate-400 sm:text-lg">
          AI coding tools write fast — but they also leak API keys, ship SQL injection and
          forget security headers. VibeGuard scans your app before deployment, explains
          every problem in plain language, and tells you exactly how to fix it.
        </p>
        <div className="animate-fade-up animation-delay-300 mt-8 flex flex-wrap items-center justify-center gap-3">
          <Link href="/register"
            className="rounded-xl bg-gradient-to-r from-indigo-600 to-violet-600 px-6 py-3 text-sm font-semibold text-white shadow-md shadow-indigo-600/20 transition hover:shadow-lg hover:brightness-110">
            Start scanning free
          </Link>
          <Link href="/login"
            className="rounded-xl border border-slate-300 bg-white/70 px-6 py-3 text-sm font-semibold text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900/60 dark:text-slate-200 dark:hover:bg-slate-800">
            Log in
          </Link>
        </div>
        <p className="animate-fade-up animation-delay-400 mt-4 text-xs text-slate-500">
          No credit card. Safe, read-only scans — your code is never executed.
        </p>
      </section>

      {/* ── Features ─────────────────────────────────────── */}
      <section>
        <h2 className="animate-fade-up text-center text-2xl font-bold sm:text-3xl">Everything checked, in one scan</h2>
        <p className="animate-fade-up animation-delay-100 mx-auto mt-2 max-w-xl text-center text-sm text-slate-600 dark:text-slate-400">
          Six engines look at your app from every angle a beginner usually misses.
        </p>
        <div className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map((f, i) => (
            <article key={f.title}
              className={`animate-fade-up rounded-2xl border border-slate-200 bg-white p-5 shadow-sm transition duration-300 hover:-translate-y-0.5 hover:shadow-md dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none ${i > 0 ? `animation-delay-${Math.min(i, 5) * 100}` : ""}`}>
              <span className={`inline-flex rounded-xl p-2.5 ${f.chip}`}>{f.icon}</span>
              <h3 className="mt-3 font-semibold">{f.title}</h3>
              <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{f.text}</p>
            </article>
          ))}
        </div>
      </section>

      {/* ── How it works ─────────────────────────────────── */}
      <section>
        <h2 className="text-center text-2xl font-bold sm:text-3xl">How it works</h2>
        <div className="mt-8 grid gap-4 md:grid-cols-3">
          {STEPS.map((s) => (
            <div key={s.n} className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm transition duration-300 hover:-translate-y-0.5 hover:shadow-md dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none">
              <span className="inline-flex h-9 w-9 items-center justify-center rounded-full bg-gradient-to-br from-indigo-600 to-violet-600 text-sm font-bold text-white shadow-sm">
                {s.n}
              </span>
              <h3 className="mt-3 font-semibold">{s.title}</h3>
              <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{s.text}</p>
            </div>
          ))}
        </div>
      </section>

      {/* ── Score / severity explainer ───────────────────── */}
      <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-md">
            <h2 className="text-xl font-bold">One score. Zero jargon.</h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Every scan produces a security score from 0 to 100. Findings pull the score
              down by severity, weighted by how confident the scanner is — so you always
              know what to fix first.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {SEVERITIES.map((s) => (
              <span key={s.label} className={`rounded-lg border px-3 py-1.5 text-xs font-semibold ${s.cls}`}>
                {s.label} · {s.pts}
              </span>
            ))}
          </div>
        </div>
        <div className="mt-5">
          <div className="h-3 overflow-hidden rounded-full bg-gradient-to-r from-red-500 via-amber-400 to-emerald-500" />
          <div className="mt-1.5 flex justify-between text-xs text-slate-500">
            <span>0 — serious problems found</span><span>100 — nothing found by the checks that ran</span>
          </div>
        </div>
      </section>

      {/* ── Final CTA ────────────────────────────────────── */}
      <section className="relative overflow-hidden rounded-3xl bg-gradient-to-r from-indigo-600 to-violet-600 px-6 py-10 text-center text-white shadow-lg shadow-indigo-600/20">
        <h2 className="text-2xl font-bold sm:text-3xl">Your next deploy could be the vulnerable one.</h2>
        <p className="mx-auto mt-2 max-w-xl text-sm text-indigo-100 sm:text-base">
          Scan it first. It takes minutes, the explanations are written for humans,
          and the report is yours to keep.
        </p>
        <Link href="/register"
          className="mt-6 inline-block rounded-xl bg-white px-6 py-3 text-sm font-semibold text-indigo-700 shadow transition hover:-translate-y-0.5 hover:shadow-lg">
          Create your free account
        </Link>
      </section>
    </div>
  );
}
