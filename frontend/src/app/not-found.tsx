import Link from "next/link";

export default function NotFound() {
  return (
    <div className="animate-fade-up mx-auto max-w-lg py-16 text-center">
      <p className="bg-gradient-to-r from-indigo-600 to-violet-600 bg-clip-text text-7xl font-extrabold tracking-tight text-transparent dark:from-indigo-400 dark:to-violet-400">
        404
      </p>
      <h1 className="mt-4 text-2xl font-bold">This page slipped past our scanner</h1>
      <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
        The page you are looking for does not exist, was moved, or the link is broken.
        No vulnerabilities here — just a missing page.
      </p>
      <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
        <Link href="/"
          className="rounded-xl bg-gradient-to-r from-indigo-600 to-violet-600 px-5 py-2.5 text-sm font-semibold text-white shadow-md shadow-indigo-600/20 transition hover:shadow-lg hover:brightness-110">
          Go to home
        </Link>
        <Link href="/dashboard"
          className="rounded-xl border border-slate-300 bg-white/70 px-5 py-2.5 text-sm font-semibold text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900/60 dark:text-slate-200 dark:hover:bg-slate-800">
          Open dashboard
        </Link>
      </div>
    </div>
  );
}
