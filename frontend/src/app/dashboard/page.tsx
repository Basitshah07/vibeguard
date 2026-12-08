"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { api, clearToken, getToken, type Dashboard } from "@/lib/api";

function StatCard({ label, value, accent, bar, delay }: {
  label: string; value: number; accent?: string; bar: string; delay?: string;
}) {
  return (
    <div className={`animate-fade-up overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm transition duration-300 hover:-translate-y-0.5 hover:shadow-md dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none ${delay || ""}`}>
      <div className={`h-1.5 w-full ${bar}`} />
      <div className="p-5">
        <p className="text-sm text-slate-600 dark:text-slate-400">{label}</p>
        <p className={`mt-1 text-3xl font-bold ${accent || ""}`}>{value}</p>
      </div>
    </div>
  );
}

export default function DashboardPage() {
  const router = useRouter();
  const [data, setData] = useState<Dashboard | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!getToken()) { router.replace("/login"); return; }
    api.dashboard().then(setData).catch((e) => {
      if (String(e.message).toLowerCase().includes("not authenticated") || String(e.message).includes("401")) {
        clearToken(); router.replace("/login");
      } else setError(e.message || "Failed to load dashboard");
    });
  }, [router]);

  async function logout() {
    try { await api.logout(); } catch { /* token may already be invalid */ }
    clearToken(); router.replace("/login");
  }

  if (error) return <p className="rounded bg-red-50 dark:bg-red-950 px-4 py-3 text-red-700 dark:text-red-300">{error}</p>;
  if (!data) return <p className="text-slate-600 dark:text-slate-400">Loading dashboard…</p>;

  return (
    <div className="space-y-8">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">Dashboard</h1>
        <div className="flex gap-2">
          <a href="/projects/new" className="rounded-lg bg-gradient-to-r from-indigo-600 to-violet-600 px-3 py-1.5 text-sm font-medium text-white shadow-sm shadow-indigo-600/20 transition hover:shadow-md hover:brightness-110">+ New project</a>
          <a href="/projects" className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-sm hover:bg-slate-100 dark:hover:bg-slate-800">My projects</a>
          <button onClick={logout} className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-sm hover:bg-slate-100 dark:hover:bg-slate-800">Log out</button>
        </div>
      </div>

      {/* FR-02 summary stats */}
      <section className="grid grid-cols-2 gap-4 md:grid-cols-3 lg:grid-cols-6">
        <StatCard label="Projects analyzed" value={data.total_projects} bar="bg-gradient-to-r from-emerald-500 to-teal-500" accent="text-emerald-600 dark:text-emerald-400" />
        <StatCard label="Total vulnerabilities" value={data.total_vulnerabilities} bar="bg-gradient-to-r from-indigo-500 to-violet-500" delay="animation-delay-100" />
        <StatCard label="Critical" value={data.critical_vulnerabilities} accent="text-red-600 dark:text-red-400" bar="bg-red-500" delay="animation-delay-200" />
        <StatCard label="High" value={data.high_vulnerabilities} accent="text-orange-600 dark:text-orange-400" bar="bg-orange-500" delay="animation-delay-300" />
        <StatCard label="Medium" value={data.medium_vulnerabilities} accent="text-yellow-700 dark:text-yellow-300" bar="bg-yellow-400" delay="animation-delay-400" />
        <StatCard label="Low" value={data.low_vulnerabilities} accent="text-sky-700 dark:text-sky-300" bar="bg-sky-500" delay="animation-delay-500" />
      </section>

      <section className="grid gap-6 md:grid-cols-2">
        <div className="rounded-2xl border border-slate-200 bg-white shadow-sm transition duration-300 hover:-translate-y-0.5 hover:shadow-md dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none p-5">
          <h2 className="mb-3 font-semibold">Latest project security scores</h2>
          {data.latest_project_scores.length === 0
            ? <p className="text-sm text-slate-600 dark:text-slate-400">No projects yet — add one from “New project” to run your first scan.</p>
            : <ul className="space-y-2 text-sm">{data.latest_project_scores.map((p) => (
                <li key={p.project_id} className="flex justify-between">
                  <a href={`/projects/${p.project_id}`} className="text-indigo-600 dark:text-indigo-400 hover:underline">{p.project_name}</a>
                  <span className="font-mono">{p.security_score ?? "—"}</span>
                </li>))}
              </ul>}
        </div>
        <div className="rounded-2xl border border-slate-200 bg-white shadow-sm transition duration-300 hover:-translate-y-0.5 hover:shadow-md dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none p-5">
          <h2 className="mb-3 font-semibold">Recent scanning activity</h2>
          {data.recent_scans.length === 0
            ? <p className="text-sm text-slate-600 dark:text-slate-400">No scans yet.</p>
            : <ul className="space-y-2 text-sm">{data.recent_scans.map((s) => (
                <li key={s.id} className="flex justify-between">
                  <a href={`/scans/${s.id}`} className="font-mono text-indigo-600 dark:text-indigo-400 hover:underline">{s.scan_type}</a>
                  <span>{s.scan_status}{s.security_score != null ? ` · score ${s.security_score}` : ""}</span>
                </li>))}
              </ul>}
        </div>
      </section>
      <p className="text-xs text-slate-500">
        Note: a score of 100 means no issues were found by the checks that ran — it is not proof an app is completely secure.
      </p>
    </div>
  );
}
