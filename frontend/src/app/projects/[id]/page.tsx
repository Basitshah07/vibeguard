"use client";
import { useCallback, useEffect, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import Link from "next/link";
import { api, type Project, type Scan } from "@/lib/api";
import { statusLabel, useAuthGuard } from "@/components/useAuthGuard";

export default function ProjectDetailPage() {
  useAuthGuard();
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const [project, setProject] = useState<Project | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [scanType, setScanType] = useState("source_code");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [p, s] = await Promise.all([api.getProject(params.id), api.projectScans(params.id)]);
      setProject(p); setScans(s);
    } catch (e) { setError(e instanceof Error ? e.message : "Failed to load project"); }
  }, [params.id]);

  useEffect(() => { load(); }, [load]);

  // Poll while any scan is still running so the page updates by itself.
  useEffect(() => {
    if (!scans.some((s) => ["pending", "queued", "running"].includes(s.scan_status))) return;
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, [scans, load]);

  async function startScan() {
    setBusy(true); setError("");
    try {
      const scan = await api.createScan(params.id, scanType);
      router.push(`/scans/${scan.id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not start the scan");
      setBusy(false);
    }
  }

  if (error && !project) return <p className="rounded bg-red-50 dark:bg-red-950 px-4 py-3 text-red-700 dark:text-red-300">{error}</p>;
  if (!project) return <p className="text-slate-600 dark:text-slate-400">Loading project…</p>;

  const hasSource = project.project_type !== "website";
  const hasSite = !!project.website_url;

  return (
    <div className="space-y-8">
      <div>
        <Link href="/projects" className="text-sm text-indigo-600 dark:text-indigo-400 hover:underline">← All projects</Link>
        <h1 className="mt-2 text-2xl font-bold">{project.project_name}</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Type: <span className="capitalize">{project.project_type}</span>
          {project.website_url && <> · Website: {project.website_url}</>}
          {project.repository_url && <> · Repository: {project.repository_url}</>}
        </p>
        <p className="mt-1 text-sm">Latest security score:{" "}
          <span className="font-mono font-bold">{project.latest_security_score ?? "not scanned yet"}</span>
        </p>
        {project.latest_security_score != null && (
          <div className="mt-2 h-2 w-56 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
            <div
              className={`h-full rounded-full ${project.latest_security_score >= 80 ? "bg-emerald-500" : project.latest_security_score >= 50 ? "bg-amber-400" : "bg-red-500"}`}
              style={{ width: `${project.latest_security_score}%` }}
            />
          </div>
        )}
      </div>

      <section className="rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none p-5">
        <h2 className="font-semibold">Start a new scan</h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          A source scan checks your code and libraries. A website scan checks the live site&apos;s safety settings.
          Combined does both (needs code + website on the project).
        </p>
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <select value={scanType} onChange={(e) => setScanType(e.target.value)}
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 dark:text-slate-100 dark:placeholder:text-slate-500">
            <option value="source_code" disabled={!hasSource}>Source code scan</option>
            <option value="website" disabled={!hasSite}>Website scan</option>
            <option value="combined" disabled={!(hasSource && hasSite)}>Combined scan</option>
          </select>
          <button onClick={startScan} disabled={busy}
            className="rounded-lg bg-gradient-to-r from-indigo-600 to-violet-600 px-4 py-2 text-sm font-medium text-white shadow-sm shadow-indigo-600/20 transition hover:shadow-md hover:brightness-110 disabled:opacity-50">
            {busy ? "Starting…" : "Start scan"}
          </button>
        </div>
        {error && <p className="mt-3 rounded bg-red-50 dark:bg-red-950 px-3 py-2 text-sm text-red-700 dark:text-red-300">{error}</p>}
      </section>

      <section className="rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none p-5">
        <h2 className="mb-3 font-semibold">Scan history for this project</h2>
        {scans.length === 0
          ? <p className="text-sm text-slate-600 dark:text-slate-400">No scans yet — start your first one above.</p>
          : <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
              {scans.map((s) => (
                <li key={s.id} className="flex items-center justify-between py-2">
                  <Link href={`/scans/${s.id}`} className="text-indigo-600 dark:text-indigo-400 hover:underline">
                    {s.scan_type.replace("_", " ")} · {statusLabel(s.scan_status)}
                  </Link>
                  <span className="text-slate-600 dark:text-slate-400">
                    {s.started_at ? new Date(s.started_at).toLocaleString() : ""}
                    {s.security_score != null ? ` · score ${s.security_score}` : ""}
                    {` · ${s.total_findings} findings`}
                  </span>
                </li>))}
            </ul>}
      </section>
    </div>
  );
}
