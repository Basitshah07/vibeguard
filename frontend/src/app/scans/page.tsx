"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { api, type Scan } from "@/lib/api";
import { statusLabel, useAuthGuard } from "@/components/useAuthGuard";

export default function ScanHistoryPage() {
  useAuthGuard();
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api.listScans().then(setScans).catch((e) => setError(e.message));
  }, []);

  if (error) return <p className="rounded bg-red-50 dark:bg-red-950 px-4 py-3 text-red-700 dark:text-red-300">{error}</p>;
  if (!scans) return <p className="text-slate-600 dark:text-slate-400">Loading scan history…</p>;

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Scan history</h1>
      {scans.length === 0
        ? <p className="text-slate-600 dark:text-slate-400">No scans yet. Open a project and start your first scan.</p>
        : <div className="animate-fade-up overflow-hidden rounded-2xl border border-slate-200 shadow-sm dark:border-slate-800 dark:shadow-none">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 text-slate-600 dark:bg-slate-900 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">When</th><th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Status</th><th className="px-4 py-3">Score</th>
                  <th className="px-4 py-3">Findings</th><th className="px-4 py-3"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {scans.map((s) => (
                  <tr key={s.id} className="bg-white transition hover:bg-slate-50 dark:bg-slate-900/40 dark:hover:bg-slate-900/70">
                    <td className="px-4 py-3">{s.started_at ? new Date(s.started_at).toLocaleString() : "—"}</td>
                    <td className="px-4 py-3 capitalize">{s.scan_type.replace("_", " ")}</td>
                    <td className="px-4 py-3">{statusLabel(s.scan_status)}</td>
                    <td className="px-4 py-3 font-mono">{s.security_score ?? "—"}</td>
                    <td className="px-4 py-3">{s.total_findings}</td>
                    <td className="px-4 py-3">
                      <Link href={`/scans/${s.id}`} className="text-indigo-600 dark:text-indigo-400 hover:underline">View</Link>
                    </td>
                  </tr>))}
              </tbody>
            </table>
          </div>}
      <p className="text-xs text-slate-500">
        Tip: open any completed scan to compare it with another scan of the same project and see what is
        new, fixed, or still open.
      </p>
    </div>
  );
}
