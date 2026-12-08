"use client";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { api, downloadReport, type Finding, type Scan, type ScanCompare } from "@/lib/api";
import { severityStyles, statusLabel, useAuthGuard } from "@/components/useAuthGuard";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

/** Animated ring showing the 0–100 security score; fills on mount. */
function ScoreRing({ score }: { score: number }) {
  const [shown, setShown] = useState(false);
  useEffect(() => {
    const t = requestAnimationFrame(() => setShown(true));
    return () => cancelAnimationFrame(t);
  }, []);
  const R = 34;
  const C = 2 * Math.PI * R;
  const color = score >= 80 ? "#10b981" : score >= 50 ? "#f59e0b" : "#ef4444";
  return (
    <div className="relative h-24 w-24 shrink-0" role="img" aria-label={`Security score ${score} out of 100`}>
      <svg viewBox="0 0 84 84" className="h-24 w-24 -rotate-90">
        <circle cx="42" cy="42" r={R} fill="none" strokeWidth="8"
          className="stroke-slate-200 dark:stroke-slate-800" />
        <circle cx="42" cy="42" r={R} fill="none" strokeWidth="8" strokeLinecap="round"
          stroke={color} strokeDasharray={C}
          strokeDashoffset={shown ? C * (1 - score / 100) : C}
          className="score-ring-fg" />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-mono text-2xl font-bold leading-none">{score}</span>
        <span className="mt-0.5 text-[10px] font-medium uppercase tracking-wide text-slate-500">/ 100</span>
      </div>
    </div>
  );
}

function FindingCard({ f }: { f: Finding }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-xl border border-slate-200 bg-white shadow-sm transition duration-300 hover:shadow-md dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none p-4">
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 text-left">
        <span className={`rounded border px-2 py-0.5 text-xs font-semibold uppercase ${severityStyles[f.severity] || severityStyles.info}`}>
          {f.severity}
        </span>
        <span className="font-medium">{f.vulnerability_title}</span>
        <span className="ml-auto text-slate-500">{open ? "▲" : "▼"}</span>
      </button>
      <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
        {f.affected_file ? `${f.affected_file}${f.affected_line ? ` (line ${f.affected_line})` : ""}` : "Website check"}
        {f.vulnerability_identifier ? ` · ${f.vulnerability_identifier}` : ""}
      </p>
      {open && (
        <div className="mt-3 space-y-3 text-sm">
          {f.simple_explanation && <p><strong className="text-slate-800 dark:text-slate-200">In simple words:</strong> {f.simple_explanation}</p>}
          {f.description && <p><strong className="text-slate-800 dark:text-slate-200">What was found:</strong> {f.description}</p>}
          {f.evidence && (
            <p><strong className="text-slate-800 dark:text-slate-200">Evidence:</strong>{" "}
              <code className="break-all rounded bg-slate-100 dark:bg-slate-800 px-1 py-0.5 text-xs">{f.evidence}</code></p>
          )}
          {f.potential_impact && <p><strong className="text-slate-800 dark:text-slate-200">Why it matters:</strong> {f.potential_impact}</p>}
          {f.technical_explanation && <p className="text-slate-600 dark:text-slate-400"><strong className="text-slate-700 dark:text-slate-300">Technical detail:</strong> {f.technical_explanation}</p>}
          {f.remediation && <p><strong className="text-emerald-700 dark:text-emerald-300">How to fix:</strong> {f.remediation}</p>}
          {f.secure_example && (
            <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 text-xs text-emerald-200">{f.secure_example}</pre>
          )}
        </div>
      )}
    </div>
  );
}

export default function ScanDetailPage() {
  useAuthGuard();
  const params = useParams<{ id: string }>();
  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [projectScans, setProjectScans] = useState<Scan[]>([]);
  const [compareWith, setCompareWith] = useState("");
  const [comparison, setComparison] = useState<ScanCompare | null>(null);
  const [error, setError] = useState("");
  const [reportError, setReportError] = useState("");

  const load = useCallback(async () => {
    try {
      const s = await api.getScan(params.id);
      setScan(s);
      if (s.scan_status === "completed" || s.scan_status === "failed") {
        setFindings(await api.scanFindings(params.id));
        const all = await api.projectScans(s.project_id);
        setProjectScans(all.filter((x) => x.id !== s.id && x.scan_status === "completed"));
      }
    } catch (e) { setError(e instanceof Error ? e.message : "Failed to load scan"); }
  }, [params.id]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (scan && ["pending", "queued", "running"].includes(scan.scan_status)) {
      const t = setInterval(load, 2500);
      return () => clearInterval(t);
    }
  }, [scan, load]);

  const grouped = useMemo(() => {
    const g: Record<string, Finding[]> = {};
    for (const sev of SEVERITIES) g[sev] = findings.filter((f) => f.severity === sev);
    return g;
  }, [findings]);

  async function runCompare() {
    if (!compareWith) return;
    try { setComparison(await api.compareScans(params.id, compareWith)); }
    catch (e) { setError(e instanceof Error ? e.message : "Comparison failed"); }
  }

  async function getReport() {
    setReportError("");
    try { await downloadReport(params.id); }
    catch (e) { setReportError(e instanceof Error ? e.message : "Report failed"); }
  }

  if (error) return <p className="rounded bg-red-50 dark:bg-red-950 px-4 py-3 text-red-700 dark:text-red-300">{error}</p>;
  if (!scan) return <p className="text-slate-600 dark:text-slate-400">Loading scan…</p>;
  const running = ["pending", "queued", "running"].includes(scan.scan_status);

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-start gap-6">
        <div className="min-w-0 flex-1">
          <Link href={`/projects/${scan.project_id}`} className="text-sm text-indigo-600 dark:text-indigo-400 hover:underline">← Back to project</Link>
          <h1 className="mt-2 text-2xl font-bold capitalize">{scan.scan_type.replace("_", " ")} scan</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Status: <strong className="text-slate-800 dark:text-slate-200">{statusLabel(scan.scan_status)}</strong>
            {scan.started_at && <> · started {new Date(scan.started_at).toLocaleString()}</>}
            {scan.completed_at && <> · finished {new Date(scan.completed_at).toLocaleString()}</>}
          </p>
          {running && <p className="mt-2 animate-pulse text-sm text-indigo-600 dark:text-indigo-300">Scan is running — this page refreshes automatically…</p>}
          {scan.scan_status === "failed" && (
            <p className="mt-2 rounded bg-red-50 dark:bg-red-950 px-3 py-2 text-sm text-red-700 dark:text-red-300">
              This scan failed. {scan.coverage_summary}
            </p>
          )}
          {scan.coverage_summary && !running && (
            <p className="mt-2 max-w-3xl text-xs text-slate-500"><strong>Coverage &amp; limits:</strong> {scan.coverage_summary}</p>
          )}
          {scan.scan_status === "completed" && (
            <div className="mt-4">
              <button onClick={getReport} className="rounded-lg bg-gradient-to-r from-emerald-600 to-teal-600 px-4 py-2 text-sm font-medium text-white shadow-sm shadow-emerald-600/20 transition hover:shadow-md hover:brightness-110">
                Download PDF report
              </button>
              {reportError && <p className="mt-2 text-sm text-red-700 dark:text-red-300">{reportError}</p>}
            </div>
          )}
        </div>
        {scan.security_score != null && (
          <div className="flex items-center gap-3">
            <ScoreRing score={scan.security_score} />
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Security score<br />
              <span className="text-slate-800 dark:text-slate-200">{scan.total_findings} findings</span>
            </p>
          </div>
        )}
      </div>

      {!running && scan.scan_status === "completed" && (
        <>
          {findings.length === 0
            ? <p className="rounded-2xl border border-emerald-200 bg-emerald-50 dark:border-emerald-900 dark:bg-emerald-950/40 p-5 text-emerald-800 dark:text-emerald-200">
                No problems were found by this scan. Remember: that means the checks that ran found
                nothing — it is not a guarantee the app is 100% secure.
              </p>
            : SEVERITIES.map((sev) => grouped[sev].length > 0 && (
                <section key={sev} className="space-y-3">
                  <h2 className="text-lg font-semibold capitalize">{sev} — {grouped[sev].length}</h2>
                  {grouped[sev].map((f) => <FindingCard key={f.id} f={f} />)}
                </section>
              ))}

          {projectScans.length > 0 && (
            <section className="rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none p-5">
              <h2 className="font-semibold">Compare with another scan of this project</h2>
              <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">See what is new, what you fixed, and what is still open.</p>
              <div className="mt-3 flex flex-wrap gap-3">
                <select value={compareWith} onChange={(e) => setCompareWith(e.target.value)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 dark:text-slate-100 dark:placeholder:text-slate-500">
                  <option value="">Choose a scan…</option>
                  {projectScans.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.started_at ? new Date(s.started_at).toLocaleString() : s.id} · score {s.security_score ?? "—"}
                    </option>
                  ))}
                </select>
                <button onClick={runCompare} disabled={!compareWith}
                  className="rounded-lg bg-gradient-to-r from-indigo-600 to-violet-600 px-4 py-2 text-sm font-medium text-white shadow-sm shadow-indigo-600/20 transition hover:shadow-md hover:brightness-110 disabled:opacity-50">
                  Compare
                </button>
              </div>
              {comparison && (
                <div className="mt-4 grid gap-4 text-sm md:grid-cols-3">
                  <div><h3 className="font-semibold text-red-700 dark:text-red-300">New ({comparison.new_findings.length})</h3>
                    <ul className="mt-1 list-disc pl-5 text-slate-700 dark:text-slate-300">{comparison.new_findings.map((f) => <li key={f.id}>{f.vulnerability_title}</li>)}</ul></div>
                  <div><h3 className="font-semibold text-emerald-700 dark:text-emerald-300">Fixed ({comparison.resolved_findings.length})</h3>
                    <ul className="mt-1 list-disc pl-5 text-slate-700 dark:text-slate-300">{comparison.resolved_findings.map((f) => <li key={f.id}>{f.vulnerability_title}</li>)}</ul></div>
                  <div><h3 className="font-semibold text-yellow-700 dark:text-yellow-200">Still open ({comparison.persistent_findings.length})</h3>
                    <ul className="mt-1 list-disc pl-5 text-slate-700 dark:text-slate-300">{comparison.persistent_findings.map((f) => <li key={f.id}>{f.vulnerability_title}</li>)}</ul></div>
                </div>
              )}
            </section>
          )}
        </>
      )}
    </div>
  );
}
