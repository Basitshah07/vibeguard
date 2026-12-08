"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { api, type Project } from "@/lib/api";
import { useAuthGuard } from "@/components/useAuthGuard";

export default function ProjectsPage() {
  useAuthGuard();
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api.listProjects().then(setProjects).catch((e) => setError(e.message));
  }, []);

  if (error) return <p className="rounded bg-red-50 dark:bg-red-950 px-4 py-3 text-red-700 dark:text-red-300">{error}</p>;
  if (!projects) return <p className="text-slate-600 dark:text-slate-400">Loading projects…</p>;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">My projects</h1>
        <Link href="/projects/new" className="rounded-lg bg-gradient-to-r from-indigo-600 to-violet-600 px-4 py-2 text-sm font-medium text-white shadow-sm shadow-indigo-600/20 transition hover:shadow-md hover:brightness-110">
          + New project
        </Link>
      </div>
      {projects.length === 0 ? (
        <div className="rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none p-6 text-slate-700 dark:text-slate-300">
          <p>You have no projects yet.</p>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Add a website, a Git repository, or upload a ZIP of your code — VibeGuard will scan it
            and explain every problem in plain language.
          </p>
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {projects.map((p) => (
            <Link key={p.id} href={`/projects/${p.id}`}
              className="rounded-2xl border border-slate-200 bg-white shadow-sm transition duration-300 hover:-translate-y-0.5 hover:border-indigo-300 hover:shadow-md dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none dark:hover:border-indigo-700 p-5">
              <div className="flex items-center justify-between">
                <h2 className="font-semibold">{p.project_name}</h2>
                <span className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5 text-xs capitalize">{p.project_type}</span>
              </div>
              <p className="mt-1 truncate text-sm text-slate-600 dark:text-slate-400">{p.website_url || p.repository_url || "Uploaded ZIP archive"}</p>
              <p className="mt-3 text-sm">
                Security score:{" "}
                <span className="font-mono font-bold">{p.latest_security_score ?? "not scanned yet"}</span>
              </p>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}
