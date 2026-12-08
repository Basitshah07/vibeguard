"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";
import { api, uploadProject } from "@/lib/api";
import { useAuthGuard } from "@/components/useAuthGuard";

type Method = "website" | "repository" | "zip";

export default function NewProjectPage() {
  useAuthGuard();
  const router = useRouter();
  const [method, setMethod] = useState<Method>("website");
  const [name, setName] = useState("");
  const [websiteUrl, setWebsiteUrl] = useState("");
  const [repoUrl, setRepoUrl] = useState("");
  const [extraWebsite, setExtraWebsite] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    if (!authorized) { setError("Please confirm you own this target or have permission to scan it."); return; }
    setBusy(true);
    try {
      let project;
      if (method === "zip") {
        if (!file) { setError("Please choose a .zip file."); setBusy(false); return; }
        const form = new FormData();
        form.append("project_name", name);
        form.append("authorization_confirmed", "true");
        if (extraWebsite.trim()) form.append("website_url", extraWebsite.trim());
        form.append("file", file);
        project = await uploadProject(form);
      } else if (method === "website") {
        project = await api.createProject({
          project_name: name, project_type: "website", website_url: websiteUrl,
          authorization_confirmed: true,
        });
      } else {
        project = await api.createProject({
          project_name: name, project_type: extraWebsite.trim() ? "combined" : "repository",
          repository_url: repoUrl,
          ...(extraWebsite.trim() ? { website_url: extraWebsite.trim() } : {}),
          authorization_confirmed: true,
        });
      }
      router.push(`/projects/${project.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create the project");
      setBusy(false);
    }
  }

  const tab = (m: Method, label: string) => (
    <button type="button" onClick={() => setMethod(m)}
      className={`rounded-lg px-3 py-2 text-sm transition ${method === m ? "bg-gradient-to-r from-indigo-600 to-violet-600 font-medium text-white shadow-sm shadow-indigo-600/20" : "bg-slate-100 text-slate-700 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"}`}>
      {label}
    </button>
  );

  const inputCls = "w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 dark:text-slate-100 dark:placeholder:text-slate-500 outline-none focus:border-indigo-500";

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <h1 className="text-2xl font-bold">Add a project to scan</h1>
      <p className="text-sm text-slate-600 dark:text-slate-400">
        Choose how you want to give VibeGuard your app. Scans are safe and read-only — VibeGuard never
        tries to break into or change your app.
      </p>
      <div className="flex gap-2">{tab("website", "Website URL")}{tab("repository", "Git repository")}{tab("zip", "ZIP upload")}</div>

      <form onSubmit={submit} className="animate-fade-up space-y-4 rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none p-6">
        <div>
          <label className="mb-1 block text-sm text-slate-700 dark:text-slate-300">Project name</label>
          <input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} required
            placeholder="My awesome app" />
        </div>

        {method === "website" && (
          <div>
            <label className="mb-1 block text-sm text-slate-700 dark:text-slate-300">Website address</label>
            <input className={inputCls} value={websiteUrl} onChange={(e) => setWebsiteUrl(e.target.value)} required
              placeholder="https://example.com" />
            <p className="mt-1 text-xs text-slate-500">We check HTTPS, safety headers, cookies and publicly exposed files.</p>
          </div>
        )}

        {method === "repository" && (
          <>
            <div>
              <label className="mb-1 block text-sm text-slate-700 dark:text-slate-300">Public Git repository URL</label>
              <input className={inputCls} value={repoUrl} onChange={(e) => setRepoUrl(e.target.value)} required
                placeholder="https://github.com/username/project" />
              <p className="mt-1 text-xs text-slate-500">The repository is cloned read-only when you start a scan.</p>
            </div>
            <div>
              <label className="mb-1 block text-sm text-slate-700 dark:text-slate-300">Website address (optional — enables a combined scan)</label>
              <input className={inputCls} value={extraWebsite} onChange={(e) => setExtraWebsite(e.target.value)}
                placeholder="https://example.com" />
            </div>
          </>
        )}

        {method === "zip" && (
          <>
            <div>
              <label className="mb-1 block text-sm text-slate-700 dark:text-slate-300">Project ZIP file (max 50 MB)</label>
              <input type="file" accept=".zip" className={inputCls}
                onChange={(e) => setFile(e.target.files?.[0] || null)} />
              <p className="mt-1 text-xs text-slate-500">Your code is checked for leaked keys, risky patterns and vulnerable libraries.</p>
            </div>
            <div>
              <label className="mb-1 block text-sm text-slate-700 dark:text-slate-300">Website address (optional — enables a combined scan)</label>
              <input className={inputCls} value={extraWebsite} onChange={(e) => setExtraWebsite(e.target.value)}
                placeholder="https://example.com" />
            </div>
          </>
        )}

        <label className="flex items-start gap-2 text-sm text-slate-700 dark:text-slate-300">
          <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)}
            className="mt-0.5 text-slate-900 accent-indigo-600 dark:text-slate-100" />
          I confirm this is my own project/website, or I have the owner&apos;s permission to scan it.
        </label>

        {error && <p className="rounded bg-red-50 dark:bg-red-950 px-3 py-2 text-sm text-red-700 dark:text-red-300">{error}</p>}
        <button disabled={busy} className="rounded-lg bg-gradient-to-r from-indigo-600 to-violet-600 px-4 py-2 text-sm font-medium text-white shadow-sm shadow-indigo-600/20 transition hover:shadow-md hover:brightness-110 disabled:opacity-50">
          {busy ? "Creating…" : "Create project"}
        </button>
      </form>
    </div>
  );
}
