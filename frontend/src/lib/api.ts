/** API client for the VibeGuard backend (auth, projects, scans, reports). */
const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export interface User { id: string; name: string; email: string; role: string; created_at: string }
export interface TokenResponse { access_token: string; token_type: string; user: User }
export interface Scan {
  id: string; project_id: string; user_id: string; scan_type: string; scan_status: string;
  security_score: number | null; total_findings: number;
  started_at: string | null; completed_at: string | null; coverage_summary: string | null;
}
export interface Dashboard {
  total_projects: number; total_vulnerabilities: number;
  critical_vulnerabilities: number; high_vulnerabilities: number;
  medium_vulnerabilities: number; low_vulnerabilities: number;
  recent_scans: Scan[];
  latest_project_scores: { project_id: string; project_name: string; security_score: number | null }[];
}

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("vibeguard_token");
}
export function setToken(token: string) { localStorage.setItem("vibeguard_token", token); }
export function clearToken() { localStorage.removeItem("vibeguard_token"); }

/**
 * Stale-session guard: on a 401 anywhere except the auth pages themselves,
 * the stored token is dead (expired, or the backend no longer knows the
 * user — e.g. "User not found" after a backend restart). Clear it and send
 * the browser to /login instead of leaving the user stranded on an error
 * box with no way forward. On /login and /register it must NOT fire: the
 * form there shows its own "wrong password" error.
 */
function handleUnauthorized(status: number): void {
  if (status !== 401 || typeof window === "undefined") return;
  const path = window.location.pathname;
  if (path === "/login" || path === "/register") return;
  clearToken();
  window.location.replace("/login");
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken();
  const res = await fetch(`${API_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init.headers || {}),
    },
  });
  if (!res.ok) {
    handleUnauthorized(res.status);
    let detail = res.statusText;
    try { detail = (await res.json())?.detail || detail; } catch { /* keep default */ }
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return res.json() as Promise<T>;
}

export interface Project {
  id: string; user_id: string; project_name: string; project_type: string;
  repository_url: string | null; website_url: string | null;
  created_at: string; latest_security_score: number | null;
}
export interface Finding {
  id: string; scan_id: string; vulnerability_title: string; vulnerability_type: string;
  severity: string; confidence: string; description: string;
  affected_file: string | null; affected_line: number | null;
  evidence: string | null; remediation: string | null; scanner_name: string | null;
  vulnerability_identifier: string | null;
  simple_explanation: string | null; technical_explanation: string | null;
  potential_impact: string | null; secure_example: string | null;
}
export interface ScanCompare {
  base_scan_id: string; other_scan_id: string;
  new_findings: Finding[]; resolved_findings: Finding[]; persistent_findings: Finding[];
}

export async function downloadReport(scanId: string): Promise<void> {
  const token = getToken();
  const res = await fetch(`${API_URL}/api/scans/${scanId}/report`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!res.ok) {
    handleUnauthorized(res.status);
    throw new Error("Report download failed — the scan may not be completed yet.");
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = `vibeguard-report-${scanId}.pdf`; a.click();
  URL.revokeObjectURL(url);
}

export async function uploadProject(form: FormData): Promise<Project> {
  const token = getToken();
  const res = await fetch(`${API_URL}/api/projects/upload`, {
    method: "POST",
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    body: form,
  });
  if (!res.ok) {
    handleUnauthorized(res.status);
    let detail = res.statusText;
    try { detail = (await res.json())?.detail || detail; } catch { /* keep */ }
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return res.json() as Promise<Project>;
}

export const api = {
  register: (name: string, email: string, password: string) =>
    request<TokenResponse>("/api/auth/register", { method: "POST", body: JSON.stringify({ name, email, password }) }),
  login: (email: string, password: string) =>
    request<TokenResponse>("/api/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }),
  logout: () => request<{ message: string }>("/api/auth/logout", { method: "POST" }),
  me: () => request<User>("/api/auth/me"),
  dashboard: () => request<Dashboard>("/api/dashboard"),
  listProjects: () => request<Project[]>("/api/projects"),
  createProject: (body: Record<string, unknown>) =>
    request<Project>("/api/projects", { method: "POST", body: JSON.stringify(body) }),
  getProject: (id: string) => request<Project>(`/api/projects/${id}`),
  projectScans: (id: string) => request<Scan[]>(`/api/projects/${id}/scans`),
  listScans: () => request<Scan[]>("/api/scans"),
  createScan: (project_id: string, scan_type: string) =>
    request<Scan>("/api/scans", { method: "POST", body: JSON.stringify({ project_id, scan_type }) }),
  getScan: (id: string) => request<Scan>(`/api/scans/${id}`),
  scanFindings: (id: string) => request<Finding[]>(`/api/scans/${id}/findings`),
  compareScans: (id: string, otherId: string) =>
    request<ScanCompare>(`/api/scans/${id}/compare/${otherId}`),
  cancelScan: (id: string) => request<Scan>(`/api/scans/${id}/cancel`, { method: "POST" }),
};
