"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { api, setToken } from "@/lib/api";

export default function AuthForm({ mode }: { mode: "login" | "register" }) {
  const router = useRouter();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const isRegister = mode === "register";

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError("");
    try {
      const res = isRegister ? await api.register(name, email, password) : await api.login(email, password);
      setToken(res.access_token);
      router.push("/dashboard");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally { setBusy(false); }
  }

  const input = "w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 dark:text-slate-100 dark:placeholder:text-slate-500 outline-none transition focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/30";
  return (
    <form onSubmit={onSubmit} className="animate-fade-up mx-auto max-w-md space-y-4 rounded-2xl border border-slate-200 bg-white shadow-md dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-none p-6">
      <h1 className="text-xl font-semibold">{isRegister ? "Create your account" : "Welcome back"}</h1>
      {isRegister && (
        <label className="block text-sm">Name
          <input className={input} value={name} onChange={(e) => setName(e.target.value)} required placeholder="Your full name" autoComplete="name" />
        </label>
      )}
      <label className="block text-sm">Email
        <input className={input} type="email" value={email} onChange={(e) => setEmail(e.target.value)} required placeholder="you@example.com" autoComplete="email" />
      </label>
      <label className="block text-sm">Password {isRegister && <span className="text-slate-600 dark:text-slate-400">(min. 8 characters)</span>}
        <input className={input} type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={isRegister ? 8 : undefined} placeholder={isRegister ? "Create a password (min. 8 characters)" : "Your password"} autoComplete={isRegister ? "new-password" : "current-password"} />
      </label>
      {error && <p className="rounded bg-red-50 dark:bg-red-950 px-3 py-2 text-sm text-red-700 dark:text-red-300">{error}</p>}
      <button disabled={busy} className="w-full rounded-lg bg-gradient-to-r from-indigo-600 to-violet-600 px-4 py-2 font-medium text-white shadow-md shadow-indigo-600/20 transition hover:shadow-lg hover:brightness-110 disabled:opacity-50">
        {busy ? "Please wait…" : isRegister ? "Register" : "Log in"}
      </button>
      <p className="text-center text-sm text-slate-600 dark:text-slate-400">
        {isRegister ? <>Already have an account? <Link className="font-medium text-indigo-600 hover:underline dark:text-indigo-400" href="/login">Log in</Link></>
                    : <>New to VibeGuard? <Link className="font-medium text-indigo-600 hover:underline dark:text-indigo-400" href="/register">Register</Link></>}
      </p>
    </form>
  );
}
