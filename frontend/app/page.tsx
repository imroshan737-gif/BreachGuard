"use client";

import { useEffect, useRef, useState } from "react";
import { authHeaders, getEmail, getToken, login, logout, signup } from "./auth";
import { explain } from "./explanations";

const API = "http://127.0.0.1:8000";

type Finding = {
  id: string;
  title: string;
  severity: string;
  confidence: string;
  url: string;
  description: string;
  evidence: string;
  remediation: string;
};

type Discovered = {
  pages: string[];
  forms: {
    page: string;
    action: string;
    method: string;
    inputs: { name: string; type: string }[];
  }[];
  endpoints: string[];
  api_calls?: { url: string; method: string; same_origin: boolean }[];
  stack?: string[];
};

type Analysis = {
  summary: string;
  top_priorities: { finding_id: string; reason: string }[];
  per_finding: Record<
    string,
    {
      explanation: string;
      fix_snippet: string;
      likely_false_positive: boolean;
      note: string;
    }
  >;
  related: { finding_ids: string[]; story: string }[];
  model?: string;
};

type Scan = {
  scan_id: string;
  target: string;
  status: string;
  total: number;
  findings: Finding[];
  limitations: string[];
  discovered?: Discovered;
  analysis?: Analysis | null;
};

const ORDER = ["critical", "high", "medium", "low", "info"];

const COLORS: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-orange-500 text-white",
  medium: "bg-yellow-400 text-black",
  low: "bg-blue-500 text-white",
  info: "bg-gray-500 text-white",
};

function AuthScreen({ onLoggedIn }: { onLoggedIn: () => void }) {
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit() {
    setError("");
    setBusy(true);
    try {
      if (mode === "signup") {
        await signup(email, password);
      } else {
        await login(email, password);
      }
      onLoggedIn();
    } catch (e: any) {
      setError(e.message ?? "Something went wrong");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="mx-auto max-w-sm p-6 text-gray-100">
      <h1 className="text-3xl font-bold">BreachGuard</h1>
      <p className="mt-1 text-gray-400">
        Security scanner for vibe-coded websites.
      </p>

      <div className="mt-6 rounded-lg border border-gray-700 p-4">
        <div className="mb-4 flex gap-2 text-sm">
          <button
            className={`rounded px-3 py-1 ${mode === "login" ? "bg-blue-600" : "bg-gray-700"}`}
            onClick={() => setMode("login")}
          >
            Log in
          </button>
          <button
            className={`rounded px-3 py-1 ${mode === "signup" ? "bg-blue-600" : "bg-gray-700"}`}
            onClick={() => setMode("signup")}
          >
            Sign up
          </button>
        </div>

        <input
          className="w-full rounded border border-gray-600 bg-transparent p-2"
          placeholder="Email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
        <input
          type="password"
          className="mt-2 w-full rounded border border-gray-600 bg-transparent p-2"
          placeholder="Password (min 8 characters)"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <button
          onClick={submit}
          disabled={busy || !email || !password}
          className="mt-4 w-full rounded bg-blue-600 px-4 py-2 font-medium text-white disabled:opacity-40"
        >
          {busy ? "Please wait..." : mode === "signup" ? "Create account" : "Log in"}
        </button>
        {error && <p className="mt-3 text-sm text-red-400">{error}</p>}
      </div>
    </main>
  );
}

export default function Home() {
  const [loggedIn, setLoggedIn] = useState(false);
  const [checkedAuth, setCheckedAuth] = useState(false);

  const [url, setUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [active, setActive] = useState(false);
  const [scan, setScan] = useState<Scan | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [infoId, setInfoId] = useState<string | null>(null);

  const [showAuth, setShowAuth] = useState(false);
  const [loginUrl, setLoginUrl] = useState("");
  const [userEmail, setUserEmail] = useState("");
  const [userPassword, setUserPassword] = useState("");
  const [adminEmail, setAdminEmail] = useState("");
  const [adminPassword, setAdminPassword] = useState("");

  const timer = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => {
    setLoggedIn(!!getToken());
    setCheckedAuth(true);
  }, []);

  useEffect(() => {
    return () => {
      if (timer.current) clearInterval(timer.current);
    };
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setInfoId(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  function handleLogout() {
    logout();
    setLoggedIn(false);
    setScan(null);
  }

  async function poll(id: string): Promise<boolean> {
    const res = await fetch(`${API}/scan/${id}`, { headers: authHeaders() });
    if (res.status === 401) {
      handleLogout();
      return true;
    }
    const data: Scan = await res.json();
    setScan(data);
    const done = data.status === "completed" || data.status === "failed";
    if (done) setBusy(false);
    return done;
  }

  async function startScan() {
    setError("");
    setScan(null);
    setInfoId(null);
    setBusy(true);
    if (timer.current) clearInterval(timer.current);
    try {
      const res = await fetch(`${API}/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify({
          url,
          authorized,
          active,
          login_url: loginUrl || undefined,
          user_email: userEmail || undefined,
          user_password: userPassword || undefined,
          admin_email: adminEmail || undefined,
          admin_password: adminPassword || undefined,
        }),
      });
      if (res.status === 401) {
        handleLogout();
        setBusy(false);
        return;
      }
      const data = await res.json();
      if (!res.ok) {
        setError(data.detail ?? "Request failed");
        setBusy(false);
        return;
      }
      const finished = await poll(data.scan_id);
      if (!finished) {
        timer.current = setInterval(async () => {
          const d = await poll(data.scan_id);
          if (d && timer.current) clearInterval(timer.current);
        }, 2000);
      }
    } catch {
      setError("Cannot reach the backend. Is it running on port 8000?");
      setBusy(false);
    }
  }

  if (!checkedAuth) return null;
  if (!loggedIn) return <AuthScreen onLoggedIn={() => setLoggedIn(true)} />;

  const d = scan?.discovered;
  const ai = scan?.analysis;

  const counts = ORDER.map((s) => ({
    level: s,
    n: scan ? scan.findings.filter((f) => f.severity === s).length : 0,
  }));

  const titleOf = (id: string) =>
    scan?.findings.find((f) => f.id === id)?.title ?? id;

  return (
    <main className="mx-auto max-w-4xl p-6 text-gray-100">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">BreachGuard</h1>
          <p className="mt-1 text-gray-400">
            Security scanner for vibe-coded websites.
          </p>
        </div>
        <div className="text-right text-sm text-gray-400">
          <p>{getEmail()}</p>
          <button onClick={handleLogout} className="underline">
            Log out
          </button>
        </div>
      </div>

      <div className="mt-6 rounded-lg border border-gray-700 p-4">
        <input
          className="w-full rounded border border-gray-600 bg-transparent p-2"
          placeholder="https://your-site.vercel.app"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />
        <label className="mt-3 flex items-center gap-2 text-sm text-gray-300">
          <input
            type="checkbox"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
          />
          I own this website or have permission to test it.
        </label>
        <label className="mt-2 flex items-start gap-2 text-sm text-gray-300">
          <input
            type="checkbox"
            className="mt-1"
            checked={active}
            onChange={(e) => setActive(e.target.checked)}
          />
          <span>
            Also run active tests (slower). This sends attack-style requests to
            the site and may create junk entries in its forms. Only use it on a
            site you own.
          </span>
        </label>

        <button
          type="button"
          onClick={() => setShowAuth(!showAuth)}
          className="mt-3 text-sm text-indigo-300 underline"
        >
          {showAuth ? "Hide" : "Test with a login (optional)"}
        </button>

        {showAuth && (
          <div className="mt-2 space-y-2 rounded border border-gray-700 p-3 text-sm">
            <p className="text-gray-400">
              Use a dedicated test account, not a real person&apos;s password.
              Credentials are used for this scan only and are not saved.
            </p>
            <input
              className="w-full rounded border border-gray-600 bg-transparent p-2"
              placeholder="Login page URL"
              value={loginUrl}
              onChange={(e) => setLoginUrl(e.target.value)}
            />
            <div className="grid grid-cols-2 gap-2">
              <input
                className="rounded border border-gray-600 bg-transparent p-2"
                placeholder="Test user email"
                value={userEmail}
                onChange={(e) => setUserEmail(e.target.value)}
              />
              <input
                type="password"
                className="rounded border border-gray-600 bg-transparent p-2"
                placeholder="Test user password"
                value={userPassword}
                onChange={(e) => setUserPassword(e.target.value)}
              />
              <input
                className="rounded border border-gray-600 bg-transparent p-2"
                placeholder="Admin test email (optional)"
                value={adminEmail}
                onChange={(e) => setAdminEmail(e.target.value)}
              />
              <input
                type="password"
                className="rounded border border-gray-600 bg-transparent p-2"
                placeholder="Admin test password (optional)"
                value={adminPassword}
                onChange={(e) => setAdminPassword(e.target.value)}
              />
            </div>
          </div>
        )}

        <button
          onClick={startScan}
          disabled={busy || !authorized || !url}
          className="mt-4 rounded bg-blue-600 px-4 py-2 font-medium text-white disabled:opacity-40"
        >
          {busy ? "Scanning..." : "Start scan"}
        </button>
        {error && <p className="mt-3 text-red-400">{error}</p>}
      </div>

      {scan && (
        <section className="mt-6">
          <p className="text-sm text-gray-400">
            {scan.target} - status: <b>{scan.status}</b> - {scan.total} findings
          </p>

          <div className="mt-3 flex flex-wrap gap-2">
            {counts.map((c) => (
              <span
                key={c.level}
                className={`rounded px-3 py-1 text-sm ${COLORS[c.level]}`}
              >
                {c.level}: {c.n}
              </span>
            ))}
          </div>

          {d?.stack && d.stack.length > 0 && (
            <p className="mt-3 text-sm text-gray-400">
              Detected stack:{" "}
              {d.stack.map((s) => (
                <span
                  key={s}
                  className="mr-2 rounded border border-gray-600 px-2 py-0.5 text-xs text-gray-200"
                >
                  {s}
                </span>
              ))}
            </p>
          )}

          {ai && (
            <div className="mt-4 rounded-lg border border-indigo-500 bg-indigo-950/30 p-4 text-sm">
              <p className="font-semibold text-indigo-300">
                Summary{" "}
                <span className="ml-1 text-xs font-normal text-gray-400">
                  Written by BreachGuard&apos;s rule engine from the scan
                  evidence. Severity comes from the scanner.
                </span>
              </p>
              <p className="mt-2 text-gray-200">{ai.summary}</p>

              {ai.top_priorities.length > 0 && (
                <>
                  <p className="mt-3 font-semibold">Fix these first</p>
                  <ol className="list-decimal pl-5 text-gray-200">
                    {ai.top_priorities.map((p) => (
                      <li key={p.finding_id} className="mt-1">
                        <b>{titleOf(p.finding_id)}</b>: {p.reason}
                      </li>
                    ))}
                  </ol>
                </>
              )}

              {ai.related.length > 0 && (
                <>
                  <p className="mt-3 font-semibold">How findings connect</p>
                  <ul className="list-disc pl-5 text-gray-200">
                    {ai.related.map((r, i) => (
                      <li key={i} className="mt-1">
                        {r.story}
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </div>
          )}

          {d?.pages && (
            <details className="mt-4 rounded border border-gray-700 p-3 text-sm">
              <summary className="cursor-pointer">
                Discovered: {d.pages.length} pages, {d.forms.length} forms,{" "}
                {d.endpoints.length} API paths, {d.api_calls?.length ?? 0} live
                calls
              </summary>

              <ul className="mt-2 list-disc break-all pl-5">
                {d.pages.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>

              {d.forms.length > 0 && (
                <>
                  <p className="mt-3 font-semibold">Forms</p>
                  <ul className="list-disc break-all pl-5">
                    {d.forms.map((f, i) => (
                      <li key={i}>
                        {f.method.toUpperCase()} {f.action} (
                        {f.inputs.map((x) => x.name || x.type).join(", ")})
                      </li>
                    ))}
                  </ul>
                </>
              )}

              {d.endpoints.length > 0 && (
                <>
                  <p className="mt-3 font-semibold">API paths</p>
                  <ul className="list-disc break-all pl-5">
                    {d.endpoints.map((e) => (
                      <li key={e}>{e}</li>
                    ))}
                  </ul>
                </>
              )}

              {d.api_calls && d.api_calls.length > 0 && (
                <>
                  <p className="mt-3 font-semibold">
                    Calls the app makes while running
                  </p>
                  <ul className="list-disc break-all pl-5">
                    {d.api_calls.map((c, i) => (
                      <li key={i}>
                        {c.method} {c.url}
                        {c.same_origin ? "" : " (third party)"}
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </details>
          )}

          {scan.limitations.length > 0 && (
            <div className="mt-4 rounded border border-yellow-600 p-3 text-sm text-yellow-300">
              <b>{scan.status === "failed" ? "Scan failed:" : "Limitations:"}</b>
              <ul className="list-disc pl-5">
                {scan.limitations.map((l, i) => (
                  <li key={i}>{l}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="mt-4 space-y-3">
            {scan.findings.map((f) => {
              const info = explain(f.id);
              const open = infoId === f.id;
              const aiNote = ai?.per_finding?.[f.id];
              return (
                <div key={f.id} className="relative">
                  <details className="rounded border border-gray-700 p-3">
                    <summary className="cursor-pointer pr-10">
                      <span
                        className={`mr-2 rounded px-2 py-0.5 text-xs ${COLORS[f.severity]}`}
                      >
                        {f.severity}
                      </span>
                      <span className="mr-2 text-xs text-gray-400">
                        {f.confidence}
                      </span>
                      {f.title}
                    </summary>
                    <div className="mt-3 space-y-2 text-sm">
                      <p className="break-all text-gray-400">{f.url}</p>
                      <p>{f.description}</p>
                      <p>
                        <b>Evidence:</b> {f.evidence}
                      </p>
                      <p>
                        <b>Fix:</b> {f.remediation}
                      </p>

                      {aiNote && (
                        <div className="rounded border border-indigo-500 bg-indigo-950/30 p-3">
                          <p className="font-semibold text-indigo-300">
                            For your site
                            {aiNote.likely_false_positive && (
                              <span className="ml-2 rounded bg-gray-600 px-2 py-0.5 text-xs font-normal text-white">
                                may be expected
                              </span>
                            )}
                          </p>
                          <p className="mt-1 text-gray-200">
                            {aiNote.explanation}
                          </p>
                          {aiNote.note && (
                            <p className="mt-1 text-gray-300">{aiNote.note}</p>
                          )}
                          {aiNote.fix_snippet && (
                            <pre className="mt-2 overflow-x-auto rounded bg-black p-2 text-xs text-gray-200">
                              {aiNote.fix_snippet}
                            </pre>
                          )}
                        </div>
                      )}
                    </div>
                  </details>

                  <button
                    type="button"
                    aria-label="What does this mean?"
                    onClick={() => setInfoId(open ? null : f.id)}
                    className="absolute right-2 top-2 flex h-5 w-5 items-center justify-center rounded-full border border-gray-500 text-xs italic text-gray-300 hover:bg-gray-700"
                  >
                    i
                  </button>

                  {open && (
                    <>
                      <div
                        className="fixed inset-0 z-10"
                        onClick={() => setInfoId(null)}
                      />
                      <div className="absolute right-2 top-9 z-20 w-72 rounded-lg border border-gray-600 bg-gray-900 p-3 text-sm shadow-xl">
                        <p className="font-semibold">{info.title}</p>
                        <p className="mt-2 text-gray-300">
                          <b>What it means:</b> {info.simple}
                        </p>
                        <p className="mt-2 text-gray-300">
                          <b>Why it matters:</b> {info.risk}
                        </p>
                      </div>
                    </>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}
    </main>
  );
}