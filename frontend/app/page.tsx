"use client";

import { useEffect, useRef, useState } from "react";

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
};


type Scan = {
  scan_id: string;
  target: string;
  status: string;
  total: number;
  findings: Finding[];
  limitations: string[];
  discovered?: Discovered;
};

const ORDER = ["critical", "high", "medium", "low", "info"];

const COLORS: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-orange-500 text-white",
  medium: "bg-yellow-400 text-black",
  low: "bg-blue-500 text-white",
  info: "bg-gray-500 text-white",
};

export default function Home() {
  const [url, setUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [scan, setScan] = useState<Scan | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => {
    return () => {
      if (timer.current) clearInterval(timer.current);
    };
  }, []);

  async function poll(id: string): Promise<boolean> {
    const res = await fetch(`${API}/scan/${id}`);
    const data: Scan = await res.json();
    setScan(data);
    const done = data.status === "completed" || data.status === "failed";
    if (done) setBusy(false);
    return done;
  }

  async function startScan() {
    setError("");
    setScan(null);
    setBusy(true);
    try {
      const res = await fetch(`${API}/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, authorized }),
      });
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

  const d = scan?.discovered;

  const counts = ORDER.map((s) => ({
    level: s,
    n: scan ? scan.findings.filter((f) => f.severity === s).length : 0,
  }));

  return (
    <main className="mx-auto max-w-4xl p-6 text-gray-100">
      <h1 className="text-3xl font-bold">BreachGuard</h1>
      <p className="mt-1 text-gray-400">
        Security scanner for vibe-coded websites.
      </p>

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

          {d?.pages && (
            <details className="mt-4 rounded border border-gray-700 p-3 text-sm">
              <summary className="cursor-pointer">
                Discovered: {d.pages.length} pages, {d.forms.length} forms,{" "}
                {d.endpoints.length} API paths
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
            </details>
          )}


          {scan.limitations.length > 0 && (
            <div className="mt-4 rounded border border-yellow-600 p-3 text-sm text-yellow-300">
              <b>Limitations:</b>
              <ul className="list-disc pl-5">
                {scan.limitations.map((l, i) => (
                  <li key={i}>{l}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="mt-4 space-y-3">
            {scan.findings.map((f) => (
              <details
                key={f.id}
                className="rounded border border-gray-700 p-3"
              >
                <summary className="cursor-pointer">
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
                </div>
              </details>
            ))}
          </div>
        </section>
      )}
    </main>
  );
}