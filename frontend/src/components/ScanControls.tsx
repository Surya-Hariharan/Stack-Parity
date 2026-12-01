import { writeHeaders } from "../api";
import { useEffect, useRef, useState } from "react";

interface Job {
  status: string;
  message?: string;
  agent?: string;
  progress?: number;
  error?: string;
  scan_id?: string;
}

export function ScanControls({ onComplete }: { onComplete: (id: string) => void }) {
  const [target, setTarget] = useState("");
  const [offline, setOffline] = useState(false);
  const [deep, setDeep] = useState(false);
  const [job, setJob] = useState<Job | null>(null);
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const started = useRef(false);
  const requestGeneration = useRef(0);
  const busy = job?.status === "running" || job?.status === "cancelling";
  useEffect(() => {
    let mounted = true;
    let timer: number;
    async function poll() {
      const revision = requestGeneration.current;
      try {
        const res = await fetch("/api/job");
        if (!res.ok) throw new Error("Job status unavailable");
        const state: Job = await res.json();
        if (!mounted || revision !== requestGeneration.current) return;
        setJob(state);
        setError("");
        if (state.status === "running" || state.status === "cancelling") {
          started.current = true;
        } else if (started.current) {
          started.current = false;
          if (state.scan_id) onComplete(state.scan_id);
        }
      } catch (err) {
        if (mounted && revision === requestGeneration.current) setError(String(err));
      } finally {
        if (mounted) timer = window.setTimeout(poll, 1200);
      }
    }
    poll();
    return () => { mounted = false; clearTimeout(timer); };
  }, [onComplete]);

  async function submit(method: "POST" | "DELETE") {
    requestGeneration.current++;
    setPending(true);
    setError("");
    try {
      const res = await fetch("/api/job", { method, headers: writeHeaders(),
        body: JSON.stringify(method === "POST" ? { target, offline, deep } : {}) });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Request failed");
      if (method === "POST") started.current = true;
      setJob(data);
    } catch (err) { setError(String(err)); }
    finally {
      requestGeneration.current++;
      setPending(false);
    }
  }
  return <div className="text-xs space-y-2 px-1 mb-4">
    <form onSubmit={e => { e.preventDefault(); submit("POST"); }} className="grid gap-2">
      <label>Local repository<input className="block border rounded w-full p-1" value={target} required
        disabled={busy} onChange={e => setTarget(e.target.value)} /></label>
      <label><input type="checkbox" checked={offline} disabled={busy} onChange={e => setOffline(e.target.checked)} /> Offline scan</label>
      <label><input type="checkbox" checked={deep} disabled={busy} onChange={e => setDeep(e.target.checked)} /> Deep scan</label>
      {busy ? <button type="button" disabled={pending || job?.status === "cancelling"} onClick={() => submit("DELETE")}>Cancel scan</button>
        : <button disabled={!job || pending}>Start scan</button>}
    </form>
    {job && job.status !== "idle" && <div role="status">
      <p>{job.status}{busy && job.agent ? ` · ${job.agent}` : ""} {job.message || job.error}</p>
      {busy && <progress className="w-full" max={1} value={job.progress ?? 0} aria-label="Scan progress" />}
    </div>}
    {error && <p role="alert">{error}</p>}
  </div>;
}
