import { writeHeaders } from "../api";
import { useCallback, useEffect, useRef, useState } from "react";
import type { RemediationAction, RemediationOptions, ScanListItem, ScanResult } from "../types";

export function useScanSync() {
  const [scans, setScans] = useState<ScanListItem[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [syncState, setSyncState] = useState<"live" | "connecting" | "offline">("connecting");
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [error, setError] = useState("");
  const [moreHistory, setMoreHistory] = useState(false);
  const selected = useRef(new URLSearchParams(location.search).get("scan"));
  const requestedScan = useRef<string | null>(null);
  const generation = useRef(0);
  const historyGeneration = useRef(0);
  const wsRef = useRef<WebSocket | null>(null);

  const loadScan = useCallback(async (scanId: string) => {
    const t0 = performance.now();
    const request = ++generation.current;
    requestedScan.current = scanId;
    setActiveId(scanId);
    setScan(current => current?.repo.scan_id === scanId ? current : null);
    setError("");
    setLoading(true);
    try {
      const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`);
      if (!res.ok) {
        const detail = await res.json().catch(() => null);
        throw new Error(detail?.error || "Scan could not be loaded (" + res.status + ")");
      }
      {
        const data: ScanResult = await res.json();
        if (request !== generation.current) return;
        setError("");
        setScan(data);
        setActiveId(data.repo.scan_id);
        setLatencyMs(Number((performance.now() - t0).toFixed(2)));
      }
    } catch (err) {
      if (request === generation.current) {
        setError(String(err));
        setScan(null);
      }
    } finally {
      if (request === generation.current) setLoading(false);
    }
  }, []);

  const selectScan = useCallback((scanId: string) => {
    selected.current = scanId;
    return loadScan(scanId);
  }, [loadScan]);

  const refreshList = useCallback(async () => {
    const t0 = performance.now();
    const revision = historyGeneration.current;
    try {
      const res = await fetch("/api/scans?limit=25");
      if (!res.ok) throw new Error("History unavailable (" + res.status + ")");
      {
        const payload = await res.json();
        const list: ScanListItem[] = payload.scans || [];
        if (revision === historyGeneration.current) {
          setScans(list);
          setMoreHistory(list.length === 25);
          setLatencyMs(Number((performance.now() - t0).toFixed(2)));
        }
        return list;
      }
    } catch (err) {
      if (revision === historyGeneration.current) setError(String(err));
    }
    return [];
  }, []);

  const olderScans = async () => {
    try {
      const response = await fetch(`/api/scans?limit=25&offset=${scans.length}`);
      if (!response.ok) throw new Error("Older history unavailable");
      const page: ScanListItem[] = (await response.json()).scans;
      setScans(current => Array.from(new Map([...current, ...page].map(s => [s.scan_id, s])).values()));
      setMoreHistory(page.length === 25);
    } catch (err) { setError(String(err)); }
  };

  const submitDecision = useCallback(
    async (itemId: string, decision: "approved" | "rejected" | "skipped" | "pending_review", reason?: string, choice?: string) => {
      if (!activeId) return "No scan is selected.";
      const res = await fetch(`/api/scans/${encodeURIComponent(activeId)}/remediation/${encodeURIComponent(itemId)}`, {
        method: "POST",
        headers: writeHeaders(),
        body: JSON.stringify({ decision, reason: reason || `Marked ${decision} via dashboard`, ...(choice ? { choice } : {}) }),
      });
      if (!res.ok) {
        const detail = await res.json().catch(() => null);
        return String(detail?.error || `Request failed (${res.status})`);
      }
      if (requestedScan.current === activeId) await loadScan(activeId);
      return null;
    },
    [activeId, loadScan]
  );

  const runRemediation = useCallback(
    async (action: RemediationAction, options: RemediationOptions): Promise<{ ok: boolean; data: Record<string, unknown> }> => {
      if (!activeId) return { ok: false, data: { error: "No scan is selected." } };
      // publish and apply each carry their own explicit confirmation; the server rejects them without it
      const confirm = action === "publish" ? { confirm: "publish" } : action === "apply" ? { confirm: "apply" } : {};
      const res = await fetch(`/api/scans/${encodeURIComponent(activeId)}/remediation-actions/${action}`, {
        method: "POST",
        headers: writeHeaders(),
        body: JSON.stringify({ ...options, ...confirm }),
      });
      const data = await res.json().catch(() => ({ error: `Request failed (${res.status})` }));
      if (requestedScan.current === activeId) await loadScan(activeId);
      return { ok: res.ok, data };
    },
    [activeId, loadScan]
  );

  useEffect(() => {
    let mounted = true;
    let retryTimer: number | undefined;
    let backoff = 1000;
    let socketHasSnapshot = false;

    const syncLatest = async (latestId: string | null) => {
      const id = selected.current || latestId;
      if (id) {
        await loadScan(id);
      } else {
        generation.current++;
        requestedScan.current = null;
        setActiveId(null);
        setScan(null);
        setLoading(false);
      }
    };

    (async () => {
      const list = await refreshList();
      if (mounted && !socketHasSnapshot && !requestedScan.current) await syncLatest(list[0]?.scan_id ?? null);
    })();

    const connectWs = () => {
      if (!mounted) return;
      setSyncState("connecting");
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${proto}//${window.location.host}/ws/sync`;
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        if (!mounted) return;
        backoff = 1000;
        setSyncState("live");
      };
      ws.onclose = () => {
        if (!mounted) return;
        setSyncState("offline");
        retryTimer = window.setTimeout(connectWs, backoff);
        backoff = Math.min(backoff * 2, 10000);
      };
      ws.onerror = () => {
        ws.close();
      };
      ws.onmessage = async (ev) => {
        if (!mounted) return;
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "connected" || msg.type === "db_updated") {
            socketHasSnapshot = true;
            if (Array.isArray(msg.scans)) {
              historyGeneration.current++;
              setScans(msg.scans);
              setMoreHistory(msg.scans.length === 25);
            }
            await syncLatest(msg.latest_scan_id ?? null);
          }
        } catch {
          // ignore malformed frames
        }
      };
    };

    connectWs();

    return () => {
      mounted = false;
      if (retryTimer) window.clearTimeout(retryTimer);
      wsRef.current?.close();
    };
  }, [loadScan, refreshList]);

  return { olderScans, moreHistory, error, scans, activeId, scan, loading, syncState, latencyMs, selectScan, loadScan, submitDecision, runRemediation };
}
