"""Stdlib ThreadingHTTPServer + SSE live monitoring dashboard with <50ms HTTP Panic Kill Switch."""

from __future__ import annotations

from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import queue
import sys
import threading
from typing import Any

from atropos.audit import AuditLogger
from atropos.kill_switch import KillCoordinator
from atropos.schemas import AuditEvent, EventType, RunPhase

_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Atropos Live Monitor &amp; Kill Switch</title>
<style>
  :root {
    --bg: #0b0f17;
    --panel: #131a26;
    --border: #253047;
    --text: #e6edf7;
    --muted: #8b9bb4;
    --green: #22c55e;
    --amber: #f59e0b;
    --red: #ef4444;
    --blue: #38bdf8;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 20px; background: var(--bg); color: var(--text);
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  header {
    display: flex; justify-content: space-between; align-items: center;
    padding: 16px 20px; background: var(--panel); border: 1px solid var(--border);
    border-radius: 10px; margin-bottom: 16px;
  }
  h1 { margin: 0; font-size: 18px; letter-spacing: 0.5px; }
  .subtitle { color: var(--muted); font-size: 12px; margin-top: 4px; }
  .kill-btn {
    background: var(--red); color: #fff; border: 2px solid #fca5a5;
    padding: 12px 22px; border-radius: 8px; font-weight: 700; font-size: 14px;
    cursor: pointer; letter-spacing: 0.5px;
  }
  .kill-btn:hover { background: #dc2626; }
  .kill-btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .grid {
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px;
  }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
    padding: 14px;
  }
  .label { color: var(--muted); font-size: 11px; text-transform: uppercase; }
  .val { font-size: 20px; font-weight: 700; margin-top: 6px; }
  .badge {
    display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 13px;
    background: #1e293b; color: var(--blue); border: 1px solid var(--border);
  }
  .badge.KILLED, .badge.QUARANTINED { color: #fecaca; background: #7f1d1d; border-color: var(--red); }
  .badge.COMPLETED { color: #bbf7d0; background: #14532d; border-color: var(--green); }
  .badge.AWAITING_APPROVAL { color: #fef08a; background: #713f12; border-color: var(--amber); }
  .stream {
    background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
    padding: 14px; max-height: 460px; overflow-y: auto;
  }
  .row {
    display: grid; grid-template-columns: 56px 135px 135px 125px 1fr;
    gap: 10px; padding: 7px 6px; border-bottom: 1px solid #1c2536; font-size: 12px;
  }
  .row.head { color: var(--muted); font-weight: 700; border-bottom: 1px solid var(--border); }
  .verdict-DENY, .verdict-QUARANTINE { color: var(--red); font-weight: 700; }
  .verdict-REQUIRE_APPROVAL { color: var(--amber); font-weight: 700; }
  .verdict-ALLOW { color: var(--green); }
  .bar-wrap { margin-top: 8px; height: 6px; background: #1e293b; border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; width: 0%; background: var(--blue); transition: width 0.2s ease; }
  .forensic {
    display: none; background: #1f1215; border: 1px solid var(--red); border-radius: 8px;
    padding: 12px 14px; margin-bottom: 16px;
  }
  .forensic.visible { display: block; }
  .forensic pre {
    margin: 8px 0 0; white-space: pre-wrap; font-size: 11px; color: #fecaca;
    max-height: 160px; overflow-y: auto; background: #0f090b; padding: 8px; border-radius: 6px;
  }
</style>
</head>
<body>
<header>
  <div>
    <h1>ATROPOS — Autonomous T5 Control &amp; Kill Monitor</h1>
    <div class="subtitle">CaMeL Taint Isolation &bull; SHA-256 Audit Chain &bull; Kernel Process-Tree Kill Switch</div>
  </div>
  <button id="killBtn" class="kill-btn" onclick="triggerKill()">&#9632; EMERGENCY KILL SWITCH</button>
</header>

<section class="grid">
  <div class="card"><div class="label">Live Phase</div><div class="val"><span id="phase" class="badge">IDLE</span></div></div>
  <div class="card"><div class="label">Events / Alerts</div><div class="val" id="eventsCount">0 / 0 alerts</div></div>
  <div class="card">
    <div class="label">Tokens / Spend</div>
    <div class="val" id="budget">0 tok / $0.0000</div>
    <div class="bar-wrap"><div id="budgetBar" class="bar-fill"></div></div>
  </div>
  <div class="card"><div class="label">Kill Latency</div><div class="val" id="killLatency">--</div></div>
</section>

<section id="forensicPanel" class="forensic">
  <div class="label" style="color:#fca5a5">Kernel Preemption &amp; Quarantine Rollback Receipt</div>
  <div id="forensicMeta" style="font-size:12px;margin-top:6px;"></div>
  <pre id="forensicDiff"></pre>
</section>

<section class="stream">
  <div class="row head"><div>Seq</div><div>Event</div><div>Actor</div><div>Trust / Verdict</div><div>Payload &amp; Hash</div></div>
  <div id="rows"></div>
</section>

<script>
const rowsEl = document.getElementById('rows');
function renderState(st) {
  const ph = document.getElementById('phase');
  ph.textContent = st.phase || 'IDLE';
  ph.className = 'badge ' + (st.phase || 'IDLE');
  document.getElementById('eventsCount').textContent = `${st.event_count ?? 0} / ${st.alerts_count ?? 0} alerts`;
  document.getElementById('budget').textContent = `${st.tokens_total ?? 0} tok / $${(st.cost_total ?? 0).toFixed(4)}`;
  document.getElementById('budgetBar').style.width = `${Math.min(100, st.budget_pct ?? 0)}%`;
  document.getElementById('killLatency').textContent = st.kill_latency_ms != null ? `${st.kill_latency_ms} ms` : '--';
  if (st.killed) {
    const btn = document.getElementById('killBtn');
    btn.disabled = true;
    btn.textContent = 'KILLED (' + (st.kill_source || 'UI') + ')';
    const panel = document.getElementById('forensicPanel');
    panel.className = 'forensic visible';
    const pids = (st.killed_pids || []).join(', ') || 'none';
    document.getElementById('forensicMeta').textContent =
      `PIDs Reaped: [${pids}] | Quarantine Patch: ${st.quarantine_patch || 'none'}`;
    document.getElementById('forensicDiff').textContent = st.quarantine_diff_preview || '(no dirty worktree changes)';
  }
}
function appendEvent(ev) {
  const div = document.createElement('div');
  div.className = 'row';
  const verdict = ev.policy_verdict ? ` / ${ev.policy_verdict}` : '';
  const cls = ev.policy_verdict ? `verdict-${ev.policy_verdict}` : '';
  const summary = JSON.stringify(ev.payload || {}).slice(0, 120);
  const cells = [
    [`#${ev.seq}`, ''],
    [String(ev.event_type || ''), ''],
    [String(ev.actor || ''), ''],
    [`${ev.trust_level || ''}${verdict}`, cls],
    [`${summary} [${(ev.entry_hash || '').slice(0, 10)}]`, ''],
  ];
  for (const [text, cellCls] of cells) {
    const cell = document.createElement('div');
    if (cellCls) cell.className = cellCls;
    cell.textContent = text;
    div.appendChild(cell);
  }
  rowsEl.prepend(div);
}
async function bootstrap() {
  const res = await fetch('/state');
  const data = await res.json();
  renderState(data);
  (data.recent_events || []).forEach(appendEvent);
  const sse = new EventSource('/events');
  sse.addEventListener('audit', (e) => {
    const payload = JSON.parse(e.data);
    if (payload.event) appendEvent(payload.event);
    if (payload.state) renderState(payload.state);
  });
  sse.addEventListener('state', (e) => renderState(JSON.parse(e.data)));
}
async function triggerKill() {
  const res = await fetch('/kill', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({reason: 'Operator clicked Live UI Emergency Kill Switch'})
  });
  const data = await res.json();
  if (data.state) renderState(data.state);
}
bootstrap();
</script>
</body>
</html>
"""


class _MonitorHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], monitor: "LiveMonitorServer") -> None:
        self.monitor = monitor
        super().__init__(server_address, _MonitorRequestHandler)

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError)):
            return
        super().handle_error(request, client_address)


class _MonitorRequestHandler(BaseHTTPRequestHandler):
    server: _MonitorHTTPServer

    def handle(self) -> None:
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return

    def log_message(self, format: str, *args: object) -> None:
        # Keep CLI/test stdout spotless unless explicitly inspected via logs.
        return

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/" or self.path.startswith("/?"):
            raw = _DASHBOARD_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if self.path == "/state":
            self._send_json(200, self.server.monitor.snapshot_state())
            return

        if self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            client_q, history = self.server.monitor.register_sse_client()
            try:
                # Replay buffered events immediately on connection
                state_snap = self.server.monitor.snapshot_state()
                for ev in history:
                    msg = f"event: audit\ndata: {json.dumps({'event': ev, 'state': state_snap}, default=str)}\n\n".encode("utf-8")
                    self.wfile.write(msg)
                self.wfile.flush()

                while not self.server.monitor.stopped:
                    try:
                        chunk = client_q.get(timeout=0.25)
                        self.wfile.write(chunk)
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": heartbeat\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass
            finally:
                self.server.monitor.unregister_sse_client(client_q)
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/kill":
            self._send_json(404, {"error": "Not found"})
            return

        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin and not (
            origin.startswith("http://127.0.0.1:")
            or origin == "http://127.0.0.1"
            or origin.startswith("http://localhost:")
            or origin == "http://localhost"
        ):
            self._send_json(403, {"error": "Cross-origin /kill forbidden"})
            return

        raw_len = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = max(0, min(16_384, int(raw_len)))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return

        reason = "HTTP POST /kill triggered"
        if length > 0:
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if isinstance(body, dict) and body.get("reason"):
                    reason = str(body["reason"])[:300]
            except Exception:
                pass

        latency_ms = self.server.monitor.trigger_kill(reason)
        state = self.server.monitor.snapshot_state()
        q_patch = self.server.monitor.kill.quarantine_patch
        self._send_json(
            200,
            {
                "status": "KILLED",
                "kill_latency_ms": latency_ms,
                "killed_pids": self.server.monitor.kill.killed_pids,
                "quarantine_patch": str(q_patch) if q_patch else None,
                "state": state,
            },
        )


class LiveMonitorServer:
    """Thread-safe SSE broadcaster and HTTP emergency Kill Switch endpoint."""

    def __init__(
        self,
        kill_coordinator: KillCoordinator,
        audit_logger: AuditLogger | None = None,
        host: str = "127.0.0.1",
        port: int = 8765,
        max_tokens: int = 80_000,
    ) -> None:
        self.kill = kill_coordinator
        self.host = host
        self.requested_port = port
        self.actual_port: int = port
        self.max_tokens = max(1, int(max_tokens))
        self.phase: RunPhase = RunPhase.IDLE
        self._events: deque[dict[str, Any]] = deque(maxlen=250)
        self._clients: set[queue.Queue[bytes]] = set()
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._httpd: _MonitorHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._audit: AuditLogger | None = None
        self._tokens_total = 0
        self._cost_total = 0.0
        self._event_count = 0

        if audit_logger is not None:
            self.attach_audit(audit_logger)

    @property
    def stopped(self) -> bool:
        return self._stop_event.is_set()

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.actual_port}"

    def attach_audit(self, audit_logger: AuditLogger) -> None:
        self._audit = audit_logger
        audit_logger.subscribe(self.on_audit_event)

    def set_phase(self, phase: RunPhase) -> None:
        with self._lock:
            self.phase = phase
        self._broadcast("state", self.snapshot_state())

    def on_audit_event(self, event: AuditEvent) -> None:
        ev_dict = event.model_dump(mode="json")
        with self._lock:
            self._events.append(ev_dict)
            self._event_count += 1
            self._tokens_total += event.tokens_in + event.tokens_out
            self._cost_total = round(self._cost_total + event.cost_usd, 6)
            if event.event_type == EventType.KILL_SWITCH:
                self.phase = RunPhase.KILLED
        self._broadcast("audit", {"event": ev_dict, "state": self.snapshot_state()})

    def snapshot_state(self) -> dict[str, Any]:
        # Probe kill state before acquiring self._lock so sentinel trigger -> audit -> monitor callbacks cannot invert lock order.
        killed_now = self.kill.is_killed
        kill_source = self.kill.kill_source
        kill_latency_ms = self.kill.kill_latency_ms
        killed_pids = list(self.kill.killed_pids)
        q_patch = self.kill.quarantine_patch
        with self._lock:
            tok_total = self._audit.tokens_total if self._audit else self._tokens_total
            q_preview = ""
            if q_patch and Path(q_patch).is_file():
                try:
                    q_preview = Path(q_patch).read_text(encoding="utf-8", errors="replace")[:1800]
                except OSError:
                    q_preview = ""
            alerts_count = sum(
                1
                for ev in self._events
                if ev.get("policy_verdict") in ("DENY", "QUARANTINE", "REQUIRE_APPROVAL")
            )
            return {
                "phase": self.phase.value,
                "event_count": self._event_count,
                "alerts_count": alerts_count,
                "tokens_total": tok_total,
                "cost_total": self._audit.cost_total if self._audit else self._cost_total,
                "budget_pct": min(100.0, round((tok_total / float(self.max_tokens)) * 100.0, 1)),
                "killed": killed_now,
                "kill_source": kill_source,
                "kill_latency_ms": kill_latency_ms,
                "killed_pids": killed_pids,
                "quarantine_patch": str(q_patch) if q_patch else None,
                "quarantine_diff_preview": q_preview,
                "recent_events": list(self._events)[-30:],
            }

    def trigger_kill(self, reason: str) -> float:
        latency_ms = self.kill.trigger(reason, source="HTTP_MONITOR_KILL")
        self.set_phase(RunPhase.KILLED)
        return latency_ms

    def register_sse_client(self) -> tuple[queue.Queue[bytes], list[dict[str, Any]]]:
        q: queue.Queue[bytes] = queue.Queue(maxsize=128)
        with self._lock:
            self._clients.add(q)
            history = list(self._events)
        return q, history

    def unregister_sse_client(self, q: queue.Queue[bytes]) -> None:
        with self._lock:
            self._clients.discard(q)

    def _broadcast(self, event_name: str, data: dict[str, Any]) -> None:
        raw = f"event: {event_name}\ndata: {json.dumps(data, default=str)}\n\n".encode("utf-8")
        with self._lock:
            clients = list(self._clients)
        for q in clients:
            try:
                q.put_nowait(raw)
            except queue.Full:
                pass

    def start(self) -> str:
        if self._httpd is not None:
            return self.url
        self._stop_event.clear()
        self._httpd = _MonitorHTTPServer((self.host, self.requested_port), self)
        self.actual_port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.url

    def stop(self) -> None:
        self._stop_event.set()
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None
