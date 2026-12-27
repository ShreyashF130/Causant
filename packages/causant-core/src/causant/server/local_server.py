"""
FastAPI Local Interactive Control Plane (`causant serve`).
Self-contained 4-tab web dashboard + SQLite-backed API with 2026 Delegation Audit Trail,
Trace Timeline Drawer, and SHA-256 Hash-Chained Audit Export on http://127.0.0.1:8765.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from causant.server.local_store import DEFAULT_DB_PATH, LocalControlPlaneStore

_DASHBOARD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Causant Local Control Plane</title>
<style>
:root{--bg:#090A0F;--card:#12151F;--border:#1E2438;--text:#E2E8F0;--muted:#94A3B8;--accent:#6366F1;--cyan:#06B6D4;--ok:#10B981;--warn:#F59E0B;--bad:#F43F5E}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;font-size:13.5px}
header{display:flex;align-items:center;justify-content:space-between;padding:14px 24px;border-bottom:1px solid var(--border);background:#0C0E14;position:sticky;top:0;z-index:10;flex-wrap:wrap;gap:10px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:16px}.dot{width:10px;height:10px;border-radius:50%;background:var(--ok);box-shadow:0 0 8px var(--ok)}
nav{display:flex;gap:6px;flex-wrap:wrap}.tab{background:transparent;border:1px solid transparent;color:var(--muted);padding:8px 14px;border-radius:8px;cursor:pointer;font-weight:600;font-size:13px}
.tab.active{background:rgba(99,102,241,.16);border-color:rgba(99,102,241,.4);color:#fff}
main{max-width:1360px;margin:0 auto;padding:24px}.hidden{display:none!important}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-bottom:20px}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px}.kpi .label{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}.kpi .val{font-size:26px;font-weight:700;margin-top:6px;font-family:ui-monospace,Consolas,monospace}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px;margin-bottom:16px;overflow-x:auto}
.card h2{margin:0 0 12px;font-size:15px}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{padding:10px 8px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}th{color:var(--muted);font-size:10.5px;text-transform:uppercase;letter-spacing:.05em}
tr.clickable:hover{background:rgba(99,102,241,.08);cursor:pointer}
code,pre{font-family:ui-monospace,Consolas,monospace;font-size:11.5px;color:#7DD3FC}
pre{background:#090A0F;border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;max-height:260px;margin:8px 0 0}
.badge{display:inline-block;padding:2px 7px;border-radius:999px;font-size:10px;font-weight:700;font-family:ui-monospace,Consolas,monospace;margin:1px 2px 1px 0}
.ALLOW,.APPROVED,.CLEAN{background:rgba(16,185,129,.15);color:#6EE7B7}.DENY,.BLOCK,.REJECTED,.QUARANTINED{background:rgba(244,63,94,.16);color:#FDA4AF}.ASK,.PENDING,.TAINTED_EXTERNAL{background:rgba(245,158,11,.16);color:#FCD34D}.EXPIRED,.ROLE{background:rgba(148,163,184,.16);color:#CBD5E1}.ASI{background:rgba(99,102,241,.2);color:#C7D2FE}
.btn{border:none;border-radius:8px;padding:8px 14px;font-weight:600;cursor:pointer;font-size:12px;text-decoration:none;display:inline-flex;align-items:center;gap:6px}
.btn-primary{background:var(--accent);color:#fff}.btn-ok{background:var(--ok);color:#052e16}.btn-bad{background:var(--bad);color:#fff}.btn-ghost{background:#1E2438;color:#E2E8F0}
input[type=text],input[type=url],input[type=search],select{background:#090A0F;border:1px solid var(--border);color:#fff;padding:8px 10px;border-radius:8px;font-size:12.5px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:12px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px}
.status{padding:10px 12px;border-radius:8px;font-size:12.5px;margin-top:10px}.status.ok{background:rgba(16,185,129,.14);color:#6EE7B7}.status.err{background:rgba(244,63,94,.14);color:#FDA4AF}
.tl-item{border-left:2px solid var(--accent);padding:6px 0 6px 14px;margin-left:8px;margin-bottom:8px;position:relative}
</style>
</head>
<body>
<header>
  <div class="brand"><span class="dot"></span>Causant Local Control Plane <span style="color:var(--muted);font-weight:400;font-size:12px">Delegation Audit Trail · SQLite</span></div>
  <nav>
    <button class="tab active" data-tab="overview">Overview &amp; Threats</button>
    <button class="tab" data-tab="hitl">HITL Approvals <span id="hitl-badge" class="badge PENDING" style="display:none">0</span></button>
    <button class="tab" data-tab="agbom">AgBOM &amp; Policy</button>
    <button class="tab" data-tab="alerts">Alerts</button>
  </nav>
</header>
<main>
  <!-- TAB 1: OVERVIEW -->
  <section id="tab-overview">
    <div class="kpis">
      <div class="kpi"><div class="label">Calls Inspected</div><div class="val" id="kpi-total">0</div></div>
      <div class="kpi"><div class="label">Blocked</div><div class="val" style="color:var(--bad)" id="kpi-blocked">0</div></div>
      <div class="kpi"><div class="label">HITL Pending</div><div class="val" style="color:var(--warn)" id="kpi-pending">0</div></div>
      <div class="kpi"><div class="label">p50 / p95 Latency</div><div class="val" style="color:var(--cyan)" id="kpi-lat">0 / 0ms</div></div>
    </div>
    <div class="card">
      <div class="row" style="justify-content:space-between">
        <h2 style="margin:0">Live Delegation Audit Trail</h2>
        <a class="btn btn-ghost" href="/api/audit/export" download="causant_audit_hashchain.jsonl">Export Hash-Chained Audit Log (JSONL)</a>
      </div>
      <div class="row">
        <select id="filter-user"><option value="">All Users</option></select>
        <select id="filter-agent"><option value="">All Agents</option></select>
        <select id="filter-disp"><option value="">All Verdicts</option><option>ALLOW</option><option>ASK</option><option>DENY</option></select>
        <input id="filter-search" type="search" placeholder="Search tool, resource, code, reason..." style="min-width:240px;flex:1"/>
      </div>
      <table>
        <thead><tr>
          <th>Time</th>
          <th>User (Principal &amp; Role)</th>
          <th>Delegation Chain</th>
          <th>Tool &amp; Resource</th>
          <th>Taint</th>
          <th>Verdict &amp; Rule</th>
          <th>Latency</th>
        </tr></thead>
        <tbody id="events-body"></tbody>
      </table>
    </div>
    <div class="card hidden" id="event-detail">
      <div class="row" style="justify-content:space-between">
        <h2 style="margin:0" id="trace-title">Trace Timeline</h2>
        <button class="btn btn-ghost" onclick="document.getElementById('event-detail').classList.add('hidden')">Close</button>
      </div>
      <div id="trace-timeline"></div>
      <pre id="event-detail-json"></pre>
    </div>
  </section>

  <!-- TAB 2: HITL -->
  <section id="tab-hitl" class="hidden">
    <div class="card"><h2>Pending Approvals</h2><div id="hitl-pending-list"></div></div>
    <div class="card"><h2>Decided Audit Ledger</h2><table><thead><tr><th>Challenge</th><th>User / Chain</th><th>Tool</th><th>Status</th><th>Decided By</th><th>HMAC Sig</th></tr></thead><tbody id="hitl-ledger-body"></tbody></table></div>
  </section>

  <!-- TAB 3: AGBOM & POLICY -->
  <section id="tab-agbom" class="hidden">
    <div class="row" style="justify-content:space-between;margin-bottom:14px">
      <div style="color:var(--muted)">Discovered inventory &amp; synthesized enforcement policy</div>
      <a class="btn btn-primary" href="/api/policy/export" download="causant.yaml">Download causant.yaml</a>
    </div>
    <div class="grid2">
      <div class="card"><h2>Agents</h2><ul id="agbom-agents" style="margin:0;padding-left:18px"></ul></div>
      <div class="card"><h2>MCP Server Hashes</h2><table><thead><tr><th>Server</th><th>SHA-256</th><th>Pinned Tools</th></tr></thead><tbody id="agbom-mcp"></tbody></table></div>
    </div>
    <div class="card"><h2>Tools</h2><table><thead><tr><th>Tool</th><th>Category</th><th>Calls</th><th>Observed Keys</th></tr></thead><tbody id="agbom-tools"></tbody></table></div>
  </section>

  <!-- TAB 4: ALERTS -->
  <section id="tab-alerts" class="hidden">
    <div class="card">
      <h2>Slack &amp; Generic Webhook Alerts</h2>
      <div style="margin-bottom:12px"><label style="display:block;font-size:12px;color:var(--muted);margin-bottom:6px">Slack Incoming Webhook URL</label><input id="slack-url" type="url" style="width:100%" placeholder="https://hooks.slack.com/services/..."/></div>
      <div style="margin-bottom:14px"><label style="display:block;font-size:12px;color:var(--muted);margin-bottom:6px">Generic Webhook URL</label><input id="generic-url" type="url" style="width:100%" placeholder="https://alerts.example.com/causant"/></div>
      <div class="row">
        <button class="btn btn-primary" onclick="saveAlerts()">Save</button>
        <button class="btn btn-ghost" onclick="testAlerts()">Send Test Alert</button>
      </div>
      <div id="alert-status"></div>
    </div>
  </section>
</main>
<script>
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let allEvents = [];
function switchTab(name){
  document.querySelectorAll('.tab').forEach(b=>b.classList.toggle('active', b.dataset.tab===name));
  ['overview','hitl','agbom','alerts'].forEach(t=>document.getElementById('tab-'+t).classList.toggle('hidden', t!==name));
}
document.querySelectorAll('.tab').forEach(b=>b.addEventListener('click', ()=>{location.hash=b.dataset.tab; switchTab(b.dataset.tab);}));
if(location.hash && ['overview','hitl','agbom','alerts'].includes(location.hash.slice(1))) switchTab(location.hash.slice(1));

function updateFilterOptions(){
  const uSel = document.getElementById('filter-user');
  const aSel = document.getElementById('filter-agent');
  const curU = uSel.value, curA = aSel.value;
  const users = [...new Set(allEvents.map(e=>e.principal_id).filter(Boolean))].sort();
  const agents = [...new Set(allEvents.map(e=>e.agent_id).filter(Boolean))].sort();
  uSel.innerHTML = '<option value="">All Users</option>' + users.map(u=>`<option value="${esc(u)}">${esc(u)}</option>`).join('');
  aSel.innerHTML = '<option value="">All Agents</option>' + agents.map(a=>`<option value="${esc(a)}">${esc(a)}</option>`).join('');
  uSel.value = curU; aSel.value = curA;
}

function getFiltered(){
  const fu = document.getElementById('filter-user').value;
  const fa = document.getElementById('filter-agent').value;
  const fd = document.getElementById('filter-disp').value;
  const q = document.getElementById('filter-search').value.trim().toLowerCase();
  return allEvents.filter(e=>{
    if(fu && e.principal_id!==fu) return false;
    if(fa && e.agent_id!==fa) return false;
    if(fd && e.disposition!==fd) return false;
    if(q){
      const hay = `${e.principal_id} ${e.agent_id} ${e.tool_name} ${e.target_resource} ${e.violation_code||''} ${e.reason||''}`.toLowerCase();
      if(!hay.includes(q)) return false;
    }
    return true;
  });
}

function renderEvents(){
  const rows = getFiltered();
  const body = document.getElementById('events-body');
  if(!rows.length){body.innerHTML='<tr><td colspan="7" style="color:var(--muted)">No matching events recorded yet.</td></tr>'; return;}
  body.innerHTML = rows.map((e,i)=>{
    const roles = (e.principal_roles||[]).map(r=>`<span class="badge ROLE">${esc(r)}</span>`).join('');
    const chain = (e.delegation_chain && e.delegation_chain.length) ? e.delegation_chain.join(' → ') : e.agent_id;
    const resHint = e.target_resource ? `<div style="color:var(--muted);font-size:11px">${esc(e.target_resource)}</div>` : ((e.observed_keys||[]).length ? `<div style="color:var(--muted);font-size:11px">keys: ${esc(e.observed_keys.join(', '))}</div>` : '');
    const asi = (e.asi_codes||[]).map(c=>`<span class="badge ASI">${esc(c)}</span>`).join('');
    const code = e.violation_code ? `<div style="color:#FDA4AF;font-size:11px;font-family:ui-monospace,monospace">${esc(e.violation_code)}</div>` : '';
    const taint = e.session_taint || 'CLEAN';
    return `<tr class="clickable" onclick="showTrace(${i})">
      <td><code>${esc(new Date(e.timestamp*1000).toLocaleTimeString())}</code></td>
      <td><code>${esc(e.principal_id||'default_user')}</code><div>${roles}</div></td>
      <td><code style="color:#C7D2FE">${esc(chain)}</code></td>
      <td><code>${esc(e.tool_name)}</code>${resHint}</td>
      <td><span class="badge ${esc(taint)}">${esc(taint)}</span></td>
      <td><span class="badge ${esc(e.disposition)}">${esc(e.disposition)}</span>${asi}${code}</td>
      <td><code>${esc(Number(e.latency_ms||0).toFixed(2))} ms</code></td>
    </tr>`;
  }).join('');
}

window.showTrace = i => {
  const ev = getFiltered()[i];
  if(!ev) return;
  const tid = ev.trace_id;
  const timeline = tid ? allEvents.filter(x=>x.trace_id===tid).sort((a,b)=>a.timestamp-b.timestamp) : [ev];
  document.getElementById('trace-title').textContent = `Trace Timeline (${tid || 'single-event'} · ${timeline.length} step${timeline.length===1?'':'s'})`;
  document.getElementById('trace-timeline').innerHTML = timeline.map(s=>`
    <div class="tl-item">
      <div><code>${esc(new Date(s.timestamp*1000).toLocaleTimeString())}</code> · <span class="badge ${esc(s.disposition)}">${esc(s.disposition)}</span> <code>${esc(s.tool_name)}</code> <span style="color:var(--muted)">(${esc(s.principal_id)} → ${esc(s.agent_id)})</span></div>
      <div style="color:var(--muted);font-size:11.5px">${esc(s.violation_code||'')} ${esc(s.reason||'')}</div>
    </div>`).join('');
  document.getElementById('event-detail-json').textContent = JSON.stringify(ev, null, 2);
  document.getElementById('event-detail').classList.remove('hidden');
};

['filter-user','filter-agent','filter-disp'].forEach(id=>document.getElementById(id).addEventListener('change', renderEvents));
document.getElementById('filter-search').addEventListener('input', renderEvents);

async function decide(id, decision){
  await fetch(`/api/hitl/challenges/${encodeURIComponent(id)}/decide`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({decision, decided_by:'local_operator'})});
  pollAll();
}

async function pollAll(){
  try{
    const ev = await (await fetch('/api/events?limit=200')).json();
    allEvents = ev.events || [];
    const k = ev.kpis || {};
    document.getElementById('kpi-total').textContent = k.total_calls ?? 0;
    document.getElementById('kpi-blocked').textContent = k.blocked_calls ?? 0;
    document.getElementById('kpi-pending').textContent = k.hitl_pending ?? 0;
    document.getElementById('kpi-lat').textContent = `${k.p50_latency_ms??0} / ${k.p95_latency_ms??0}ms`;
    const hb = document.getElementById('hitl-badge');
    hb.textContent = k.hitl_pending ?? 0;
    hb.style.display = (k.hitl_pending||0)>0 ? 'inline-block' : 'none';
    updateFilterOptions();
    renderEvents();

    const ch = await (await fetch('/api/hitl/challenges')).json();
    const list = ch.challenges || [];
    const pending = list.filter(c=>c.status==='PENDING');
    const decided = list.filter(c=>c.status!=='PENDING');
    document.getElementById('hitl-pending-list').innerHTML = pending.length ? pending.map(c=>{
      const chain = (c.delegation_chain && c.delegation_chain.length) ? c.delegation_chain.join(' → ') : c.agent_id;
      return `<div style="border:1px solid rgba(245,158,11,.35);border-radius:10px;padding:14px;margin-bottom:12px;background:#0D1018">
        <div class="row" style="justify-content:space-between;margin-bottom:6px">
          <div><span class="badge PENDING">PENDING</span> <code>${esc(c.tool_name)}</code> <span style="color:var(--muted);font-size:12px">(${esc(c.challenge_id)})</span></div>
          <span style="color:var(--muted);font-size:12px">${esc(c.remaining_seconds)}s left</span>
        </div>
        <div style="font-size:12px;margin-bottom:6px"><strong>Requested For:</strong> <code>${esc(c.principal_id||'default_user')}</code> &middot; <strong>Chain:</strong> <code style="color:#C7D2FE">${esc(chain)}</code></div>
        <div style="color:#FCD34D;font-size:12.5px;margin-bottom:6px">${esc(c.risk_reason)}</div>
        <pre>${esc(JSON.stringify(c.args_preview, null, 2))}</pre>
        <div class="row" style="margin-top:10px;margin-bottom:0">
          <button class="btn btn-ok" onclick="decide('${esc(c.challenge_id)}','APPROVED')">Approve</button>
          <button class="btn btn-bad" onclick="decide('${esc(c.challenge_id)}','REJECTED')">Reject</button>
        </div>
      </div>`;
    }).join('') : '<div style="color:var(--muted)">No pending approvals.</div>';
    document.getElementById('hitl-ledger-body').innerHTML = decided.length ? decided.map(c=>`
      <tr><td><code>${esc(c.challenge_id)}</code></td><td><code>${esc(c.principal_id||'default_user')}</code></td><td><code>${esc(c.tool_name)}</code></td><td><span class="badge ${esc(c.status)}">${esc(c.status)}</span></td><td>${esc(c.decided_by||'')}</td><td><code>${esc((c.decision_signature||'').slice(0,16))}</code></td></tr>`).join('') : '<tr><td colspan="6" style="color:var(--muted)">No decisions yet.</td></tr>';

    const ag = (await (await fetch('/api/agbom')).json()).agbom || {};
    document.getElementById('agbom-agents').innerHTML = (ag.agents||[]).map(a=>`<li><code>${esc(a)}</code></li>`).join('') || '<li style="color:var(--muted)">none</li>';
    document.getElementById('agbom-mcp').innerHTML = (ag.mcp_servers||[]).map(m=>{
      const sha = m.manifest_sha256 || (m.pinned_manifest_hashes||[]).join(', ');
      const tools = (m.pinned_tools||[]).join(', ');
      return `<tr><td><code>${esc(m.server_id)}</code></td><td><code>${esc(sha)}</code></td><td><code>${esc(tools)}</code></td></tr>`;
    }).join('') || '<tr><td colspan="3" style="color:var(--muted)">none</td></tr>';
    document.getElementById('agbom-tools').innerHTML = (ag.tools||[]).map(t=>`<tr><td><code>${esc(t.tool_name)}</code></td><td>${esc(t.category)}</td><td>${esc(t.call_count||0)}</td><td>${esc((t.observed_keys||[]).join(', '))}</td></tr>`).join('') || '<tr><td colspan="4" style="color:var(--muted)">none</td></tr>';
  }catch(err){}
}

async function loadAlerts(){
  const a = await (await fetch('/api/alerts')).json();
  document.getElementById('slack-url').value = a.slack_webhook_url || '';
  document.getElementById('generic-url').value = a.generic_webhook_url || '';
}
async function saveAlerts(){
  const body = {slack_webhook_url: document.getElementById('slack-url').value, generic_webhook_url: document.getElementById('generic-url').value};
  const r = await fetch('/api/alerts', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  document.getElementById('alert-status').innerHTML = r.ok ? '<div class="status ok">Alert settings saved locally in SQLite.</div>' : '<div class="status err">Failed to save settings.</div>';
}
async function testAlerts(){
  const r = await fetch('/api/alerts/test', {method:'POST'});
  const d = await r.json();
  document.getElementById('alert-status').innerHTML = r.ok && d.ok ? `<div class="status ok">${esc(d.message)}</div>` : `<div class="status err">${esc(d.message||d.detail||'Test failed')}</div>`;
}

loadAlerts();
pollAll();
setInterval(pollAll, 2000);
</script>
</body>
</html>
"""


def _post_json(url: str, payload: Dict[str, Any], timeout: float = 3.0) -> int:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "causant-local/2.0", "Connection": "close"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return int(resp.status)


def _dispatch_hitl_alert_async(store: LocalControlPlaneStore, challenge: Dict[str, Any], base_url: str) -> None:
    def _send() -> None:
        settings = store.get_alert_settings()
        link = f"{base_url.rstrip('/')}/#hitl"
        slack_url = settings.get("slack_webhook_url", "")
        generic_url = settings.get("generic_webhook_url", "")
        if slack_url:
            try:
                _post_json(
                    slack_url,
                    {
                        "text": f"Causant HITL Approval Required: {challenge['tool_name']}",
                        "blocks": [
                            {
                                "type": "section",
                                "text": {
                                    "type": "mrkdwn",
                                    "text": (
                                        f"*Causant HITL Step-Up Required*\n"
                                        f"User: `{challenge.get('principal_id', 'default_user')}`\n"
                                        f"Tool: `{challenge['tool_name']}`\n"
                                        f"Reason: {challenge['risk_reason']}\n"
                                        f"<{link}|Open Local Approval Queue>"
                                    ),
                                },
                            }
                        ],
                    },
                )
            except Exception:
                pass
        if generic_url:
            try:
                _post_json(generic_url, {"event": "hitl_challenge_created", "challenge": challenge, "approval_url": link})
            except Exception:
                pass

    threading.Thread(target=_send, daemon=True).start()


def _dispatch_deny_alert_async(store: LocalControlPlaneStore, event: Dict[str, Any], base_url: str) -> None:
    def _send() -> None:
        settings = store.get_alert_settings()
        link = f"{base_url.rstrip('/')}/#overview"
        slack_url = settings.get("slack_webhook_url", "")
        generic_url = settings.get("generic_webhook_url", "")
        if slack_url:
            try:
                _post_json(
                    slack_url,
                    {
                        "text": f"Causant BLOCKED {event.get('tool_name')} ({event.get('violation_code') or 'DENY'})",
                        "blocks": [
                            {
                                "type": "section",
                                "text": {
                                    "type": "mrkdwn",
                                    "text": (
                                        f"*Causant Blocked Threat*\n"
                                        f"User: `{event.get('principal_id', 'default_user')}` · Tool: `{event.get('tool_name')}`\n"
                                        f"Code: `{event.get('violation_code') or 'DENY'}` · Reason: {event.get('reason') or ''}\n"
                                        f"<{link}|Inspect Live Event>"
                                    ),
                                },
                            }
                        ],
                    },
                )
            except Exception:
                pass
        if generic_url:
            try:
                _post_json(generic_url, {"event": "causant_deny", "data": event, "dashboard_url": link})
            except Exception:
                pass

    threading.Thread(target=_send, daemon=True).start()


def create_local_app(db_path: Optional[str] = None, base_url: str = "http://127.0.0.1:8765") -> FastAPI:
    store = LocalControlPlaneStore(db_path=db_path or DEFAULT_DB_PATH)
    app = FastAPI(title="Causant Local Control Plane", version="2.0.0")
    app.state.store = store

    @app.get("/", response_class=HTMLResponse)
    async def dashboard_ui():
        return HTMLResponse(_DASHBOARD_HTML)

    @app.get("/health")
    async def health():
        return {"status": "healthy", "mode": "local_sqlite"}

    @app.post("/api/events")
    async def ingest_event(payload: Dict[str, Any]):
        if "events" in payload and isinstance(payload["events"], list):
            saved = [store.record_event(e) for e in payload["events"] if isinstance(e, dict)]
            for rec in saved:
                if rec.get("disposition") == "DENY":
                    _dispatch_deny_alert_async(store, rec, base_url=base_url)
            return {"status": "ok", "count": len(saved)}
        rec = store.record_event(payload)
        if rec.get("disposition") == "DENY":
            _dispatch_deny_alert_async(store, rec, base_url=base_url)
        return {"status": "ok", "event": rec}

    @app.get("/api/events")
    async def get_events(limit: int = Query(100, ge=1, le=1000)):
        return store.list_events(limit=limit)

    @app.get("/api/audit/export", response_class=PlainTextResponse)
    async def export_audit():
        jsonl_body, chain_valid, count = store.export_audit_jsonl()
        return PlainTextResponse(
            jsonl_body,
            headers={
                "Content-Disposition": 'attachment; filename="causant_audit_hashchain.jsonl"',
                "X-Causant-Chain-Verified": str(chain_valid).lower(),
                "X-Causant-Entry-Count": str(count),
            },
        )

    @app.post("/api/hitl/challenges")
    async def create_hitl_challenge(payload: Dict[str, Any]):
        challenge = store.create_challenge(payload)
        _dispatch_hitl_alert_async(store, challenge, base_url=base_url)
        return challenge

    @app.get("/api/hitl/challenges")
    async def list_hitl_challenges(status: Optional[str] = None):
        return {"challenges": store.list_challenges(status_filter=status)}

    @app.get("/api/hitl/challenges/{challenge_id}")
    async def get_hitl_challenge(challenge_id: str):
        ch = store.get_challenge(challenge_id)
        if not ch:
            raise HTTPException(status_code=404, detail=f"Challenge '{challenge_id}' not found.")
        return ch

    @app.post("/api/hitl/challenges/{challenge_id}/decide")
    async def decide_hitl_challenge(challenge_id: str, payload: Dict[str, Any]):
        code, body = store.decide_challenge(
            challenge_id=challenge_id,
            decision=str(payload.get("decision") or ""),
            decided_by=str(payload.get("decided_by") or "local_operator"),
            args_sha256=payload.get("args_sha256"),
        )
        return JSONResponse(status_code=code, content=body)

    @app.post("/api/agbom")
    async def save_agbom(payload: Dict[str, Any]):
        agbom_obj = payload.get("agbom") if isinstance(payload.get("agbom"), dict) else payload
        return store.save_agbom(agbom_obj)

    @app.get("/api/agbom")
    async def get_agbom():
        return store.get_latest_agbom()

    @app.get("/api/policy/export", response_class=PlainTextResponse)
    async def export_policy():
        return PlainTextResponse(
            store.export_policy_yaml(),
            headers={"Content-Disposition": 'attachment; filename="causant.yaml"'},
        )

    @app.get("/api/alerts")
    async def get_alerts():
        return store.get_alert_settings()

    @app.post("/api/alerts")
    async def save_alerts(payload: Dict[str, Any]):
        return store.save_alert_settings(
            slack_webhook_url=str(payload.get("slack_webhook_url") or ""),
            generic_webhook_url=str(payload.get("generic_webhook_url") or ""),
        )

    @app.post("/api/alerts/test")
    async def test_alerts():
        settings = store.get_alert_settings()
        slack_url = settings.get("slack_webhook_url", "")
        generic_url = settings.get("generic_webhook_url", "")
        if not slack_url and not generic_url:
            return JSONResponse(status_code=400, content={"ok": False, "message": "Configure a Slack or Generic Webhook URL first."})
        results = []
        ok = True
        for label, url, payload in (
            ("Slack", slack_url, {"text": "Causant Local Control Plane test alert (OK)."}),
            ("Webhook", generic_url, {"event": "causant_test_alert", "status": "ok"}),
        ):
            if not url:
                continue
            try:
                status_code = _post_json(url, payload, timeout=3.0)
                results.append(f"{label}: HTTP {status_code}")
            except urllib.error.HTTPError as e:
                ok = False
                results.append(f"{label}: HTTP {e.code}")
            except Exception as e:
                ok = False
                results.append(f"{label}: {e}")
        return {"ok": ok, "message": " · ".join(results)}

    return app
