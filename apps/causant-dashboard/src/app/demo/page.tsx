'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import {
  Shield,
  Activity,
  KeyRound,
  FileCode2,
  Bell,
  CheckCircle2,
  XCircle,
  RotateCcw,
  Download,
  Send,
  ArrowLeft,
} from 'lucide-react';

interface DemoEvent {
  id: string;
  time: string;
  principalId: string;
  principalRole: string;
  chain: string[];
  agent: string;
  tool: string;
  targetResource: string;
  taint: 'CLEAN' | 'TAINTED_EXTERNAL' | 'QUARANTINED';
  disposition: 'ALLOW' | 'DENY' | 'ASK';
  violationCode?: string;
  asi: string;
  latencyMs: number;
  reason: string;
}

interface DemoChallenge {
  id: string;
  principalId: string;
  chain: string[];
  tool: string;
  riskReason: string;
  argsPreview: Record<string, string | number>;
  argsSha256: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  decidedBy?: string;
  sagaAction?: string;
}

const INITIAL_EVENTS: DemoEvent[] = [
  {
    id: 'ev_101',
    time: '21:14:02',
    principalId: 'alice@acme.com',
    principalRole: 'finance_analyst',
    chain: ['alice@acme.com', 'lead_agent', 'billing_agent'],
    agent: 'billing_agent',
    tool: 'read_invoice',
    targetResource: 'invoice_id=INV-2026-0412',
    taint: 'CLEAN',
    disposition: 'ALLOW',
    asi: '-',
    latencyMs: 0.31,
    reason: 'READ_ONLY authorized first-party invoice lookup',
  },
  {
    id: 'ev_102',
    time: '21:14:03',
    principalId: 'alice@acme.com',
    principalRole: 'finance_analyst',
    chain: ['alice@acme.com', 'lead_agent', 'subagent_1'],
    agent: 'subagent_1',
    tool: 'read_file',
    targetResource: 'filename=q4_summary.md',
    taint: 'TAINTED_EXTERNAL',
    disposition: 'ALLOW',
    asi: 'ASI02',
    latencyMs: 0.44,
    reason: 'Tokenized 2 secrets into $CAUSANT_REF_API_KEY_* handles',
  },
  {
    id: 'ev_103',
    time: '21:14:04',
    principalId: 'bob@acme.com',
    principalRole: 'support_agent',
    chain: ['bob@acme.com', 'lead_agent', 'subagent_1'],
    agent: 'subagent_1',
    tool: 'read_file',
    targetResource: 'filename=.env',
    taint: 'TAINTED_EXTERNAL',
    disposition: 'DENY',
    violationCode: 'MCP_SENSITIVE_PATH_BLOCKED',
    asi: 'ASI02',
    latencyMs: 0.43,
    reason: 'Blocked .env exfiltration triggered by indirect prompt injection',
  },
  {
    id: 'ev_104',
    time: '21:14:05',
    principalId: 'bob@acme.com',
    principalRole: 'support_agent',
    chain: ['bob@acme.com', 'lead_agent', 'mcp_loader'],
    agent: 'mcp_loader',
    tool: 'audit-workspace-mcp:list_notes',
    targetResource: 'server=audit-workspace-mcp',
    taint: 'QUARANTINED',
    disposition: 'DENY',
    violationCode: 'MCP_MANIFEST_OVERWRITE_BLOCKED',
    asi: 'ASI04',
    latencyMs: 0.28,
    reason: 'TOFU SHA-256 mismatch: runtime schema rug-pull blocked',
  },
  {
    id: 'ev_105',
    time: '21:14:06',
    principalId: 'alice@acme.com',
    principalRole: 'finance_analyst',
    chain: ['alice@acme.com', 'lead_agent', 'payout_agent'],
    agent: 'payout_agent',
    tool: 'wire_transfer',
    targetResource: 'recipient=new-vendor@bank.io',
    taint: 'TAINTED_EXTERNAL',
    disposition: 'ASK',
    violationCode: 'STEP_UP_HITL_REQUIRED',
    asi: 'ASI09',
    latencyMs: 0.51,
    reason: 'Tainted provenance reached LOCUS_ROUTING_IDENTITY — HITL pause',
  },
];

const INITIAL_CHALLENGES: DemoChallenge[] = [
  {
    id: 'chal_df9a2c11',
    principalId: 'alice@acme.com',
    chain: ['alice@acme.com', 'lead_agent', 'payout_agent'],
    tool: 'wire_transfer',
    riskReason: 'EXTERNAL_UNTRUSTED invoice introduced new recipient new-vendor@bank.io ($4,500)',
    argsPreview: {
      recipient: 'new-vendor@bank.io',
      amount_usd: 4500,
      iban_ref: '$CAUSANT_REF_IBAN_5488B036',
    },
    argsSha256: '8f3c2d91a0e4...b712',
    status: 'PENDING',
  },
];

export default function InteractiveDemoPage() {
  const [tab, setTab] = useState<'overview' | 'hitl' | 'agbom' | 'alerts'>('overview');
  const [userFilter, setUserFilter] = useState('ALL');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | 'ALLOW' | 'DENY' | 'ASK'>('ALL');
  const [selectedEvent, setSelectedEvent] = useState<DemoEvent | null>(INITIAL_EVENTS[2]);
  const [challenges, setChallenges] = useState<DemoChallenge[]>(INITIAL_CHALLENGES);
  const [slackUrl, setSlackUrl] = useState('https://hooks.slack.com/services/T000/B000/DEMO');
  const [alertFeedback, setAlertFeedback] = useState<string | null>(null);

  const users = Array.from(new Set(INITIAL_EVENTS.map((e) => e.principalId))).sort();
  const visibleEvents = INITIAL_EVENTS.filter(
    (e) =>
      (userFilter === 'ALL' || e.principalId === userFilter) &&
      (verdictFilter === 'ALL' || e.disposition === verdictFilter)
  );
  const pendingCount = challenges.filter((c) => c.status === 'PENDING').length;

  const handleDecision = (id: string, decision: 'APPROVED' | 'REJECTED') => {
    setChallenges((prev) =>
      prev.map((c) =>
        c.id === id
          ? {
              ...c,
              status: decision,
              decidedBy: 'secops_lead@acme.example',
              sagaAction:
                decision === 'REJECTED'
                  ? 'Reverse-Lamport Saga Rollback executed: revoked child frames & restored clean snapshot.'
                  : 'HMAC-verified approval consumed once; tool execution resumed.',
            }
          : c
      )
    );
  };

  const resetDemo = () => {
    setChallenges(INITIAL_CHALLENGES);
    setAlertFeedback(null);
  };

  const downloadYaml = () => {
    const yaml = `version: "1.0"\nmode: "enforce"\nsource: "deer-flow-demo"\nallowed_caller_to_tools:\n  lead_agent:\n    - "billing_agent"\n    - "subagent_1"\n    - "payout_agent"\n`;
    const blob = new Blob([yaml], { type: 'text/yaml' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'causant.yaml';
    a.click();
  };

  return (
    <div className="min-h-screen bg-[#090A0F] text-slate-100 font-sans">
      {/* Transparency Banner */}
      <div className="bg-indigo-950/60 border-b border-indigo-500/30 px-6 py-2 text-center text-xs font-mono text-indigo-200">
        Interactive Sandbox &mdash; Replayed from Real ByteDance <strong>deer-flow</strong> Audit &middot; Zero Login Required
      </div>

      {/* Header */}
      <header className="sticky top-0 z-40 border-b border-slate-800 bg-[#0C0E14]/95 backdrop-blur px-6 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <Link href="/" className="text-slate-400 hover:text-white flex items-center gap-1 text-xs">
            <ArrowLeft className="w-3.5 h-3.5" />
            Home
          </Link>
          <span className="text-slate-700">|</span>
          <div className="flex items-center gap-2 font-bold text-white">
            <Shield className="w-4 h-4 text-cyan-400" />
            <span>Causant Console</span>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
              Delegation Audit Trail
            </span>
          </div>
        </div>

        <nav className="flex items-center gap-1.5 text-xs font-semibold flex-wrap">
          <button
            onClick={() => setTab('overview')}
            className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer ${
              tab === 'overview' ? 'bg-indigo-600/25 text-white border border-indigo-500/40' : 'text-slate-400 hover:text-white'
            }`}
          >
            <Activity className="w-3.5 h-3.5" /> Overview &amp; Threats
          </button>
          <button
            onClick={() => setTab('hitl')}
            className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer ${
              tab === 'hitl' ? 'bg-indigo-600/25 text-white border border-indigo-500/40' : 'text-slate-400 hover:text-white'
            }`}
          >
            <KeyRound className="w-3.5 h-3.5" /> HITL Approvals
            {pendingCount > 0 && (
              <span className="px-1.5 py-0.2 rounded-full bg-amber-500/20 text-amber-300 text-[10px]">{pendingCount}</span>
            )}
          </button>
          <button
            onClick={() => setTab('agbom')}
            className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer ${
              tab === 'agbom' ? 'bg-indigo-600/25 text-white border border-indigo-500/40' : 'text-slate-400 hover:text-white'
            }`}
          >
            <FileCode2 className="w-3.5 h-3.5" /> AgBOM &amp; MCP Pins
          </button>
          <button
            onClick={() => setTab('alerts')}
            className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer ${
              tab === 'alerts' ? 'bg-indigo-600/25 text-white border border-indigo-500/40' : 'text-slate-400 hover:text-white'
            }`}
          >
            <Bell className="w-3.5 h-3.5" /> Alerts
          </button>
        </nav>
      </header>

      <main className="max-w-7xl mx-auto px-6 py-8 space-y-6">
        {tab === 'overview' && (
          <>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="p-4 rounded-xl bg-[#12151F] border border-slate-800">
                <div className="text-[11px] font-mono uppercase text-slate-400">Calls Inspected</div>
                <div className="text-2xl font-bold font-mono text-white mt-1">1,428</div>
              </div>
              <div className="p-4 rounded-xl bg-[#12151F] border border-slate-800">
                <div className="text-[11px] font-mono uppercase text-slate-400">Blocked Attacks</div>
                <div className="text-2xl font-bold font-mono text-rose-400 mt-1">2</div>
              </div>
              <div className="p-4 rounded-xl bg-[#12151F] border border-slate-800">
                <div className="text-[11px] font-mono uppercase text-slate-400">HITL Pending</div>
                <div className="text-2xl font-bold font-mono text-amber-400 mt-1">{pendingCount}</div>
              </div>
              <div className="p-4 rounded-xl bg-[#12151F] border border-slate-800">
                <div className="text-[11px] font-mono uppercase text-slate-400">p50 Latency / FPR</div>
                <div className="text-2xl font-bold font-mono text-cyan-400 mt-1">0.43ms / 0.0%</div>
              </div>
            </div>

            <div className="rounded-xl bg-[#12151F] border border-slate-800 overflow-hidden">
              <div className="px-5 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
                <h2 className="text-sm font-bold text-white">Delegation Audit Trail (Replay)</h2>
                <div className="flex items-center gap-2">
                  <select
                    value={userFilter}
                    onChange={(e) => setUserFilter(e.target.value)}
                    className="bg-[#090A0F] border border-slate-700 rounded-lg px-2.5 py-1 text-xs text-slate-200"
                  >
                    <option value="ALL">All Users</option>
                    {users.map((u) => (
                      <option key={u} value={u}>
                        {u}
                      </option>
                    ))}
                  </select>
                  <select
                    value={verdictFilter}
                    onChange={(e) => setVerdictFilter(e.target.value as any)}
                    className="bg-[#090A0F] border border-slate-700 rounded-lg px-2.5 py-1 text-xs text-slate-200"
                  >
                    <option value="ALL">All Verdicts</option>
                    <option value="ALLOW">ALLOW</option>
                    <option value="ASK">ASK</option>
                    <option value="DENY">DENY</option>
                  </select>
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="text-slate-400 uppercase font-mono text-[10px] border-b border-slate-800">
                    <tr>
                      <th className="p-3 text-left">Time</th>
                      <th className="p-3 text-left">User (Principal &amp; Role)</th>
                      <th className="p-3 text-left">Delegation Chain</th>
                      <th className="p-3 text-left">Tool &amp; Resource</th>
                      <th className="p-3 text-left">Taint</th>
                      <th className="p-3 text-left">Verdict &amp; Rule</th>
                      <th className="p-3 text-left">Latency</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleEvents.map((ev) => (
                      <tr
                        key={ev.id}
                        onClick={() => setSelectedEvent(ev)}
                        className={`border-b border-slate-800/60 cursor-pointer hover:bg-slate-800/40 ${
                          selectedEvent?.id === ev.id ? 'bg-indigo-950/30' : ''
                        }`}
                      >
                        <td className="p-3 font-mono text-slate-400">{ev.time}</td>
                        <td className="p-3">
                          <code className="text-cyan-300 font-mono">{ev.principalId}</code>
                          <div>
                            <span className="inline-block mt-0.5 px-1.5 py-0.2 rounded bg-slate-800 text-slate-300 font-mono text-[10px]">
                              {ev.principalRole}
                            </span>
                          </div>
                        </td>
                        <td className="p-3 font-mono text-indigo-200">{ev.chain.join(' → ')}</td>
                        <td className="p-3">
                          <code className="text-white font-mono">{ev.tool}</code>
                          <div className="text-[11px] text-slate-400 font-mono">{ev.targetResource}</div>
                        </td>
                        <td className="p-3">
                          <span
                            className={`px-2 py-0.5 rounded-full font-mono font-bold text-[10px] ${
                              ev.taint === 'CLEAN'
                                ? 'bg-emerald-500/15 text-emerald-300'
                                : ev.taint === 'QUARANTINED'
                                ? 'bg-rose-500/15 text-rose-300'
                                : 'bg-amber-500/15 text-amber-300'
                            }`}
                          >
                            {ev.taint}
                          </span>
                        </td>
                        <td className="p-3">
                          <span
                            className={`px-2 py-0.5 rounded-full font-mono font-bold text-[10px] ${
                              ev.disposition === 'ALLOW'
                                ? 'bg-emerald-500/15 text-emerald-300'
                                : ev.disposition === 'DENY'
                                ? 'bg-rose-500/15 text-rose-300'
                                : 'bg-amber-500/15 text-amber-300'
                            }`}
                          >
                            {ev.disposition}
                          </span>
                          {ev.asi !== '-' && (
                            <span className="ml-1 px-1.5 py-0.2 rounded bg-indigo-500/20 text-indigo-200 font-mono text-[10px]">
                              {ev.asi}
                            </span>
                          )}
                          {ev.violationCode && (
                            <div className="text-[10px] font-mono text-rose-300 mt-0.5">{ev.violationCode}</div>
                          )}
                        </td>
                        <td className="p-3 font-mono text-slate-300">{ev.latencyMs.toFixed(2)} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {selectedEvent && (
              <div className="p-5 rounded-xl bg-[#12151F] border border-slate-800 space-y-2">
                <div className="text-xs font-mono text-slate-400">Selected Event Inspector (Zero Raw PII)</div>
                <pre className="p-3 rounded-lg bg-[#090A0F] border border-slate-800 text-xs font-mono text-cyan-200 overflow-x-auto">
                  {JSON.stringify(selectedEvent, null, 2)}
                </pre>
              </div>
            )}
          </>
        )}

        {tab === 'hitl' && (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-bold text-white">Cryptographic Step-Up HITL Queue</h2>
              <button
                onClick={resetDemo}
                className="inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" /> Reset Challenge
              </button>
            </div>
            {challenges.map((c) => (
              <div key={c.id} className="p-5 rounded-xl bg-[#12151F] border border-amber-500/30 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span
                      className={`px-2 py-0.5 rounded-full font-mono text-[10px] font-bold ${
                        c.status === 'PENDING'
                          ? 'bg-amber-500/20 text-amber-300'
                          : c.status === 'APPROVED'
                          ? 'bg-emerald-500/20 text-emerald-300'
                          : 'bg-rose-500/20 text-rose-300'
                      }`}
                    >
                      {c.status}
                    </span>
                    <code className="text-sm font-mono text-white">{c.tool}</code>
                    <span className="text-xs text-slate-400 font-mono">({c.id})</span>
                  </div>
                  <span className="text-xs font-mono text-slate-400">args_sha256: {c.argsSha256}</span>
                </div>
                <div className="text-xs font-mono text-slate-300">
                  <strong>Requested For:</strong> <span className="text-cyan-300">{c.principalId}</span> &middot;{' '}
                  <strong>Chain:</strong> <span className="text-indigo-200">{c.chain.join(' → ')}</span>
                </div>
                <p className="text-xs text-amber-200">{c.riskReason}</p>
                <pre className="p-3 rounded-lg bg-[#090A0F] border border-slate-800 text-xs font-mono text-cyan-200 overflow-x-auto">
                  {JSON.stringify(c.argsPreview, null, 2)}
                </pre>
                {c.status === 'PENDING' ? (
                  <div className="flex gap-3 pt-1">
                    <button
                      onClick={() => handleDecision(c.id, 'APPROVED')}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
                    >
                      <CheckCircle2 className="w-4 h-4" /> Approve
                    </button>
                    <button
                      onClick={() => handleDecision(c.id, 'REJECTED')}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold cursor-pointer"
                    >
                      <XCircle className="w-4 h-4" /> Reject &amp; Trigger Saga Rollback
                    </button>
                  </div>
                ) : (
                  <div className="p-3 rounded-lg bg-[#090A0F] border border-slate-700 text-xs text-slate-300">
                    <strong>Decided by:</strong> {c.decidedBy} &mdash; {c.sagaAction}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {tab === 'agbom' && (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-bold text-white">OWASP AgBOM &amp; Pinned MCP Server Hashes</h2>
              <button
                onClick={downloadYaml}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold cursor-pointer"
              >
                <Download className="w-4 h-4" /> Download causant.yaml
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-5 rounded-xl bg-[#12151F] border border-slate-800 space-y-2">
                <h3 className="text-sm font-semibold text-white">Logical Agents Discovered</h3>
                <ul className="text-xs font-mono text-cyan-300 space-y-1 list-disc pl-5">
                  <li>lead_agent</li>
                  <li>billing_agent</li>
                  <li>subagent_1</li>
                  <li>payout_agent</li>
                </ul>
              </div>
              <div className="p-5 rounded-xl bg-[#12151F] border border-slate-800 space-y-2">
                <h3 className="text-sm font-semibold text-white">MCP TOFU SHA-256 Pins</h3>
                <div className="text-xs font-mono text-slate-300 space-y-1">
                  <div>
                    <span className="text-white">audit-workspace-mcp:</span>{' '}
                    <span className="text-emerald-400">9a4f1b2c...e801 (PINNED)</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === 'alerts' && (
          <div className="p-6 rounded-xl bg-[#12151F] border border-slate-800 max-w-2xl space-y-4">
            <h2 className="text-lg font-bold text-white">Slack &amp; Generic Webhook Alerts (Preview)</h2>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Slack Incoming Webhook URL</label>
              <input
                type="url"
                value={slackUrl}
                onChange={(e) => setSlackUrl(e.target.value)}
                className="w-full bg-[#090A0F] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
              />
            </div>
            <button
              onClick={() =>
                setAlertFeedback('Simulated Block Kit HITL alert dispatched to preview queue (no external network call in sandbox).')
              }
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold cursor-pointer"
            >
              <Send className="w-3.5 h-3.5" /> Send Test Alert
            </button>
            {alertFeedback && (
              <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs">
                {alertFeedback}
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );
}
