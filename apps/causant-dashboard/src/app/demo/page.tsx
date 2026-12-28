'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import {
  Activity,
  KeyRound,
  FileCode2,
  Bell,
  CheckCircle2,
  XCircle,
  RotateCcw,
  Download,
  Send,
  ExternalLink,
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
    <div className="min-h-screen bg-[#09090B] text-zinc-100 font-sans antialiased selection:bg-zinc-700 selection:text-white">
      {/* Top Navigation */}
      <header className="sticky top-0 z-50 h-14 border-b border-zinc-800 bg-[#09090B]/95 backdrop-blur-sm">
        <div className="max-w-7xl mx-auto px-6 h-full flex items-center justify-between gap-4">
          <Link href="/" className="flex items-center gap-2.5 shrink-0">
            <span className="inline-flex h-6 w-6 items-center justify-center rounded border border-zinc-700 bg-zinc-900 font-mono text-xs font-bold text-white">
              C
            </span>
            <span className="font-semibold tracking-tight text-zinc-100">Causant</span>
            <span className="font-mono text-[11px] text-zinc-500 border border-zinc-800 rounded px-1.5 py-0.5">
              v2.0.0
            </span>
          </Link>

          <nav className="flex items-center gap-1 sm:gap-2 text-sm">
            <Link
              href="/demo"
              className="px-3 py-1.5 rounded-md text-zinc-100 bg-zinc-900 transition-colors"
            >
              Sandbox
            </Link>
            <Link
              href="/docs"
              className="px-3 py-1.5 rounded-md text-zinc-400 hover:text-zinc-100 hover:bg-zinc-900 transition-colors"
            >
              Docs
            </Link>
            <Link
              href="/docs#threat-model"
              className="hidden sm:inline-flex px-3 py-1.5 rounded-md text-zinc-400 hover:text-zinc-100 hover:bg-zinc-900 transition-colors"
            >
              Threat Model
            </Link>
            <a
              href="https://github.com/ShreyashF130/Causant"
              target="_blank"
              rel="noreferrer"
              className="ml-1 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 text-zinc-100 font-medium transition-colors"
            >
              <span>GitHub</span>
              <ExternalLink className="w-3.5 h-3.5 text-zinc-400" />
            </a>
          </nav>
        </div>
      </header>

      {/* Transparency Banner */}
      <div className="bg-[#111113] border-b border-zinc-800 px-6 py-2 text-center text-xs font-mono text-zinc-400">
        <span className="inline-flex items-center gap-2">
          <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
          <span>
            Interactive Sandbox &mdash; Replayed from Real ByteDance{' '}
            <strong className="text-zinc-200 font-semibold">deer-flow</strong> Audit &middot; Zero Login Required
          </span>
        </span>
      </div>

      {/* Console Sub-Navigation */}
      <div className="border-b border-zinc-800 bg-[#09090B]">
        <div className="max-w-7xl mx-auto px-6 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 text-xs font-medium overflow-x-auto">
            <button
              onClick={() => setTab('overview')}
              className={`px-3 py-3 flex items-center gap-1.5 cursor-pointer border-b-2 transition-colors whitespace-nowrap ${
                tab === 'overview'
                  ? 'border-zinc-100 text-zinc-100'
                  : 'border-transparent text-zinc-500 hover:text-zinc-300'
              }`}
            >
              <Activity className="w-3.5 h-3.5" /> Overview &amp; Threats
            </button>
            <button
              onClick={() => setTab('hitl')}
              className={`px-3 py-3 flex items-center gap-1.5 cursor-pointer border-b-2 transition-colors whitespace-nowrap ${
                tab === 'hitl'
                  ? 'border-zinc-100 text-zinc-100'
                  : 'border-transparent text-zinc-500 hover:text-zinc-300'
              }`}
            >
              <KeyRound className="w-3.5 h-3.5" /> HITL Approvals
              {pendingCount > 0 && (
                <span className="px-1.5 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/30 font-mono text-[10px] leading-none">
                  {pendingCount}
                </span>
              )}
            </button>
            <button
              onClick={() => setTab('agbom')}
              className={`px-3 py-3 flex items-center gap-1.5 cursor-pointer border-b-2 transition-colors whitespace-nowrap ${
                tab === 'agbom'
                  ? 'border-zinc-100 text-zinc-100'
                  : 'border-transparent text-zinc-500 hover:text-zinc-300'
              }`}
            >
              <FileCode2 className="w-3.5 h-3.5" /> AgBOM &amp; MCP Pins
            </button>
            <button
              onClick={() => setTab('alerts')}
              className={`px-3 py-3 flex items-center gap-1.5 cursor-pointer border-b-2 transition-colors whitespace-nowrap ${
                tab === 'alerts'
                  ? 'border-zinc-100 text-zinc-100'
                  : 'border-transparent text-zinc-500 hover:text-zinc-300'
              }`}
            >
              <Bell className="w-3.5 h-3.5" /> Alerts
            </button>
          </div>
          <span className="hidden md:inline-flex font-mono text-[11px] text-zinc-500 border border-zinc-800 bg-zinc-900 rounded px-2 py-0.5">
            Delegation Audit Trail
          </span>
        </div>
      </div>

      <main className="max-w-7xl mx-auto px-6 py-8 space-y-6">
        {tab === 'overview' && (
          <>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="p-4 rounded-lg bg-[#111113] border border-zinc-800">
                <div className="text-[11px] font-mono uppercase tracking-wider text-zinc-400">Calls Inspected</div>
                <div className="text-2xl font-semibold font-mono text-white mt-1">1,428</div>
              </div>
              <div className="p-4 rounded-lg bg-[#111113] border border-zinc-800">
                <div className="text-[11px] font-mono uppercase tracking-wider text-zinc-400">Blocked Attacks</div>
                <div className="text-2xl font-semibold font-mono text-red-400 mt-1">2</div>
              </div>
              <div className="p-4 rounded-lg bg-[#111113] border border-zinc-800">
                <div className="text-[11px] font-mono uppercase tracking-wider text-zinc-400">HITL Pending</div>
                <div className="text-2xl font-semibold font-mono text-amber-300 mt-1">{pendingCount}</div>
              </div>
              <div className="p-4 rounded-lg bg-[#111113] border border-zinc-800">
                <div className="text-[11px] font-mono uppercase tracking-wider text-zinc-400">p50 Latency / FPR</div>
                <div className="text-2xl font-semibold font-mono text-zinc-100 mt-1">0.43ms / 0.0%</div>
              </div>
            </div>

            <div className="rounded-lg bg-[#111113] border border-zinc-800 overflow-hidden">
              <div className="px-5 py-3 border-b border-zinc-800 flex flex-wrap items-center justify-between gap-3">
                <h2 className="text-sm font-semibold text-zinc-100">Delegation Audit Trail (Replay)</h2>
                <div className="flex items-center gap-2">
                  <select
                    value={userFilter}
                    onChange={(e) => setUserFilter(e.target.value)}
                    className="bg-zinc-950 border border-zinc-800 rounded-md px-2.5 py-1.5 text-xs text-zinc-200 focus:border-zinc-600 focus:outline-none"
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
                    className="bg-zinc-950 border border-zinc-800 rounded-md px-2.5 py-1.5 text-xs text-zinc-200 focus:border-zinc-600 focus:outline-none"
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
                  <thead className="bg-zinc-950 text-zinc-400 uppercase font-mono text-[10px] tracking-wider border-b border-zinc-800">
                    <tr>
                      <th className="p-3 text-left font-medium">Time</th>
                      <th className="p-3 text-left font-medium">User (Principal &amp; Role)</th>
                      <th className="p-3 text-left font-medium">Delegation Chain</th>
                      <th className="p-3 text-left font-medium">Tool &amp; Resource</th>
                      <th className="p-3 text-left font-medium">Taint</th>
                      <th className="p-3 text-left font-medium">Verdict &amp; Rule</th>
                      <th className="p-3 text-left font-medium">Latency</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleEvents.map((ev) => (
                      <tr
                        key={ev.id}
                        onClick={() => setSelectedEvent(ev)}
                        className={`border-b border-zinc-800/80 last:border-b-0 cursor-pointer hover:bg-zinc-900/60 transition-colors ${
                          selectedEvent?.id === ev.id ? 'bg-zinc-900/80' : ''
                        }`}
                      >
                        <td className="p-3 font-mono text-zinc-500 whitespace-nowrap">{ev.time}</td>
                        <td className="p-3">
                          <code className="text-zinc-200 font-mono">{ev.principalId}</code>
                          <div className="mt-1">
                            <span className="inline-block px-1.5 py-0.5 rounded bg-zinc-900 text-zinc-300 border border-zinc-800 font-mono text-[11px]">
                              {ev.principalRole}
                            </span>
                          </div>
                        </td>
                        <td className="p-3 font-mono text-zinc-300">{ev.chain.join(' → ')}</td>
                        <td className="p-3">
                          <code className="text-white font-mono">{ev.tool}</code>
                          <div className="text-[11px] text-zinc-500 font-mono mt-0.5">{ev.targetResource}</div>
                        </td>
                        <td className="p-3">
                          <span
                            className={`inline-flex px-2 py-0.5 rounded font-mono font-semibold text-[10px] ${
                              ev.taint === 'CLEAN'
                                ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                                : ev.taint === 'QUARANTINED'
                                ? 'bg-red-500/10 text-red-400 border border-red-500/30'
                                : 'bg-amber-500/10 text-amber-300 border border-amber-500/30'
                            }`}
                          >
                            {ev.taint}
                          </span>
                        </td>
                        <td className="p-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span
                              className={`inline-flex px-2 py-0.5 rounded font-mono font-semibold text-[10px] ${
                                ev.disposition === 'ALLOW'
                                  ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                                  : ev.disposition === 'DENY'
                                  ? 'bg-red-500/10 text-red-400 border border-red-500/30'
                                  : 'bg-amber-500/10 text-amber-300 border border-amber-500/30'
                              }`}
                            >
                              {ev.disposition}
                            </span>
                            {ev.asi !== '-' && (
                              <span className="px-1.5 py-0.5 rounded bg-zinc-900 text-zinc-300 border border-zinc-800 font-mono text-[11px]">
                                {ev.asi}
                              </span>
                            )}
                          </div>
                          {ev.violationCode && (
                            <div className="text-[10px] font-mono text-red-400 mt-1">{ev.violationCode}</div>
                          )}
                        </td>
                        <td className="p-3 font-mono text-zinc-400 whitespace-nowrap">{ev.latencyMs.toFixed(2)} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {selectedEvent && (
              <div className="p-5 rounded-lg bg-[#111113] border border-zinc-800 space-y-2.5">
                <div className="text-xs font-mono text-zinc-400">Selected Event Inspector (Zero Raw PII)</div>
                <pre className="p-3.5 rounded-md bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-300 overflow-x-auto leading-relaxed">
                  {JSON.stringify(selectedEvent, null, 2)}
                </pre>
              </div>
            )}
          </>
        )}

        {tab === 'hitl' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-lg font-semibold text-white">Cryptographic Step-Up HITL Queue</h2>
              <button
                onClick={resetDemo}
                className="inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-md border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 text-zinc-200 cursor-pointer transition-colors"
              >
                <RotateCcw className="w-3.5 h-3.5" /> Reset Challenge
              </button>
            </div>
            {challenges.map((c) => (
              <div key={c.id} className="p-5 rounded-lg bg-[#111113] border border-zinc-800 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`inline-flex px-2 py-0.5 rounded font-mono text-[10px] font-semibold ${
                        c.status === 'PENDING'
                          ? 'bg-amber-500/10 text-amber-300 border border-amber-500/30'
                          : c.status === 'APPROVED'
                          ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                          : 'bg-red-500/10 text-red-400 border border-red-500/30'
                      }`}
                    >
                      {c.status}
                    </span>
                    <code className="text-sm font-mono text-white">{c.tool}</code>
                    <span className="text-xs text-zinc-500 font-mono">({c.id})</span>
                  </div>
                  <span className="text-xs font-mono text-zinc-500">args_sha256: {c.argsSha256}</span>
                </div>
                <div className="text-xs font-mono text-zinc-400">
                  <strong className="text-zinc-300 font-medium">Requested For:</strong>{' '}
                  <span className="text-zinc-100">{c.principalId}</span> &middot;{' '}
                  <strong className="text-zinc-300 font-medium">Chain:</strong>{' '}
                  <span className="text-zinc-200">{c.chain.join(' → ')}</span>
                </div>
                <p className="text-xs text-amber-300">{c.riskReason}</p>
                <pre className="p-3.5 rounded-md bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-300 overflow-x-auto leading-relaxed">
                  {JSON.stringify(c.argsPreview, null, 2)}
                </pre>
                {c.status === 'PENDING' ? (
                  <div className="flex flex-wrap gap-3 pt-1">
                    <button
                      onClick={() => handleDecision(c.id, 'APPROVED')}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 text-xs font-semibold cursor-pointer transition-colors"
                    >
                      <CheckCircle2 className="w-4 h-4" /> Approve
                    </button>
                    <button
                      onClick={() => handleDecision(c.id, 'REJECTED')}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-red-500/10 hover:bg-red-500/20 text-red-400 border border-red-500/30 text-xs font-semibold cursor-pointer transition-colors"
                    >
                      <XCircle className="w-4 h-4" /> Reject &amp; Trigger Saga Rollback
                    </button>
                  </div>
                ) : (
                  <div className="p-3 rounded-md bg-zinc-950 border border-zinc-800 text-xs text-zinc-300">
                    <strong className="text-zinc-100 font-medium">Decided by:</strong> {c.decidedBy} &mdash; {c.sagaAction}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {tab === 'agbom' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-lg font-semibold text-white">OWASP AgBOM &amp; Pinned MCP Server Hashes</h2>
              <button
                onClick={downloadYaml}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-zinc-100 hover:bg-white text-zinc-950 text-xs font-semibold cursor-pointer transition-colors"
              >
                <Download className="w-4 h-4" /> Download causant.yaml
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-5 rounded-lg bg-[#111113] border border-zinc-800 space-y-2.5">
                <h3 className="text-sm font-semibold text-zinc-100">Logical Agents Discovered</h3>
                <ul className="text-xs font-mono text-zinc-300 space-y-1.5 list-disc pl-5">
                  <li>lead_agent</li>
                  <li>billing_agent</li>
                  <li>subagent_1</li>
                  <li>payout_agent</li>
                </ul>
              </div>
              <div className="p-5 rounded-lg bg-[#111113] border border-zinc-800 space-y-2.5">
                <h3 className="text-sm font-semibold text-zinc-100">MCP TOFU SHA-256 Pins</h3>
                <div className="text-xs font-mono text-zinc-400 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-zinc-100">audit-workspace-mcp:</span>
                    <span className="text-zinc-500">9a4f1b2c...e801</span>
                    <span className="px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 text-[10px] font-semibold">
                      PINNED
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === 'alerts' && (
          <div className="p-6 rounded-lg bg-[#111113] border border-zinc-800 max-w-2xl space-y-4">
            <h2 className="text-lg font-semibold text-white">Slack &amp; Generic Webhook Alerts (Preview)</h2>
            <div>
              <label className="block text-xs text-zinc-400 mb-1.5">Slack Incoming Webhook URL</label>
              <input
                type="url"
                value={slackUrl}
                onChange={(e) => setSlackUrl(e.target.value)}
                className="w-full bg-zinc-950 border border-zinc-800 rounded-md px-3 py-2 text-xs text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-600 focus:outline-none font-mono"
              />
            </div>
            <button
              onClick={() =>
                setAlertFeedback('Simulated Block Kit HITL alert dispatched to preview queue (no external network call in sandbox).')
              }
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-zinc-100 hover:bg-white text-zinc-950 text-xs font-semibold cursor-pointer transition-colors"
            >
              <Send className="w-3.5 h-3.5" /> Send Test Alert
            </button>
            {alertFeedback && (
              <div className="p-3 rounded-md bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs">
                {alertFeedback}
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );
}
