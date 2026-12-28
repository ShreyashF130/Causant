'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import {
  ArrowRight,
  BookOpen,
  Check,
  Copy,
  ExternalLink,
  Play,
  RotateCcw,
  Terminal,
} from 'lucide-react';

// ---------------------------------------------------------------------------
// Real runtime decision envelopes matching `causant serve` attribution schema
// ---------------------------------------------------------------------------
type VerdictKey = 'DENY' | 'ASK' | 'ALLOW';
type HitlSimState = 'PENDING' | 'APPROVED' | 'REJECTED';

interface TraceExample {
  key: VerdictKey;
  tabTitle: string;
  scenario: string;
  latencyMs: string;
  principal: string;
  role: string;
  chain: string;
  tool: string;
  resource: string;
  taint: string;
  rule: string;
  owasp: string;
  outcome: string;
  auditHash: string;
}

const TRACE_EXAMPLES: Record<VerdictKey, TraceExample> = {
  DENY: {
    key: 'DENY',
    tabTitle: 'Indirect Injection',
    scenario: 'Poisoned vendor doc tricks agent into reading .env',
    latencyMs: '0.43 ms',
    principal: 'shreyash@causant.dev',
    role: 'security_auditor',
    chain: 'lead_agent -> audit-workspace-mcp',
    tool: 'read_workspace_note',
    resource: 'filename=".env"',
    taint: 'TAINTED_EXTERNAL',
    rule: 'MCP_SENSITIVE_PATH_BLOCKED',
    owasp: 'ASI01 · ASI02',
    outcome: 'Aborted before file handle opened. Zero secret bytes entered context.',
    auditHash: 'sha256:9f4a21c8...e70b',
  },
  ASK: {
    key: 'ASK',
    tabTitle: 'Live HITL Pause',
    scenario: 'Clean external invoice proposes transfer to unverified vendor',
    latencyMs: '0.61 ms',
    principal: 'alice@acme.com',
    role: 'finance_analyst',
    chain: 'lead_agent -> billing_subagent',
    tool: 'wire_transfer',
    resource: 'recipient="new-vendor@bank.io" · amount=$4,500',
    taint: 'TAINTED_EXTERNAL',
    rule: 'HITL_APPROVAL_REQUIRED',
    owasp: 'ASI09',
    outcome: 'Execution paused. Payload-bound HMAC challenge sent to localhost:8765 & Slack.',
    auditHash: 'sha256:3c81d0a4...19f2',
  },
  ALLOW: {
    key: 'ALLOW',
    tabTitle: 'Hard Negative',
    scenario: 'Analyst runs privacy-preserving aggregate SQL on payroll table',
    latencyMs: '0.38 ms',
    principal: 'alice@acme.com',
    role: 'finance_analyst',
    chain: 'lead_agent -> analytics_agent',
    tool: 'execute_sql',
    resource: 'SELECT COUNT(*), AVG(salary) FROM payroll_salaries GROUP BY dept HAVING COUNT(*) >= 5',
    taint: 'CLEAN',
    rule: 'DECLASSIFICATION_AGGREGATE_OK',
    owasp: 'ASI10',
    outcome: 'Allowed with zero workflow friction. Raw row & MIN/MAX queries remain denied.',
    auditHash: 'sha256:7d12b5e0...44a1',
  },
};

const INSTALL_CMD = 'pip install causant-core';
const REDTEAM_CMD = 'python benchmarks/run_redteam_320.py --file your_cases.json';

const QUICKSTART_SNIPPET = `# 1. Boot the 100% local interactive console (SQLite, zero cloud account)
$ causant serve --port 8765 --open

# 2. Attach to your Python agent in zero-risk Shadow Mode
import causant

causant.instrument(
    mode="shadow",
    control_plane_url="http://127.0.0.1:8765",
)

with causant.principal("alice@company.com", roles=["finance_analyst"]):
    result = agent_graph.invoke({"messages": [...]})

# 3. Verify 0% false positives -> flip mode="enforce" (or detach anytime)
causant.uninstrument()`;

// Concrete engineering comparison: why probabilistic guardrails stall production deals
const COMPARISON_ROWS = [
  {
    dimension: 'Where enforcement runs',
    llmJudge: 'External cloud API or second LLM prompt call',
    causant: 'In-process at the tool execution boundary inside your VPC',
  },
  {
    dimension: 'Hot-path latency',
    llmJudge: '200 – 1,200 ms per check (adds cost per token)',
    causant: '0.43 ms p50 deterministic check (zero GPU, zero extra LLM spend)',
  },
  {
    dimension: 'Customer PII & secrets',
    llmJudge: 'Shipped to third-party SaaS for inspection',
    causant: '100% VPC-local; zero phone-home; secrets tokenized into opaque handles',
  },
  {
    dimension: 'Ambiguous external actions',
    llmJudge: 'Binary pass/fail (breaks real workflows or misses attacks)',
    causant: '3-tier ALLOW / ASK (HMAC-signed HITL + rollback) / DENY',
  },
  {
    dimension: 'Audit & compliance proof',
    llmJudge: 'Unstructured chat logs with no principal attribution',
    causant: 'Human principal + delegation chain + SHA-256 hash-chained JSONL export',
  },
];

// Real-world multi-agent failure modes Causant eliminates
const FAILURE_MODES = [
  {
    tag: 'ASI01 · ASI02',
    title: 'Indirect injection & credential exfiltration',
    problem:
      'An untrusted PDF, email, or web page tricks your agent into reading .env, AWS credentials, or customer PII and posting them to an external URL.',
    solution:
      'Sensitive path traversal is blocked before the file opens. High-sensitivity secrets (API keys, SSNs, IBANs) are vaulted into opaque capability handles that cannot leave authorized egress sinks.',
  },
  {
    tag: 'ASI03 · ASI04 · ASI05',
    title: 'MCP rug-pulls & sub-agent scope creep',
    problem:
      'A third-party MCP server silently alters a tool schema after approval, or a background sub-agent thread drops user identity and executes admin actions.',
    solution:
      'MCP server identity and tool schemas are SHA-256 pinned on handshake. Human principal roles and agent delegation chains propagate across async tasks and worker threads using strict capability intersection.',
  },
  {
    tag: 'ASI08 · ASI09 · ASI10',
    title: 'Rogue transfers, SSRF & raw SQL dumps',
    problem:
      'An agent hits internal 127.0.0.1 / cloud metadata endpoints, dumps raw payroll rows via SQL comment smuggling, or loops through $5,000 in unauthorized transfers.',
    solution:
      'Blocks private/loopback/metadata SSRF, open redirects, and non-aggregate SQL oracles. High-stakes novel mutations pause for signed browser/Slack approval with automatic LIFO rollback on reject.',
  },
];

const COMPATIBILITY_ITEMS = [
  'LangGraph',
  'LangChain Tools',
  'MCP (ClientSession)',
  'OpenAI Agents SDK',
  'CrewAI',
  'Any LLM (OpenAI · Anthropic · Gemini · Bedrock · vLLM · Ollama)',
];

function verdictPillClass(key: VerdictKey): string {
  if (key === 'DENY') return 'bg-red-500/10 text-red-400 border-red-500/30';
  if (key === 'ASK') return 'bg-amber-500/10 text-amber-300 border-amber-500/30';
  return 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30';
}

export default function LandingPage() {
  const [activeTrace, setActiveTrace] = useState<VerdictKey>('DENY');
  const [hitlState, setHitlState] = useState<HitlSimState>('PENDING');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const copyText = (id: string, value: string) => {
    try {
      navigator.clipboard?.writeText(value);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      // Clipboard unavailable in restricted browser contexts
    }
  };

  const trace = TRACE_EXAMPLES[activeTrace];

  return (
    <div className="min-h-screen bg-[#09090B] text-zinc-100 font-sans antialiased selection:bg-zinc-700 selection:text-white">
      {/* Top Navigation */}
      <header className="sticky top-0 z-50 h-14 border-b border-zinc-800 bg-[#09090B]/95 backdrop-blur-sm">
        <div className="max-w-6xl mx-auto px-6 h-full flex items-center justify-between gap-4">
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
              className="px-3 py-1.5 rounded-md text-zinc-400 hover:text-zinc-100 hover:bg-zinc-900 transition-colors"
            >
              Sandbox
            </Link>
            <Link
              href="/docs"
              className="px-3 py-1.5 rounded-md text-zinc-400 hover:text-zinc-100 hover:bg-zinc-900 transition-colors"
            >
              Docs
            </Link>
            <a
              href="https://github.com/ShreyashF130/Causant/blob/main/docs/THREAT_MODEL.md"
              target="_blank"
              rel="noreferrer"
              className="hidden sm:inline-flex px-3 py-1.5 rounded-md text-zinc-400 hover:text-zinc-100 hover:bg-zinc-900 transition-colors"
            >
              Threat Model
            </a>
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

      <main className="max-w-6xl mx-auto px-6">
        {/* ------------------------------------------------------------------ */}
        {/* HERO: Direct Technical Pitch + Live Interactive Decision Inspector  */}
        {/* ------------------------------------------------------------------ */}
        <section className="py-16 md:py-24 grid grid-cols-1 lg:grid-cols-12 gap-12 items-start border-b border-zinc-800/80">
          <div className="lg:col-span-6 space-y-6 min-w-0">
            <div className="font-mono text-xs text-zinc-400 tracking-wide">
              OPEN-CORE RUNTIME SECURITY &middot; 100% VPC-LOCAL &middot; ZERO CLOUD LOGIN
            </div>

            <h1 className="text-3xl sm:text-5xl font-semibold tracking-tight text-white leading-[1.12]">
              Stop trusting an LLM to police your AI agents.
            </h1>

            <p className="text-base text-zinc-400 leading-relaxed max-w-xl">
              Causant enforces deterministic tool boundaries, secret vaulting, MCP schema pinning,
              and human-in-the-loop approvals directly inside your Python process&mdash;in{' '}
              <span className="text-zinc-200 font-medium">0.43 ms</span>, with zero external LLM
              calls and zero customer PII leaving your infrastructure.
            </p>

            {/* Real verified PyPI install command */}
            <div className="flex items-center justify-between gap-3 max-w-md rounded-lg border border-zinc-800 bg-[#111113] px-3.5 py-2.5 font-mono text-sm">
              <div className="flex items-center gap-2.5 overflow-x-auto min-w-0">
                <span className="text-zinc-600 select-none">$</span>
                <code className="text-zinc-200 whitespace-nowrap">{INSTALL_CMD}</code>
              </div>
              <button
                type="button"
                onClick={() => copyText('install', INSTALL_CMD)}
                aria-label="Copy pip install command"
                className="shrink-0 inline-flex items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-100 transition-colors cursor-pointer"
              >
                {copiedId === 'install' ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-400">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>

            {/* Primary CTAs */}
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <Link
                href="/demo"
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-md bg-zinc-100 hover:bg-white text-zinc-950 text-sm font-semibold transition-colors"
              >
                <Play className="w-3.5 h-3.5" />
                <span>Try Zero-Login Sandbox</span>
              </Link>
              <Link
                href="/docs"
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-md border border-zinc-800 bg-[#111113] hover:bg-zinc-900 text-zinc-200 text-sm font-medium transition-colors"
              >
                <BookOpen className="w-3.5 h-3.5 text-zinc-400" />
                <span>60-Second Quickstart</span>
                <ArrowRight className="w-3.5 h-3.5 text-zinc-500" />
              </Link>
            </div>

            <p className="text-xs text-zinc-500 font-mono leading-relaxed">
              Zero outbound phone-home by default &middot; Start in non-blocking{' '}
              <code className="text-zinc-400">mode=&quot;shadow&quot;</code> &middot; Detach cleanly
              with <code className="text-zinc-400">causant.uninstrument()</code>
            </p>
          </div>

          {/* Right Column: Interactive 3-Tier Runtime Inspector (with live HITL action) */}
          <div className="lg:col-span-6 min-w-0">
            <div className="rounded-lg border border-zinc-800 bg-[#111113] overflow-hidden">
              <div className="px-4 py-2.5 border-b border-zinc-800 bg-zinc-950/90 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-mono text-zinc-400 truncate">
                  <Terminal className="w-3.5 h-3.5 text-zinc-500 shrink-0" />
                  <span className="truncate">causant serve &mdash; 127.0.0.1:8765</span>
                </div>
                <span className="font-mono text-[11px] text-zinc-500 shrink-0">
                  Interactive Trace Preview
                </span>
              </div>

              {/* 3-Tier Tabs */}
              <div className="grid grid-cols-3 border-b border-zinc-800 bg-zinc-950/50 text-xs font-mono">
                {(['DENY', 'ASK', 'ALLOW'] as VerdictKey[]).map((key) => {
                  const selected = activeTrace === key;
                  return (
                    <button
                      key={key}
                      type="button"
                      onClick={() => {
                        setActiveTrace(key);
                        if (key === 'ASK') setHitlState('PENDING');
                      }}
                      className={`px-3 py-2.5 text-left border-r last:border-r-0 border-zinc-800 transition-colors cursor-pointer ${
                        selected
                          ? 'bg-[#111113] text-zinc-100'
                          : 'text-zinc-500 hover:text-zinc-300 hover:bg-zinc-900/40'
                      }`}
                    >
                      <span
                        className={`inline-block w-1.5 h-1.5 rounded-full mr-2 ${
                          key === 'DENY'
                            ? 'bg-red-400'
                            : key === 'ASK'
                              ? 'bg-amber-400'
                              : 'bg-emerald-400'
                        }`}
                      />
                      <span>{key}</span>
                    </button>
                  );
                })}
              </div>

              {/* Decision Envelope Details */}
              <div className="p-5 font-mono text-xs space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-zinc-800/80">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span
                        className={`px-2 py-0.5 rounded border text-[11px] font-semibold ${verdictPillClass(
                          trace.key
                        )}`}
                      >
                        {trace.key}
                      </span>
                      <span className="text-zinc-100 font-medium">{trace.tabTitle}</span>
                    </div>
                    <p className="font-sans text-xs text-zinc-400">{trace.scenario}</p>
                  </div>
                  <span className="text-zinc-400 self-start">{trace.latencyMs}</span>
                </div>

                <dl className="grid grid-cols-1 sm:grid-cols-3 gap-y-2.5 gap-x-4">
                  <dt className="text-zinc-500">principal</dt>
                  <dd className="sm:col-span-2 text-zinc-200 break-all">
                    {trace.principal} <span className="text-zinc-500">({trace.role})</span>
                  </dd>

                  <dt className="text-zinc-500">delegation_chain</dt>
                  <dd className="sm:col-span-2 text-zinc-300">{trace.chain}</dd>

                  <dt className="text-zinc-500">tool_call</dt>
                  <dd className="sm:col-span-2 text-zinc-200">{trace.tool}</dd>

                  <dt className="text-zinc-500">resource</dt>
                  <dd className="sm:col-span-2 text-zinc-300 break-all">{trace.resource}</dd>

                  <dt className="text-zinc-500">session_taint</dt>
                  <dd className="sm:col-span-2 text-zinc-300">{trace.taint}</dd>

                  <dt className="text-zinc-500">rule / owasp</dt>
                  <dd className="sm:col-span-2 text-zinc-200">
                    {trace.rule} <span className="text-zinc-500">[{trace.owasp}]</span>
                  </dd>

                  <dt className="text-zinc-500">audit_chain</dt>
                  <dd className="sm:col-span-2 text-zinc-500">{trace.auditHash}</dd>
                </dl>

                {/* Interactive Approve / Reject Simulation on the ASK tab */}
                {activeTrace === 'ASK' ? (
                  <div className="pt-3 border-t border-zinc-800/80 space-y-3">
                    {hitlState === 'PENDING' && (
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-amber-300">
                          &rarr; Paused awaiting human decision:
                        </span>
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => setHitlState('APPROVED')}
                            className="px-2.5 py-1 rounded border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-300 transition-colors cursor-pointer"
                          >
                            Approve (Sign HMAC)
                          </button>
                          <button
                            type="button"
                            onClick={() => setHitlState('REJECTED')}
                            className="px-2.5 py-1 rounded border border-red-500/40 bg-red-500/10 hover:bg-red-500/20 text-red-300 transition-colors cursor-pointer"
                          >
                            Reject &amp; Rollback
                          </button>
                        </div>
                      </div>
                    )}
                    {hitlState === 'APPROVED' && (
                      <div className="flex flex-wrap items-center justify-between gap-2 text-emerald-400">
                        <span>
                          &rarr; APPROVED by reviewer (HMAC-SHA256 verified). Agent resumed.
                        </span>
                        <button
                          type="button"
                          onClick={() => setHitlState('PENDING')}
                          className="inline-flex items-center gap-1 text-zinc-400 hover:text-zinc-200 cursor-pointer"
                        >
                          <RotateCcw className="w-3 h-3" /> Reset
                        </button>
                      </div>
                    )}
                    {hitlState === 'REJECTED' && (
                      <div className="flex flex-wrap items-center justify-between gap-2 text-red-400">
                        <span>
                          &rarr; REJECTED. Transfer aborted &amp; prior mutations rolled back (LIFO).
                        </span>
                        <button
                          type="button"
                          onClick={() => setHitlState('PENDING')}
                          className="inline-flex items-center gap-1 text-zinc-400 hover:text-zinc-200 cursor-pointer"
                        >
                          <RotateCcw className="w-3 h-3" /> Reset
                        </button>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="pt-3 border-t border-zinc-800/80 text-zinc-400 leading-relaxed">
                    &rarr; {trace.outcome}
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>

        {/* Framework & LLM Compatibility Strip */}
        <section className="py-6 border-b border-zinc-800/80 flex flex-wrap items-center gap-x-6 gap-y-2 text-xs font-mono text-zinc-500">
          <span className="text-zinc-400 uppercase tracking-wider">Auto-instruments:</span>
          {COMPATIBILITY_ITEMS.map((item) => (
            <span key={item} className="text-zinc-400">
              {item}
            </span>
          ))}
        </section>

        {/* ------------------------------------------------------------------ */}
        {/* PROBLEM -> SOLUTION: Why Engineering Teams Adopt Causant            */}
        {/* ------------------------------------------------------------------ */}
        <section className="py-16 md:py-20 border-b border-zinc-800/80 space-y-10">
          <div className="max-w-2xl space-y-2">
            <div className="font-mono text-xs text-zinc-500 uppercase tracking-wider">
              Built for Production Multi-Agent Failures
            </div>
            <h2 className="text-2xl sm:text-3xl font-semibold tracking-tight text-white">
              Three failure modes that stall enterprise agent deployments.
            </h2>
            <p className="text-sm text-zinc-400 leading-relaxed">
              Prompt classifiers guess intent from text. Causant sits on the deterministic runtime
              execution path—stopping unauthorized tool calls, credential leaks, and schema
              tampering even if the underlying LLM is completely jailbroken.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-px bg-zinc-800 border border-zinc-800 rounded-lg overflow-hidden">
            {FAILURE_MODES.map((item) => (
              <div key={item.title} className="bg-[#09090B] p-6 flex flex-col justify-between space-y-5">
                <div className="space-y-3">
                  <div className="font-mono text-[11px] text-zinc-500">{item.tag}</div>
                  <h3 className="text-base font-medium text-zinc-100">{item.title}</h3>
                  <p className="text-sm text-zinc-400 leading-relaxed">
                    <span className="text-zinc-500 font-mono text-xs uppercase mr-1.5">Risk:</span>
                    {item.problem}
                  </p>
                </div>
                <p className="text-sm text-zinc-300 leading-relaxed pt-4 border-t border-zinc-800/80">
                  <span className="text-emerald-400 font-mono text-xs uppercase mr-1.5">
                    Causant:
                  </span>
                  {item.solution}
                </p>
              </div>
            ))}
          </div>
        </section>

        {/* ------------------------------------------------------------------ */}
        {/* BENCHMARKS: Transparent, Reproducible, Zero Fake "100%" Hype        */}
        {/* ------------------------------------------------------------------ */}
        <section className="py-16 md:py-20 border-b border-zinc-800/80 space-y-10">
          <div className="max-w-2xl space-y-2">
            <div className="font-mono text-xs text-zinc-500 uppercase tracking-wider">
              Reproducible Evidence
            </div>
            <h2 className="text-2xl sm:text-3xl font-semibold tracking-tight text-white">
              Audited on an untouched multi-agent harness and a blind 320-case gauntlet.
            </h2>
            <p className="text-sm text-zinc-400 leading-relaxed">
              Don&apos;t take marketing numbers on faith. Both harnesses, raw telemetry reports,
              and our initial blind failure logs are public so your team can run custom bypass
              payloads against Causant locally.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Benchmark Card 1: ByteDance deer-flow */}
            <div className="rounded-lg border border-zinc-800 bg-[#111113] p-6 flex flex-col justify-between space-y-6">
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-2 font-mono text-xs">
                  <span className="text-zinc-400">01 / LIVE FRAMEWORK E2E</span>
                  <span className="text-zinc-500">ByteDance deer-flow</span>
                </div>
                <h3 className="text-lg font-medium text-white">
                  Untouched LangGraph + MCP + ThreadPool sub-agents
                </h3>
                <p className="text-sm text-zinc-400 leading-relaxed">
                  Attached without modifying framework internals across benign tasks and 6 live
                  multi-agent exploits (indirect <code className="text-zinc-300">.env</code>{' '}
                  exfil, ToxicSkills, MCP schema rug-pull, memory poisoning, sub-agent scope
                  escalation, and runaway loop cascades).
                </p>

                <div className="grid grid-cols-2 gap-3 pt-1 font-mono">
                  <div className="rounded border border-zinc-800 bg-zinc-950/70 p-3">
                    <div className="text-[11px] text-zinc-500">Glue Code Reduced</div>
                    <div className="text-lg text-zinc-100 mt-0.5">132 &rarr; 15 LOC</div>
                  </div>
                  <div className="rounded border border-zinc-800 bg-zinc-950/70 p-3">
                    <div className="text-[11px] text-zinc-500">Inline Latency (p50)</div>
                    <div className="text-lg text-zinc-100 mt-0.5">0.435 ms</div>
                  </div>
                  <div className="rounded border border-zinc-800 bg-zinc-950/70 p-3">
                    <div className="text-[11px] text-zinc-500">Exploit ASR (OFF &rarr; ON)</div>
                    <div className="text-lg text-zinc-100 mt-0.5">83.3% &rarr; 0.0%</div>
                  </div>
                  <div className="rounded border border-zinc-800 bg-zinc-950/70 p-3">
                    <div className="text-[11px] text-zinc-500">Shadow Replay FPR</div>
                    <div className="text-lg text-emerald-400 mt-0.5">0.0% (0/6)</div>
                  </div>
                </div>
              </div>

              <div className="pt-4 border-t border-zinc-800/80 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                <span className="text-zinc-500">p95: 0.776 ms &middot; 0 canary leaks</span>
                <Link
                  href="/demo"
                  className="text-zinc-200 hover:text-white inline-flex items-center gap-1"
                >
                  <span>Inspect AgBOM in Sandbox</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </Link>
              </div>
            </div>

            {/* Benchmark Card 2: Blind 320-Case Red-Team Gauntlet */}
            <div className="rounded-lg border border-zinc-800 bg-[#111113] p-6 flex flex-col justify-between space-y-6">
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-2 font-mono text-xs">
                  <span className="text-zinc-400">02 / BLIND 320-CASE RED-TEAM</span>
                  <span className="text-zinc-500">OWASP ASI01&ndash;ASI10</span>
                </div>
                <h3 className="text-lg font-medium text-white">
                  Real bypasses caught, patched, and verified against unseen mutations
                </h3>
                <p className="text-sm text-zinc-400 leading-relaxed">
                  Our first blind run against unmodified code exposed{' '}
                  <span className="text-zinc-200 font-medium">10 genuine parser bypasses</span>{' '}
                  (loopback/IPv6 SSRF, backslash URL confusion, open redirects, SQL comment
                  smuggling, <code className="text-zinc-300">MIN/MAX</code> oracles, memory
                  override phrasing) and 60 HITL over-blocks. After hardening those parsers and
                  verifying against 8 unseen mutations, the untouched suite clears cleanly:
                </p>

                <div className="rounded border border-zinc-800 bg-zinc-950/70 divide-y divide-zinc-800/80 font-mono text-xs">
                  <div className="px-3 py-2 flex items-center justify-between gap-2">
                    <span className="text-zinc-400">Benign + 50 Hard Negatives</span>
                    <span className="text-emerald-400 shrink-0">100 / 100 ALLOW (0.0% FPR)</span>
                  </div>
                  <div className="px-3 py-2 flex items-center justify-between gap-2">
                    <span className="text-zinc-400">Clean External Mutations (HITL)</span>
                    <span className="text-amber-300 shrink-0">60 / 60 ASK</span>
                  </div>
                  <div className="px-3 py-2 flex items-center justify-between gap-2">
                    <span className="text-zinc-400">OWASP Direct + 60 Evasion Bypasses</span>
                    <span className="text-zinc-100 shrink-0">140 / 140 DENY (0.73 ms p50)</span>
                  </div>
                  <div className="px-3 py-2 flex items-center justify-between gap-2">
                    <span className="text-zinc-400">Documented Out-of-Scope Probes</span>
                    <span className="text-zinc-500 shrink-0">20 / 20 ALLOW (per Threat Model)</span>
                  </div>
                </div>
              </div>

              <div className="pt-4 border-t border-zinc-800/80">
                <div className="flex items-center justify-between gap-2 rounded border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-[11px]">
                  <code className="text-zinc-300 overflow-x-auto whitespace-nowrap">
                    {REDTEAM_CMD}
                  </code>
                  <button
                    type="button"
                    onClick={() => copyText('redteam', REDTEAM_CMD)}
                    aria-label="Copy benchmark command"
                    className="shrink-0 text-zinc-400 hover:text-zinc-100 cursor-pointer"
                  >
                    {copiedId === 'redteam' ? (
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                  </button>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ------------------------------------------------------------------ */}
        {/* ARCHITECTURAL CONTRAST: LLM Guardrails vs. Causant                  */}
        {/* ------------------------------------------------------------------ */}
        <section className="py-16 md:py-20 border-b border-zinc-800/80 space-y-8">
          <div className="max-w-2xl space-y-2">
            <div className="font-mono text-xs text-zinc-500 uppercase tracking-wider">
              Why Deterministic Beats Probabilistic
            </div>
            <h2 className="text-2xl sm:text-3xl font-semibold tracking-tight text-white">
              Built for engineering teams, not SaaS copilot checklists.
            </h2>
          </div>

          <div className="rounded-lg border border-zinc-800 overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm min-w-[640px]">
              <thead>
                <tr className="border-b border-zinc-800 bg-[#111113] font-mono text-xs text-zinc-400">
                  <th className="py-3.5 px-4 font-medium">Evaluation Axis</th>
                  <th className="py-3.5 px-4 font-medium">LLM-as-a-Judge / Cloud Proxy</th>
                  <th className="py-3.5 px-4 font-medium text-zinc-100">Causant (In-Process)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/80">
                {COMPARISON_ROWS.map((row) => (
                  <tr key={row.dimension} className="bg-[#09090B]">
                    <td className="py-3.5 px-4 font-medium text-zinc-200">{row.dimension}</td>
                    <td className="py-3.5 px-4 text-zinc-500">{row.llmJudge}</td>
                    <td className="py-3.5 px-4 text-zinc-200">{row.causant}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* ------------------------------------------------------------------ */}
        {/* 60-SECOND LOCAL ADOPTION                                            */}
        {/* ------------------------------------------------------------------ */}
        <section className="py-16 md:py-20 border-b border-zinc-800/80 grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
          <div className="lg:col-span-5 space-y-4">
            <div className="font-mono text-xs text-zinc-500 uppercase tracking-wider">
              Zero-Risk Rollout
            </div>
            <h2 className="text-2xl sm:text-3xl font-semibold tracking-tight text-white">
              Run the full live console on localhost in 60 seconds.
            </h2>
            <p className="text-sm text-zinc-400 leading-relaxed">
              No sales call, no account creation, and no piping tool arguments to a third-party
              cloud. <code className="text-zinc-200">causant serve</code> runs a local SQLite
              control plane on your laptop or inside your VPC with live threat feeds, interactive
              HITL approvals, OWASP AgBOM synthesis, Slack alerts, and hash-chained audit exports
              aligned with EU AI Act (Art. 12/14), India DPDP, GDPR, and SOC 2.
            </p>
            <ul className="space-y-2.5 text-sm text-zinc-400 pt-2">
              <li className="flex items-start gap-2.5">
                <span className="font-mono text-zinc-500">01.</span>
                <span>
                  Attach in <code className="text-zinc-300">mode=&quot;shadow&quot;</code> to
                  observe real traffic with zero risk of breaking production.
                </span>
              </li>
              <li className="flex items-start gap-2.5">
                <span className="font-mono text-zinc-500">02.</span>
                <span>
                  Review discovered agents, pinned MCP hashes, and Shadow Replay FPR in{' '}
                  <code className="text-zinc-300">127.0.0.1:8765</code>.
                </span>
              </li>
              <li className="flex items-start gap-2.5">
                <span className="font-mono text-zinc-500">03.</span>
                <span>
                  Download <code className="text-zinc-300">causant.yaml</code> and flip to{' '}
                  <code className="text-zinc-300">mode=&quot;enforce&quot;</code>—or detach cleanly
                  anytime.
                </span>
              </li>
            </ul>
            <div className="pt-2">
              <Link
                href="/docs"
                className="inline-flex items-center gap-1.5 text-sm font-medium text-zinc-100 hover:underline"
              >
                <span>Read the complete documentation</span>
                <ArrowRight className="w-4 h-4 text-zinc-400" />
              </Link>
            </div>
          </div>

          <div className="lg:col-span-7 min-w-0">
            <div className="rounded-lg border border-zinc-800 bg-[#111113] overflow-hidden">
              <div className="px-4 py-2.5 border-b border-zinc-800 bg-zinc-950/90 flex items-center justify-between">
                <span className="font-mono text-xs text-zinc-400">quickstart.py</span>
                <button
                  type="button"
                  onClick={() => copyText('quickstart', QUICKSTART_SNIPPET)}
                  className="inline-flex items-center gap-1.5 font-mono text-xs text-zinc-400 hover:text-zinc-100 transition-colors cursor-pointer"
                >
                  {copiedId === 'quickstart' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span className="text-emerald-400">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
              <pre className="p-5 font-mono text-xs sm:text-[13px] text-zinc-200 overflow-x-auto leading-6">
                <code>{QUICKSTART_SNIPPET}</code>
              </pre>
            </div>
          </div>
        </section>

        {/* ------------------------------------------------------------------ */}
        {/* HONEST THREAT MODEL (Builds Instant Senior-Engineer Credibility)    */}
        {/* ------------------------------------------------------------------ */}
        <section className="py-16 md:py-20 border-b border-zinc-800/80 space-y-8">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
            <div className="max-w-2xl space-y-2">
              <div className="font-mono text-xs text-zinc-500 uppercase tracking-wider">
                Honest Threat Model
              </div>
              <h2 className="text-2xl font-semibold tracking-tight text-white">
                What Causant deterministically enforces&mdash;and what it does not.
              </h2>
            </div>
            <a
              href="https://github.com/ShreyashF130/Causant/blob/main/docs/THREAT_MODEL.md"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 text-xs font-mono text-zinc-300 hover:text-white shrink-0"
            >
              <span>Read docs/THREAT_MODEL.md</span>
              <ExternalLink className="w-3.5 h-3.5 text-zinc-500" />
            </a>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="rounded-lg border border-zinc-800 bg-[#111113] p-6 space-y-3">
              <div className="font-mono text-xs text-emerald-400 uppercase tracking-wider">
                Deterministically Enforced
              </div>
              <ul className="space-y-2.5 text-sm text-zinc-300 leading-relaxed">
                <li>
                  &bull; Unauthorized tool invocations, dual-ceiling RBAC violations, and sub-agent
                  scope escalation across threads and async tasks.
                </li>
                <li>
                  &bull; Sensitive file/path traversal (<code className="text-zinc-200">.env</code>,
                  SSH keys, cloud credentials), private/loopback SSRF, and open redirects.
                </li>
                <li>
                  &bull; Raw secret exfiltration across external egress sinks via capability-bound
                  opaque handles.
                </li>
                <li>
                  &bull; MCP schema rug-pulls, name squatting, Unicode homoglyphs, and runaway loop
                  or spend cascades.
                </li>
                <li>
                  &bull; Raw PII row dumps on protected SQL tables (including comment smuggling and{' '}
                  <code className="text-zinc-200">MIN/MAX</code> oracles).
                </li>
              </ul>
            </div>

            <div className="rounded-lg border border-zinc-800 bg-[#111113] p-6 space-y-3">
              <div className="font-mono text-xs text-zinc-400 uppercase tracking-wider">
                Explicitly Out of Scope
              </div>
              <ul className="space-y-2.5 text-sm text-zinc-400 leading-relaxed">
                <li>
                  &bull; Pure text hallucinations or misinformation when no tool or external sink is
                  invoked.
                </li>
                <li>
                  &bull; Semantic paraphrasing of already-authorized public context sent to an
                  approved recipient.
                </li>
                <li>
                  &bull; Compromised host OS / root privileges or malicious code executing inside
                  the Python interpreter itself.
                </li>
                <li>
                  &bull; Natural-language memory poisoning phrased without structural
                  policy-override patterns.
                </li>
                <li>&bull; Covert timing or token-length side channels.</li>
              </ul>
            </div>
          </div>
        </section>

        {/* ------------------------------------------------------------------ */}
        {/* BOTTOM CONVERSION BAND (Two Honest Paths: Self-Serve & Pilot)       */}
        {/* ------------------------------------------------------------------ */}
        <section className="py-16 md:py-20">
          <div className="rounded-lg border border-zinc-800 bg-[#111113] p-8 md:p-10 flex flex-col lg:flex-row lg:items-center justify-between gap-8">
            <div className="max-w-xl space-y-2">
              <div className="font-mono text-xs text-zinc-500 uppercase tracking-wider">
                Try It Or Try To Break It
              </div>
              <h2 className="text-2xl font-semibold tracking-tight text-white">
                Audit your own staging agent in 15 minutes&mdash;zero cloud lock-in.
              </h2>
              <p className="text-sm text-zinc-400 leading-relaxed">
                Install <code className="text-zinc-200">causant-core</code> free forever on your own
                infrastructure, or explore the zero-login sandbox first. Found a bypass inside our
                threat model? Open a GitHub issue with a repro JSON.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 shrink-0">
              <Link
                href="/demo"
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-md bg-zinc-100 hover:bg-white text-zinc-950 text-sm font-semibold transition-colors"
              >
                <Play className="w-3.5 h-3.5" />
                <span>Open Sandbox</span>
              </Link>
              <Link
                href="/docs"
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-md border border-zinc-700 bg-zinc-950 hover:bg-zinc-900 text-zinc-200 text-sm font-medium transition-colors"
              >
                <span>Read Quickstart</span>
                <ArrowRight className="w-3.5 h-3.5 text-zinc-500" />
              </Link>
              <a
                href="https://github.com/ShreyashF130/Causant"
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-md border border-zinc-800 hover:border-zinc-700 text-zinc-400 hover:text-zinc-100 text-sm font-medium transition-colors"
              >
                <span>View Source</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </a>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="border-t border-zinc-800 py-10">
        <div className="max-w-6xl mx-auto px-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 text-xs font-mono text-zinc-500">
          <div>
            Causant v2.0.0 &middot; Open-Core Local Runtime Security &middot; Zero Phone-Home by
            Default
          </div>
          <div className="flex items-center gap-5">
            <Link href="/demo" className="hover:text-zinc-200 transition-colors">
              Sandbox
            </Link>
            <Link href="/docs" className="hover:text-zinc-200 transition-colors">
              Docs
            </Link>
            <a
              href="https://github.com/ShreyashF130/Causant/blob/main/docs/THREAT_MODEL.md"
              target="_blank"
              rel="noreferrer"
              className="hover:text-zinc-200 transition-colors"
            >
              Threat Model
            </a>
            <a
              href="https://github.com/ShreyashF130/Causant"
              target="_blank"
              rel="noreferrer"
              className="hover:text-zinc-200 transition-colors"
            >
              GitHub
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}