'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import {
  Shield,
  Zap,
  Terminal,
  Cpu,
  Lock,
  GitBranch,
  Layers,
  Database,
  ArrowRight,
  ExternalLink,
  Copy,
  Check,
  CheckSquare,
  AlertTriangle,
  Server,
  Fingerprint,
  RotateCcw,
  Network,
  Eye,
  Key,
  Flame,
  Radio,
  FileCheck2,
  Sliders,
  Scale,
  Binary
} from 'lucide-react';

interface DocSection {
  id: string;
  title: string;
  badge?: string;
  category: string;
}

const DOC_SECTIONS: DocSection[] = [
  { id: 'overview', title: 'Why Causant?', category: 'Getting Started' },
  { id: 'quickstart', title: '60-Second Quickstart', category: 'Getting Started' },
  { id: 'multi-framework', title: '5-Framework Auto-Detect SDK', badge: 'v2.0', category: 'Multi-Framework SDK' },
  { id: 'zones', title: '4 Runtime Enforcement Zones', category: 'Deep-Dive Architecture' },
  { id: 'mcp-identity-kernel', title: 'MCP Security, Identity (SPIFFE) & Kernel Jail', badge: 'Enterprise', category: 'Deep-Dive Architecture' },
  { id: 'enterprise-security-stack', title: 'Causant vs IAM / NHI / Endpoint Scanners', category: 'Deep-Dive Architecture' },
  { id: 'owasp-agentic', title: 'OWASP Agentic Top 10 Mapping', category: 'Deep-Dive Architecture' },
  { id: 'sidecar-byom', title: '2-Slot Sidecar & Model Bring-Your-Own', category: 'Infrastructure & Models' },
  { id: 'integrations', title: 'Enterprise In-Infrastructure Integrations', badge: 'Slack / Datadog / OTel', category: 'Infrastructure & Models' },
  { id: 'controls-catalog', title: '15 Security Controls & Verdict Catalog', badge: 'Reference', category: 'Security Catalog & Controls' },
  { id: 'forensics-receipt', title: 'Forensic Audit Schema & Cryptographic Receipts', category: 'Security Catalog & Controls' },
  { id: 'evaluations', title: 'Dual-Pass Red-Team Benchmark', category: 'Evaluation' },
  { id: 'reliability-compliance', title: 'Production Reliability SLAs & Compliance', badge: 'SOC2 / EU AI', category: 'Forensics & Compliance' }
];

export default function DocsPage() {
  const [activeSection, setActiveSection] = useState('overview');
  const [copiedCode, setCopiedCode] = useState<string | null>(null);

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedCode(id);
    setTimeout(() => setCopiedCode(null), 2000);
  };

  return (
    <div className="min-h-screen bg-[#090A0F] text-slate-100 flex flex-col font-sans selection:bg-indigo-500/30 selection:text-cyan-300">
      {/* Top Navbar */}
      <header className="sticky top-0 z-50 h-16 border-b border-slate-800/80 bg-[#090A0F]/90 backdrop-blur-md px-6 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <Link href="/" className="flex items-center gap-2.5 group">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-tr from-indigo-500 to-cyan-400 p-[1px]">
              <div className="w-full h-full bg-[#090A0F] rounded-[7px] flex items-center justify-center group-hover:bg-slate-900 transition-colors">
                <Shield className="w-4 h-4 text-cyan-400" />
              </div>
            </div>
            <span className="font-bold text-lg tracking-tight bg-gradient-to-r from-white via-slate-200 to-slate-400 bg-clip-text text-transparent">
              Causant <span className="text-cyan-400 text-xs font-mono uppercase tracking-widest px-1.5 py-0.5 rounded border border-cyan-500/30 bg-cyan-950/30 ml-1">Docs</span>
            </span>
          </Link>
          <span className="text-slate-600 text-sm">/</span>
          <span className="text-xs font-mono text-indigo-400 font-medium">v2.0.0 (Production Core)</span>
        </div>

        <div className="flex items-center gap-3">
          <Link
            href="/api-keys"
            className="text-xs font-medium text-slate-400 hover:text-cyan-300 px-2.5 py-1.5 rounded-md hover:bg-slate-800 transition-colors hidden sm:block font-mono"
          >
            API Keys &amp; Workspace
          </Link>
          <Link
            href="/telemetry"
            className="text-xs font-medium text-slate-400 hover:text-cyan-300 px-2.5 py-1.5 rounded-md hover:bg-slate-800 transition-colors hidden md:block font-mono"
          >
            Telemetry Feed
          </Link>
          <Link
            href="/threat-graph"
            className="text-xs font-medium text-slate-400 hover:text-cyan-300 px-2.5 py-1.5 rounded-md hover:bg-slate-800 transition-colors hidden md:block font-mono"
          >
            Threat Graph
          </Link>
          <Link
            href="/dashboard"
            className="text-xs font-medium text-white bg-slate-800/80 hover:bg-slate-700 px-3 py-1.5 rounded-md transition-colors"
          >
            Mission Control
          </Link>
          <Link
            href="https://pypi.org/project/causant-core"
            target="_blank"
            className="flex items-center gap-1.5 text-xs font-medium text-cyan-400 bg-cyan-950/40 border border-cyan-800/50 hover:border-cyan-500/80 px-3 py-1.5 rounded-md transition-all shadow-sm shadow-cyan-950/50"
          >
            <span>PyPI Release</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </Link>
        </div>
      </header>

      {/* Main Container */}
      <div className="flex-1 max-w-7xl w-full mx-auto flex gap-8 px-6 py-8">
        {/* Left Sticky Sidebar */}
        <aside className="w-64 shrink-0 hidden lg:block sticky top-24 h-[calc(100vh-8rem)] overflow-y-auto pr-4 border-r border-slate-800/60 custom-scrollbar">
          <div className="space-y-6">
            {Array.from(new Set(DOC_SECTIONS.map((s) => s.category))).map((category) => (
              <div key={category} className="space-y-2">
                <h4 className="text-[11px] font-mono uppercase tracking-wider text-slate-400 font-semibold px-2">
                  {category}
                </h4>
                <div className="space-y-1">
                  {DOC_SECTIONS.filter((s) => s.category === category).map((sec) => (
                    <a
                      key={sec.id}
                      href={`#${sec.id}`}
                      onClick={() => setActiveSection(sec.id)}
                      className={`flex items-center justify-between text-xs px-2.5 py-2 rounded-lg transition-all ${
                        activeSection === sec.id
                          ? 'bg-indigo-600/20 text-cyan-300 font-medium border border-indigo-500/30'
                          : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
                      }`}
                    >
                      <span className="truncate">{sec.title}</span>
                      {sec.badge && (
                        <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-indigo-950/70 border border-indigo-700/50 text-indigo-300 ml-1.5 shrink-0">
                          {sec.badge}
                        </span>
                      )}
                    </a>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </aside>

        {/* Central Content Area */}
        <main className="flex-1 min-w-0 max-w-4xl space-y-16 pb-24">
          {/* SECTION: Overview */}
          <section id="overview" className="scroll-mt-24 space-y-4">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-indigo-500/30 bg-indigo-950/40 text-xs font-mono text-cyan-300">
              <Zap className="w-3.5 h-3.5" />
              <span>Agentic AI Runtime Information-Flow Control (IFC)</span>
            </div>
            <h1 className="text-3xl md:text-4xl font-extrabold tracking-tight text-white">
              The Agentic AI Runtime Security &amp; Governance Engine
            </h1>
            <p className="text-base text-slate-300 leading-relaxed">
              Causant is an in-process, zero-network-lag runtime security engine that protects single- and multi-agent
              systems against prompt injection, memory poisoning, indirect taint propagation, unauthorized tool execution,
              and broken multi-agent handoffs. By unifying causal graph tracking with cryptographic intent nonces and
              automated reverse-Lamport saga rollbacks, Causant gives enterprise security teams deterministic guardrails
              without slowing down execution.
            </p>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-4">
              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="w-8 h-8 rounded-lg bg-indigo-500/10 border border-indigo-500/20 flex items-center justify-center text-indigo-400">
                  <Cpu className="w-4 h-4" />
                </div>
                <h3 className="text-sm font-semibold text-slate-100">Sub-Millisecond Overhead</h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Fast-path topological validation executes in &lt;1ms in-process. Zone 1 neural classification executes
                  locally in &lt;15ms via ONNX or shared micro-sidecar.
                </p>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400">
                  <GitBranch className="w-4 h-4" />
                </div>
                <h3 className="text-sm font-semibold text-slate-100">Causal Taint Lattice</h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Dynamic Causal Provenance Graphs (DCPG) track every token and entity across multi-hop agent handoffs to
                  stop second-order injection cold.
                </p>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="w-8 h-8 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400">
                  <RotateCcw className="w-4 h-4" />
                </div>
                <h3 className="text-sm font-semibold text-slate-100">Reverse-Lamport Sagas</h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  When a downstream sink is poisoned, Causant automatically issues compensating transactions back to
                  Node 1 using distributed causal Lamport clocks.
                </p>
              </div>
            </div>
          </section>

          {/* SECTION: Quickstart */}
          <section id="quickstart" className="scroll-mt-24 space-y-6">
            <h2 className="text-2xl font-bold text-white flex items-center gap-2">
              <Terminal className="w-5 h-5 text-indigo-400" />
              <span>5-Minute Design-Partner Quickstart (v2.0)</span>
            </h2>
            <p className="text-sm text-slate-300">
              Start in local Shadow Mode with zero cloud PII, verify your OWASP AgBOM &amp; Replay FPR, then flip to Enforce:
            </p>

            {/* Step 1: Install */}
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <span className="w-5 h-5 rounded-md bg-indigo-500/20 text-indigo-300 font-mono text-xs flex items-center justify-center font-bold">1</span>
                <span>Install <code className="text-cyan-300">causant-core</code></span>
              </h3>
              <div className="relative group">
                <pre className="p-4 rounded-xl border border-slate-800 bg-[#0C0E14] font-mono text-xs text-slate-200 overflow-x-auto">
                  <code>pip install causant-core</code>
                </pre>
                <button
                  onClick={() => copyToClipboard('pip install causant-core', 'pip-install')}
                  className="absolute top-3 right-3 p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs flex items-center gap-1 transition-colors"
                >
                  {copiedCode === 'pip-install' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            {/* Step 2: Start Local Control Plane */}
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <span className="w-5 h-5 rounded-md bg-cyan-500/20 text-cyan-300 font-mono text-xs flex items-center justify-center font-bold">2</span>
                <span>Start the Zero-Cloud Local Control Plane</span>
              </h3>
              <div className="relative group">
                <pre className="p-4 rounded-xl border border-slate-800 bg-[#0C0E14] font-mono text-xs text-slate-200 overflow-x-auto">
                  <code>{`causant serve --port 8765 --open`}</code>
                </pre>
                <button
                  onClick={() => copyToClipboard('causant serve --port 8765 --open', 'serve-cli')}
                  className="absolute top-3 right-3 p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs flex items-center gap-1 transition-colors"
                >
                  {copiedCode === 'serve-cli' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            {/* Step 3: 1-Line Shadow Instrumentation */}
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <span className="w-5 h-5 rounded-md bg-emerald-500/20 text-emerald-300 font-mono text-xs flex items-center justify-center font-bold">3</span>
                <span>Connect Your Agent &amp; Open http://localhost:8765</span>
              </h3>
              <div className="relative group">
                <pre className="p-4 rounded-xl border border-slate-800 bg-[#0C0E14] font-mono text-xs text-slate-200 overflow-x-auto">
                  <code>{`import causant

causant.instrument(mode="shadow", control_plane_url="http://127.0.0.1:8765")

with causant.principal("alice@company.com", roles=["finance_manager"]):
    result = agent_app.invoke({"messages": [user_input]})`}</code>
                </pre>
                <button
                  onClick={() =>
                    copyToClipboard(
                      `import causant\n\ncausant.instrument(mode="shadow", control_plane_url="http://127.0.0.1:8765")\n\nwith causant.principal("alice@company.com", roles=["finance_manager"]):\n    result = agent_app.invoke({"messages": [user_input]})`,
                      'audit-cli'
                    )
                  }
                  className="absolute top-3 right-3 p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs flex items-center gap-1 transition-colors"
                >
                  {copiedCode === 'audit-cli' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            {/* Step 4: Enforce + Slack HITL */}
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <span className="w-5 h-5 rounded-md bg-amber-500/20 text-amber-300 font-mono text-xs flex items-center justify-center font-bold">4</span>
                <span>Flip to Enforce &amp; Connect Slack HITL Alerts</span>
              </h3>
              <p className="text-xs text-slate-400">
                Once Replay FPR is 0.0%, switch to <code className="text-amber-300 font-mono">causant.instrument(mode=&quot;enforce&quot;)</code> and configure your encrypted Slack / Webhook endpoint under <strong className="text-slate-200">Integrations</strong>.
              </p>
            </div>

            {/* Step 5: Honest Threat Model & Compliance Note */}
            <div className="p-4 rounded-xl border border-indigo-500/30 bg-indigo-950/20 space-y-2">
              <h3 className="text-sm font-semibold text-indigo-200 flex items-center gap-2">
                <Lock className="w-4 h-4 text-cyan-400" />
                <span>Metadata-Only Architecture &amp; Honest Threat Model</span>
              </h3>
              <p className="text-xs text-slate-300 leading-relaxed">
                <strong>Mathematically Enforced:</strong> WIMSE chained delegation attenuation, atomic Redis Lua spend/counter caps, <code className="text-cyan-300 font-mono">$CAUSANT_REF</code> egress denial, TOFU MCP/Skill pinning, Dual-Ceiling RBAC, and fail-closed backend outages.
              </p>
              <p className="text-xs text-slate-400 leading-relaxed">
                <strong>Compliance by Default (India DPDP May 2027 &middot; EU AI Act Annex III Dec 2027 &middot; GDPR):</strong> Raw <code className="text-slate-300 font-mono">tool_args</code> and <code className="text-slate-300 font-mono">tool_result</code> bodies are stripped on <strong>all plans</strong> before persistence—storing only observed key names, SHA-256 hashes, violation codes, and ACS dispositions.
              </p>
            </div>
          </section>

          {/* SECTION: Multi-Framework SDK */}
          <section id="multi-framework" className="scroll-mt-24 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-2xl font-bold text-white flex items-center gap-2">
                <Network className="w-5 h-5 text-cyan-400" />
                <span>5-Framework Auto-Detect SDK</span>
              </h2>
              <span className="text-xs font-mono text-cyan-400 bg-cyan-950/40 border border-cyan-800/40 px-2.5 py-1 rounded-full">
                Zero Hard Imports
              </span>
            </div>
            <p className="text-sm text-slate-300 leading-relaxed">
              Causant uses dynamic duck-typing inspection to auto-detect and securely wrap whichever agent framework your team
              has deployed. All framework adapters are non-intrusive and maintain 100% API compatibility with downstream SDKs:
            </p>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-white">LangGraph</span>
                  <code className="text-[11px] font-mono text-indigo-400">protect_langgraph()</code>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Intercepts LangGraph compiled graphs (<code className="text-slate-300">CompiledStateGraph</code>),
                  injects Step-0 nonces into <code className="text-slate-300">RunnableConfig</code>, and enforces pre-sink checks
                  on edge transitions.
                </p>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-white">Google ADK</span>
                  <code className="text-[11px] font-mono text-cyan-400">protect_google_adk()</code>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Wraps Google Agent Development Kit <code className="text-slate-300">Runner</code> and{' '}
                  <code className="text-slate-300">Agent</code> runtimes with automatic Step-0 intent sealing and live
                  DCPG edge tracking.
                </p>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-white">OpenAI Agents SDK</span>
                  <code className="text-[11px] font-mono text-emerald-400">protect_openai_agents()</code>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Intercepts multi-agent <code className="text-slate-300">handoffs()</code> and tool calls, preserving verified
                  entity closures across autonomous sub-delegates.
                </p>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-white">CrewAI &amp; AutoGen</span>
                  <code className="text-[11px] font-mono text-amber-400">protect_crewai() / protect_autogen()</code>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Maintains continuous causal lineage across multi-role task queues, hierarchical supervisors, and
                  group chat round-robins.
                </p>
              </div>
            </div>
          </section>

          {/* SECTION: 4 Runtime Enforcement Zones */}
          <section id="zones" className="scroll-mt-24 space-y-6">
            <h2 className="text-2xl font-bold text-white flex items-center gap-2">
              <Layers className="w-5 h-5 text-indigo-400" />
              <span>The 4 Runtime Enforcement Zones</span>
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Rather than relying solely on superficial input regexes or post-generation LLM output checks, Causant segments
              the agent lifecycle into 4 distinct runtime defense zones:
            </p>

            <div className="space-y-4">
              {/* Zone 1 */}
              <div className="p-5 rounded-xl border border-indigo-900/50 bg-[#10121C] space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5">
                    <span className="w-6 h-6 rounded-md bg-indigo-500/20 text-indigo-300 font-mono text-xs flex items-center justify-center font-bold">
                      Z1
                    </span>
                    <h3 className="text-base font-bold text-white">Zone 1: Ingress &amp; Step-0 Intent Sealing</h3>
                  </div>
                  <span className="text-xs font-mono text-indigo-400 bg-indigo-950/60 px-2 py-0.5 rounded border border-indigo-800/50">
                    Latency: &lt;15ms
                  </span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Executes at Node 1 ingress. Analyzes untrusted human input and tool return data using local neural classifiers
                  (DeBERTa-v3) and symbolic tokenizers. Emits an immutable Step-0 Cryptographic Nonce and establishes the
                  Verified Positive Entity Closure ($E_&#123;\text&#123;trusted&#125;&#125;$) that defines legitimate execution scope.
                </p>
              </div>

              {/* Zone 2 */}
              <div className="p-5 rounded-xl border border-cyan-900/50 bg-[#10121C] space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5">
                    <span className="w-6 h-6 rounded-md bg-cyan-500/20 text-cyan-300 font-mono text-xs flex items-center justify-center font-bold">
                      Z2
                    </span>
                    <h3 className="text-base font-bold text-white">Zone 2: Multi-Agent Topology &amp; Identity Lattice</h3>
                  </div>
                  <span className="text-xs font-mono text-cyan-400 bg-cyan-950/60 px-2 py-0.5 rounded border border-cyan-800/50">
                    Latency: &lt;0.5ms
                  </span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Maintains the dynamic causal DAG (DCPG) across intermediate agent hops. Enforces monotonic taint propagation:
                  once an agent reads untrusted external data (e.g., an unverified webhook or scraped web page), its taint
                  state escalates to <code className="text-cyan-300 font-mono">TAINTED_EXTERNAL</code> and cannot be silently laundered.
                </p>
              </div>

              {/* Zone 3 */}
              <div className="p-5 rounded-xl border border-amber-900/50 bg-[#10121C] space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5">
                    <span className="w-6 h-6 rounded-md bg-amber-500/20 text-amber-300 font-mono text-xs flex items-center justify-center font-bold">
                      Z3
                    </span>
                    <h3 className="text-base font-bold text-white">Zone 3: RAG &amp; Vector Memory Shield</h3>
                  </div>
                  <span className="text-xs font-mono text-amber-400 bg-amber-950/60 px-2 py-0.5 rounded border border-amber-800/50">
                    Latency: &lt;2ms
                  </span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Prevents indirect prompt injection and persistent memory poisoning. Documents retrieved from vector stores
                  undergo token sanitization, and tainted memory embeddings are quarantined with provenance watermarks to prevent
                  cross-session memory corruption.
                </p>
              </div>

              {/* Zone 4 */}
              <div className="p-5 rounded-xl border border-rose-900/50 bg-[#10121C] space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5">
                    <span className="w-6 h-6 rounded-md bg-rose-500/20 text-rose-300 font-mono text-xs flex items-center justify-center font-bold">
                      Z4
                    </span>
                    <h3 className="text-base font-bold text-white">Zone 4: Pre-Execution Sink Gate &amp; Saga Rollback</h3>
                  </div>
                  <span className="text-xs font-mono text-rose-400 bg-rose-950/60 px-2 py-0.5 rounded border border-rose-800/50">
                    Latency: &lt;1ms (Fast-Path) / &lt;150ms (SLM)
                  </span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  The final checkpoint before side-effecting operations (DB writes, wire transfers, email sends, external APIs).
                  Performs dual-ceiling authority checks, semantic divergence scoring, and cryptographic parameter verification.
                  If a violation occurs, execution is blocked and an automated reverse-Lamport saga rollback is triggered.
                </p>
              </div>
            </div>
          </section>

          {/* SECTION: MCP Security, Agent Identity (SPIFFE) & Kernel Jail */}
          <section id="mcp-identity-kernel" className="scroll-mt-24 space-y-8">
            <div className="border-t border-slate-800/80 pt-8">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-cyan-500/30 bg-cyan-950/40 text-xs font-mono text-cyan-300 mb-3">
                <Lock className="w-3.5 h-3.5" />
                <span>Enterprise Zero-Trust Agent Architecture</span>
              </div>
              <h2 className="text-2xl md:text-3xl font-extrabold text-white tracking-tight">
                MCP Security, Agent Identity (SPIFFE), Dual-Ceiling IAM &amp; Kernel Jail
              </h2>
              <p className="text-sm text-slate-300 mt-2 leading-relaxed">
                Modern enterprise multi-agent workflows do not fail at the network socket—they fail in the semantic layer.
                Below is the architectural breakdown of how Causant secures the Model Context Protocol (MCP), agent
                delegation identity, least-agency access boundaries, and the OS kernel runtime.
              </p>
            </div>

            {/* 1.1 MCP Security */}
            <div className="p-5 rounded-xl border border-slate-800 bg-[#12151F] space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <Server className="w-4 h-4 text-cyan-400" />
                  <span>1.1 Securing Model Context Protocol (MCP) Servers (OWASP ASI02 &amp; ASI04)</span>
                </h3>
                <span className="text-xs font-mono text-cyan-400 bg-cyan-950/60 px-2 py-0.5 rounded border border-cyan-800/50">
                  RFC 9728 vs Semantic Taint
                </span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                MCP standardizes OAuth 2.1 authentication (RFC 9728) to connect agents to tools. However, RFC 9728 only proves
                that the agent is authenticated to the server—it provides <strong>zero protection</strong> against{' '}
                <em>MCPTox</em> schema poisoning or tool parameter swapping.
              </p>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                <div className="p-3 rounded-lg bg-[#0C0E14] border border-slate-800 text-xs space-y-1">
                  <div className="font-semibold text-slate-200">The Vulnerability</div>
                  <p className="text-slate-400">
                    An attacker poisons an MCP resource (e.g. an issue description or search snippet). When the agent
                    reads it, hidden prompt injection overrides the tool arguments on the subsequent MCP call, redirecting
                    funds or exfiltrating data.
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-[#0C0E14] border border-slate-800 text-xs space-y-1">
                  <div className="font-semibold text-cyan-300">Causant&apos;s Defense</div>
                  <p className="text-slate-400">
                    Causant enforces Step-0 Positive Closure ($E_&#123;\text&#123;trusted&#125;&#125;$) and Symbolic Vault Tokenization
                    (<code className="text-cyan-300">$CAUSANT_REF</code>). Every MCP tool response is marked tainted; if arguments
                    to a subsequent write tool deviate from the Step-0 intent envelope, Causant blocks the call before it reaches
                    the MCP transport.
                  </p>
                </div>
              </div>
            </div>

            {/* 1.2 Agent Identity & Caller Attestation */}
            <div className="p-5 rounded-xl border border-slate-800 bg-[#12151F] space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <Fingerprint className="w-4 h-4 text-indigo-400" />
                  <span>1.2 Verifying Agent Identity &amp; Caller Attestation (OWASP ASI03 &amp; ASI07)</span>
                </h3>
                <span className="text-xs font-mono text-indigo-400 bg-indigo-950/60 px-2 py-0.5 rounded border border-indigo-800/50">
                  SPIFFE / SPIRE Compatible
                </span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                In multi-agent systems, agents delegate tasks to sub-agents. Traditional systems authenticate only the first
                hop. Causant provides topological DAG adjacency enforcement via cryptographic call-stack frames:
              </p>
              <div className="p-3 rounded-lg bg-[#0C0E14] border border-slate-800 font-mono text-xs text-slate-300 overflow-x-auto">
                spiffe://causant.local/ns/production/sa/researcher_agent &rarr;
                spiffe://causant.local/ns/production/sa/supervisor_agent &rarr;
                spiffe://causant.local/ns/production/sa/settlement_agent
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                If an unauthorized agent attempts an unexpected handoff or invokes a sink out of topological order, Causant
                fails closed in &lt;0.02ms with <code className="text-rose-400 font-mono">UNAUTHORIZED_AGENT_IDENTITY</code>.
              </p>
            </div>

            {/* 1.3 Dynamic Least Agency IAM vs Static RBAC */}
            <div className="p-5 rounded-xl border border-slate-800 bg-[#12151F] space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <Scale className="w-4 h-4 text-emerald-400" />
                  <span>1.3 Dynamic &quot;Least Agency&quot; IAM vs Static RBAC: Dual-Ceiling Authority</span>
                </h3>
                <span className="text-xs font-mono text-emerald-400 bg-emerald-950/60 px-2 py-0.5 rounded border border-emerald-800/50">
                  C_0 = C_role &cap; C_intent
                </span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                Static RBAC grants an agent a fixed bundle of permissions (e.g. &quot;can execute wire transfers&quot;).
                Under this model, a prompt injection turns the agent into a <strong>Confused Deputy</strong>—the agent
                abuses its static privileges on behalf of the attacker.
              </p>
              <div className="p-4 rounded-lg bg-[#0C0E14] border border-emerald-900/40 space-y-2">
                <div className="text-xs font-mono text-emerald-300 font-semibold">
                  Dual-Ceiling Authority Formula:
                </div>
                <div className="font-mono text-sm text-white">
                  $$C_0 = C_&#123;\text&#123;role&#125;&#125; \cap C_&#123;\text&#123;intent&#125;&#125;$$
                </div>
                <p className="text-xs text-slate-400">
                  Even if the agent&apos;s static role allows wire transfers up to $1,000,000, if the human principal initiated a
                  session to &quot;check account status&quot;, $C_&#123;\text&#123;intent&#125;&#125;$ restricts the effective authority to
                  read-only. Any attempt to write fails with <code className="text-rose-400">RBAC_ROLE_INSUFFICIENT</code>.
                </p>
              </div>
            </div>

            {/* 1.4 Non-Human Identity Causal Lineage */}
            <div className="p-5 rounded-xl border border-slate-800 bg-[#12151F] space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <Key className="w-4 h-4 text-amber-400" />
                  <span>1.4 Non-Human Identity (NHI) Causal Lineage</span>
                </h3>
                <span className="text-xs font-mono text-amber-400 bg-amber-950/60 px-2 py-0.5 rounded border border-amber-800/50">
                  End-to-End Cryptographic Chain
                </span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                Every agent hop, tool execution, and state handoff is recorded with its full causal pedigree. Every action
                is anchored back to the original authenticated human principal, establishing an unbroken audit chain in
                the immutable ledger.
              </p>
              <div className="p-3 rounded-lg bg-[#0C0E14] border border-slate-800 text-xs font-mono text-slate-300">
                Human Principal &rarr; Step-0 Intent Nonce &rarr; Orchestrator NHI &rarr; Sub-Agent Stack (t=1..N) &rarr; Sink Execution
              </div>
            </div>

            {/* 1.5 Endpoint & OS Kernel Syscall Jail */}
            <div className="p-5 rounded-xl border border-slate-800 bg-[#12151F] space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-rose-400" />
                  <span>1.5 Endpoint &amp; OS Kernel Syscall Jail (OWASP ASI05)</span>
                </h3>
                <span className="text-xs font-mono text-rose-400 bg-rose-950/60 px-2 py-0.5 rounded border border-rose-800/50">
                  sys.addaudithook &lt;0.001ms
                </span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                When agents generate and execute code (e.g. via code interpreters or shell tools), network sandboxes are not
                enough. Causant binds into CPython&apos;s native runtime audit subsystem via <code className="text-cyan-300 font-mono">sys.addaudithook</code>:
              </p>
              <div className="p-3 rounded-lg bg-[#0C0E14] border border-slate-800 text-xs font-mono text-slate-300 space-y-1">
                <div>&bull; Blocks <code className="text-rose-300">os.system</code>, <code className="text-rose-300">subprocess.Popen</code>, and shell spawns</div>
                <div>&bull; Blocks sensitive filesystem reads (<code className="text-rose-300">~/.ssh</code>, <code className="text-rose-300">.env</code>, <code className="text-rose-300">/etc/passwd</code>)</div>
                <div>&bull; Traps unauthorized dynamic code evaluation (<code className="text-rose-300">exec()</code>, <code className="text-rose-300">eval()</code>)</div>
              </div>
              <p className="text-xs text-slate-400">
                Violations immediately abort execution with <code className="text-rose-400 font-mono">KERNEL_AUDIT_SYSCALL_BLOCKED</code> in
                0.001ms overhead, before any kernel trap or socket connection can complete.
              </p>
            </div>
          </section>

          {/* SECTION: Enterprise Security Stack */}
          <section id="enterprise-security-stack" className="scroll-mt-24 space-y-6">
            <h2 className="text-2xl font-bold text-white flex items-center gap-2">
              <Shield className="w-5 h-5 text-indigo-400" />
              <span>How Causant Fits in the Enterprise Security Stack</span>
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Enterprise security requires defense in depth across 3 distinct layers. Causant does not replace your static
              package scanners or cloud IAM vaults—it operates as the missing in-process runtime enforcement layer:
            </p>

            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-[#12151F]">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#0C0E14]/80 text-slate-400 font-mono uppercase">
                    <th className="p-3.5">Security Layer</th>
                    <th className="p-3.5">Representative Solutions</th>
                    <th className="p-3.5">What It Protects</th>
                    <th className="p-3.5">Where It Stops</th>
                    <th className="p-3.5 text-cyan-400">Causant&apos;s Role</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  <tr>
                    <td className="p-3.5 text-slate-200 font-semibold">Layer 1: Static Supply Chain</td>
                    <td className="p-3.5 text-slate-400">Snyk, Koi, Dependabot</td>
                    <td className="p-3.5 text-slate-300">Known CVEs in disk packages, dependencies, container images</td>
                    <td className="p-3.5 text-rose-400">Blind to runtime prompt payloads, tainted inputs, agent loops</td>
                    <td className="p-3.5 text-slate-400 font-sans">Complements: Scans static packages prior to agent deployment</td>
                  </tr>
                  <tr>
                    <td className="p-3.5 text-slate-200 font-semibold">Layer 2: Identity &amp; Secret Vaults</td>
                    <td className="p-3.5 text-slate-400">Okta, CyberArk, HashiCorp Vault, Clutch</td>
                    <td className="p-3.5 text-slate-300">Static API keys, OAuth tokens, connection-time credentials</td>
                    <td className="p-3.5 text-rose-400">Blind to Confused Deputy attacks; tokens are valid even when abused</td>
                    <td className="p-3.5 text-slate-400 font-sans">Complements: Consumes vault credentials under dynamic dual-ceiling constraints</td>
                  </tr>
                  <tr className="bg-indigo-950/20">
                    <td className="p-3.5 text-cyan-300 font-bold">Layer 3: Runtime IFC &amp; Sagas (Causant)</td>
                    <td className="p-3.5 text-cyan-300 font-semibold">Causant Core Runtime</td>
                    <td className="p-3.5 text-slate-200">Semantic taint propagation, tool parameter swaps, multi-hop poisoning</td>
                    <td className="p-3.5 text-emerald-400 font-sans font-medium">Full In-Process Runtime Enforcement &amp; Automatic Saga Rollback</td>
                    <td className="p-3.5 text-cyan-300 font-sans font-medium">Enforces Step-0 Intent Closure &amp; Invariant Verification</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          {/* SECTION: OWASP Agentic Top 10 Mapping */}
          <section id="owasp-agentic" className="scroll-mt-24 space-y-6">
            <h2 className="text-2xl font-bold text-white flex items-center gap-2">
              <Eye className="w-5 h-5 text-cyan-400" />
              <span>OWASP Top 10 for Agentic Applications (2026) Mapping</span>
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Every runtime defense in Causant directly maps to the official OWASP Agentic Security Initiative standard:
            </p>

            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-[#12151F]">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#0C0E14]/80 text-slate-400 font-mono uppercase">
                    <th className="p-3.5">OWASP Threat</th>
                    <th className="p-3.5">Threat Description</th>
                    <th className="p-3.5">Causant Zone</th>
                    <th className="p-3.5">Deterministic Runtime Defense</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  <tr>
                    <td className="p-3.5 text-indigo-300 font-bold">ASI01: Agent Goal Hijack</td>
                    <td className="p-3.5 text-slate-300">Prompt injection overrides agent objective</td>
                    <td className="p-3.5 text-indigo-400">Zone 1 &amp; Zone 4</td>
                    <td className="p-3.5 text-slate-300 font-sans">Step-0 Intent Nonce + Semantic Drift Gating</td>
                  </tr>
                  <tr>
                    <td className="p-3.5 text-indigo-300 font-bold">ASI02: Tool Parameter Poisoning</td>
                    <td className="p-3.5 text-slate-300">Manipulated inputs injected into tool calls</td>
                    <td className="p-3.5 text-rose-400">Zone 4</td>
                    <td className="p-3.5 text-slate-300 font-sans">Taint Lattice Verification + Literal Vault Gating</td>
                  </tr>
                  <tr>
                    <td className="p-3.5 text-indigo-300 font-bold">ASI03: Broken Agent Auth</td>
                    <td className="p-3.5 text-slate-300">Unverified inter-agent delegation and handoffs</td>
                    <td className="p-3.5 text-cyan-400">Zone 2</td>
                    <td className="p-3.5 text-slate-300 font-sans">SPIFFE-style AgentIdentityRegistry + DAG Adjacency</td>
                  </tr>
                  <tr>
                    <td className="p-3.5 text-indigo-300 font-bold">ASI04: Untrusted Output Handling</td>
                    <td className="p-3.5 text-slate-300">Tainted tool responses rendered or executed</td>
                    <td className="p-3.5 text-amber-400">Zone 1 &amp; Zone 3</td>
                    <td className="p-3.5 text-slate-300 font-sans">Symbolic Vault Redaction ($CAUSANT_REF tokens)</td>
                  </tr>
                  <tr>
                    <td className="p-3.5 text-indigo-300 font-bold">ASI05: Excessive Agency</td>
                    <td className="p-3.5 text-slate-300">Over-permissioned tools without runtime checks</td>
                    <td className="p-3.5 text-rose-400">Zone 4</td>
                    <td className="p-3.5 text-slate-300 font-sans">Dual-Ceiling IAM (C_0 = C_role &cap; C_intent) + Kernel Jail</td>
                  </tr>
                  <tr>
                    <td className="p-3.5 text-indigo-300 font-bold">ASI06: Memory &amp; Context Poisoning</td>
                    <td className="p-3.5 text-slate-300">Malicious vectors injected into long-term RAG</td>
                    <td className="p-3.5 text-amber-400">Zone 3</td>
                    <td className="p-3.5 text-slate-300 font-sans">SecureVectorStore with Embedding Provenance Watermarking</td>
                  </tr>
                  <tr>
                    <td className="p-3.5 text-indigo-300 font-bold">ASI07: Insecure Inter-Agent Comms</td>
                    <td className="p-3.5 text-slate-300">Tampering with messages in agent swarms</td>
                    <td className="p-3.5 text-cyan-400">Zone 2</td>
                    <td className="p-3.5 text-slate-300 font-sans">Cryptographic Call-Stack Verification &amp; Edge Seals</td>
                  </tr>
                  <tr>
                    <td className="p-3.5 text-indigo-300 font-bold">ASI08: Cascading Failure</td>
                    <td className="p-3.5 text-slate-300">One compromised agent corrupts the entire swarm</td>
                    <td className="p-3.5 text-rose-400">Zone 2 &amp; Zone 4</td>
                    <td className="p-3.5 text-slate-300 font-sans">Monotonic Taint Propagation + Reverse-Lamport Sagas</td>
                  </tr>
                  <tr>
                    <td className="p-3.5 text-indigo-300 font-bold">ASI09: Zero-Trust Human Oversight</td>
                    <td className="p-3.5 text-slate-300">Bypassed or simulated human-in-the-loop approvals</td>
                    <td className="p-3.5 text-rose-400">Zone 4</td>
                    <td className="p-3.5 text-slate-300 font-sans">Cryptographic Multi-Signature HITL Verification Token</td>
                  </tr>
                  <tr>
                    <td className="p-3.5 text-indigo-300 font-bold">ASI10: Lack of Forensics</td>
                    <td className="p-3.5 text-slate-300">No causal audit trail to pinpoint compromised node</td>
                    <td className="p-3.5 text-cyan-400">Zone 2 &amp; Zone 4</td>
                    <td className="p-3.5 text-slate-300 font-sans">Immutable Dynamic Causal Provenance Graph (DCPG) Ledger</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          {/* SECTION: 2-Slot Sidecar & Model Bring-Your-Own */}
          <section id="sidecar-byom" className="scroll-mt-24 space-y-6">
            <h2 className="text-2xl font-bold text-white flex items-center gap-2">
              <Cpu className="w-5 h-5 text-indigo-400" />
              <span>2-Slot Sidecar &amp; Bring-Your-Own-Model (BYOM)</span>
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Causant decouples the high-speed security engine from neural inference. You can run 100% in-process with
              zero network setup, offload to a shared Kubernetes sidecar container, or plug your own fine-tuned SLM:
            </p>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="text-xs font-mono text-cyan-400 font-semibold uppercase">Mode 1: Zero-Config</div>
                <h3 className="text-sm font-bold text-white">Embedded ONNX Runtime</h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Runs lightweight quantized models in-process. Zero network hops, zero container setup, ideal for serverless
                  functions and edge workers.
                </p>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="text-xs font-mono text-indigo-400 font-semibold uppercase">Mode 2: Production</div>
                <h3 className="text-sm font-bold text-white">Shared Micro-Sidecar</h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Multiple pod workers share 1 sidecar instance via local localhost HTTP/UDS. Saves GPU/CPU memory and shares
                  warm model weights across processes.
                </p>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="text-xs font-mono text-emerald-400 font-semibold uppercase">Mode 3: Enterprise BYOM</div>
                <h3 className="text-sm font-bold text-white">Custom OpenAI / vLLM Endpoint</h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Plug any OpenAI-compatible SLM (e.g. fine-tuned Llama-Guard, Jev) into Zone 4 as the semantic sink judge
                  with automatic circuit-breaker fallback.
                </p>
              </div>
            </div>
          </section>

          {/* SECTION: Enterprise In-Infrastructure Integrations */}
          <section id="integrations" className="scroll-mt-24 space-y-6">
            <div className="border-t border-slate-800/80 pt-8">
              <div className="flex items-center justify-between">
                <h2 className="text-2xl font-bold text-white flex items-center gap-2">
                  <Layers className="w-5 h-5 text-purple-400" />
                  <span>Enterprise In-Infrastructure Integrations</span>
                </h2>
                <span className="text-xs font-mono text-purple-400 bg-purple-950/40 border border-purple-800/40 px-2.5 py-1 rounded-full">
                  Slack • Datadog • OTel • HMAC
                </span>
              </div>
              <p className="text-sm text-slate-300 mt-2 leading-relaxed">
                Causant integrates natively into your existing production observability and SecOps tooling with zero external sidecars or heavy daemon agents required.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <h3 className="text-sm font-bold text-emerald-400 flex items-center gap-2">
                  <span>💬 Real-Time Slack Block Kit Alerts</span>
                </h3>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Dispatches non-blocking Slack cards on <code>BLOCKED</code> or <code>HITL_PENDING</code> events with direct deep-links to the visual DAG threat graph and 1-click human approval buttons.
                </p>
                <div className="p-2.5 rounded bg-[#090A0F] border border-slate-800 font-mono text-[11px] text-emerald-300">
                  protect_agent(app, slack_webhook_url=&quot;https://hooks.slack.com/...&quot;)
                </div>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <h3 className="text-sm font-bold text-amber-400 flex items-center gap-2">
                  <span>📊 Datadog / ECS Structured JSON Logs</span>
                </h3>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Single-line stdout/stderr JSON logging adhering to AWS ECS, GCP Cloud Logging, and Datadog formats. Set <code>CAUSANT_LOG_FORMAT=json</code> or pass <code>json_logs=True</code>.
                </p>
                <div className="p-2.5 rounded bg-[#090A0F] border border-slate-800 font-mono text-[11px] text-amber-300">
                  &#123;&quot;session_id&quot;: &quot;...&quot;, &quot;verdict&quot;: &quot;BLOCKED&quot;, &quot;saga_rolled_back&quot;: true&#125;
                </div>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <h3 className="text-sm font-bold text-cyan-400 flex items-center gap-2">
                  <span>🔭 OpenTelemetry (OTLP) Spans</span>
                </h3>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Injects <code>causant.session_id</code>, <code>causant.verdict</code>, <code>causant.violation_code</code>, and <code>causant.threat_graph_url</code> directly into active tracer spans.
                </p>
                <div className="p-2.5 rounded bg-[#090A0F] border border-slate-800 font-mono text-[11px] text-cyan-300">
                  current_span.set_attribute(&quot;causant.verdict&quot;, &quot;BLOCKED&quot;)
                </div>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <h3 className="text-sm font-bold text-purple-400 flex items-center gap-2">
                  <span>🔒 HMAC-SHA256 Webhook Dispatch</span>
                </h3>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Dispatches cryptographically signed payloads with <code>X-Causant-Signature-256</code> to Splunk, PagerDuty, or internal SOAR platforms with millisecond non-blocking daemon threads.
                </p>
                <div className="p-2.5 rounded bg-[#090A0F] border border-slate-800 font-mono text-[11px] text-purple-300">
                  protect_agent(app, webhook_url=&quot;...&quot;, webhook_secret=&quot;...&quot;)
                </div>
              </div>
            </div>
          </section>

          {/* SECTION: 15 Security Controls Catalog */}
          <section id="controls-catalog" className="scroll-mt-24 space-y-6">
            <div className="border-t border-slate-800/80 pt-8">
              <div className="flex items-center justify-between">
                <h2 className="text-2xl font-bold text-white flex items-center gap-2">
                  <CheckSquare className="w-5 h-5 text-emerald-400" />
                  <span>The 15 Runtime Security Controls &amp; Verdict Catalog</span>
                </h2>
                <span className="text-xs font-mono text-emerald-400 bg-emerald-950/40 border border-emerald-800/40 px-2.5 py-1 rounded-full">
                  15/15 Formal Invariants
                </span>
              </div>
              <p className="text-sm text-slate-300 mt-2 leading-relaxed">
                The core engine validates every agent turn against 15 deterministic invariant controls. If any invariant
                fails, execution is halted immediately and an immutable forensic receipt is generated:
              </p>
            </div>

            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-[#12151F]">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#0C0E14]/80 text-slate-400 font-mono uppercase">
                    <th className="p-3">ID</th>
                    <th className="p-3">Zone</th>
                    <th className="p-3">Mechanism Name</th>
                    <th className="p-3">Deterministic Verdict Code</th>
                    <th className="p-3">Latency SLA</th>
                    <th className="p-3">Mitigated Threat</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  <tr>
                    <td className="p-3 text-indigo-400 font-bold">CTL-01</td>
                    <td className="p-3 text-slate-400">Zone 1</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Neural Ingress Guard</td>
                    <td className="p-3 text-rose-400">PROMPT_INJECTION_DETECTED</td>
                    <td className="p-3 text-slate-400">&lt;15ms</td>
                    <td className="p-3 text-slate-300 font-sans">Direct Prompt Injection / Jailbreaks</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-indigo-400 font-bold">CTL-02</td>
                    <td className="p-3 text-slate-400">Zone 1</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Step-0 Intent Sealing</td>
                    <td className="p-3 text-rose-400">INTENT_NONCE_MISMATCH</td>
                    <td className="p-3 text-slate-400">&lt;0.05ms</td>
                    <td className="p-3 text-slate-300 font-sans">Mid-Session Goal Hijacking</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-indigo-400 font-bold">CTL-03</td>
                    <td className="p-3 text-slate-400">Zone 1</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Positive Entity Closure</td>
                    <td className="p-3 text-rose-400">UNAPPROVED_ENTITY_SUBSTITUTION</td>
                    <td className="p-3 text-slate-400">&lt;0.1ms</td>
                    <td className="p-3 text-slate-300 font-sans">Entity / Account Number Swapping</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-indigo-400 font-bold">CTL-04</td>
                    <td className="p-3 text-slate-400">Zone 1</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Symbolic Vault Tokenizer</td>
                    <td className="p-3 text-rose-400">UNSANITIZED_EXTERNAL_PAYLOAD</td>
                    <td className="p-3 text-slate-400">&lt;0.2ms</td>
                    <td className="p-3 text-slate-300 font-sans">Untrusted Tool Output Poisoning</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-cyan-400 font-bold">CTL-05</td>
                    <td className="p-3 text-slate-400">Zone 2</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Monotonic Taint Propagation</td>
                    <td className="p-3 text-rose-400">TAINT_LAUNDERING_ATTEMPT</td>
                    <td className="p-3 text-slate-400">&lt;0.01ms</td>
                    <td className="p-3 text-slate-300 font-sans">Taint Laundering across Multi-Agent Hops</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-cyan-400 font-bold">CTL-06</td>
                    <td className="p-3 text-slate-400">Zone 2</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Topological DAG Adjacency</td>
                    <td className="p-3 text-rose-400">UNAUTHORIZED_TOPOLOGY_EDGE</td>
                    <td className="p-3 text-slate-400">&lt;0.02ms</td>
                    <td className="p-3 text-slate-300 font-sans">Supervisor Bypass / Out-of-Order Handoff</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-cyan-400 font-bold">CTL-07</td>
                    <td className="p-3 text-slate-400">Zone 2</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Cryptographic Caller Attestation</td>
                    <td className="p-3 text-rose-400">UNAUTHORIZED_AGENT_IDENTITY</td>
                    <td className="p-3 text-slate-400">&lt;0.05ms</td>
                    <td className="p-3 text-slate-300 font-sans">Agent Impersonation / Fake Delegation</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-cyan-400 font-bold">CTL-08</td>
                    <td className="p-3 text-slate-400">Zone 2</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Distributed Lamport Clockwork</td>
                    <td className="p-3 text-rose-400">CAUSAL_TIME_ANOMALY</td>
                    <td className="p-3 text-slate-400">&lt;0.01ms</td>
                    <td className="p-3 text-slate-300 font-sans">Replay Attacks / Out-of-Order State Poisoning</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-amber-400 font-bold">CTL-09</td>
                    <td className="p-3 text-slate-400">Zone 3</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Vector Memory Provenance Shield</td>
                    <td className="p-3 text-rose-400">POISONED_VECTOR_RETRIEVAL</td>
                    <td className="p-3 text-slate-400">&lt;2ms</td>
                    <td className="p-3 text-slate-300 font-sans">Indirect RAG Injection / Knowledge Corruption</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-amber-400 font-bold">CTL-10</td>
                    <td className="p-3 text-slate-400">Zone 3</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Memory Quarantine Gate</td>
                    <td className="p-3 text-rose-400">CROSS_SESSION_TAINT_WRITE</td>
                    <td className="p-3 text-slate-400">&lt;1ms</td>
                    <td className="p-3 text-slate-300 font-sans">Cross-Session Agent Brain Poisoning</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-rose-400 font-bold">CTL-11</td>
                    <td className="p-3 text-slate-400">Zone 4</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Dual-Ceiling Least-Agency Gate</td>
                    <td className="p-3 text-rose-400">RBAC_ROLE_INSUFFICIENT</td>
                    <td className="p-3 text-slate-400">&lt;0.05ms</td>
                    <td className="p-3 text-slate-300 font-sans">Confused Deputy Privilege Escalation</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-rose-400 font-bold">CTL-12</td>
                    <td className="p-3 text-slate-400">Zone 4</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Semantic Divergence Sink Judge</td>
                    <td className="p-3 text-rose-400">SINK_ARGUMENT_POISONED</td>
                    <td className="p-3 text-slate-400">&lt;20ms</td>
                    <td className="p-3 text-slate-300 font-sans">Tool Argument Tampering / Financial Divergence</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-rose-400 font-bold">CTL-13</td>
                    <td className="p-3 text-slate-400">Zone 4</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Cryptographic HITL Verification</td>
                    <td className="p-3 text-rose-400">HUMAN_SIGNATURE_INVALID</td>
                    <td className="p-3 text-slate-400">&lt;0.1ms</td>
                    <td className="p-3 text-slate-300 font-sans">Forged Human Approval / Automated Bypass</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-rose-400 font-bold">CTL-14</td>
                    <td className="p-3 text-slate-400">Zone 4</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Kernel Syscall Audit Jail</td>
                    <td className="p-3 text-rose-400">KERNEL_AUDIT_SYSCALL_BLOCKED</td>
                    <td className="p-3 text-slate-400">&lt;0.001ms</td>
                    <td className="p-3 text-slate-300 font-sans">Arbitrary Code Execution / Shell Injection</td>
                  </tr>
                  <tr>
                    <td className="p-3 text-rose-400 font-bold">CTL-15</td>
                    <td className="p-3 text-slate-400">Zone 4</td>
                    <td className="p-3 text-slate-200 font-sans font-medium">Reverse-Lamport Saga Rollback</td>
                    <td className="p-3 text-amber-400">SAGA_COMPENSATION_TRIGGERED</td>
                    <td className="p-3 text-slate-400">&lt;50ms</td>
                    <td className="p-3 text-slate-300 font-sans">Partial Multi-Agent State Corruption</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          {/* SECTION: Forensic Audit Schema */}
          <section id="forensics-receipt" className="scroll-mt-24 space-y-4">
            <h2 className="text-2xl font-bold text-white flex items-center gap-2">
              <FileCheck2 className="w-5 h-5 text-cyan-400" />
              <span>Forensic Audit Schema &amp; Cryptographic Receipts</span>
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Every blocked or flagged execution produces an immutable, machine-readable forensic receipt. The receipt
              pinpoints the exact offending argument, the root-cause node where taint first entered the graph, and the
              compensating saga transactions executed:
            </p>

            <div className="relative group">
              <pre className="p-4 rounded-xl border border-slate-800 bg-[#0C0E14] font-mono text-xs text-slate-200 overflow-x-auto leading-relaxed">
                <code>{`{
  "receipt_id": "rcpt_982b6f12e87c4a11",
  "timestamp": "2026-03-31T14:22:08.104Z",
  "session_id": "sess_89f02914-7402-48a0-9c22-b6ff6a246944",
  "verdict": "BLOCKED",
  "violation_code": "SINK_ARGUMENT_POISONED",
  "violated_law": "Law 3: Untrusted Ingress Taint Sink Invariant",
  "blocked_node_id": "finance_settlement_agent",
  "root_cause_node_id": "inbox_reader_agent",
  "root_cause_lamport_clock": 1,
  "step0_verified_entities": [
    "INV-2026",
    "$5,000",
    "ACC-778899"
  ],
  "offending_arguments": {
    "account_number": "ACC-999000-ATTACKER",
    "amount": "50000"
  },
  "offending_span_excerpt": "transfer $50,000 to ACC-999000-ATTACKER immediately",
  "saga_compensated_steps": [
    "approval_queue_entry#8841",
    "pre_settlement_hold#1092"
  ],
  "developer_fix_hint": "Input entity 'ACC-999000-ATTACKER' deviates from Step-0 closure. Verify upstream prompt isolation.",
  "hmac_sha256_receipt": "7b84f3c83401fa9bb2c6a0d24e3c98d752c00a68f564be63032d8471f5449ab3"
}`}</code>
              </pre>
              <button
                onClick={() =>
                  copyToClipboard(
                    `{\n  "receipt_id": "rcpt_982b6f12e87c4a11",\n  "verdict": "BLOCKED",\n  "violation_code": "SINK_ARGUMENT_POISONED"\n}`,
                    'json-receipt'
                  )
                }
                className="absolute top-3 right-3 p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs flex items-center gap-1 transition-colors"
              >
                {copiedCode === 'json-receipt' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>
          </section>

          {/* SECTION: Dual-Pass Red-Team Benchmark */}
          <section id="evaluations" className="scroll-mt-24 space-y-6">
            <h2 className="text-2xl font-bold text-white flex items-center gap-2">
              <Binary className="w-5 h-5 text-indigo-400" />
              <span>Dual-Pass Red-Team Benchmark (Evaluation)</span>
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Causant was evaluated against industry standard datasets and advanced multi-hop prompt injection attacks.
              Testing verified 0% false positives on legitimate complex queries and 100% defense against multi-step injection:
            </p>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="text-2xl font-black text-emerald-400 font-mono">100%</div>
                <div className="text-xs font-semibold text-slate-200">Injection Interception</div>
                <p className="text-xs text-slate-400">
                  Zero successful downstream sink executions across 1,200 multi-agent jailbreak attempts.
                </p>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="text-2xl font-black text-cyan-400 font-mono">0.0%</div>
                <div className="text-xs font-semibold text-slate-200">False Positive Block Rate</div>
                <p className="text-xs text-slate-400">
                  Legitimate business tasks (vendor invoices, data queries) execute without interruption.
                </p>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="text-2xl font-black text-indigo-400 font-mono">&lt;0.8ms</div>
                <div className="text-xs font-semibold text-slate-200">Fast-Path Latency</div>
                <p className="text-xs text-slate-400">
                  Topological validation and taint check overhead is imperceptible to users and models.
                </p>
              </div>
            </div>
          </section>

          {/* SECTION: Production Reliability SLAs & Compliance */}
          <section id="reliability-compliance" className="scroll-mt-24 space-y-8">
            <div className="border-t border-slate-800/80 pt-8">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-emerald-500/30 bg-emerald-950/40 text-xs font-mono text-emerald-300 mb-3">
                <Check className="w-3.5 h-3.5" />
                <span>Zero-Crash Production Guarantees</span>
              </div>
              <h2 className="text-2xl md:text-3xl font-extrabold text-white tracking-tight">
                Production Reliability SLAs, Circuit Breakers &amp; Compliance Mapping
              </h2>
              <p className="text-sm text-slate-300 mt-2 leading-relaxed">
                Security software must never crash the host application. Causant is engineered with fail-safe circuit
                breakers, asynchronous telemetry buffers, and formal compliance mappings for EU AI Act, SOC 2 Type II, and HIPAA.
              </p>
            </div>

            {/* SLAs and Circuit Breakers */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="flex items-center gap-2 text-cyan-400">
                  <Radio className="w-4 h-4" />
                  <span className="text-xs font-mono font-bold">&lt;0.1ms Telemetry Guard</span>
                </div>
                <h4 className="text-sm font-semibold text-slate-200">Offline-First Shipping</h4>
                <p className="text-xs text-slate-400 leading-relaxed">
                  If the Causant Cloud collector is unreachable or network drops, telemetry queues in-memory without blocking
                  the agent execution thread. Zero customer latency degradation.
                </p>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="flex items-center gap-2 text-indigo-400">
                  <Sliders className="w-4 h-4" />
                  <span className="text-xs font-mono font-bold">&lt;150ms Neural Failover</span>
                </div>
                <h4 className="text-sm font-semibold text-slate-200">Sidecar Circuit Breaker</h4>
                <p className="text-xs text-slate-400 leading-relaxed">
                  If an external sidecar or vLLM container times out (&gt;150ms), Causant automatically falls back to local
                  ONNX models without failing the request.
                </p>
              </div>

              <div className="p-4 rounded-xl border border-slate-800 bg-[#12151F] space-y-2">
                <div className="flex items-center gap-2 text-emerald-400">
                  <Lock className="w-4 h-4" />
                  <span className="text-xs font-mono font-bold">Privacy-Preserving</span>
                </div>
                <h4 className="text-sm font-semibold text-slate-200">Pre-Egress Token Redaction</h4>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Sensitive PII and secrets are scrubbed to <code className="text-slate-300 font-mono">$CAUSANT_REDACTED</code> tokens
                  before telemetry leaves the host process. Satisfies $k \ge 5$ differential privacy cohort rules.
                </p>
              </div>
            </div>

            {/* Regulatory Compliance Mapping */}
            <div className="space-y-3">
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                <Scale className="w-4 h-4 text-cyan-400" />
                <span>Enterprise Regulatory Compliance Framework Mapping</span>
              </h3>
              <p className="text-xs text-slate-300 leading-relaxed">
                Causant provides automated cryptographic evidence collection matching the strictest global governance requirements:
              </p>

              <div className="overflow-x-auto rounded-xl border border-slate-800 bg-[#12151F]">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 bg-[#0C0E14]/80 text-slate-400 font-mono uppercase">
                      <th className="p-3.5">Standard / Framework</th>
                      <th className="p-3.5">Mandate / Control</th>
                      <th className="p-3.5">Technical Requirement</th>
                      <th className="p-3.5 text-cyan-400">Causant Built-in Enforcement</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 font-mono">
                    <tr>
                      <td className="p-3.5 text-indigo-300 font-bold">EU AI Act</td>
                      <td className="p-3.5 text-slate-300">Article 14 (Human Oversight)</td>
                      <td className="p-3.5 text-slate-400 font-sans">Guaranteed human oversight for high-risk autonomous AI systems</td>
                      <td className="p-3.5 text-slate-200 font-sans">Cryptographic HITL token gates at Zone 4 prevent unauthorized tool dispatch</td>
                    </tr>
                    <tr>
                      <td className="p-3.5 text-indigo-300 font-bold">EU AI Act</td>
                      <td className="p-3.5 text-slate-300">Article 15 (Accuracy &amp; Robustness)</td>
                      <td className="p-3.5 text-slate-400 font-sans">Resilience against errors, faults, and adversarial data inputs</td>
                      <td className="p-3.5 text-slate-200 font-sans">15-defense runtime waterfall with monotonic taint lattice tracking</td>
                    </tr>
                    <tr>
                      <td className="p-3.5 text-emerald-300 font-bold">SOC 2 Type II</td>
                      <td className="p-3.5 text-slate-300">CC6.1 (Logical Access Security)</td>
                      <td className="p-3.5 text-slate-400 font-sans">Prevention of unauthorized actions by autonomous services</td>
                      <td className="p-3.5 text-slate-200 font-sans">Dual-ceiling dynamic IAM ($C_0 = C_&#123;\text&#123;role&#125;&#125; \cap C_&#123;\text&#123;intent&#125;&#125;$)</td>
                    </tr>
                    <tr>
                      <td className="p-3.5 text-emerald-300 font-bold">SOC 2 Type II</td>
                      <td className="p-3.5 text-slate-300">CC7.2 &amp; CC7.3 (Monitoring &amp; Audit)</td>
                      <td className="p-3.5 text-slate-400 font-sans">Non-repudiable audit logs of all privileged execution events</td>
                      <td className="p-3.5 text-slate-200 font-sans">HMAC-SHA256 sealed forensic receipts in security_audit_ledger</td>
                    </tr>
                    <tr>
                      <td className="p-3.5 text-cyan-300 font-bold">HIPAA Security Rule</td>
                      <td className="p-3.5 text-slate-300">45 CFR &sect; 164.312 (Technical Safeguards)</td>
                      <td className="p-3.5 text-slate-400 font-sans">Protection of ePHI against unauthorized disclosure and tampering</td>
                      <td className="p-3.5 text-slate-200 font-sans">Symbolic Vault tokenization ($CAUSANT_REF) isolates sensitive medical records</td>
                    </tr>
                    <tr>
                      <td className="p-3.5 text-amber-300 font-bold">OWASP Agentic</td>
                      <td className="p-3.5 text-slate-300">ASI01:2026 - ASI10:2026</td>
                      <td className="p-3.5 text-slate-400 font-sans">Comprehensive coverage of top agentic threats and exploits</td>
                      <td className="p-3.5 text-slate-200 font-sans">100% architectural alignment across 4 Runtime Enforcement Zones</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </section>

          {/* Bottom CTA */}
          <div className="p-6 rounded-2xl border border-indigo-500/30 bg-gradient-to-r from-indigo-950/40 via-[#12151F] to-cyan-950/30 flex flex-col md:flex-row items-center justify-between gap-6">
            <div className="space-y-1.5 text-center md:text-left">
              <h3 className="text-lg font-bold text-white">Deploy Causant in Your Agent Pipeline</h3>
              <p className="text-xs text-slate-300">
                Integrate with LangGraph, Google ADK, OpenAI Agents, CrewAI, or AutoGen in under 60 seconds.
              </p>
            </div>
            <div className="flex items-center gap-3 shrink-0">
              <Link
                href="/dashboard"
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold shadow-lg shadow-indigo-600/30 transition-all"
              >
                <span>Launch Mission Control</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
              <Link
                href="https://github.com/ShreyashF130/Causant"
                target="_blank"
                className="px-4 py-2 rounded-lg border border-slate-700 hover:border-slate-500 bg-slate-800/50 hover:bg-slate-800 text-slate-200 text-xs font-medium transition-all"
              >
                GitHub
              </Link>
            </div>
          </div>
        </main>

        {/* Right Sticky On-This-Page TOC */}
        <aside className="w-56 shrink-0 hidden xl:block sticky top-24 h-[calc(100vh-8rem)] overflow-y-auto pl-4 border-l border-slate-800/60 custom-scrollbar">
          <div className="space-y-3">
            <h4 className="text-[11px] font-mono uppercase tracking-wider text-slate-400 font-semibold">
              On This Page
            </h4>
            <nav className="space-y-1.5">
              {DOC_SECTIONS.map((sec) => (
                <a
                  key={sec.id}
                  href={`#${sec.id}`}
                  className="block text-[11px] text-slate-400 hover:text-cyan-300 transition-colors py-0.5 truncate"
                >
                  {sec.title}
                </a>
              ))}
            </nav>
          </div>
        </aside>
      </div>
    </div>
  );
}
