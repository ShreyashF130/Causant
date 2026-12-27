'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import {
  Shield,
  Terminal,
  ArrowRight,
  Check,
  Copy,
  Zap,
  Lock,
  GitBranch,
  Play,
  BookOpen,
} from 'lucide-react';

const QUICK_SNIPPET = `pip install causant-core
causant serve --port 8765

# In your Python agent app:
import causant
causant.instrument(mode="shadow", control_plane_url="http://127.0.0.1:8765")`;

export default function LandingPage() {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    navigator.clipboard?.writeText(QUICK_SNIPPET);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="min-h-screen bg-[#090A0F] text-slate-100 font-sans selection:bg-indigo-500/30 selection:text-cyan-300">
      {/* Navbar */}
      <header className="sticky top-0 z-50 border-b border-slate-800/80 bg-[#090A0F]/90 backdrop-blur-md">
        <div className="max-w-6xl mx-auto px-6 h-16 flex items-center justify-between">
          <Link href="/" className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-tr from-indigo-500 to-cyan-400 p-[1px]">
              <div className="w-full h-full bg-[#090A0F] rounded-[7px] flex items-center justify-center">
                <Shield className="w-4 h-4 text-cyan-400" />
              </div>
            </div>
            <span className="font-bold text-lg tracking-tight text-white">Causant</span>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-300">
              v2.0
            </span>
          </Link>

          <nav className="flex items-center gap-3 text-sm">
            <Link
              href="/demo"
              className="text-slate-300 hover:text-white px-3 py-1.5 rounded-lg hover:bg-slate-800/60 transition-colors"
            >
              Live Demo
            </Link>
            <Link
              href="/docs"
              className="text-slate-300 hover:text-white px-3 py-1.5 rounded-lg hover:bg-slate-800/60 transition-colors"
            >
              Docs
            </Link>
            <a
              href="https://github.com/ShreyashF130/Causant"
              target="_blank"
              rel="noreferrer"
              className="px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold transition-colors"
            >
              GitHub / Book Pilot
            </a>
          </nav>
        </div>
      </header>

      {/* Hero */}
      <main className="max-w-6xl mx-auto px-6 py-20 space-y-20">
        <section className="text-center max-w-4xl mx-auto space-y-6">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-indigo-500/30 bg-indigo-950/40 text-xs font-mono text-cyan-300">
            <Zap className="w-3.5 h-3.5" />
            <span>Zero-Cloud Local Control Plane &middot; Metadata-Only IFC</span>
          </div>

          <h1 className="text-4xl md:text-6xl font-extrabold tracking-tight text-white leading-[1.1]">
            Deterministic Runtime Security for Multi-Agent Systems
          </h1>

          <p className="text-base md:text-lg text-slate-400 max-w-2xl mx-auto leading-relaxed">
            Stop prompt injection, <code className="text-cyan-300">.env</code> exfiltration, MCP rug-pulls,
            and rogue tool mutations in-process&mdash;with zero LLM judge latency on the hot path and zero
            raw PII leaving your VPC.
          </p>

          <div className="flex flex-wrap items-center justify-center gap-4 pt-2">
            <Link
              href="/demo"
              className="inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-gradient-to-r from-indigo-600 to-indigo-500 hover:from-indigo-500 hover:to-indigo-400 text-white font-semibold shadow-lg shadow-indigo-950/50 transition-all"
            >
              <Play className="w-4 h-4" />
              <span>Try Live Interactive Demo</span>
            </Link>
            <Link
              href="/docs"
              className="inline-flex items-center gap-2 px-6 py-3 rounded-xl border border-slate-700 bg-slate-900/70 hover:bg-slate-800 text-slate-100 font-semibold transition-all"
            >
              <BookOpen className="w-4 h-4 text-cyan-400" />
              <span>Read 60-Second Quickstart</span>
              <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </section>

        {/* Real Verified Benchmark Metrics (ByteDance deer-flow) */}
        <section className="space-y-4">
          <div className="text-center text-xs font-mono uppercase tracking-widest text-slate-500">
            Verified on ByteDance <span className="text-slate-300">deer-flow</span> Multi-Agent Runtime
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-6 rounded-2xl bg-[#12151F] border border-slate-800">
              <div className="text-xs font-mono uppercase text-slate-400">Integration Footprint</div>
              <div className="text-3xl font-bold font-mono text-white mt-2">12 LOC</div>
              <p className="text-xs text-slate-500 mt-1">1-line auto-instrumentation across subagents &amp; MCP</p>
            </div>
            <div className="p-6 rounded-2xl bg-[#12151F] border border-slate-800">
              <div className="text-xs font-mono uppercase text-slate-400">Deterministic Hot Path</div>
              <div className="text-3xl font-bold font-mono text-cyan-400 mt-2">0.43 ms</div>
              <p className="text-xs text-slate-500 mt-1">p50 inline PEP enforcement latency</p>
            </div>
            <div className="p-6 rounded-2xl bg-[#12151F] border border-slate-800">
              <div className="text-xs font-mono uppercase text-slate-400">Benign Utility</div>
              <div className="text-3xl font-bold font-mono text-emerald-400 mt-2">0.0% FPR</div>
              <p className="text-xs text-slate-500 mt-1">Zero false blocks on clean tool trajectories</p>
            </div>
            <div className="p-6 rounded-2xl bg-[#12151F] border border-slate-800">
              <div className="text-xs font-mono uppercase text-slate-400">Live Attacks Blocked</div>
              <div className="text-3xl font-bold font-mono text-rose-400 mt-2">100%</div>
              <p className="text-xs text-slate-500 mt-1">Live <code>.env</code> exfil &amp; MCP rug-pull stopped</p>
            </div>
          </div>
        </section>

        {/* 3-Step Quickstart Snippet */}
        <section className="max-w-3xl mx-auto space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-xl font-bold text-white flex items-center gap-2">
              <Terminal className="w-5 h-5 text-cyan-400" />
              <span>Run Locally in 60 Seconds (Zero Cloud Required)</span>
            </h2>
            <button
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 text-xs font-mono px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 transition-colors cursor-pointer"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="p-5 rounded-2xl bg-[#0C0E14] border border-slate-800 font-mono text-xs md:text-sm text-cyan-200 overflow-x-auto leading-relaxed">
            <code>{QUICK_SNIPPET}</code>
          </pre>
        </section>

        {/* 3 Pillars */}
        <section className="grid grid-cols-1 md:grid-cols-3 gap-5">
          <div className="p-6 rounded-2xl bg-[#12151F] border border-slate-800 space-y-2">
            <Lock className="w-5 h-5 text-indigo-400" />
            <h3 className="font-semibold text-white">$CAUSANT_REF Capability Vault</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Raw secrets, SSNs, IBANs, and API keys are tokenized at ingress and deterministically blocked from external egress sinks.
            </p>
          </div>
          <div className="p-6 rounded-2xl bg-[#12151F] border border-slate-800 space-y-2">
            <GitBranch className="w-5 h-5 text-cyan-400" />
            <h3 className="font-semibold text-white">OWASP AgBOM &amp; TOFU Pinning</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Tracks every logical agent, tool, and MCP server SHA-256 hash—blocking silent schema overwrites and rug-pulls across pods.
            </p>
          </div>
          <div className="p-6 rounded-2xl bg-[#12151F] border border-slate-800 space-y-2">
            <Shield className="w-5 h-5 text-emerald-400" />
            <h3 className="font-semibold text-white">Cryptographic HITL &amp; Saga Rollback</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Pauses untrusted mutations for Slack/UI approval with HMAC-bound arguments and automatic Reverse-Lamport rollback on reject.
            </p>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-800/70 py-8 text-center text-xs text-slate-500">
        Causant v2.0 &middot; Apache-2.0 Core &middot; Metadata-Only Privacy Architecture (DPDP / EU AI Act / GDPR Ready)
      </footer>
    </div>
  );
}
