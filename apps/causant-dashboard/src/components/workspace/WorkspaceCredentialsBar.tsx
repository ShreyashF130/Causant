// apps/causant-dashboard/src/components/workspace/WorkspaceCredentialsBar.tsx
'use client';

import React, { useState } from 'react';
import { Copy, Check, Key, Shield, Radio, Terminal, ExternalLink, Code2, X, Eye, EyeOff } from 'lucide-react';
import Link from 'next/link';

interface WorkspaceCredentialsBarProps {
  orgSlug: string;
  workspaceSlug: string;
  workspaceId: string;
  apiKey: string;
  hasTraces: boolean;
  sessionCount?: number;
}

export function WorkspaceCredentialsBar({
  orgSlug,
  workspaceSlug,
  workspaceId,
  apiKey,
  hasTraces,
  sessionCount = 0,
}: WorkspaceCredentialsBarProps) {
  const [copiedWs, setCopiedWs] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);
  const [showCodeModal, setShowCodeModal] = useState(false);

  const copyWsId = () => {
    navigator.clipboard.writeText(workspaceId);
    setCopiedWs(true);
    setTimeout(() => setCopiedWs(false), 2000);
  };

  const copyApiKey = () => {
    navigator.clipboard.writeText(apiKey);
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 2000);
  };

  const pythonSnippet = `from causant import protect_agent

# 1-line Universal Protection (LangGraph, Google ADK, OpenAI, CrewAI, AutoGen)
protected_agent = protect_agent(
    agent_app,
    workspace_id="${workspaceId}",
    telemetry_url="http://127.0.0.1:8000/v1/telemetry/ingest"
)

result = protected_agent.invoke({"messages": [user_input]})`;

  return (
    <div className="w-full mb-6 rounded-2xl border border-white/10 bg-gradient-to-r from-[#0C0F1A] via-[#101426] to-[#0C0F1A] p-4 shadow-xl backdrop-blur-xl">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        {/* Left: Workspace Identity & Status */}
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-indigo-500/10 border border-indigo-500/20 text-indigo-400">
            <Key className="w-4 h-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-bold text-white tracking-wide">
                🔑 Workspace Connection Credentials
              </span>
              <span className="px-2 py-0.5 rounded-md bg-white/5 border border-white/10 text-[10px] font-mono text-cyan-300">
                {orgSlug} / {workspaceSlug}
              </span>
            </div>
            <p className="text-[11px] text-zinc-400 mt-0.5 font-mono">
              Cryptographically isolated tenant runtime • Zero cross-workspace data leakage
            </p>
          </div>
        </div>

        {/* Center: Live Credentials Pills */}
        <div className="flex flex-wrap items-center gap-2.5 font-mono text-xs">
          {/* Workspace ID */}
          <div className="flex items-center gap-1.5 bg-black/40 border border-white/10 rounded-xl px-3 py-1.5 text-zinc-300">
            <span className="text-[10px] text-zinc-500 uppercase tracking-wider font-semibold">
              Workspace ID:
            </span>
            <span suppressHydrationWarning className="text-white font-semibold text-[11px]">
              {workspaceId.slice(0, 8)}...{workspaceId.slice(-4)}
            </span>
            <button
              onClick={copyWsId}
              className="ml-1 p-1 rounded-md hover:bg-white/10 text-zinc-400 hover:text-white transition-all cursor-pointer"
              title="Copy full Workspace UUID"
            >
              {copiedWs ? (
                <Check className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
            </button>
          </div>

          {/* API Key */}
          <div className="flex items-center gap-1.5 bg-black/40 border border-white/10 rounded-xl px-3 py-1.5 text-zinc-300">
            <span className="text-[10px] text-zinc-500 uppercase tracking-wider font-semibold">
              API Key:
            </span>
            <span suppressHydrationWarning className="text-cyan-300 font-semibold text-[11px]">
              {apiKey.slice(0, 12)}...
            </span>
            <button
              onClick={copyApiKey}
              className="ml-1 p-1 rounded-md hover:bg-white/10 text-zinc-400 hover:text-white transition-all cursor-pointer"
              title="Copy live API Key"
            >
              {copiedKey ? (
                <Check className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
            </button>
          </div>

          {/* Status Badge */}
          <div
            className={`flex items-center gap-2 px-3 py-1.5 rounded-xl border text-[11px] font-semibold ${
              hasTraces
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
            }`}
          >
            <Radio
              className={`w-3.5 h-3.5 ${
                hasTraces ? 'text-emerald-400' : 'animate-pulse text-amber-400'
              }`}
            />
            <span>
              {hasTraces
                ? `Active Ingestion (${sessionCount} Sessions)`
                : 'Waiting for Traces (Live Polling)'}
            </span>
          </div>

          {/* Quick Snippet Button */}
          <button
            onClick={() => setShowCodeModal(!showCodeModal)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-indigo-600/20 hover:bg-indigo-600/30 border border-indigo-500/30 text-indigo-300 hover:text-white transition-all cursor-pointer"
          >
            <Code2 className="w-3.5 h-3.5" />
            <span>Python Quickstart</span>
          </button>
        </div>
      </div>

      {/* Expandable Quickstart Snippet */}
      {showCodeModal && (
        <div className="mt-4 pt-4 border-t border-white/10">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-mono font-bold text-zinc-300 flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-indigo-400" />
              1-Line Integration for {orgSlug} / {workspaceSlug}
            </span>
            <button
              onClick={() => {
                navigator.clipboard.writeText(pythonSnippet);
                setCopiedWs(true);
                setTimeout(() => setCopiedWs(false), 2000);
              }}
              className="text-xs font-mono text-cyan-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer"
            >
              <Copy className="w-3 h-3" />
              <span>Copy Code</span>
            </button>
          </div>
          <pre className="p-3 rounded-xl bg-black/60 border border-white/10 font-mono text-xs text-zinc-200 overflow-x-auto leading-relaxed">
            {pythonSnippet}
          </pre>
        </div>
      )}
    </div>
  );
}

interface WorkspaceCredentialsModalButtonProps {
  orgSlug: string;
  workspaceSlug: string;
  workspaceId: string;
  apiKey: string;
  className?: string;
}

export function WorkspaceCredentialsModalButton({
  orgSlug,
  workspaceSlug,
  workspaceId,
  apiKey,
  className = '',
}: WorkspaceCredentialsModalButtonProps) {
  const [isOpen, setIsOpen] = useState(false);
  const [copiedWs, setCopiedWs] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedSnippet, setCopiedSnippet] = useState(false);
  const [showKey, setShowKey] = useState(false);

  const pythonSnippet = `from causant import protect_agent

# 1-line Universal Protection (LangGraph, Google ADK, OpenAI, CrewAI, AutoGen)
protected_agent = protect_agent(
    agent_app,
    workspace_id="${workspaceId}",
    telemetry_url="http://127.0.0.1:8000/v1/telemetry/ingest"
)

result = protected_agent.invoke({"messages": [user_input]})`;

  const copyWsId = () => {
    navigator.clipboard.writeText(workspaceId);
    setCopiedWs(true);
    setTimeout(() => setCopiedWs(false), 2000);
  };

  const copyApiKey = () => {
    navigator.clipboard.writeText(apiKey);
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 2000);
  };

  const copySnippet = () => {
    navigator.clipboard.writeText(pythonSnippet);
    setCopiedSnippet(true);
    setTimeout(() => setCopiedSnippet(false), 2000);
  };

  return (
    <>
      <button
        onClick={() => setIsOpen(true)}
        className={`px-3 py-1.5 rounded-xl border border-indigo-500/30 bg-indigo-500/10 hover:bg-indigo-500/20 text-xs font-mono font-semibold text-indigo-300 hover:text-white flex items-center gap-1.5 transition-all shadow-[0_0_12px_rgba(99,102,241,0.15)] cursor-pointer ${className}`}
        title="View Workspace ID and Integration API Keys"
      >
        <Key className="w-3.5 h-3.5 text-cyan-400" />
        <span>🔑 Setup / API Keys</span>
      </button>

      {isOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md animate-in fade-in duration-200">
          <div
            className="w-full max-w-xl rounded-2xl border border-white/10 bg-[#0B0E17] shadow-2xl overflow-hidden font-mono"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div className="px-5 py-4 border-b border-white/10 flex items-center justify-between bg-black/40">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-xl bg-indigo-500/15 border border-indigo-500/30 text-indigo-400">
                  <Key className="w-4 h-4 text-cyan-400" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-white tracking-wide">
                    Workspace Connection Credentials
                  </h3>
                  <div className="text-[11px] text-zinc-400 flex items-center gap-2 mt-0.5">
                    <span>Tenant:</span>
                    <span className="px-1.5 py-0.2 rounded bg-white/5 border border-white/10 text-cyan-300 font-bold">
                      {orgSlug} / {workspaceSlug}
                    </span>
                  </div>
                </div>
              </div>

              <button
                onClick={() => setIsOpen(false)}
                className="p-1.5 rounded-lg border border-white/10 hover:bg-white/10 text-zinc-400 hover:text-white transition-colors cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Modal Content */}
            <div className="p-5 space-y-4 text-xs">
              {/* Workspace ID Field */}
              <div className="p-3 rounded-xl bg-black/50 border border-white/10 space-y-1.5">
                <div className="flex items-center justify-between text-[10px] text-zinc-400 font-bold uppercase tracking-wider">
                  <span>Workspace ID (UUID)</span>
                  <span className="text-zinc-500 lowercase">pass as workspace_id</span>
                </div>
                <div className="flex items-center justify-between gap-2 bg-black/60 px-3 py-2 rounded-lg border border-white/5">
                  <span className="text-white font-mono text-xs select-all truncate">
                    {workspaceId}
                  </span>
                  <button
                    onClick={copyWsId}
                    className="p-1 rounded hover:bg-white/10 text-zinc-400 hover:text-white transition-colors cursor-pointer shrink-0"
                    title="Copy Workspace UUID"
                  >
                    {copiedWs ? (
                      <Check className="w-4 h-4 text-emerald-400" />
                    ) : (
                      <Copy className="w-4 h-4" />
                    )}
                  </button>
                </div>
              </div>

              {/* API Key Field */}
              <div className="p-3 rounded-xl bg-black/50 border border-white/10 space-y-1.5">
                <div className="flex items-center justify-between text-[10px] text-zinc-400 font-bold uppercase tracking-wider">
                  <span>API Key</span>
                  <button
                    onClick={() => setShowKey(!showKey)}
                    className="text-zinc-500 hover:text-white text-[10px] lowercase flex items-center gap-1 cursor-pointer"
                  >
                    {showKey ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                    <span>{showKey ? 'hide' : 'reveal'}</span>
                  </button>
                </div>
                <div className="flex items-center justify-between gap-2 bg-black/60 px-3 py-2 rounded-lg border border-white/5">
                  <span className="text-cyan-300 font-mono text-xs select-all truncate">
                    {showKey ? apiKey : `${apiKey.slice(0, 10)}••••••••••••••••••••••••`}
                  </span>
                  <button
                    onClick={copyApiKey}
                    className="p-1 rounded hover:bg-white/10 text-zinc-400 hover:text-white transition-colors cursor-pointer shrink-0"
                    title="Copy API Key"
                  >
                    {copiedKey ? (
                      <Check className="w-4 h-4 text-emerald-400" />
                    ) : (
                      <Copy className="w-4 h-4" />
                    )}
                  </button>
                </div>
              </div>

              {/* Python Snippet Box */}
              <div className="p-3 rounded-xl bg-black/50 border border-white/10 space-y-2">
                <div className="flex items-center justify-between text-[10px] text-zinc-400 font-bold uppercase tracking-wider">
                  <span className="flex items-center gap-1.5 text-indigo-400">
                    <Terminal className="w-3.5 h-3.5" /> 1-Line Universal Protection Snippet
                  </span>
                  <button
                    onClick={copySnippet}
                    className="text-cyan-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer"
                  >
                    {copiedSnippet ? (
                      <>
                        <Check className="w-3 h-3 text-emerald-400" />
                        <span className="text-emerald-400">Copied!</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="p-3 rounded-lg bg-black/80 border border-white/5 text-[11px] text-zinc-300 overflow-x-auto leading-relaxed">
                  {pythonSnippet}
                </pre>
              </div>
            </div>

            {/* Modal Footer */}
            <div className="px-5 py-3 border-t border-white/10 bg-black/40 flex items-center justify-between text-xs">
              <Link
                href="/docs"
                className="text-indigo-400 hover:text-indigo-300 flex items-center gap-1 hover:underline"
              >
                <span>Read Full Integration Docs</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </Link>
              <button
                onClick={() => setIsOpen(false)}
                className="px-4 py-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-white font-medium transition-colors cursor-pointer"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

interface WorkspaceEmptyStateProps {
  orgSlug: string;
  workspaceSlug: string;
  workspaceId: string;
  onRefresh?: () => void;
  isRefreshing?: boolean;
}

export function WorkspaceEmptyState({
  orgSlug,
  workspaceSlug,
  workspaceId,
  onRefresh,
  isRefreshing = false,
}: WorkspaceEmptyStateProps) {
  const [copied, setCopied] = useState(false);

  const snippet = `from causant import protect_agent

# Wrap any agent (LangGraph, Google ADK, OpenAI, CrewAI, AutoGen)
protected_agent = protect_agent(
    agent_app,
    workspace_id="${workspaceId}",
    telemetry_url="http://127.0.0.1:8000/v1/telemetry/ingest"
)

# Run workflow — live threat-graph and provenance will appear automatically
result = protected_agent.invoke({"messages": [user_input]})`;

  const copyCode = () => {
    navigator.clipboard.writeText(snippet);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="w-full my-8 p-8 rounded-3xl border border-white/10 bg-gradient-to-b from-[#0D101C] via-[#090A0F] to-[#07090F] shadow-2xl flex flex-col items-center text-center">
      {/* Pulse Beacon Icon */}
      <div className="relative mb-5">
        <div className="w-16 h-16 rounded-2xl bg-indigo-500/10 border border-indigo-500/30 flex items-center justify-center text-indigo-400 shadow-[0_0_30px_rgba(99,102,241,0.25)]">
          <Radio className="w-8 h-8 animate-pulse text-cyan-400" />
        </div>
        <div className="absolute -top-1 -right-1 w-3.5 h-3.5 rounded-full bg-cyan-400 animate-ping" />
      </div>

      {/* Heading */}
      <h2 className="text-lg font-bold text-white tracking-wide">
        📡 Waiting for First Agent Trace in <span className="text-cyan-400">{orgSlug} / {workspaceSlug}</span>
      </h2>
      <p className="text-xs text-zinc-400 max-w-xl mt-2 leading-relaxed">
        Causant is actively listening on <code className="text-indigo-300 bg-white/5 px-1.5 py-0.5 rounded">http://127.0.0.1:8000/v1/telemetry/ingest</code>.
        Execute your agent with the snippet below and this feed will automatically spring to life in real time.
      </p>

      {/* Copyable Code Box */}
      <div className="w-full max-w-2xl mt-6 rounded-2xl border border-white/10 bg-black/70 overflow-hidden text-left shadow-2xl">
        <div className="flex items-center justify-between px-4 py-2.5 bg-[#121626] border-b border-white/10 text-xs font-mono">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400" />
            <span className="text-zinc-300 font-semibold">integrate_causant.py</span>
          </div>
          <button
            onClick={copyCode}
            className="flex items-center gap-1.5 px-3 py-1 rounded-lg bg-indigo-600/30 hover:bg-indigo-600/50 border border-indigo-500/30 text-indigo-200 text-xs font-mono transition-all cursor-pointer"
          >
            {copied ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-400" />
                <span className="text-emerald-300">Copied!</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" />
                <span>Copy Snippet</span>
              </>
            )}
          </button>
        </div>
        <pre className="p-4 font-mono text-xs text-zinc-300 overflow-x-auto leading-relaxed">
          {snippet}
        </pre>
      </div>

      {/* Framework Support Badges */}
      <div className="flex flex-wrap items-center justify-center gap-2 mt-6">
        <span className="text-[11px] font-mono text-zinc-500 mr-2">Supported Frameworks:</span>
        <span className="px-2.5 py-1 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-300 text-[11px] font-mono font-medium">
          🦜 LangGraph
        </span>
        <span className="px-2.5 py-1 rounded-lg bg-blue-500/10 border border-blue-500/20 text-blue-300 text-[11px] font-mono font-medium">
          🔵 Google ADK
        </span>
        <span className="px-2.5 py-1 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-300 text-[11px] font-mono font-medium">
          ⚡ OpenAI Agents SDK
        </span>
        <span className="px-2.5 py-1 rounded-lg bg-amber-500/10 border border-amber-500/20 text-amber-300 text-[11px] font-mono font-medium">
          🚀 CrewAI
        </span>
        <span className="px-2.5 py-1 rounded-lg bg-purple-500/10 border border-purple-500/20 text-purple-300 text-[11px] font-mono font-medium">
          🟣 AutoGen
        </span>
      </div>

      {/* Live Polling Beacon Footer */}
      <div className="flex items-center gap-2 mt-6 text-xs font-mono text-zinc-400">
        <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse" />
        <span>Live Polling Active (re-checking every 3s)...</span>
        {onRefresh && (
          <button
            onClick={onRefresh}
            disabled={isRefreshing}
            className="ml-3 text-indigo-400 hover:text-indigo-300 underline cursor-pointer"
          >
            {isRefreshing ? 'Checking now...' : 'Check now'}
          </button>
        )}
      </div>
    </div>
  );
}

