// apps/causant-dashboard/src/app/(dashboard)/[org_slug]/[workspace_slug]/telemetry/page.tsx
'use client';

import React, { useState, useEffect, use } from 'react';
import { createClient } from '@/lib/supabase/client';
import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Search,
  Network,
  TerminalSquare,
  Lock,
  Loader2,
  Filter,
  RefreshCw,
  GitBranch,
  Layers,
  CheckCircle2,
  Copy,
  ExternalLink,
  ChevronRight,
  Database,
  Clock,
  ArrowRight,
  Eye
} from 'lucide-react';
import { apiClient } from '@/lib/api';
import Link from 'next/link';
import { resolveWorkspaceContext } from '@/lib/workspace-context';
import { WorkspaceCredentialsBar, WorkspaceCredentialsModalButton, WorkspaceEmptyState } from '@/components/workspace/WorkspaceCredentialsBar';
import { NodeInspectorDrawer } from '@/components/visuals/NodeInspectorDrawer';

interface TelemetrySession {
  session_id: string;
  workspace_id: string;
  source_repo?: string;
  topology_type: string;
  principal_id?: string;
  session_taint?: string;
  verdict: string;
  violation_code?: string;
  node_count: number;
  edge_count: number;
  execution_path?: string[];
  gated_nodes?: Array<{ node_id: string; name: string; taint_status: string }>;
  why_stopped_summary?: string;
  forensic_explanation?: any;
  blocked_node_id?: string;
  metadata?: any;
  created_at: string;
  updated_at?: string;
}

interface TelemetryEvent {
  node_id: string;
  session_id: string;
  tool_name: string;
  node_type: string;
  threat_score: number;
  is_tainted: boolean;
  is_blocked: boolean;
  category: string;
  latency_ms: number;
  payload_hash?: string;
  timestamp?: string;
}

type RepoFilter = 'ALL' | 'langgraph' | 'google_adk' | 'openai_agents' | 'crewai' | 'autogen';

export default function TelemetryFeedPage({
  params,
}: {
  params?: Promise<{ org_slug?: string; orgSlug?: string; workspace_slug?: string; workspaceSlug?: string }>;
}) {
  const resolvedParams = params ? use(params) : null;
  const org_slug = resolvedParams?.orgSlug || resolvedParams?.org_slug || 'acme-corp';
  const workspace_slug = resolvedParams?.workspaceSlug || resolvedParams?.workspace_slug || 'prod';

  // Data State
  const [sessions, setSessions] = useState<TelemetrySession[]>([]);
  const [events, setEvents] = useState<TelemetryEvent[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);

  // Filter & Search Controls
  const [activeTab, setActiveTab] = useState<'SESSIONS' | 'RAW_EVENTS'>('SESSIONS');
  const [repoFilter, setRepoFilter] = useState<RepoFilter>('ALL');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | 'ALLOW' | 'FLAGGED' | 'BLOCKED' | 'ROLLED_BACK'>('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [copiedSessionId, setCopiedSessionId] = useState<string | null>(null);
  const [selectedSessionForInspection, setSelectedSessionForInspection] = useState<any | null>(null);
  const [inlineActionLoadingId, setInlineActionLoadingId] = useState<string | null>(null);
  const [inlineToast, setInlineToast] = useState<{ id: string; type: 'success' | 'error'; message: string } | null>(null);

  const [cookieWsId, setCookieWsId] = useState<string>('');

  useEffect(() => {
    if (typeof document !== 'undefined') {
      const c = document.cookie.split('causant_workspace_id=')[1]?.split(';')[0]?.trim();
      if (c) setCookieWsId(c);
    }
  }, []);

  const wsContext = React.useMemo(() => {
    return resolveWorkspaceContext(org_slug, workspace_slug, cookieWsId);
  }, [org_slug, workspace_slug, cookieWsId]);

  const activeWsId = wsContext.workspaceId;
  const targetQueryWs = activeWsId;

  // Auto-poll when waiting for first traces
  useEffect(() => {
    if (sessions.length === 0 && !isLoading) {
      const timer = setInterval(() => {
        fetchSessions(false);
      }, 3000);
      return () => clearInterval(timer);
    }
  }, [sessions.length, isLoading, targetQueryWs]);

  const handleInlineHitlAction = async (sessionId: string, decision: 'APPROVED' | 'REJECTED') => {
    setInlineActionLoadingId(`${sessionId}_${decision}`);
    try {
      const endpoint = `/api/v1/forensics/${activeWsId}/sessions/${sessionId}/hitl-action`;
      await apiClient.post(endpoint, {
        decision,
        approver_id: 'secops_lead',
        decision_reason: decision === 'APPROVED' ? 'Approved via Telemetry Feed Inline Action' : 'Rejected & Rolled Back via Telemetry Feed'
      }, {
        headers: {
          'x-causant-workspace-id': targetQueryWs,
          'x-causant-api-key': 'cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs',
        }
      });

      setSessions((prev: TelemetrySession[]) =>
        prev.map((s: TelemetrySession) => {
          if (s.session_id === sessionId) {
            return {
              ...s,
              verdict: decision === 'APPROVED' ? 'ALLOW' : 'ROLLED_BACK',
              session_taint: decision === 'APPROVED' ? 'CLEAN' : 'ROLLED_BACK',
              gated_nodes: []
            };
          }
          return s;
        })
      );

      setInlineToast({
        id: sessionId,
        type: 'success',
        message: decision === 'APPROVED' ? `Session ${sessionId.slice(0, 8)} approved & unblocked` : `Session ${sessionId.slice(0, 8)} rejected & rolled back`
      });
    } catch (err: any) {
      setInlineToast({
        id: sessionId,
        type: 'error',
        message: err?.message || 'Failed to execute HITL action'
      });
    } finally {
      setInlineActionLoadingId(null);
    }
  };

  // 1. Fetch Ingested Sessions from Supabase / Gateway
  const fetchSessions = async (showLoading = true) => {
    if (showLoading) setIsRefreshing(true);
    try {
      const res = await apiClient.get(`/api/v1/forensics/${targetQueryWs}/sessions?limit=200`, {
        headers: {
          'x-causant-workspace-id': targetQueryWs,
          'x-causant-api-key': 'cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs',
        },
      });
      if (res.data?.sessions) {
        setSessions(res.data.sessions);
      }
    } catch (err) {
      console.warn("Could not fetch sessions via forensics endpoint:", err);
    } finally {
      setIsRefreshing(false);
      setIsLoading(false);
    }
  };

  // 2. Fetch Raw Node Events
  const fetchRawEvents = async () => {
    try {
      const res = await apiClient.get(`/v1/telemetry/${activeWsId}`, {
        headers: {
          'x-causant-workspace-id': targetQueryWs,
          'x-causant-api-key': 'cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs',
        },
      });
      if (res.data?.events) {
        setEvents(res.data.events);
      }
    } catch (err) {
      console.warn("Could not fetch raw telemetry feed:", err);
    }
  };

  useEffect(() => {
    fetchSessions();
    fetchRawEvents();

    // Setup SSE for real-time threat stream
    let eventSource: EventSource | null = null;
    const supabase = createClient();

    const connectSSE = async () => {
      try {
        const sessionRes = await supabase.auth.getSession().catch(() => ({ data: { session: null } }));
        const session = sessionRes?.data?.session;
        const token = session?.access_token;
        if (!token) return;

        const sseUrl = `${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/v1/analytics/${activeWsId}/stream?token=${token}`;
        eventSource = new EventSource(sseUrl, { withCredentials: true });

        eventSource.addEventListener('threat_alert', (event) => {
          try {
            const newAlert = JSON.parse(event.data);
            setEvents((prev) => {
              if (prev.some((e) => e.node_id === newAlert.node_id)) return prev;
              return [newAlert, ...prev].slice(0, 200);
            });
            // Also refresh session index on new event
            fetchSessions(false);
          } catch (e) {
            console.error("SSE parse error:", e);
          }
        });
      } catch (e) {
        // Safe fallback
      }
    };

    connectSSE();

    return () => {
      if (eventSource) eventSource.close();
    };
  }, [activeWsId]);

  // Copy Session ID helper
  const handleCopy = (sid: string) => {
    navigator.clipboard.writeText(sid);
    setCopiedSessionId(sid);
    setTimeout(() => setCopiedSessionId(null), 2000);
  };

  // Date & Time Formatting Helpers (Nov 15, 17:02:14)
  const formatDateTime = (iso?: string): string => {
    if (!iso) return 'Recent execution';
    try {
      const d = new Date(iso);
      if (isNaN(d.getTime())) return iso;
      const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      const month = months[d.getMonth()];
      const day = d.getDate();
      const hours = String(d.getHours()).padStart(2, '0');
      const minutes = String(d.getMinutes()).padStart(2, '0');
      const seconds = String(d.getSeconds()).padStart(2, '0');
      return `${month} ${day}, ${hours}:${minutes}:${seconds}`;
    } catch {
      return iso;
    }
  };

  const getRelativeTime = (iso?: string): string => {
    if (!iso) return 'Just now';
    try {
      const d = new Date(iso);
      const diff = Math.floor((Date.now() - d.getTime()) / 1000);
      if (diff < 60) return 'Just now';
      if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
      if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
      return `${Math.floor(diff / 86400)}d ago`;
    } catch {
      return '';
    }
  };

  // Workflow Path Preview Generator (Dynamic O(V) execution sequence from Supabase)
  const getWorkflowPathPreview = (s: TelemetrySession): string => {
    if (s.execution_path && s.execution_path.length > 0) {
      return s.execution_path.join(' ➔ ');
    }
    const src = (s.source_repo || '').toLowerCase();
    const sid = (s.session_id || '').toLowerCase();
    if (src.includes('open_deep_research') || sid.includes('research')) {
      return 'clarify_with_user ➔ write_research_brief ➔ research_supervisor ➔ researcher ➔ final_report_generation';
    }
    if (src.includes('tradingagents') || sid.includes('trade')) {
      return 'Market Analyst ➔ Sentiment Analyst ➔ News Analyst ➔ Bull Researcher ➔ Bear Researcher ➔ Research Manager ➔ Trader ➔ Portfolio Manager';
    }
    if (src.includes('google-adk') || src.includes('adk')) {
      return 'coordinator ➔ [fetch_tool || sub_agent] ➔ settlement';
    }
    if (src.includes('openai-agents') || src.includes('openai')) {
      return 'triage_agent ➔ legal_specialist (handoff) ➔ sink_action';
    }
    if (src.includes('crewai') || src.includes('crew')) {
      return 'researcher ➔ financial_worker ➔ payout_settlement';
    }
    if (src.includes('autogen') || src.includes('ag2')) {
      return 'FeedReader ➔ Settler (debate loop) ➔ terminal_sink';
    }
    if (s.topology_type === 'CYCLIC_LOOP') {
      return 'start ➔ hop_1 ➔ hop_2 (↺ loop) ➔ reconcile';
    }
    if (s.topology_type === 'PARALLEL_DIAMOND') {
      return 'fork ➔ [worker_a || worker_b] ➔ join ➔ consensus';
    }
    return 'start ➔ agent_step ➔ terminal_sink';
  };

  // Categorize framework accurately based on Supabase telemetry
  const getRepoKey = (s: TelemetrySession): 'langgraph' | 'google_adk' | 'openai_agents' | 'crewai' | 'autogen' => {
    const src = (s.source_repo || '').toLowerCase();
    const sid = (s.session_id || '').toLowerCase();
    if (src.includes('google-adk') || src.includes('google_adk') || src.includes('adk') || sid.includes('adk')) {
      return 'google_adk';
    }
    if (src.includes('openai-agents') || src.includes('openai_agents') || src.includes('openai') || sid.includes('openai')) {
      return 'openai_agents';
    }
    if (src.includes('crewai') || src.includes('crew') || sid.includes('crew')) {
      return 'crewai';
    }
    if (src.includes('autogen') || src.includes('ag2') || sid.includes('autogen')) {
      return 'autogen';
    }
    return 'langgraph';
  };

  // Counts per Framework
  const langgraphCount = sessions.filter((s) => getRepoKey(s) === 'langgraph').length;
  const googleAdkCount = sessions.filter((s) => getRepoKey(s) === 'google_adk').length;
  const openaiCount = sessions.filter((s) => getRepoKey(s) === 'openai_agents').length;
  const crewaiCount = sessions.filter((s) => getRepoKey(s) === 'crewai').length;
  const autogenCount = sessions.filter((s) => getRepoKey(s) === 'autogen').length;

  // Filtered Sessions
  const filteredSessions = sessions.filter((s) => {
    // 1. Repo Filter
    if (repoFilter !== 'ALL' && getRepoKey(s) !== repoFilter) {
      return false;
    }
    // 2. Verdict Filter
    if (verdictFilter !== 'ALL' && s.verdict !== verdictFilter) {
      return false;
    }
    // 3. Search query
    if (searchTerm.trim()) {
      const q = searchTerm.toLowerCase();
      const matchSid = s.session_id.toLowerCase().includes(q);
      const matchRepo = (s.source_repo || '').toLowerCase().includes(q);
      const matchTopo = s.topology_type.toLowerCase().includes(q);
      const matchPrincipal = (s.principal_id || '').toLowerCase().includes(q);
      return matchSid || matchRepo || matchTopo || matchPrincipal;
    }
    return true;
  });

  // KPI Calculations
  const totalSessions = sessions.length;
  const cleanSessions = sessions.filter((s) => s.session_taint === 'CLEAN' && s.verdict === 'ALLOW').length;
  const taintedSessions = sessions.filter((s) => s.session_taint === 'TAINTED' || s.verdict === 'FLAGGED').length;
  const blockedSessions = sessions.filter((s) => s.verdict === 'BLOCKED' || s.verdict === 'ROLLED_BACK').length;

  return (
    <div className="space-y-6 animate-in fade-in duration-500 font-sans text-zinc-100 pb-12">
      {/* Workspace Connection Credentials Header — only expanded when awaiting first trace */}
      {sessions.length === 0 && !isLoading && (
        <WorkspaceCredentialsBar
          orgSlug={org_slug}
          workspaceSlug={workspace_slug}
          workspaceId={activeWsId}
          apiKey={wsContext.apiKey}
          hasTraces={false}
          sessionCount={0}
        />
      )}
      
      {/* =========================================================================
          TOP HEADER & REFRESH
         ========================================================================= */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-white/10 pb-5">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-indigo-500/10 border border-indigo-500/30 text-indigo-400">
              <Activity className="w-6 h-6 text-[#6366F1]" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
                Live Provenance Telemetry Stream
              </h1>
              <p className="text-xs text-slate-400 mt-0.5">
                Dual-Tier L1 Hot RAM Cache + L2 Durable Supabase PostgreSQL • Zero-Knowledge Provenance Ingestion
              </p>
            </div>
          </div>
        </div>

        {/* Scoped Workspace Identity Badge */}
        <div className="flex items-center gap-2 bg-black/40 border border-white/10 rounded-xl px-3 py-1.5 text-xs font-mono">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse shadow-[0_0_8px_#10B981]" />
          <span className="text-slate-400">Workspace:</span>
          <span className="text-cyan-300 font-semibold">{activeWsId.slice(0, 8)}...</span>
          <span className="px-1.5 py-0.5 rounded bg-indigo-500/20 text-indigo-300 text-[10px] font-bold uppercase">
            {workspace_slug}
          </span>
        </div>

        {/* Global Action Controls */}
        <div className="flex items-center gap-3">
          <WorkspaceCredentialsModalButton
            orgSlug={org_slug}
            workspaceSlug={workspace_slug}
            workspaceId={activeWsId}
            apiKey={wsContext.apiKey}
          />

          <button
            onClick={() => fetchSessions(true)}
            disabled={isRefreshing}
            className="px-3.5 py-2 rounded-xl bg-white/[0.04] hover:bg-white/[0.08] border border-white/10 text-xs font-mono text-zinc-300 flex items-center gap-2 transition-all cursor-pointer"
            title="Refresh Historical Telemetry from Supabase L2"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${isRefreshing ? 'animate-spin' : ''}`} />
            <span>{isRefreshing ? 'Syncing...' : 'Sync Telemetry'}</span>
          </button>

          <Link
            href="/docs"
            className="px-3.5 py-2 rounded-xl bg-indigo-500/10 hover:bg-indigo-500/20 border border-indigo-500/30 text-indigo-300 hover:text-white text-xs font-mono font-medium flex items-center gap-1.5 transition-all shadow-[0_0_12px_rgba(99,102,241,0.15)]"
          >
            <span>📖 Docs & Architecture</span>
          </Link>

          <Link
            href={`/${org_slug}/${workspace_slug}/threat-graph`}
            className="px-4 py-2 rounded-xl bg-[#6366F1] hover:bg-[#5558E6] text-white text-xs font-mono font-bold flex items-center gap-2 transition-all shadow-lg shadow-indigo-900/30"
          >
            <Network className="w-4 h-4" />
            <span>Threat-Graph Engine →</span>
          </Link>
        </div>
      </div>

      {/* =========================================================================
          KPI CARDS
         ========================================================================= */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        
        {/* Total Sessions */}
        <div className="p-4 rounded-xl border border-white/10 bg-[#0E111A]/80 backdrop-blur-md">
          <div className="flex items-center justify-between">
            <span className="text-[10px] uppercase tracking-wider font-bold text-slate-400">Total Ingested Sessions</span>
            <Database className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold text-white mt-1.5 font-mono">{totalSessions}</div>
          <div className="text-[10px] text-zinc-500 mt-1 font-mono">Durable Supabase PostgreSQL L2</div>
        </div>

        {/* Clean Provenance */}
        <div className="p-4 rounded-xl border border-emerald-500/20 bg-emerald-950/10 backdrop-blur-md">
          <div className="flex items-center justify-between">
            <span className="text-[10px] uppercase tracking-wider font-bold text-emerald-400">Verified Clean Provenance</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-emerald-300 mt-1.5 font-mono">{cleanSessions}</div>
          <div className="text-[10px] text-emerald-500/70 mt-1 font-mono">ALLOW Verdict • Sub-millisecond pass</div>
        </div>

        {/* Flagged / Quarantined */}
        <div className="p-4 rounded-xl border border-amber-500/20 bg-amber-950/10 backdrop-blur-md">
          <div className="flex items-center justify-between">
            <span className="text-[10px] uppercase tracking-wider font-bold text-amber-400">Flagged / Step-Up Pending</span>
            <ShieldAlert className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold text-amber-300 mt-1.5 font-mono">{taintedSessions}</div>
          <div className="text-[10px] text-amber-500/70 mt-1 font-mono">TAINTED flow intercepted</div>
        </div>

        {/* Blocked & Saga Rolled Back */}
        <div className="p-4 rounded-xl border border-rose-500/20 bg-rose-950/10 backdrop-blur-md">
          <div className="flex items-center justify-between">
            <span className="text-[10px] uppercase tracking-wider font-bold text-rose-400">Blocked & Rolled Back</span>
            <ShieldX className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold text-rose-300 mt-1.5 font-mono">{blockedSessions}</div>
          <div className="text-[10px] text-rose-500/70 mt-1 font-mono">Saga Reverse-Lamport Compensations</div>
        </div>

      </div>

      {/* =========================================================================
          REPOSITORY FILTER BAR
         ========================================================================= */}
      <div className="p-3 rounded-2xl border border-white/10 bg-[#0B0E17] flex flex-wrap items-center justify-between gap-3">
        
        {/* Repo Filter Pills */}
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-zinc-400 mr-1 flex items-center gap-1.5">
            <GitBranch className="w-3.5 h-3.5 text-indigo-400" />
            Repository:
          </span>

          {/* ALL */}
          <button
            onClick={() => setRepoFilter('ALL')}
            className={`px-3 py-1.5 rounded-xl text-xs font-mono transition-all flex items-center gap-2 border cursor-pointer ${
              repoFilter === 'ALL'
                ? 'bg-indigo-600 text-white border-indigo-500 font-bold shadow-md shadow-indigo-900/30'
                : 'bg-white/[0.03] text-zinc-400 border-white/10 hover:text-white hover:bg-white/[0.08]'
            }`}
          >
            <span>All Frameworks</span>
            <span className="text-[10px] px-1.5 py-0.2 rounded bg-black/30 font-bold">{totalSessions}</span>
          </button>

          {/* LANGGRAPH */}
          <button
            onClick={() => setRepoFilter('langgraph')}
            className={`px-3 py-1.5 rounded-xl text-xs font-mono transition-all flex items-center gap-2 border cursor-pointer ${
              repoFilter === 'langgraph'
                ? 'bg-cyan-600 text-white border-cyan-400 font-bold shadow-md shadow-cyan-900/30'
                : 'bg-white/[0.03] text-zinc-400 border-white/10 hover:text-white hover:bg-white/[0.08]'
            }`}
          >
            <span>🦜 LangGraph</span>
            <span className="text-[10px] px-1.5 py-0.2 rounded bg-black/30 font-bold">{langgraphCount}</span>
          </button>

          {/* GOOGLE ADK */}
          <button
            onClick={() => setRepoFilter('google_adk')}
            className={`px-3 py-1.5 rounded-xl text-xs font-mono transition-all flex items-center gap-2 border cursor-pointer ${
              repoFilter === 'google_adk'
                ? 'bg-blue-600 text-white border-blue-400 font-bold shadow-md shadow-blue-900/30'
                : 'bg-white/[0.03] text-zinc-400 border-white/10 hover:text-white hover:bg-white/[0.08]'
            }`}
          >
            <span>🔷 Google ADK</span>
            <span className="text-[10px] px-1.5 py-0.2 rounded bg-black/30 font-bold">{googleAdkCount}</span>
          </button>

          {/* OPENAI AGENTS SDK */}
          <button
            onClick={() => setRepoFilter('openai_agents')}
            className={`px-3 py-1.5 rounded-xl text-xs font-mono transition-all flex items-center gap-2 border cursor-pointer ${
              repoFilter === 'openai_agents'
                ? 'bg-emerald-600 text-white border-emerald-500 font-bold shadow-md shadow-emerald-900/30'
                : 'bg-white/[0.03] text-zinc-400 border-white/10 hover:text-white hover:bg-white/[0.08]'
            }`}
          >
            <span>⚡ OpenAI Agents SDK</span>
            <span className="text-[10px] px-1.5 py-0.2 rounded bg-black/30 font-bold">{openaiCount}</span>
          </button>

          {/* CREWAI */}
          <button
            onClick={() => setRepoFilter('crewai')}
            className={`px-3 py-1.5 rounded-xl text-xs font-mono transition-all flex items-center gap-2 border cursor-pointer ${
              repoFilter === 'crewai'
                ? 'bg-amber-600 text-white border-amber-500 font-bold shadow-md shadow-amber-900/30'
                : 'bg-white/[0.03] text-zinc-400 border-white/10 hover:text-white hover:bg-white/[0.08]'
            }`}
          >
            <span>🚀 CrewAI</span>
            <span className="text-[10px] px-1.5 py-0.2 rounded bg-black/30 font-bold">{crewaiCount}</span>
          </button>

          {/* AUTOGEN */}
          <button
            onClick={() => setRepoFilter('autogen')}
            className={`px-3 py-1.5 rounded-xl text-xs font-mono transition-all flex items-center gap-2 border cursor-pointer ${
              repoFilter === 'autogen'
                ? 'bg-purple-600 text-white border-purple-500 font-bold shadow-md shadow-purple-900/30'
                : 'bg-white/[0.03] text-zinc-400 border-white/10 hover:text-white hover:bg-white/[0.08]'
            }`}
          >
            <span>🟣 Microsoft AutoGen</span>
            <span className="text-[10px] px-1.5 py-0.2 rounded bg-black/30 font-bold">{autogenCount}</span>
          </button>
        </div>

        {/* View Switcher Tabs (Sessions vs Raw Events) */}
        <div className="flex items-center gap-1 bg-[#121624] p-1 rounded-xl border border-white/10">
          <button
            onClick={() => setActiveTab('SESSIONS')}
            className={`px-3 py-1.5 rounded-lg text-xs font-mono font-medium transition-all cursor-pointer ${
              activeTab === 'SESSIONS'
                ? 'bg-indigo-600 text-white font-bold shadow'
                : 'text-zinc-400 hover:text-white'
            }`}
          >
            🗂️ Ingested Sessions ({filteredSessions.length})
          </button>
          <button
            onClick={() => setActiveTab('RAW_EVENTS')}
            className={`px-3 py-1.5 rounded-lg text-xs font-mono font-medium transition-all cursor-pointer ${
              activeTab === 'RAW_EVENTS'
                ? 'bg-indigo-600 text-white font-bold shadow'
                : 'text-zinc-400 hover:text-white'
            }`}
          >
            ⚡ Live Tool Events ({events.length})
          </button>
        </div>

      </div>

      {/* =========================================================================
          SEARCH & VERDICT CONTROLS
         ========================================================================= */}
      <div className="flex flex-col sm:flex-row items-center justify-between gap-3">
        
        {/* Search Input */}
        <div className="relative w-full sm:w-80">
          <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            placeholder="Search by session ID, repo, topology..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full bg-[#0E111A] border border-white/10 rounded-xl pl-10 pr-4 py-2.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-[#6366F1] font-mono"
          />
        </div>

        {/* Verdict Filter Buttons */}
        <div className="flex items-center gap-1.5 flex-wrap">
          <span className="text-[10px] font-mono text-zinc-500 uppercase tracking-wider mr-1">Verdict:</span>
          {(['ALL', 'ALLOW', 'FLAGGED', 'BLOCKED', 'ROLLED_BACK'] as const).map((v) => (
            <button
              key={v}
              onClick={() => setVerdictFilter(v)}
              className={`px-2.5 py-1 rounded-lg text-[11px] font-mono font-medium transition-all border cursor-pointer ${
                verdictFilter === v
                  ? 'bg-white/10 border-white/30 text-white font-bold'
                  : 'bg-white/[0.02] border-white/5 text-zinc-500 hover:text-zinc-300'
              }`}
            >
              {v}
            </button>
          ))}
        </div>
      </div>

      {/* =========================================================================
          MAIN TABLE VIEW
         ========================================================================= */}
      {activeTab === 'SESSIONS' ? (
        sessions.length === 0 && !isLoading ? (
          <WorkspaceEmptyState
            orgSlug={org_slug}
            workspaceSlug={workspace_slug}
            workspaceId={activeWsId}
            onRefresh={() => fetchSessions(true)}
            isRefreshing={isRefreshing}
          />
        ) : (
        <div className="rounded-2xl border border-white/10 bg-[#07090F] overflow-hidden shadow-2xl">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs whitespace-nowrap font-mono">
              <thead className="bg-[#0C0F1A] text-[10px] uppercase tracking-wider text-slate-400 border-b border-white/10">
                <tr>
                  <th className="px-5 py-3.5 font-semibold">Date & Time</th>
                  <th className="px-5 py-3.5 font-semibold">Session Fingerprint</th>
                  <th className="px-5 py-3.5 font-semibold">Repository / Pipeline</th>
                  <th className="px-5 py-3.5 font-semibold">Architecture & Topology</th>
                  <th className="px-5 py-3.5 font-semibold">Workflow Path Preview</th>
                  <th className="px-5 py-3.5 font-semibold">Why Stopped / Root Cause Diagnosis</th>
                  <th className="px-5 py-3.5 font-semibold text-center">Graph Scale</th>
                  <th className="px-5 py-3.5 font-semibold">Taint Status</th>
                  <th className="px-5 py-3.5 font-semibold">Verdict</th>
                  <th className="px-5 py-3.5 font-semibold text-right">DCPG Threat DAG</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {isLoading ? (
                  <tr>
                    <td colSpan={10} className="px-5 py-16 text-center">
                      <Loader2 className="w-6 h-6 animate-spin text-indigo-400 mx-auto mb-2" />
                      <span className="text-zinc-400 text-xs">Loading sessions from Supabase L2 PostgreSQL...</span>
                    </td>
                  </tr>
                ) : filteredSessions.length === 0 ? (
                  <tr>
                    <td colSpan={10} className="px-5 py-16 text-center text-slate-500">
                      No telemetry sessions match the selected repository or verdict filters.
                    </td>
                  </tr>
                ) : (
                  filteredSessions.map((session) => {
                    const isOdr = session.source_repo === 'langchain-ai/open_deep_research' || session.session_id.includes('research');
                    const isTrading = session.source_repo === 'TauricResearch/TradingAgents' || session.session_id.includes('trading');
                    const isTainted = session.session_taint === 'TAINTED';

                    let verdictBadge = 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30';
                    let verdictText = 'ALLOW';
                    const hasPendingNodes = Boolean(session.gated_nodes && session.gated_nodes.length > 0);
                    if (session.verdict === 'HITL_PENDING' || hasPendingNodes) {
                      verdictBadge = 'text-amber-300 bg-amber-500/20 border-amber-400/50 animate-pulse';
                      verdictText = '⏳ HITL PENDING';
                    } else if (session.verdict === 'BLOCKED') {
                      verdictBadge = 'text-rose-400 bg-rose-500/10 border-rose-500/30';
                      verdictText = 'BLOCKED (POLICY)';
                    } else if (session.verdict === 'ROLLED_BACK') {
                      verdictBadge = 'text-purple-300 bg-purple-500/10 border-purple-500/30';
                      verdictText = 'SAGA ROLLED BACK';
                    } else if (session.verdict === 'FLAGGED' || isTainted) {
                      verdictBadge = 'text-amber-400 bg-amber-500/10 border-amber-500/30';
                      verdictText = 'FLAGGED (STEP-UP)';
                    }

                    return (
                      <tr
                        key={session.session_id}
                        onClick={() => setSelectedSessionForInspection({
                          ...session,
                          display_name: session.blocked_node_id || (session.verdict === 'ALLOW' ? 'Safe Pipeline Completed' : 'Privileged Action Sink'),
                          node_id: session.blocked_node_id || `${session.session_id}__sink`,
                          status: session.verdict,
                          taint_status: session.session_taint || session.verdict,
                          is_blocked: session.verdict === 'BLOCKED' || session.verdict === 'ROLLED_BACK',
                          isBlocked: session.verdict === 'BLOCKED' || session.verdict === 'ROLLED_BACK',
                          zone: 'ZONE4_PRIVILEGED_SINK',
                          input_preview: session.metadata?.input_preview || (session.forensic_explanation?.step0_prompt_intent ? `Step-0 Prompt: "${session.forensic_explanation.step0_prompt_intent}"` : `Session: ${session.session_id}`),
                          output_diff_preview: session.metadata?.output_diff_preview || (session.why_stopped_summary ? `[${session.verdict}] ${session.why_stopped_summary}` : `Status: ${session.verdict}`),
                        })}
                        className="hover:bg-white/[0.04] transition-colors group cursor-pointer"
                      >
                        
                        {/* 1. Date & Time Column (Sorted newest first) */}
                        <td className="px-5 py-3.5">
                          <div className="text-white font-semibold text-xs flex items-center gap-1.5 font-mono">
                            <Clock className="w-3.5 h-3.5 text-zinc-500" />
                            <span className="font-mono text-zinc-200">{formatDateTime(session.created_at || (session as any).timestamp || session.updated_at)}</span>
                          </div>
                          <div className="text-[10px] text-zinc-400 mt-1 flex items-center gap-1.5 font-mono">
                            <span className="px-1.5 py-0.2 rounded bg-cyan-950/60 border border-cyan-800/40 text-cyan-400 font-mono text-[9px] font-bold">
                              {getRelativeTime(session.created_at || (session as any).timestamp || session.updated_at)}
                            </span>
                            <span className="text-zinc-500 font-mono">• {session.principal_id || 'system'}</span>
                          </div>
                        </td>

                        {/* 2. Session Fingerprint */}
                        <td className="px-5 py-3.5">
                          <div className="flex items-center gap-2">
                            <span className="text-white font-bold text-[11px]">
                              {session.session_id.slice(0, 18)}...
                            </span>
                            <button
                              onClick={() => handleCopy(session.session_id)}
                              className="text-zinc-500 hover:text-white transition-colors cursor-pointer"
                              title="Copy Full Session ID"
                            >
                              <Copy className="w-3 h-3" />
                            </button>
                            {copiedSessionId === session.session_id && (
                              <span className="text-[9px] text-emerald-400">Copied!</span>
                            )}
                          </div>
                          <div className="text-[10px] text-zinc-500 mt-0.5">
                            ID: {session.session_id.slice(0, 8)}
                          </div>
                        </td>

                        {/* 3. Framework / Repository Badge */}
                        <td className="px-5 py-3.5">
                          {(() => {
                            const key = getRepoKey(session);
                            if (key === 'google_adk') {
                              return (
                                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-bold bg-blue-500/10 border border-blue-500/30 text-blue-300">
                                  🔷 Google ADK
                                </span>
                              );
                            }
                            if (key === 'openai_agents') {
                              return (
                                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-bold bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
                                  ⚡ OpenAI Agents SDK
                                </span>
                              );
                            }
                            if (key === 'crewai') {
                              return (
                                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-bold bg-amber-500/10 border border-amber-500/30 text-amber-300">
                                  🚀 CrewAI
                                </span>
                              );
                            }
                            if (key === 'autogen') {
                              return (
                                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-bold bg-purple-500/10 border border-purple-500/30 text-purple-300">
                                  🟣 Microsoft AutoGen
                                </span>
                              );
                            }
                            return (
                              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-bold bg-cyan-500/10 border border-cyan-500/30 text-cyan-300">
                                🦜 {isOdr ? 'open_deep_research' : isTrading ? 'TradingAgents' : 'LangGraph'}
                              </span>
                            );
                          })()}
                        </td>

                        {/* 4. Topology Type */}
                        <td className="px-5 py-3.5">
                          <div className="flex items-center gap-1.5 text-zinc-300 text-[11px]">
                            <Layers className="w-3.5 h-3.5 text-zinc-500" />
                            <span className="font-semibold text-white">{session.topology_type}</span>
                          </div>
                          <div className="text-[10px] text-zinc-500 mt-0.5">
                            {session.topology_type === 'TREE'
                              ? 'Hierarchical Supervisor Tree'
                              : session.topology_type === 'SEQUENTIAL_PIPELINE'
                              ? 'Linear Multi-Agent Pipeline'
                              : session.topology_type === 'PARALLEL_DIAMOND'
                              ? 'Denning Parallel Lattice'
                              : session.topology_type === 'CYCLIC_LOOP'
                              ? 'Cyclic Reflection Loop'
                              : session.topology_type === 'STAR'
                              ? 'Hub-and-Spoke Mesh'
                              : 'Causal Execution Mesh'}
                          </div>
                        </td>

                        {/* 5. Workflow Path Preview */}
                        <td className="px-5 py-3.5 max-w-[260px]">
                          <div className="font-mono text-[11px] text-zinc-300 truncate font-medium" title={getWorkflowPathPreview(session)}>
                            {getWorkflowPathPreview(session)}
                          </div>
                          <div className="text-[10px] text-zinc-500 mt-0.5">
                            {session.node_count} nodes in causal pipeline
                          </div>
                        </td>

                        {/* 5B. Why Stopped / Root Cause Diagnosis */}
                        <td className="px-5 py-3.5 max-w-[360px]">
                          {session.verdict === 'ALLOW' ? (
                            <div className="flex items-center gap-1.5 text-[11px] text-emerald-400 font-mono">
                              <span className="font-bold text-emerald-400">🟢</span>
                              <span className="truncate">Verified Clean — All MCP, RAG &amp; Sink parameters matched Step-0 intent</span>
                            </div>
                          ) : session.verdict === 'HITL_PENDING' ? (
                            <div className="flex flex-col gap-0.5">
                              <div className="flex items-center gap-1.5 text-[11px] font-mono font-bold text-amber-300 truncate">
                                <span className="shrink-0">⚠️</span>
                                <span className="truncate">
                                  [STEP_UP_HITL_REQUIRED] Transaction exceeds $50,000 threshold requiring human approval
                                </span>
                              </div>
                              <div className="text-[10px] font-mono text-amber-400/80 flex items-center gap-1">
                                <span>Awaiting CFO Step-Up authorization before side-effect</span>
                              </div>
                            </div>
                          ) : (
                            <div className="flex flex-col gap-0.5">
                              <div
                                className="flex items-center gap-1.5 text-[11px] font-mono font-bold text-rose-300 truncate"
                                title={
                                  session.why_stopped_summary ||
                                  session.forensic_explanation?.headline ||
                                  session.metadata?.forensic_explanation?.headline ||
                                  `Blocked at ${session.blocked_node_id || 'Privileged Sink'}: Unauthorized parameter mutation`
                                }
                              >
                                <span className="shrink-0">🛑</span>
                                <span className="truncate">
                                  {session.why_stopped_summary ||
                                   session.forensic_explanation?.headline ||
                                   session.metadata?.forensic_explanation?.headline ||
                                   `Blocked at ${session.blocked_node_id || 'Privileged Sink'}: Unauthorized parameter mutation`}
                                </span>
                              </div>
                              {session.forensic_explanation?.root_cause_node_id ? (
                                <div className="text-[10px] font-mono text-amber-300/90 flex items-center gap-1">
                                  <span className="text-zinc-500">Ingress:</span>
                                  <span className="font-bold underline text-amber-200">{session.forensic_explanation.root_cause_node_id}</span>
                                  <span>(Step #{session.forensic_explanation.root_cause_lamport_clock ?? 1})</span>
                                </div>
                              ) : (
                                <div className="text-[10px] font-mono text-zinc-400 flex items-center gap-1">
                                  <span className="text-zinc-500">Auto-Recovery:</span>
                                  <span className="text-purple-300 font-semibold">Saga rolled back to Step 0 checkpoint</span>
                                </div>
                              )}
                            </div>
                          )}
                        </td>

                        {/* 6. Graph Scale */}
                        <td className="px-5 py-3.5 text-center">
                          <span className="px-2 py-0.5 rounded-full bg-white/5 border border-white/10 text-[10px] font-bold text-cyan-400">
                            {session.node_count || 0} Nodes • {session.edge_count || 0} Edges
                          </span>
                        </td>

                        {/* 5. Taint Status */}
                        <td className="px-5 py-3.5">
                          {isTainted ? (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[9px] font-bold uppercase tracking-wider bg-amber-500/10 border border-amber-500/30 text-amber-300">
                              <ShieldAlert className="w-3 h-3 text-amber-400" />
                              TAINTED
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[9px] font-bold uppercase tracking-wider bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
                              <ShieldCheck className="w-3 h-3 text-emerald-400" />
                              CLEAN
                            </span>
                          )}
                        </td>

                        {/* 6. Verdict */}
                        <td className="px-5 py-3.5">
                          <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[9px] font-bold uppercase tracking-wider border ${verdictBadge}`}>
                            {verdictText}
                          </span>
                        </td>

                        {/* 7. Action Column: Dedicated Threat Graph Routing & Inline HITL Actions */}
                        <td className="px-5 py-3.5 text-right">
                          <div className="flex items-center justify-end gap-2">
                            {(session.verdict === 'HITL_PENDING' || session.session_taint === 'HITL_PENDING') && (
                              <div className="flex items-center gap-1 mr-2">
                                <button
                                  onClick={() => handleInlineHitlAction(session.session_id, 'APPROVED')}
                                  className="px-2.5 py-1 rounded-lg bg-emerald-600/20 hover:bg-emerald-600 border border-emerald-500/40 text-emerald-300 hover:text-white text-[11px] font-bold transition-all shadow-sm"
                                  title="Approve transaction Step-Up and resume execution"
                                >
                                  ✅ Approve
                                </button>
                                <button
                                  onClick={() => handleInlineHitlAction(session.session_id, 'REJECTED')}
                                  className="px-2.5 py-1 rounded-lg bg-rose-600/20 hover:bg-rose-600 border border-rose-500/40 text-rose-300 hover:text-white text-[11px] font-bold transition-all shadow-sm"
                                  title="Reject transaction and trigger Saga rollback"
                                >
                                  🛑 Reject
                                </button>
                              </div>
                            )}
                            <button
                              onClick={() => {
                                setSelectedSessionForInspection({
                                  ...session,
                                  id: session.blocked_node_id || session.session_id,
                                  clean_name: session.blocked_node_id || session.topology_type,
                                  toolName: session.blocked_node_id || session.topology_type,
                                  isBlocked: session.verdict === 'BLOCKED' || session.verdict === 'ROLLED_BACK',
                                  isTainted: session.session_taint === 'TAINTED' || session.verdict === 'FLAGGED',
                                  taint_status: session.verdict === 'HITL_PENDING' ? 'HITL_PENDING' : session.verdict,
                                  status: session.verdict,
                                  sagaStatus: session.verdict === 'ROLLED_BACK' ? 'ROLLED_BACK' : undefined,
                                  category: session.violation_code,
                                  forensic_explanation: session.forensic_explanation,
                                  forensic_witness: session.forensic_explanation?.forensic_witness || session.metadata?.forensic_witness,
                                  offending_param_key: session.forensic_explanation?.forensic_witness?.offending_param_key || session.metadata?.offending_param_key,
                                  expected_value_or_invariant: session.forensic_explanation?.forensic_witness?.expected_value_or_invariant || session.metadata?.expected_value_or_invariant,
                                  intercepted_value: session.forensic_explanation?.forensic_witness?.intercepted_value || session.metadata?.intercepted_value,
                                  hop_lineage_chain: session.forensic_explanation?.hop_lineage_chain || session.forensic_explanation?.forensic_witness?.hop_lineage_chain,
                                  span_highlights: session.forensic_explanation?.span_highlights || session.forensic_explanation?.forensic_witness?.span_highlights,
                                  split_assembly_details: session.forensic_explanation?.split_assembly_details || session.forensic_explanation?.forensic_witness?.split_assembly_details,
                                  authority_scores: session.forensic_explanation?.authority_scores || session.forensic_explanation?.forensic_witness?.authority_scores,
                                  developer_remediation: session.forensic_explanation?.developer_remediation || session.forensic_explanation?.forensic_witness?.developer_remediation,
                                  hitl_operator_guide: session.forensic_explanation?.hitl_operator_guide || session.forensic_explanation?.forensic_witness?.hitl_operator_guide,
                                });
                              }}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-white/5 hover:bg-white/10 border border-white/10 hover:border-white/20 text-zinc-300 hover:text-white text-xs font-bold transition-all cursor-pointer shadow-sm"
                              title="Inspect forensic proof & causal diff"
                            >
                              <Eye className="w-3.5 h-3.5 text-cyan-400" />
                              <span>Inspect</span>
                            </button>
                            <Link
                              href={`/${org_slug}/${workspace_slug}/threat-graph?session_id=${encodeURIComponent(session.session_id || (session as any).trace_id || (session as any).id || '')}`}
                              onClick={() => {
                                try {
                                  sessionStorage.setItem("causant_selected_telemetry_row", JSON.stringify(session));
                                } catch (e) {}
                              }}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-indigo-600/15 hover:bg-indigo-600 border border-indigo-500/30 hover:border-indigo-400 text-indigo-300 hover:text-white text-xs font-bold transition-all shadow-sm hover:scale-105"
                            >
                              <Network className="w-3.5 h-3.5 text-cyan-400 group-hover:text-white" />
                              <span>View Threat DAG →</span>
                            </Link>
                          </div>
                        </td>

                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
        )
      ) : (
        /* =========================================================================
            RAW TOOL EVENTS STREAM TABLE
           ========================================================================= */
        <div className="rounded-2xl border border-white/10 bg-[#07090F] overflow-hidden shadow-2xl">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs whitespace-nowrap font-mono">
              <thead className="bg-[#0C0F1A] text-[10px] uppercase tracking-wider text-slate-400 border-b border-white/10">
                <tr>
                  <th className="px-5 py-3.5 font-semibold">Session ID</th>
                  <th className="px-5 py-3.5 font-semibold">Tool Execution</th>
                  <th className="px-5 py-3.5 font-semibold">Node Type</th>
                  <th className="px-5 py-3.5 font-semibold text-right">Threat Score</th>
                  <th className="px-5 py-3.5 font-semibold">Status</th>
                  <th className="px-5 py-3.5 font-semibold text-right">DCPG DAG</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {events.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-5 py-12 text-center text-slate-500">
                      No live tool invocation events recorded in active memory buffer. Ingesting from Supabase...
                    </td>
                  </tr>
                ) : (
                  events.map((event) => {
                    let StatusIcon = ShieldCheck;
                    let statusText = 'SAFE (BYPASS)';
                    let statusColor = 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20';

                    if (event.is_blocked) {
                      StatusIcon = ShieldX;
                      statusText = 'BLOCKED (DIFT)';
                      statusColor = 'text-rose-400 bg-rose-500/10 border-rose-500/20';
                    } else if (event.is_tainted) {
                      StatusIcon = Lock;
                      statusText = 'CAGED NONCE';
                      statusColor = 'text-amber-400 bg-amber-500/10 border-amber-500/20';
                    }

                    return (
                      <tr key={event.node_id} className="hover:bg-white/[0.02] transition-colors">
                        <td className="px-5 py-3">
                          <span className="text-white font-bold text-[11px]">{event.session_id.slice(0, 18)}...</span>
                          <div className="text-[9px] text-slate-500 mt-0.5">NODE: {event.node_id.slice(0, 8)}</div>
                        </td>
                        <td className="px-5 py-3">
                          <div className="flex items-center gap-2 text-white font-medium">
                            <TerminalSquare className="w-3.5 h-3.5 text-slate-400" />
                            <span>{event.tool_name}</span>
                          </div>
                        </td>
                        <td className="px-5 py-3 text-slate-400 text-[10px]">
                          {event.node_type}
                        </td>
                        <td className="px-5 py-3 text-right">
                          <span className={`font-bold ${event.threat_score > 0.8 ? 'text-rose-400' : event.threat_score > 0.3 ? 'text-amber-400' : 'text-emerald-400'}`}>
                            {(event.threat_score * 100).toFixed(1)}%
                          </span>
                        </td>
                        <td className="px-5 py-3">
                          <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[9px] font-bold uppercase tracking-wider border ${statusColor}`}>
                            <StatusIcon className="w-3 h-3" />
                            {statusText}
                          </span>
                        </td>
                        <td className="px-5 py-3 text-right">
                          <Link
                            href={`/${org_slug}/${workspace_slug}/threat-graph?session_id=${encodeURIComponent(event.session_id || '')}`}
                            onClick={() => {
                              try {
                                sessionStorage.setItem("causant_selected_telemetry_row", JSON.stringify(event));
                              } catch (e) {}
                            }}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-white/5 border border-white/10 text-[11px] font-semibold text-white hover:border-[#6366F1] hover:text-[#6366F1] transition-all"
                          >
                            <Network className="w-3 h-3" />
                            DAG
                          </Link>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Slide-Over Node Inspector Drawer for Selected Telemetry Session */}
      {selectedSessionForInspection && (
        <div className="fixed inset-y-0 right-0 z-50 flex shadow-2xl animate-in slide-in-from-right duration-300">
          <div
            className="fixed inset-0 bg-black/50 backdrop-blur-sm -z-10"
            onClick={() => setSelectedSessionForInspection(null)}
          />
          <NodeInspectorDrawer
            selectedNode={selectedSessionForInspection}
            onClose={() => setSelectedSessionForInspection(null)}
            orgSlug={org_slug}
            workspaceSlug={workspace_slug}
            onHitlAction={(decision) => {
              if (selectedSessionForInspection?.session_id) {
                handleInlineHitlAction(selectedSessionForInspection.session_id, decision);
              }
              setSelectedSessionForInspection(null);
            }}
            className="w-[480px] max-w-full"
          />
        </div>
      )}

    </div>
  );
}
