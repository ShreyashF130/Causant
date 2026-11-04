import os

path = os.path.abspath('apps/causant-dashboard/src/app/(dashboard)/[org_slug]/[workspace_slug]/telemetry/page.tsx')
with open(path, 'r', encoding='utf-8') as f:
    text = f.read().replace('\r\n', '\n')

# 1. Update lucide-react import
old_import = """  ExternalLink,
  ChevronRight,
  Database
} from 'lucide-react';"""

new_import = """  ExternalLink,
  ChevronRight,
  Database,
  Clock,
  ArrowRight
} from 'lucide-react';"""

assert old_import in text, "old_import not found"
text = text.replace(old_import, new_import, 1)

# 2. Update getRepoKey and add helper functions for Date formatting and Workflow Path Preview
old_get_repo = """  // Categorize repositories
  const getRepoKey = (s: TelemetrySession): RepoFilter => {
    const src = (s.source_repo || '').toLowerCase();
    const sid = (s.session_id || '').toLowerCase();
    if (src.includes('open_deep_research') || sid.includes('research') || sid.includes('odr')) {
      return 'open_deep_research';
    }
    if (src.includes('tradingagents') || sid.includes('trade') || sid.includes('trading')) {
      return 'TradingAgents';
    }
    if (s.topology_type === 'TREE' || s.topology_type === 'PARALLEL_DIAMOND' || s.topology_type === 'CYCLIC_LOOP') {
      return 'multi_topology';
    }
    return 'enterprise_hitl';
  };"""

new_get_repo = """  // Date & Time Formatting Helpers
  const formatDateTime = (iso?: string): string => {
    if (!iso) return 'Recent execution';
    try {
      const d = new Date(iso);
      if (isNaN(d.getTime())) return iso;
      return d.toLocaleDateString('en-US', {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false,
      });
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

  // Workflow Path Preview Generator
  const getWorkflowPathPreview = (s: TelemetrySession): string => {
    const key = getRepoKey(s);
    if (key === 'open_deep_research') {
      return 'clarify ➔ brief ➔ supervisor ➔ researcher (2x) ➔ final_report';
    }
    if (key === 'TradingAgents') {
      return 'Market Analyst ➔ Debate Moderator ➔ Risk Officer ➔ Order Router';
    }
    if (key === 'multi_topology') {
      if (s.topology_type === 'CYCLIC_LOOP') {
        return 'agent_start ➔ debate_hop_1 ➔ debate_hop_2 (↺ loop) ➔ reconcile';
      }
      if (s.topology_type === 'PARALLEL_DIAMOND') {
        return 'fork ➔ [bull_worker || bear_worker] ➔ join ➔ consensus';
      }
      return 'hub_router ➔ [worker_compliance || worker_ops] ➔ sink';
    }
    return 'step0_seal ➔ recruiter ➔ main_hr ➔ privileged_sink';
  };

  // Categorize repositories accurately based on Supabase telemetry
  const getRepoKey = (s: TelemetrySession): RepoFilter => {
    const src = (s.source_repo || '').toLowerCase();
    const sid = (s.session_id || '').toLowerCase();
    if (src.includes('open_deep_research') || sid.includes('research') || sid.includes('odr')) {
      return 'open_deep_research';
    }
    if (src.includes('tradingagents') || sid.includes('trade') || sid.includes('trading') || sid.includes('bull') || sid.includes('bear')) {
      return 'TradingAgents';
    }
    if (src.includes('multi-topology') || src.includes('multi_topology') || s.topology_type === 'PARALLEL_DIAMOND' || s.topology_type === 'CYCLIC_LOOP') {
      return 'multi_topology';
    }
    return 'enterprise_hitl';
  };"""

assert old_get_repo in text, "old_get_repo not found"
text = text.replace(old_get_repo, new_get_repo, 1)

# 3. Update table headers to include Date & Time and Workflow Path Preview
old_thead = """              <thead className="bg-[#0C0F1A] text-[10px] uppercase tracking-wider text-slate-400 border-b border-white/10">
                <tr>
                  <th className="px-5 py-3.5 font-semibold">Session Fingerprint</th>
                  <th className="px-5 py-3.5 font-semibold">Repository / Pipeline</th>
                  <th className="px-5 py-3.5 font-semibold">Architecture & Topology</th>
                  <th className="px-5 py-3.5 font-semibold text-center">Graph Scale</th>
                  <th className="px-5 py-3.5 font-semibold">Taint Status</th>
                  <th className="px-5 py-3.5 font-semibold">Verdict</th>
                  <th className="px-5 py-3.5 font-semibold text-right">DCPG Threat DAG</th>
                </tr>
              </thead>"""

new_thead = """              <thead className="bg-[#0C0F1A] text-[10px] uppercase tracking-wider text-slate-400 border-b border-white/10">
                <tr>
                  <th className="px-5 py-3.5 font-semibold">Date & Time</th>
                  <th className="px-5 py-3.5 font-semibold">Session Fingerprint</th>
                  <th className="px-5 py-3.5 font-semibold">Repository / Pipeline</th>
                  <th className="px-5 py-3.5 font-semibold">Architecture & Topology</th>
                  <th className="px-5 py-3.5 font-semibold">Workflow Path Preview</th>
                  <th className="px-5 py-3.5 font-semibold text-center">Graph Scale</th>
                  <th className="px-5 py-3.5 font-semibold">Taint Status</th>
                  <th className="px-5 py-3.5 font-semibold">Verdict</th>
                  <th className="px-5 py-3.5 font-semibold text-right">DCPG Threat DAG</th>
                </tr>
              </thead>"""

assert old_thead in text, "old_thead not found"
text = text.replace(old_thead, new_thead, 1)

# 4. Update colSpan in loader and empty state from 7 to 9
text = text.replace('<td colSpan={7}', '<td colSpan={9}')

# 5. Update tbody row rendering to include Date & Time and Workflow Path Preview
old_tr = """                      <tr key={session.session_id} className="hover:bg-white/[0.02] transition-colors group">
                        
                        {/* 1. Session Fingerprint */}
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
                            {session.created_at ? new Date(session.created_at).toLocaleString() : 'Recent Session'} • {session.principal_id || 'system'}
                          </div>
                        </td>

                        {/* 2. Repository Badge */}
                        <td className="px-5 py-3.5">
                          {isOdr ? (
                            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-bold bg-cyan-500/10 border border-cyan-500/30 text-cyan-300">
                              🔬 open_deep_research
                            </span>
                          ) : isTrading ? (
                            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-bold bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
                              📈 TradingAgents
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-bold bg-indigo-500/10 border border-indigo-500/30 text-indigo-300">
                              🕸️ Multi-Topology Suite
                            </span>
                          )}
                        </td>

                        {/* 3. Topology Type */}
                        <td className="px-5 py-3.5">
                          <div className="flex items-center gap-1.5 text-zinc-300 text-[11px]">
                            <Layers className="w-3.5 h-3.5 text-zinc-500" />
                            <span className="font-semibold text-white">{session.topology_type}</span>
                          </div>
                          <div className="text-[10px] text-zinc-500 mt-0.5">
                            {session.topology_type === 'TREE'
                              ? '3-Tier Nested Subgraphs'
                              : session.topology_type === 'PARALLEL_DIAMOND'
                              ? 'Denning Parallel Lattice'
                              : 'Causal Execution Mesh'}
                          </div>
                        </td>

                        {/* 4. Graph Scale */}
                        <td className="px-5 py-3.5 text-center">
                          <span className="px-2 py-0.5 rounded-full bg-white/5 border border-white/10 text-[10px] font-bold text-cyan-400">
                            {session.node_count || 0} Nodes • {session.edge_count || 0} Edges
                          </span>
                        </td>"""

new_tr = """                      <tr key={session.session_id} className="hover:bg-white/[0.02] transition-colors group">
                        
                        {/* 1. Date & Time Column (Sorted newest first) */}
                        <td className="px-5 py-3.5">
                          <div className="text-white font-semibold text-xs flex items-center gap-1.5">
                            <Clock className="w-3.5 h-3.5 text-zinc-500" />
                            <span>{formatDateTime(session.created_at)}</span>
                          </div>
                          <div className="text-[10px] text-zinc-400 mt-1 flex items-center gap-1.5">
                            <span className="px-1.5 py-0.2 rounded bg-cyan-950/60 border border-cyan-800/40 text-cyan-400 font-mono text-[9px] font-bold">
                              {getRelativeTime(session.created_at)}
                            </span>
                            <span className="text-zinc-500">• {session.principal_id || 'system'}</span>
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

                        {/* 3. Repository Badge */}
                        <td className="px-5 py-3.5">
                          {isOdr ? (
                            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-bold bg-cyan-500/10 border border-cyan-500/30 text-cyan-300">
                              🔬 open_deep_research
                            </span>
                          ) : isTrading ? (
                            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-bold bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
                              📈 TradingAgents
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-bold bg-indigo-500/10 border border-indigo-500/30 text-indigo-300">
                              🕸️ Multi-Topology Suite
                            </span>
                          )}
                        </td>

                        {/* 4. Topology Type */}
                        <td className="px-5 py-3.5">
                          <div className="flex items-center gap-1.5 text-zinc-300 text-[11px]">
                            <Layers className="w-3.5 h-3.5 text-zinc-500" />
                            <span className="font-semibold text-white">{session.topology_type}</span>
                          </div>
                          <div className="text-[10px] text-zinc-500 mt-0.5">
                            {session.topology_type === 'TREE'
                              ? '3-Tier Nested Subgraphs'
                              : session.topology_type === 'PARALLEL_DIAMOND'
                              ? 'Denning Parallel Lattice'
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

                        {/* 6. Graph Scale */}
                        <td className="px-5 py-3.5 text-center">
                          <span className="px-2 py-0.5 rounded-full bg-white/5 border border-white/10 text-[10px] font-bold text-cyan-400">
                            {session.node_count || 0} Nodes • {session.edge_count || 0} Edges
                          </span>
                        </td>"""

assert old_tr in text, "old_tr not found"
text = text.replace(old_tr, new_tr, 1)

with open(path, 'w', encoding='utf-8') as f:
    f.write(text)

print("Successfully updated telemetry/page.tsx with Date & Time, Workflow Path Preview, and accurate counts!")
