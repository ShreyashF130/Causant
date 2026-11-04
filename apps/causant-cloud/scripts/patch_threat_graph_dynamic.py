import os

path = os.path.abspath('apps/causant-dashboard/src/app/(dashboard)/[org_slug]/[workspace_slug]/threat-graph/page.tsx')
with open(path, 'r', encoding='utf-8') as f:
    text = f.read().replace('\r\n', '\n')

# 1. Update lucide-react imports
old_import = """  Database,
  History,
  Check,
  Shield
} from 'lucide-react';"""

new_import = """  Database,
  History,
  Check,
  Shield,
  Clock,
  Copy,
  Microscope,
  TrendingUp,
  Search
} from 'lucide-react';"""

assert old_import in text, "old_import not found"
text = text.replace(old_import, new_import, 1)

# 2. Add state and helper functions
old_state = """  // Historical Sessions State
  const [historicalSessions, setHistoricalSessions] = useState<any[]>([]);
  const [selectedHistoricalSessionId, setSelectedHistoricalSessionId] = useState<string>('');
  const [isSessionDropdownOpen, setIsSessionDropdownOpen] = useState(false);"""

new_state = """  // Historical Sessions State
  const [historicalSessions, setHistoricalSessions] = useState<any[]>([]);
  const [selectedHistoricalSessionId, setSelectedHistoricalSessionId] = useState<string>('');
  const [isSessionDropdownOpen, setIsSessionDropdownOpen] = useState(false);
  const [sessionSearchQuery, setSessionSearchQuery] = useState<string>('');
  const [copiedSessionId, setCopiedSessionId] = useState<string | null>(null);
  const [currentSessionMeta, setCurrentSessionMeta] = useState<any>(null);

  const handleCopySessionId = (sid: string) => {
    navigator.clipboard.writeText(sid);
    setCopiedSessionId(sid);
    setTimeout(() => setCopiedSessionId(null), 2000);
  };

  const formatSessionTime = (iso?: string) => {
    if (!iso) return 'Recent execution';
    try {
      const d = new Date(iso);
      if (isNaN(d.getTime())) return iso;
      return d.toLocaleDateString('en-US', {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false
      });
    } catch {
      return iso;
    }
  };

  const getRelativeTime = (iso?: string) => {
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
  };"""

assert old_state in text, "old_state not found"
text = text.replace(old_state, new_state, 1)

# 3. Update handleSelectHistoricalSession to populate currentSessionMeta
old_select = """    const sid = typeof sess === 'string' ? sess : (sess?.session_id || '');
    if (!sid) return;
    setSelectedHistoricalSessionId(sid);
    setLiveLoading(true);
    setBannerFeedback(null);"""

new_select = """    const sid = typeof sess === 'string' ? sess : (sess?.session_id || '');
    if (!sid) return;
    setSelectedHistoricalSessionId(sid);
    const matched = historicalSessions.find((s) => s.session_id === sid) || (typeof sess === 'object' ? sess : null);
    if (matched) {
      setCurrentSessionMeta(matched);
    }
    setLiveLoading(true);
    setBannerFeedback(null);"""

assert old_select in text, "old_select not found"
text = text.replace(old_select, new_select, 1)

# 4. Update the after-fetch in handleSelectHistoricalSession to update meta
old_after_fetch = """        setIsLiveTelemetry(true);
        setBannerFeedback({
          type: 'success',
          message: `Loaded session '${sid.slice(0, 16)}...': ${res.data.nodes.length} nodes & ${res.data.edges?.length || 0} edges from durable Supabase PostgreSQL.`,
        });"""

new_after_fetch = """        setIsLiveTelemetry(true);
        setCurrentSessionMeta((prev: any) => ({
          ...prev,
          session_id: sid,
          source_repo: res.data.source_repo || prev?.source_repo || matched?.source_repo || 'causant-sdk',
          topology_type: res.data.topology_type || prev?.topology_type || matched?.topology_type || 'HYBRID_COMPOSITE',
          verdict: res.data.verdict || prev?.verdict || matched?.verdict || 'ALLOW',
          created_at: prev?.created_at || matched?.created_at,
          node_count: res.data.nodes.length,
          edge_count: res.data.edges?.length || 0,
        }));
        setBannerFeedback({
          type: 'success',
          message: `Loaded session '${sid.slice(0, 16)}...': ${res.data.nodes.length} nodes & ${res.data.edges?.length || 0} causal edges.`,
        });"""

assert old_after_fetch in text, "old_after_fetch not found"
text = text.replace(old_after_fetch, new_after_fetch, 1)

# 5. Update header: Replace ALL_TOPOLOGY_PRESETS.map with Active Session Telemetry Header
old_header = """        {/* Left: Preset Selector */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 pr-3 border-r border-white/10">
            <Network className="w-5 h-5 text-indigo-400" />
            <span className="text-xs font-bold font-mono tracking-wider text-white uppercase">
              Threat-Graph Engine
            </span>
          </div>

          {/* 6 Preset Buttons */}
          <div className="flex items-center gap-1.5 flex-wrap">
            {ALL_TOPOLOGY_PRESETS.map((preset) => {
              const isSelected = activePresetId === preset.id && !isLiveTelemetry;
              return (
                <button
                  key={preset.id}
                  onClick={() => handleSelectPreset(preset)}
                  className={`px-3 py-1.5 rounded-xl text-xs font-mono font-medium transition-all flex items-center gap-1.5 border ${
                    isSelected
                      ? 'bg-indigo-600 text-white border-indigo-500 shadow-lg shadow-indigo-900/30 font-bold'
                      : 'bg-white/[0.03] text-zinc-300 border-white/10 hover:bg-white/[0.08] hover:text-white'
                  }`}
                >
                  <span>{preset.name.split(" (")[0]}</span>
                  <span
                    className={`text-[10px] px-1.5 py-0.2 rounded ${
                      isSelected ? 'bg-indigo-800 text-indigo-200' : 'bg-white/10 text-zinc-400'
                    }`}
                  >
                    {preset.stats.nodes}N
                  </span>
                </button>
              );
            })}
          </div>
        </div>"""

new_header = """        {/* Left: Dynamic Active Session Telemetry Header */}
        <div className="flex items-center gap-2.5 flex-wrap">
          <div className="flex items-center gap-2 pr-3 border-r border-white/10">
            <Network className="w-5 h-5 text-indigo-400" />
            <span className="text-xs font-bold font-mono tracking-wider text-white uppercase">
              Threat-Graph
            </span>
          </div>

          {/* Repository / Workflow Name Badge */}
          {(() => {
            const repo = currentSessionMeta?.source_repo || (selectedHistoricalSessionId.includes('research') ? 'langchain-ai/open_deep_research' : 'TauricResearch/TradingAgents');
            if (repo === 'langchain-ai/open_deep_research') {
              return (
                <span className="px-3 py-1.5 rounded-xl bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 font-bold font-mono text-xs flex items-center gap-1.5 shadow-sm">
                  <Microscope className="w-3.5 h-3.5" /> langchain-ai/open_deep_research
                </span>
              );
            }
            if (repo === 'TauricResearch/TradingAgents') {
              return (
                <span className="px-3 py-1.5 rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-bold font-mono text-xs flex items-center gap-1.5 shadow-sm">
                  <TrendingUp className="w-3.5 h-3.5" /> TauricResearch/TradingAgents
                </span>
              );
            }
            if (repo === 'Enterprise-Governance-HITL') {
              return (
                <span className="px-3 py-1.5 rounded-xl bg-amber-500/15 border border-amber-500/30 text-amber-300 font-bold font-mono text-xs flex items-center gap-1.5 shadow-sm">
                  <ShieldCheck className="w-3.5 h-3.5" /> Enterprise Governance & HITL
                </span>
              );
            }
            return (
              <span className="px-3 py-1.5 rounded-xl bg-purple-500/15 border border-purple-500/30 text-purple-300 font-bold font-mono text-xs flex items-center gap-1.5 shadow-sm">
                <Network className="w-3.5 h-3.5" /> Universal Multi-Topology Suite
              </span>
            );
          })()}

          {/* Session ID Fingerprint & Copy Button */}
          {selectedHistoricalSessionId && (
            <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-white/[0.04] border border-white/10 text-xs font-mono text-zinc-300">
              <span className="text-zinc-500">sid:</span>
              <span className="font-semibold text-white">{selectedHistoricalSessionId.slice(0, 16)}...</span>
              <button
                onClick={() => handleCopySessionId(selectedHistoricalSessionId)}
                className="text-zinc-500 hover:text-white transition-colors cursor-pointer ml-1"
                title="Copy Full Session ID"
              >
                {copiedSessionId === selectedHistoricalSessionId ? (
                  <Check className="w-3 h-3 text-emerald-400" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
              </button>
            </div>
          )}

          {/* Executed At (Date & Time + Relative Time) */}
          {currentSessionMeta?.created_at && (
            <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-white/[0.04] border border-white/10 text-xs font-mono text-zinc-400">
              <Clock className="w-3.5 h-3.5 text-zinc-500" />
              <span className="text-zinc-200">{formatSessionTime(currentSessionMeta.created_at)}</span>
              <span className="text-cyan-400 font-semibold">({getRelativeTime(currentSessionMeta.created_at)})</span>
            </div>
          )}

          {/* Detected Topology Badge */}
          <span className="px-2.5 py-1.5 rounded-xl bg-indigo-500/15 border border-indigo-500/30 text-indigo-300 font-mono text-xs font-bold flex items-center gap-1.5">
            <Layers className="w-3.5 h-3.5" /> {currentSessionMeta?.topology_type || 'HYBRID_COMPOSITE'}
          </span>

          {/* Execution Path Scale */}
          <span className="px-3 py-1.5 rounded-xl bg-white/[0.04] border border-white/10 text-zinc-300 font-mono text-xs font-semibold">
            <b className="text-cyan-400">{nodes.length}</b> Nodes • <b className="text-cyan-400">{edges.length}</b> Causal Edges
          </span>

          {/* Security Verdict Pill */}
          {(() => {
            const verdict = currentSessionMeta?.verdict || 'ALLOW';
            let pillClass = 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30';
            if (verdict === 'BLOCKED') pillClass = 'bg-rose-500/20 text-rose-400 border-rose-500/30';
            else if (verdict === 'ROLLED_BACK') pillClass = 'bg-purple-500/20 text-purple-300 border-purple-500/30';
            else if (verdict === 'FLAGGED') pillClass = 'bg-amber-500/20 text-amber-300 border-amber-500/30';
            return (
              <span className={`px-2.5 py-1 rounded-xl text-xs font-mono font-bold border ${pillClass}`}>
                {verdict}
              </span>
            );
          })()}
        </div>"""

assert old_header in text, "old_header not found"
text = text.replace(old_header, new_header, 1)

# 6. Update Dropdown: Add search input and formatted timestamps
old_dropdown_inner = """                <div className="px-2 py-1 text-[10px] font-mono font-bold text-zinc-400 uppercase tracking-wider border-b border-white/5 flex items-center justify-between">
                  <span>Durable Historical Sessions (Supabase L2)</span>
                  <span className="text-cyan-400">{historicalSessions.length} total</span>
                </div>
                {historicalSessions.length === 0 ? (
                  <div className="p-3 text-center text-zinc-500 text-xs font-mono">
                    No historical sessions found.
                  </div>
                ) : (
                  historicalSessions.map((s) => {"""

new_dropdown_inner = """                <div className="px-2 py-1 text-[10px] font-mono font-bold text-zinc-400 uppercase tracking-wider border-b border-white/5 flex items-center justify-between">
                  <span>Durable Historical Sessions (Supabase L2)</span>
                  <span className="text-cyan-400">{historicalSessions.length} total</span>
                </div>
                {/* Search Filter Input inside Dropdown */}
                <div className="p-1.5 border-b border-white/5">
                  <div className="relative">
                    <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-500" />
                    <input
                      type="text"
                      placeholder="Filter by ID, repo, topology, date..."
                      value={sessionSearchQuery}
                      onChange={(e) => setSessionSearchQuery(e.target.value)}
                      className="w-full bg-[#121624] border border-white/10 rounded-lg pl-8 pr-3 py-1.5 text-xs text-white placeholder-zinc-500 font-mono focus:outline-none focus:border-indigo-500"
                    />
                  </div>
                </div>
                {historicalSessions.length === 0 ? (
                  <div className="p-3 text-center text-zinc-500 text-xs font-mono">
                    No historical sessions found.
                  </div>
                ) : (
                  historicalSessions
                    .filter((s) => {
                      if (!sessionSearchQuery.trim()) return true;
                      const q = sessionSearchQuery.toLowerCase();
                      return (
                        s.session_id.toLowerCase().includes(q) ||
                        (s.source_repo || '').toLowerCase().includes(q) ||
                        (s.topology_type || '').toLowerCase().includes(q) ||
                        (s.created_at || '').toLowerCase().includes(q)
                      );
                    })
                    .map((s) => {"""

assert old_dropdown_inner in text, "old_dropdown_inner not found"
text = text.replace(old_dropdown_inner, new_dropdown_inner, 1)

# 7. Update dropdown row content to show exact timestamp
old_row_content = """                          <div className="text-[10px] text-zinc-400">
                            {s.topology_type} • <b className="text-zinc-200">{s.node_count || 0}N</b> • <b className="text-zinc-200">{s.edge_count || 0}E</b>
                          </div>"""

new_row_content = """                          <div className="text-[10px] text-zinc-400 flex items-center gap-1.5 mt-0.5">
                            <span>{s.topology_type}</span>
                            <span>•</span>
                            <span><b className="text-zinc-200">{s.node_count || 0}N</b> • <b className="text-zinc-200">{s.edge_count || 0}E</b></span>
                            <span>•</span>
                            <span className="text-zinc-500">{formatSessionTime(s.created_at)}</span>
                          </div>"""

assert old_row_content in text, "old_row_content not found"
text = text.replace(old_row_content, new_row_content, 1)

with open(path, 'w', encoding='utf-8') as f:
    f.write(text)

print("Successfully updated threat-graph/page.tsx with dynamic telemetry header and searchable sessions!")
