import os

path = os.path.abspath('apps/causant-dashboard/src/app/(dashboard)/[org_slug]/[workspace_slug]/threat-graph/page.tsx')
with open(path, 'r', encoding='utf-8') as f:
    text = f.read().replace('\r\n', '\n')

# 1. Update search param read
old_param = "const sessionQuery = searchParams.get('session');"
new_param = "const sessionQuery = searchParams.get('session_id') || searchParams.get('session');"
assert old_param in text, "old_param not found"
text = text.replace(old_param, new_param)

# 2. Update fetchHistoricalSessions to limit=100 and auto-load latest if no query param
old_fetch = """  // Fetch Historical Sessions from L2 Supabase
  const fetchHistoricalSessions = async () => {
    try {
      const res = await apiClient.get(`/api/v1/forensics/${workspaceId}/sessions?limit=25`, {
        headers: {
          'x-causant-workspace-id': workspaceId,
          'x-causant-api-key': 'cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs',
        },
      });
      if (res.data?.sessions) {
        setHistoricalSessions(res.data.sessions);
      }
    } catch (e) {
      // Fallback
    }
  };"""

new_fetch = """  // Fetch Historical Sessions from L2 Supabase
  const fetchHistoricalSessions = async () => {
    try {
      const res = await apiClient.get(`/api/v1/forensics/${workspaceId}/sessions?limit=100`, {
        headers: {
          'x-causant-workspace-id': workspaceId,
          'x-causant-api-key': 'cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs',
        },
      });
      if (res.data?.sessions && res.data.sessions.length > 0) {
        setHistoricalSessions(res.data.sessions);
        // If no URL parameter was provided, auto-load the latest ingested session from Supabase
        if (!sessionQuery && !selectedHistoricalSessionId) {
          const defaultSession = res.data.sessions.find((s: any) => s.source_repo === 'langchain-ai/open_deep_research') || res.data.sessions[0];
          if (defaultSession) {
            handleSelectHistoricalSession(defaultSession);
          }
        }
      }
    } catch (e) {
      // Fallback
    }
  };"""
assert old_fetch in text, "old_fetch not found"
text = text.replace(old_fetch, new_fetch)

# 3. Update handleSelectHistoricalSession to handle string ID or object
old_handle = """  // Load a specific historical session from Supabase Read-Through
  const handleSelectHistoricalSession = async (sess: any) => {
    setIsSessionDropdownOpen(false);
    setSelectedHistoricalSessionId(sess.session_id);
    setLiveLoading(true);
    setBannerFeedback(null);

    try {
      const res = await apiClient.get(`/api/v1/forensics/${workspaceId}/sessions/${sess.session_id}`, {
        headers: {
          'x-causant-workspace-id': workspaceId,
          'x-causant-api-key': 'cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs',
        },
      });

      if (res.data?.nodes && res.data.nodes.length > 0) {
        setLiveRawGraph({
          nodes: res.data.nodes,
          edges: res.data.edges || [],
        });
        setIsLiveTelemetry(true);
        setBannerFeedback({
          type: 'success',
          message: `Loaded historical session '${sess.session_id}': ${res.data.nodes.length} nodes from durable Supabase PostgreSQL.`,
        });
      }
    } catch (e: any) {
      setBannerFeedback({
        type: 'warning',
        message: `Failed to load historical session: ${e.message}`,
      });
    } finally {
      setLiveLoading(false);
    }
  };"""

new_handle = """  // Load a specific historical session from Supabase Read-Through
  const handleSelectHistoricalSession = async (sess: any) => {
    setIsSessionDropdownOpen(false);
    const sid = typeof sess === 'string' ? sess : (sess?.session_id || '');
    if (!sid) return;
    setSelectedHistoricalSessionId(sid);
    setLiveLoading(true);
    setBannerFeedback(null);

    try {
      const res = await apiClient.get(`/api/v1/forensics/${workspaceId}/sessions/${sid}`, {
        headers: {
          'x-causant-workspace-id': workspaceId,
          'x-causant-api-key': 'cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs',
        },
      });

      if (res.data?.nodes && res.data.nodes.length > 0) {
        setLiveRawGraph({
          nodes: res.data.nodes,
          edges: res.data.edges || [],
        });
        setIsLiveTelemetry(true);
        setBannerFeedback({
          type: 'success',
          message: `Loaded session '${sid.slice(0, 16)}...': ${res.data.nodes.length} nodes & ${res.data.edges?.length || 0} edges from durable Supabase PostgreSQL.`,
        });
      }
    } catch (e: any) {
      setBannerFeedback({
        type: 'warning',
        message: `Failed to load historical session: ${e.message}`,
      });
    } finally {
      setLiveLoading(false);
    }
  };"""
assert old_handle in text, "old_handle not found"
text = text.replace(old_handle, new_handle)

# 4. Update dropdown UI
old_dropdown = """            {isSessionDropdownOpen && (
              <div className="absolute right-0 mt-2 w-80 max-h-72 overflow-y-auto rounded-xl border border-white/10 bg-[#0B0E17] shadow-2xl p-2 z-50 space-y-1">
                <div className="px-2 py-1 text-[10px] font-mono font-bold text-zinc-400 uppercase tracking-wider border-b border-white/5">
                  Durable Historical Sessions (Supabase L2)
                </div>
                {historicalSessions.length === 0 ? (
                  <div className="p-3 text-center text-zinc-500 text-xs font-mono">
                    No historical sessions found.
                  </div>
                ) : (
                  historicalSessions.map((s) => (
                    <button
                      key={s.session_id}
                      onClick={() => handleSelectHistoricalSession(s)}
                      className="w-full text-left p-2 rounded-lg hover:bg-white/5 transition-colors flex items-center justify-between text-xs font-mono"
                    >
                      <div className="truncate mr-2">
                        <div className="text-white font-medium truncate">{s.session_id}</div>
                        <div className="text-[10px] text-zinc-400">{s.topology_type} • {s.node_count || 0} nodes</div>
                      </div>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          s.verdict === 'ALLOW'
                            ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                            : s.verdict === 'BLOCKED'
                            ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30'
                            : 'bg-purple-500/20 text-purple-300 border border-purple-500/30'
                        }`}
                      >
                        {s.verdict || 'ALLOW'}
                      </span>
                    </button>
                  ))
                )}
              </div>
            )}"""

new_dropdown = """            {isSessionDropdownOpen && (
              <div className="absolute right-0 mt-2 w-96 max-h-80 overflow-y-auto rounded-xl border border-white/10 bg-[#0B0E17] shadow-2xl p-2 z-50 space-y-1">
                <div className="px-2 py-1 text-[10px] font-mono font-bold text-zinc-400 uppercase tracking-wider border-b border-white/5 flex items-center justify-between">
                  <span>Durable Historical Sessions (Supabase L2)</span>
                  <span className="text-cyan-400">{historicalSessions.length} total</span>
                </div>
                {historicalSessions.length === 0 ? (
                  <div className="p-3 text-center text-zinc-500 text-xs font-mono">
                    No historical sessions found.
                  </div>
                ) : (
                  historicalSessions.map((s) => {
                    const isOdr = s.source_repo === 'langchain-ai/open_deep_research' || s.session_id.includes('research');
                    const isTrading = s.source_repo === 'TauricResearch/TradingAgents' || s.session_id.includes('trading');
                    const isSelected = selectedHistoricalSessionId === s.session_id;

                    return (
                      <button
                        key={s.session_id}
                        onClick={() => handleSelectHistoricalSession(s)}
                        className={`w-full text-left p-2.5 rounded-lg transition-colors flex items-center justify-between text-xs font-mono ${
                          isSelected ? 'bg-indigo-600/20 border border-indigo-500/40' : 'hover:bg-white/5'
                        }`}
                      >
                        <div className="truncate mr-2">
                          <div className="flex items-center gap-1.5 mb-1">
                            {isOdr ? (
                              <span className="text-[9px] px-1.5 py-0.2 rounded font-bold bg-cyan-500/20 text-cyan-300 border border-cyan-500/40">
                                🔬 open_deep_research
                              </span>
                            ) : isTrading ? (
                              <span className="text-[9px] px-1.5 py-0.2 rounded font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">
                                📈 TradingAgents
                              </span>
                            ) : (
                              <span className="text-[9px] px-1.5 py-0.2 rounded font-bold bg-indigo-500/20 text-indigo-300 border border-indigo-500/40">
                                🕸️ Multi-Topology
                              </span>
                            )}
                            <span className="text-white font-medium truncate">{s.session_id.slice(0, 16)}...</span>
                          </div>
                          <div className="text-[10px] text-zinc-400">
                            {s.topology_type} • <b className="text-zinc-200">{s.node_count || 0}N</b> • <b className="text-zinc-200">{s.edge_count || 0}E</b>
                          </div>
                        </div>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            s.verdict === 'ALLOW'
                              ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                              : s.verdict === 'BLOCKED'
                              ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30'
                              : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                          }`}
                        >
                          {s.verdict || 'ALLOW'}
                        </span>
                      </button>
                    );
                  })
                )}
              </div>
            )}"""
assert old_dropdown in text, "old_dropdown not found"
text = text.replace(old_dropdown, new_dropdown)

with open(path, 'w', encoding='utf-8') as f:
    f.write(text)
print("Successfully patched threat-graph/page.tsx")

