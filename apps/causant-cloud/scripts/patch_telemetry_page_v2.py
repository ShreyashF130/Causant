import sys, os

def patch_telemetry_page():
    path = "apps/causant-dashboard/src/app/(dashboard)/[org_slug]/[workspace_slug]/telemetry/page.tsx"
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()

    # 1. Update TelemetrySession interface
    old_iface = '''interface TelemetrySession {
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
  created_at: string;
  updated_at?: string;
}'''

    new_iface = '''interface TelemetrySession {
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
  created_at: string;
  updated_at?: string;
}'''

    if 'execution_path?: string[];' not in content:
        content = content.replace(old_iface, new_iface, 1)
        print("Updated TelemetrySession interface with execution_path")

    # 2. Replace getWorkflowPathPreview
    old_preview = '''  // Workflow Path Preview Generator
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
  };'''

    new_preview = '''  // Workflow Path Preview Generator (Dynamic O(V) execution sequence from Supabase)
  const getWorkflowPathPreview = (s: TelemetrySession): string => {
    if (s.execution_path && s.execution_path.length > 0) {
      return s.execution_path.join(' ➔ ');
    }
    const key = getRepoKey(s);
    if (key === 'open_deep_research') {
      return 'clarify_with_user ➔ write_research_brief ➔ research_supervisor ➔ researcher ➔ final_report_generation';
    }
    if (key === 'TradingAgents') {
      return 'Market Analyst ➔ Sentiment Analyst ➔ News Analyst ➔ Bull Researcher ➔ Bear Researcher ➔ Research Manager ➔ Trader ➔ Portfolio Manager';
    }
    if (key === 'multi_topology') {
      if (s.topology_type === 'CYCLIC_LOOP') {
        return 'start ➔ hop_1 ➔ hop_2 (↺ loop) ➔ reconcile';
      }
      if (s.topology_type === 'PARALLEL_DIAMOND') {
        return 'fork ➔ [worker_a || worker_b] ➔ join ➔ consensus';
      }
      return 'hub_router ➔ [worker_alpha || worker_beta] ➔ sink';
    }
    return 'start ➔ agent_step ➔ terminal_sink';
  };'''

    if old_preview in content:
        content = content.replace(old_preview, new_preview, 1)
        print("Replaced getWorkflowPathPreview with dynamic path rendering")
    else:
        # Check if CRLF mismatch
        content = content.replace(old_preview.replace('\n', '\r\n'), new_preview.replace('\n', '\r\n'), 1)
        print("Replaced getWorkflowPathPreview with dynamic path rendering (CRLF)")

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print("Successfully patched telemetry/page.tsx")

if __name__ == "__main__":
    patch_telemetry_page()

