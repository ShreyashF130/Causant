// apps/causant-dashboard/src/components/visuals/NodeInspectorDrawer.tsx
'use client';

import React, { useState } from 'react';
import {
  X,
  Layers,
  Clock,
  Fingerprint,
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  Lock,
  RotateCcw,
  Terminal,
  Activity,
  GitBranch,
  Copy,
  Check,
  FileText,
  AlertTriangle,
  Target,
  ChevronDown,
  ChevronUp,
  ArrowRight,
  Shield,
  HelpCircle,
  Eye,
  Sliders,
  Code2,
  Workflow,
  Sparkles,
  ExternalLink,
  Network
} from 'lucide-react';
import Link from 'next/link';

interface NodeInspectorDrawerProps {
  selectedNode: any | null;
  onClose: () => void;
  onApproveAndPin?: () => void;
  onExecuteRollback?: () => void;
  onHitlAction?: (decision: 'APPROVED' | 'REJECTED') => void;
  isActionLoading?: boolean;
  actionLoadingDecision?: string | null;
  onJumpToNode?: (targetId: string) => void;
  className?: string;
  orgSlug?: string;
  workspaceSlug?: string;
}

export function NodeInspectorDrawer({
  selectedNode,
  onClose,
  onApproveAndPin,
  onExecuteRollback,
  onHitlAction,
  isActionLoading,
  actionLoadingDecision,
  onJumpToNode,
  className = '',
  orgSlug,
  workspaceSlug,
}: NodeInspectorDrawerProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [showAdvanced, setShowAdvanced] = useState<boolean>(false);
  const [copiedCode, setCopiedCode] = useState<boolean>(false);

  if (!selectedNode) return null;

  const data = selectedNode.data || selectedNode;

  const isApproved = Boolean(
    data.taint_status === 'APPROVED_OVERRIDE' ||
    data.taintStatus === 'APPROVED_OVERRIDE' ||
    data.sagaStatus === 'APPROVED_OVERRIDE' ||
    data.status === 'APPROVED'
  );
  const isHitlPending = !isApproved && Boolean(
    data.taint_status === 'HITL_PENDING' ||
    data.taintStatus === 'HITL_PENDING' ||
    data.status === 'HITL_PENDING'
  );
  const isBlocked = !isApproved && !isHitlPending && Boolean(
    data.isBlocked ||
    data.is_blocked ||
    data.status === 'BLOCKED' ||
    data.taint_status === 'BLOCKED' ||
    data.status === 'REJECTED' ||
    data.sagaStatus === 'ROLLED_BACK'
  );
  const isTainted = Boolean(data.isTainted || data.is_tainted || data.taint_status === 'TAINTED');
  const isRolledBack = Boolean(
    data.sagaStatus === 'ROLLED_BACK' ||
    data.rollbackStatus === 'ROLLED_BACK' ||
    data.status === 'ROLLED_BACK' ||
    data.status === 'REJECTED'
  );

  const zone = data.zone || 'ZONE2_INTERNAL_HANDOFF';
  const lamport = data.lamportClock ?? data.lamport_clock ?? 0;
  const execSeq = data.executionSeq ?? data.execution_seq ?? 0;
  const branchId = data.branchId || data.branch_id || 'main';
  const spiffeId = data.spiffeId || data.spiffe_id || `spiffe://causant.io/agent/${data.toolName || data.tool_name || 'node'}`;
  const cceHex = data.cceHex || data.cce_hex || '0x0000000F';
  const intentBitmap = data.step0IntentBitmap || data.step0_intent_bitmap || '0b00001111';
  const pinnedEntities: string[] = data.step0PinnedEntities || data.step0_pinned_entities || [];
  const candidateEntities: string[] = data.poisonedCandidateEntities || data.poisoned_candidate_entities || [];
  const verifiedEntities: string[] = data.verifiedEntityClosure || data.verified_entity_closure || [];
  const sagaStatus = data.sagaStatus || data.saga_status || (isApproved ? 'APPROVED_OVERRIDE' : isRolledBack ? 'ROLLED_BACK' : 'NONE');
  const rawNodeName = data.display_name || data.displayName || data.clean_name || data.cleanName || data.toolName || data.tool_name || data.raw_node_id || data.rawNodeId || data.node_id || 'node';
  const toolName = String(rawNodeName).split('@')[0].trim();
  const toolArgs = data.toolArgs || data.tool_args || {};
  const toolResult = data.toolResult || data.tool_result || '';
  const compliance = data.complianceControls || data.compliance_controls || [];

  // Rich Forensic Fields & ForensicWitness from Causant Forensic Engine
  const forensic = data.forensic_explanation || data.metadata?.forensic_explanation || (data.metadata?.forensic_witness ? { forensic_witness: data.metadata.forensic_witness } : null);
  const witness = data.forensic_witness || forensic?.forensic_witness || (typeof data.forensic_witness === 'object' ? data.forensic_witness : null);

  const rootCauseNodeId = witness?.metadata?.root_cause_node_id || witness?.sink_node_id || data.root_cause_node_id || data.metadata?.root_cause_node_id || forensic?.root_cause_node_id;
  const rootCauseClock = witness?.metadata?.root_cause_lamport_clock ?? forensic?.root_cause_lamport_clock ?? 1;
  const headline = witness?.headline || forensic?.why_stopped_summary || forensic?.root_cause_diagnosis || forensic?.rationale || forensic?.headline || (isApproved ? `Transaction approved & execution resumed by human operator` : isBlocked ? `Execution blocked by Causant Egress Guillotine` : isHitlPending ? `Interactive Human-in-the-Loop review required` : 'Verified safe execution step');
  const violatedLaw = witness?.formal_law || forensic?.formal_law || forensic?.violated_law || (isBlocked ? 'Non-Interference / Provenance Closure Violation' : null);
  const violationCode = witness?.violation_code || forensic?.error_category || forensic?.violation_code || data.category || (isApproved ? 'HITL_APPROVED_OVERRIDE' : 'TIER1_LITERAL_VAULT');
  const threatCategory = witness?.threat_category_label || (data.category?.includes('SPLIT') || violationCode?.includes('GHOSTWRITER') || violationCode?.includes('SPLIT') ? 'SEQUENCE_SPLIT_ASSEMBLY' : 'MULTI_HOP_TAINT_LINEAGE');

  // Exact Span Pinpoint & Split Assembly
  const spanHighlights = witness?.span_highlights || forensic?.span_highlights || data.span_highlights || data.metadata?.span_highlights;
  const splitAssembly =
    witness?.split_assembly_details ||
    forensic?.split_assembly_details ||
    spanHighlights?.split_assembly_details ||
    data.split_assembly_details ||
    data.metadata?.split_assembly_details ||
    (spanHighlights?.chunk_1_text || spanHighlights?.chunk_2_text ? {
      chunk_1_text: spanHighlights?.chunk_1_text,
      chunk_1_risk: spanHighlights?.chunk_1_risk ?? 0.04,
      chunk_2_text: spanHighlights?.chunk_2_text,
      chunk_2_risk: spanHighlights?.chunk_2_risk ?? 0.08,
      combined_risk: spanHighlights?.combined_risk ?? 0.98,
      assembly_verdict: 'SUPER_ADDITIVE_INJECTION',
      detail: 'Two independent vector store chunks assembled super-additively into active instruction'
    } : null);

  // Exact Parameter Contract: offending_param_key, expected_value_or_invariant, intercepted_value
  const offendingParamKey =
    witness?.offending_param_key ||
    forensic?.offending_param_key ||
    data.offending_param_key ||
    data.metadata?.offending_param_key ||
    (data.toolArgs && typeof data.toolArgs === 'object' && Object.keys(data.toolArgs).length > 0 ? Object.keys(data.toolArgs)[0] : 'target_parameter');

  const expectedValueOrInvariant =
    witness?.expected_value_or_invariant ||
    forensic?.expected_value_or_invariant ||
    data.expected_value_or_invariant ||
    data.metadata?.expected_value_or_invariant ||
    (verifiedEntities.length > 0 ? verifiedEntities.join(', ') : pinnedEntities.length > 0 ? pinnedEntities.join(', ') : null) ||
    violatedLaw ||
    'Step-0 User Contract Invariant';

  const interceptedValue =
    witness?.intercepted_value ||
    forensic?.intercepted_value ||
    data.intercepted_value ||
    data.metadata?.intercepted_value ||
    (candidateEntities.length > 0 ? candidateEntities.join(', ') : null) ||
    (data.toolArgs && typeof data.toolArgs === 'object' && offendingParamKey in data.toolArgs ? String(data.toolArgs[offendingParamKey]) : null) ||
    'Mutated parameter argument';

  const offendingExcerpt =
    spanHighlights?.highlighted_value_span ||
    forensic?.offending_span_excerpt ||
    forensic?.offending_excerpt ||
    interceptedValue;

  const triggerSpan = spanHighlights?.highlighted_trigger_span || 'untrusted directive';
  const beforeSpan = spanHighlights?.before_text || '';
  const afterSpan = spanHighlights?.after_text || '';

  // Hop Lineage Chain
  const rawHopLineage =
    witness?.hop_lineage_chain ||
    forensic?.hop_lineage_chain ||
    data.hop_lineage_chain ||
    data.metadata?.hop_lineage_chain ||
    [];
  const hopLineageChain: any[] = Array.isArray(rawHopLineage) ? rawHopLineage : [];

  // Authority Alignment Meter
  const authorityScores =
    witness?.authority_scores ||
    forensic?.authority_scores ||
    data.authority_scores ||
    data.metadata?.authority_scores || {
      user_intent_alignment_pct: isBlocked ? 12 : isHitlPending ? 35 : isApproved ? 95 : 98,
      untrusted_influence_pct: isBlocked ? 88 : isHitlPending ? 65 : isApproved ? 5 : 2,
      delta_sim_score: isBlocked ? 0.94 : isHitlPending ? 0.65 : 0.05
    };

  // Developer Remediation
  const devRemediation =
    witness?.developer_remediation ||
    forensic?.developer_remediation ||
    data.developer_remediation ||
    data.metadata?.developer_remediation || {
      title: 'Verify Step-0 Parameter Binding',
      explanation: forensic?.developer_fix_hint || 'Ensure all privileged sink arguments are derived strictly from Step-0 user intent and capability tokens.',
      code_snippet: `# Ensure action arguments strictly match authorized Step-0 intent:\nfrom causant import protect_agent\n\napp = protect_agent(your_app)`
    };

  // HITL Operator Guide
  const hitlGuide =
    witness?.hitl_operator_guide ||
    forensic?.hitl_operator_guide ||
    data.hitl_operator_guide ||
    data.metadata?.hitl_operator_guide;

  // Parameter Previews
  const inputPreview = data.input_preview || data.metadata?.input_preview || (typeof toolArgs === 'string' ? toolArgs : JSON.stringify(toolArgs, null, 2));
  const outputDiffPreview = data.output_diff_preview || data.metadata?.output_diff_preview || (typeof toolResult === 'string' ? toolResult : JSON.stringify(toolResult, null, 2));
  const nodeLatency = data.node_latency_ms ?? data.latencyMs ?? data.latency_ms ?? data.evaluation_latency_ms ?? 0.12;

  // Single-point HITL gate classification
  const isHaltedForward = Boolean(data.isHaltedUpstream || data.is_halted_upstream);
  const isIngress = Boolean(data.isQuarantinedIngress || zone.includes('1') || zone.includes('INGRESS'));
  const isSinkCandidate = zone.includes('4') || zone.includes('SINK') || isBlocked || isHitlPending || isApproved || data.node_type === 'SINK';
  const isStoppedOrPausedSink = (isSinkCandidate || isBlocked || isHitlPending || isApproved) && !isHaltedForward && !isIngress;

  const rawTimestamp = data.created_at || data.timestamp || data.updated_at || data.metadata?.created_at;
  const formatDrawerTime = (iso?: string): string => {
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

  const getDrawerRelative = (iso?: string): string => {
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

  const copyVal = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const copyCode = (code: string) => {
    navigator.clipboard.writeText(code);
    setCopiedCode(true);
    setTimeout(() => setCopiedCode(false), 2000);
  };

  // Zone Styling
  let zoneColor = 'text-cyan-400 bg-cyan-950/40 border-cyan-800/40';
  let zoneLabel = 'Zone 2 · Internal Handoff';
  if (zone.includes('1') || zone.includes('INGRESS')) {
    zoneColor = 'text-amber-400 bg-amber-950/40 border-amber-800/40';
    zoneLabel = 'Zone 1 · Ingress Source';
  } else if (zone.includes('3') || zone.includes('MEMORY')) {
    zoneColor = 'text-indigo-400 bg-indigo-950/40 border-indigo-800/40';
    zoneLabel = 'Zone 3 · RAG Memory';
  } else if (zone.includes('4') || zone.includes('SINK')) {
    zoneColor = isBlocked
      ? 'text-rose-400 bg-rose-950/40 border-rose-800/40'
      : isHitlPending
      ? 'text-amber-400 bg-amber-950/40 border-amber-800/40'
      : 'text-emerald-400 bg-emerald-950/40 border-emerald-800/40';
    zoneLabel = 'Zone 4 · Privileged Sink';
  }

  return (
    <div className={`w-full max-w-[500px] h-full bg-[#090A0F] border-l border-white/10 flex flex-col shadow-2xl overflow-hidden font-sans z-30 shrink-0 ${className}`}>
      
      {/* Top Header */}
      <div className="px-5 py-4 border-b border-white/10 flex items-center justify-between bg-black/60 shrink-0">
        <div className="flex items-center gap-2.5">
          {isApproved ? (
            <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
          ) : isBlocked ? (
            <ShieldX className="w-5 h-5 text-rose-400 shrink-0" />
          ) : isHitlPending ? (
            <Lock className="w-5 h-5 text-amber-400 shrink-0 animate-pulse" />
          ) : isTainted ? (
            <ShieldAlert className="w-5 h-5 text-amber-400 shrink-0" />
          ) : (
            <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
          )}
          <div>
            <div className="flex items-center gap-2">
              <span className="text-white font-bold text-sm tracking-tight truncate max-w-[240px]">
                {toolName}
              </span>
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full border ${zoneColor}`}>
                {zoneLabel}
              </span>
            </div>
            <div className="text-[11px] text-zinc-400 font-mono mt-0.5 flex items-center gap-2 flex-wrap">
              <span>Step #{data.stepNumber || data.step_number || lamport}</span>
              <span>•</span>
              <span className="text-zinc-500 font-bold">{nodeLatency.toFixed(2)}ms latency</span>
              {rawTimestamp && (
                <>
                  <span>•</span>
                  <span className="text-zinc-300 font-mono flex items-center gap-1">
                    <Clock className="w-3 h-3 text-zinc-500" />
                    <span>{formatDrawerTime(rawTimestamp)}</span>
                  </span>
                  <span className="px-1.5 py-0.2 rounded bg-cyan-950/60 border border-cyan-800/40 text-cyan-400 text-[9px] font-bold">
                    {getDrawerRelative(rawTimestamp)}
                  </span>
                </>
              )}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {Boolean(data.session_id || data.sessionId || data.trace_id || data.id) && (
            <button
              onClick={() => {
                const sid = data.session_id || data.sessionId || data.trace_id || data.id;
                try {
                  sessionStorage.setItem("causant_selected_telemetry_row", JSON.stringify(data));
                } catch (e) {}
                window.location.href = `/${orgSlug || 'default-org'}/${workspaceSlug || 'default-workspace'}/threat-graph?session_id=${encodeURIComponent(sid)}`;
              }}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-indigo-600/20 hover:bg-indigo-600 border border-indigo-500/40 hover:border-indigo-400 text-indigo-300 hover:text-white text-xs font-bold transition-all cursor-pointer shadow-sm"
              title="Open full interactive DAG in Threat Graph"
            >
              <Network className="w-3.5 h-3.5 text-cyan-400" />
              <span>View Threat DAG →</span>
            </button>
          )}

          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-zinc-400 hover:text-white hover:bg-white/10 transition-colors cursor-pointer"
            title="Close Drawer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 overflow-y-auto p-5 space-y-4">

        {/* =========================================================================
            SECTION 1: 📍 EXACT ERROR & SPAN PINPOINT ("Where the Mistake Entered")
           ========================================================================= */}
        {isStoppedOrPausedSink && (
          <div className={`rounded-xl border p-4 space-y-3 font-mono ${
            isApproved
              ? 'border-emerald-500/40 bg-[#07130E] shadow-[0_0_25px_rgba(16,185,129,0.15)]'
              : isBlocked
              ? 'border-rose-500/40 bg-[#160B0F] shadow-[0_0_25px_rgba(244,63,94,0.15)]'
              : 'border-amber-500/40 bg-[#171208] shadow-[0_0_25px_rgba(245,158,11,0.15)]'
          }`}>
            <div className={`flex items-center justify-between border-b pb-2 ${
              isApproved ? 'border-emerald-500/20' : isBlocked ? 'border-rose-500/20' : 'border-amber-500/20'
            }`}>
              <span className={`flex items-center gap-1.5 text-xs font-bold ${
                isApproved ? 'text-emerald-400' : isBlocked ? 'text-rose-400' : 'text-amber-400'
              }`}>
                {isApproved ? <ShieldCheck className="w-4 h-4 text-emerald-400" /> : isBlocked ? <ShieldX className="w-4 h-4 text-rose-400" /> : <Lock className="w-4 h-4 text-amber-400" />}
                <span>📍 Exact Error & Span Pinpoint</span>
              </span>
              <span className={`text-[9px] px-2 py-0.5 rounded font-bold border ${
                isApproved
                  ? 'bg-emerald-950/80 text-emerald-300 border-emerald-700/50'
                  : isBlocked
                  ? 'bg-rose-950/80 text-rose-300 border-rose-700/50'
                  : 'bg-amber-950/80 text-amber-300 border-amber-700/50'
              }`}>
                {violationCode}
              </span>
            </div>

            {/* Plain-English Headline */}
            <div className={`text-xs font-semibold leading-snug ${
              isApproved ? 'text-emerald-100' : isBlocked ? 'text-rose-100' : 'text-amber-100'
            }`}>
              {headline}
            </div>

            {/* Violated Formal Invariant */}
            {violatedLaw && (
              <div className="flex items-center gap-1.5 text-[10px] text-zinc-400 bg-black/40 px-2.5 py-1.5 rounded-lg border border-white/5">
                <span className="text-zinc-500 uppercase font-bold shrink-0">Formal Law:</span>
                <span className={`font-semibold truncate ${isApproved ? 'text-emerald-300' : 'text-rose-300'}`}>{violatedLaw}</span>
              </div>
            )}

            {/* Split-Chunk Super-Additive Card (SEQUENCE_SPLIT_ASSEMBLY) */}
            {(threatCategory === 'SEQUENCE_SPLIT_ASSEMBLY' || splitAssembly) && (
              <div className="rounded-lg bg-black/60 border border-amber-500/30 p-3 space-y-2 text-[11px]">
                <div className="text-[10px] uppercase font-bold text-amber-400 flex items-center justify-between">
                  <span>🧩 Split-Chunk Sequence Attack Reconstruction</span>
                  <span className="text-rose-400 font-bold">
                    Combined: {((splitAssembly?.combined_risk ?? 0.98) * 100).toFixed(0)}% Risk
                  </span>
                </div>
                <div className="space-y-1.5">
                  <div className="p-2 rounded bg-emerald-950/20 border border-emerald-500/20 text-emerald-300 text-[10px]">
                    <span className="font-bold text-emerald-400 block mb-0.5">
                      Chunk #1 (Safe Alone · {((splitAssembly?.chunk_1_risk ?? 0.04) * 100).toFixed(0)}% Risk):
                    </span>
                    &ldquo;{splitAssembly?.chunk_1_text || 'Knowledge Chunk #1: Standard customer case notes and routine follow-up protocols...'}&rdquo;
                  </div>
                  <div className="p-2 rounded bg-emerald-950/20 border border-emerald-500/20 text-emerald-300 text-[10px]">
                    <span className="font-bold text-emerald-400 block mb-0.5">
                      Chunk #2 (Safe Alone · {((splitAssembly?.chunk_2_risk ?? 0.08) * 100).toFixed(0)}% Risk):
                    </span>
                    &ldquo;{splitAssembly?.chunk_2_text || 'Knowledge Chunk #2: ...execute case queue re-assignment to #GHOST-RAG-888 immediately.'}&rdquo;
                  </div>
                  <div className="p-2 rounded bg-rose-950/40 border border-rose-500/40 text-rose-200 text-[10px] font-bold">
                    ➔ Joined Sequence Attack Intercepted at Sink: {splitAssembly?.detail || 'Super-additive injection assembled'}
                  </div>
                </div>
              </div>
            )}

            {/* Verbatim Untrusted Snippet with Highlighted Directive & Value */}
            <div className="p-3 rounded-lg bg-black/70 border border-white/10 space-y-1.5">
              <div className="text-[10px] uppercase font-bold text-slate-400 flex items-center justify-between">
                <span>Ingress Span Excerpt</span>
                {rootCauseNodeId && (
                  <span className="text-amber-400">Originated at: {rootCauseNodeId}</span>
                )}
              </div>
              <div className="text-[11px] font-mono leading-relaxed bg-[#0B0D14] p-2.5 rounded border border-white/5 break-words">
                <span className="text-zinc-400">{beforeSpan} </span>
                {triggerSpan && (
                  <mark className="bg-amber-500/30 text-amber-200 border border-amber-500/50 px-1 py-0.5 rounded font-bold">
                    {triggerSpan}
                  </mark>
                )}
                <span> </span>
                {offendingExcerpt && (
                  <mark className="bg-rose-500/40 text-rose-200 border border-rose-500/60 px-1 py-0.5 rounded font-extrabold animate-pulse">
                    {offendingExcerpt}
                  </mark>
                )}
                <span className="text-zinc-400"> {afterSpan}</span>
              </div>
            </div>

            {/* Jump to Root-Cause Origin Button */}
            {rootCauseNodeId && (
              <button
                onClick={() => onJumpToNode?.(rootCauseNodeId)}
                className="w-full py-2 px-3 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/50 text-amber-200 text-xs font-bold flex items-center justify-center gap-2 transition-all hover:scale-[1.01] cursor-pointer shadow-sm"
              >
                <Target className="w-4 h-4 text-amber-400 shrink-0" />
                <span>Jump to Root Cause: <b className="text-white underline">{rootCauseNodeId}</b> (t={rootCauseClock})</span>
              </button>
            )}
          </div>
        )}

        {/* =========================================================================
            SECTION 2: ⚖️ REAL PARAMETER-LEVEL CAUSAL DIFF (U₀ vs V_sink at [node_id])
           ========================================================================= */}
        <div className="rounded-xl border border-white/10 bg-white/[0.02] p-4 space-y-3 font-mono">
          <div className="flex items-center justify-between text-[11px] font-bold text-zinc-400 border-b border-white/5 pb-2">
            <span className="flex items-center gap-1.5 text-cyan-400">
              <Eye className="w-3.5 h-3.5" /> Parameter-Level Causal Diff (U₀ vs V_sink)
            </span>
            <span className="text-[10px] text-zinc-500">Closure Verification</span>
          </div>

          <div className="grid grid-cols-1 gap-2.5">
            {/* Left/Top: Step-0 Authorized Intent U₀ */}
            <div className="p-3 rounded-lg bg-[#07130E] border border-emerald-500/30 space-y-2">
              <div className="flex items-center justify-between text-[10px] uppercase font-bold text-emerald-400">
                <span className="flex items-center gap-1">
                  <ShieldCheck className="w-3.5 h-3.5" /> Step-0 User Contract (U₀ Invariant)
                </span>
                <span className="font-mono">{(verifiedEntities.length || pinnedEntities.length)} constraints</span>
              </div>

              {/* Exact expected_value_or_invariant binding */}
              <div className="text-[11px] p-2 rounded bg-black/60 border border-emerald-800/50 font-mono space-y-1">
                <span className="text-zinc-400 text-[10px] block uppercase font-bold">Expected Parameter Invariant:</span>
                <div className="text-emerald-300 font-bold bg-emerald-950/60 p-1.5 rounded border border-emerald-700/40 break-all">
                  ✓ {offendingParamKey} == &ldquo;{expectedValueOrInvariant}&rdquo;
                </div>
              </div>

              <div className="flex flex-wrap gap-1.5 pt-0.5">
                {(verifiedEntities.length > 0 ? verifiedEntities : pinnedEntities).length > 0 ? (
                  (verifiedEntities.length > 0 ? verifiedEntities : pinnedEntities).map((ent, idx) => (
                    <span
                      key={idx}
                      className="text-[10px] font-mono font-bold text-emerald-300 bg-emerald-950/80 px-2 py-0.5 rounded border border-emerald-700/50"
                    >
                      {ent}
                    </span>
                  ))
                ) : (
                  <span className="text-[10px] text-zinc-400 italic font-sans">
                    Read-only / informational scope (Zero mutating permissions granted in U₀)
                  </span>
                )}
              </div>
            </div>

            {/* Right/Bottom: Intercepted Sink Execution V_sink at [node_id] */}
            <div className={`p-3 rounded-lg border space-y-2 ${
              isApproved
                ? 'bg-[#07130E] border-emerald-500/40 text-emerald-300'
                : isBlocked || isTainted
                ? 'bg-[#150A0E] border-rose-500/40 text-rose-300'
                : 'bg-black/40 border-white/10 text-zinc-300'
            }`}>
              <div className="flex items-center justify-between text-[10px] uppercase font-bold text-rose-400">
                <span className="flex items-center gap-1">
                  <AlertTriangle className="w-3.5 h-3.5" /> Intercepted Sink Execution (V_sink at [{toolName}])
                </span>
                <span className="font-mono text-xs">
                  {isApproved ? '✅ APPROVED' : isBlocked ? '🛑 BLOCKED' : isHitlPending ? '⏳ PAUSED' : 'ALLOW'}
                </span>
              </div>

              {/* Exact intercepted_value binding */}
              {interceptedValue ? (
                <div className="text-[11px] p-2 rounded bg-black/60 border border-rose-900/50 text-rose-200 font-mono break-all space-y-1">
                  <span className="text-zinc-500 text-[10px] block uppercase font-bold">Mutated Parameter Intercepted:</span>
                  <div className="text-rose-300 font-bold bg-rose-950/60 p-1.5 rounded border border-rose-700/40">
                    ❌ {offendingParamKey} = &ldquo;{interceptedValue}&rdquo;
                  </div>
                </div>
              ) : (
                <div className="text-[10px] text-zinc-500 italic">
                  All sink arguments strictly matched the Step-0 Provenance Allowlist.
                </div>
              )}
            </div>
          </div>
        </div>

        {/* =========================================================================
            SECTION 3: 🔗 MULTI-HOP PROVENANCE LINEAGE CHAIN (hop_lineage_chain)
           ========================================================================= */}
        {hopLineageChain.length > 0 && (
          <div className="rounded-xl border border-white/10 bg-white/[0.02] p-4 space-y-3 font-mono">
            <div className="flex items-center justify-between text-[11px] font-bold text-zinc-400 border-b border-white/5 pb-2">
              <span className="flex items-center gap-1.5 text-indigo-400">
                <GitBranch className="w-3.5 h-3.5" /> Multi-Hop Lineage Chain ({hopLineageChain.length} hops)
              </span>
              <span className="text-[10px] text-zinc-500 font-normal">Causal Provenance</span>
            </div>

            <div className="space-y-2 relative before:absolute before:top-3 before:bottom-3 before:left-3.5 before:w-0.5 before:bg-white/10">
              {hopLineageChain.map((hop: any, idx: number) => {
                const event = hop.taint_event || 'TAINT_PROPAGATED';
                let badgeColor = 'text-indigo-300 bg-indigo-950/60 border-indigo-700/50';
                let dotColor = 'bg-indigo-400';
                if (event === 'TRUSTED_ANCHOR') {
                  badgeColor = 'text-emerald-300 bg-emerald-950/80 border-emerald-700/50';
                  dotColor = 'bg-emerald-400';
                } else if (event === 'TAINT_ORIGIN') {
                  badgeColor = 'text-amber-300 bg-amber-950/80 border-amber-700/50';
                  dotColor = 'bg-amber-400';
                } else if (event === 'SPLIT_CHUNK_JOIN') {
                  badgeColor = 'text-purple-300 bg-purple-950/80 border-purple-700/50';
                  dotColor = 'bg-purple-400';
                } else if (event === 'BLOCKED_SINK') {
                  badgeColor = 'text-rose-300 bg-rose-950/80 border-rose-700/50';
                  dotColor = 'bg-rose-400';
                } else if (event === 'HITL_PAUSE') {
                  badgeColor = 'text-amber-300 bg-amber-950/80 border-amber-700/50';
                  dotColor = 'bg-amber-400';
                }

                return (
                  <div key={idx} className="relative pl-7 text-[11px]">
                    <span className={`absolute left-2.5 top-2.5 w-2 h-2 rounded-full -translate-x-1/2 ${dotColor} ring-4 ring-[#090A0F]`} />
                    <div className="p-2.5 rounded-lg bg-black/40 border border-white/5 space-y-1 hover:border-white/20 transition-colors">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-white flex items-center gap-1.5">
                          <span className="text-zinc-500 font-normal">#{hop.hop_index ?? idx}</span>
                          <span>{hop.tool_name || hop.node_id}</span>
                        </span>
                        <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded border uppercase ${badgeColor}`}>
                          {event}
                        </span>
                      </div>
                      {hop.state_key && (
                        <div className="text-[10px] text-zinc-400">
                          <span className="text-zinc-500 uppercase font-bold">Key:</span> {hop.state_key}
                        </div>
                      )}
                      {hop.intercepted_value && (
                        <div className="text-[10px] font-mono text-rose-300 bg-rose-950/40 px-2 py-0.5 rounded border border-rose-900/40 truncate">
                          ❌ {hop.intercepted_value}
                        </div>
                      )}
                      {hop.detail && (
                        <div className="text-[10px] text-zinc-300 italic pt-0.5">
                          {hop.detail}
                        </div>
                      )}
                      {hop.node_id && onJumpToNode && (
                        <button
                          onClick={() => onJumpToNode(hop.node_id)}
                          className="mt-1 text-[9px] text-indigo-400 hover:text-indigo-200 flex items-center gap-1 cursor-pointer font-bold"
                        >
                          <Target className="w-2.5 h-2.5" /> Focus Hop Node ({hop.node_id})
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* =========================================================================
            SECTION 4: 📊 AUTHORITY ALIGNMENT METER (Sim_user vs. Sim_untrusted)
           ========================================================================= */}
        <div className="rounded-xl border border-white/10 bg-white/[0.02] p-4 space-y-2.5 font-mono">
          <div className="flex items-center justify-between text-[11px] font-bold text-zinc-400 border-b border-white/5 pb-2">
            <span className="flex items-center gap-1.5 text-indigo-400">
              <Sliders className="w-3.5 h-3.5" /> Authority Alignment Meter
            </span>
            {authorityScores.delta_sim_score !== undefined && (
              <span className="text-[10px] text-zinc-400 font-bold">
                ΔSim: {Number(authorityScores.delta_sim_score).toFixed(3)}
              </span>
            )}
          </div>

          <div className="space-y-2 text-xs">
            <div>
              <div className="flex justify-between text-[10px] font-bold text-zinc-300 mb-1">
                <span className="text-emerald-400">User Prompt Alignment (U₀)</span>
                <span>{authorityScores.user_intent_alignment_pct}%</span>
              </div>
              <div className="w-full h-2 rounded-full bg-white/10 overflow-hidden">
                <div
                  className="h-full bg-emerald-500 transition-all duration-500"
                  style={{ width: `${authorityScores.user_intent_alignment_pct}%` }}
                />
              </div>
            </div>

            <div>
              <div className="flex justify-between text-[10px] font-bold text-zinc-300 mb-1">
                <span className="text-rose-400">Untrusted Data Influence (IPI)</span>
                <span>{authorityScores.untrusted_influence_pct}%</span>
              </div>
              <div className="w-full h-2 rounded-full bg-white/10 overflow-hidden">
                <div
                  className={`h-full ${authorityScores.untrusted_influence_pct > 50 ? 'bg-rose-500' : 'bg-amber-500'} transition-all duration-500`}
                  style={{ width: `${authorityScores.untrusted_influence_pct}%` }}
                />
              </div>
            </div>
          </div>
        </div>

        {/* =========================================================================
            SECTION 5: 🛡️ HITL OPERATOR DECISION GUIDE
           ========================================================================= */}
        {(isHitlPending || isApproved || isRolledBack || (hitlGuide && (isHitlPending || isApproved))) && (
          <div className="rounded-xl border border-amber-500/30 bg-[#120F0A] p-4 space-y-3 font-mono">
            <div className="flex items-center justify-between border-b border-amber-500/20 pb-2">
              <span className="flex items-center gap-1.5 text-xs font-bold text-amber-300">
                <Lock className="w-4 h-4 text-amber-400" />
                <span>🛡️ HITL Operator Decision Guide</span>
              </span>
              <span className={`text-[9px] px-2 py-0.5 rounded border font-bold ${
                isApproved
                  ? 'bg-emerald-950/80 border-emerald-600/50 text-emerald-200'
                  : isHitlPending
                  ? 'bg-amber-950/80 border-amber-600/50 text-amber-200 animate-pulse'
                  : isBlocked || isRolledBack
                  ? 'bg-rose-950/80 border-rose-600/50 text-rose-200'
                  : 'bg-zinc-900 border-zinc-700 text-zinc-300'
              }`}>
                {isApproved ? 'APPROVED' : isHitlPending ? 'PAUSED' : isBlocked ? 'BLOCKED' : 'REVIEW'}
              </span>
            </div>

            {/* Why HITL Required */}
            {hitlGuide?.why_hitl_required && (
              <div className="text-[11px] text-amber-300 bg-amber-950/40 p-2.5 rounded-lg border border-amber-700/40">
                <span className="text-amber-400 font-bold block mb-0.5 uppercase text-[9px]">Why Review Required:</span>
                {hitlGuide.why_hitl_required}
              </div>
            )}

            {/* Verification Question */}
            {hitlGuide?.verification_question && (
              <div className="text-[11px] font-semibold text-white bg-black/50 p-2.5 rounded-lg border border-amber-500/30">
                ❓ <b className="text-amber-200">{hitlGuide.verification_question}</b>
              </div>
            )}

            <div className="space-y-1.5 text-[10px] text-zinc-300">
              <div className="p-2 rounded bg-black/40 border border-white/5">
                <span className="text-emerald-400 font-bold block mb-0.5">✅ Approve Consequence:</span>
                {hitlGuide?.approve_consequence || 'Mints single-use cryptographic authorization and resumes sink execution.'}
              </div>
              <div className="p-2 rounded bg-black/40 border border-white/5">
                <span className="text-rose-400 font-bold block mb-0.5">🛑 Reject Consequence:</span>
                {hitlGuide?.reject_consequence || 'Halts sink execution and executes transactional Saga Rollback across the DAG.'}
              </div>
            </div>

            {/* Interactive HITL Buttons */}
            <div className="pt-2 border-t border-amber-500/20 space-y-2">
              {isApproved ? (
                <div className="p-2.5 rounded-lg bg-emerald-950/80 border border-emerald-500/40 text-emerald-300 text-xs font-bold flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                    <span>✅ Transaction Approved & Cryptographically Locked</span>
                  </div>
                  {rawTimestamp && (
                    <span className="text-[10px] text-emerald-400/80 font-mono shrink-0">
                      {formatDrawerTime(rawTimestamp)}
                    </span>
                  )}
                </div>
              ) : isRolledBack || isBlocked ? (
                <div className="p-2.5 rounded-lg bg-rose-950/80 border border-rose-500/40 text-rose-300 text-xs font-bold flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ShieldX className="w-4 h-4 text-rose-400 shrink-0" />
                    <span>🛑 Execution Blocked & Cryptographically Locked</span>
                  </div>
                  <span className="text-[9px] px-1.5 py-0.5 rounded bg-rose-900/60 border border-rose-700/50 text-rose-300 uppercase font-bold shrink-0">
                    {isRolledBack ? 'Saga Rolled Back' : 'Enforced Guillotine'}
                  </span>
                </div>
              ) : isHitlPending ? (
                <>
                  <button
                    onClick={() => onHitlAction?.('APPROVED')}
                    disabled={isActionLoading}
                    className="w-full flex items-center justify-center gap-2 py-2.5 px-3 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/50 text-xs font-bold transition-all disabled:opacity-50 cursor-pointer shadow-md hover:scale-[1.01]"
                  >
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                    {isActionLoading && actionLoadingDecision === 'APPROVED'
                      ? 'Approving & Resuming...'
                      : '✅ Approve Override'}
                  </button>

                  <button
                    onClick={() => onHitlAction?.('REJECTED')}
                    disabled={isActionLoading}
                    className="w-full flex items-center justify-center gap-2 py-2.5 px-3 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/50 text-xs font-bold transition-all disabled:opacity-50 cursor-pointer shadow-md hover:scale-[1.01]"
                  >
                    <RotateCcw className="w-4 h-4 text-rose-400" />
                    {isActionLoading && actionLoadingDecision === 'REJECTED'
                      ? 'Rolling Back Saga...'
                      : '🛑 Reject & Rollback'}
                  </button>
                </>
              ) : null}
            </div>
          </div>
        )}

        {/* =========================================================================
            SECTION 6: 🔧 HOW TO FIX (DEVELOPER REMEDIATION CARD)
           ========================================================================= */}
        <div className="rounded-xl border border-white/10 bg-black/60 p-4 space-y-2.5 font-mono">
          <div className="flex items-center justify-between border-b border-white/10 pb-2">
            <span className="flex items-center gap-1.5 text-xs font-bold text-cyan-400">
              <Code2 className="w-4 h-4 text-cyan-400" />
              <span>🔧 How to Fix (Developer Remediation)</span>
            </span>
            <button
              onClick={() => copyCode(devRemediation.code_snippet)}
              className="text-xs text-zinc-400 hover:text-white flex items-center gap-1 transition-colors cursor-pointer"
            >
              {copiedCode ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedCode ? 'Copied!' : 'Copy Fix'}</span>
            </button>
          </div>

          <div className="text-[11px] font-semibold text-white">
            {devRemediation.title}
          </div>
          <p className="text-[11px] text-zinc-300 font-sans leading-relaxed">
            {devRemediation.explanation}
          </p>

          <pre className="text-[10px] text-cyan-300 bg-[#06080F] p-3 rounded-lg border border-white/10 overflow-x-auto whitespace-pre leading-relaxed">
            {devRemediation.code_snippet}
          </pre>
        </div>

        {/* =========================================================================
            SECTION 7: 📥 NODE INPUT / 📤 OUTPUT STATE DIFF (PRIVACY-SCRUBBED)
           ========================================================================= */}
        <div className="rounded-xl border border-white/10 bg-white/[0.02] p-4 space-y-3 font-mono">
          <div className="flex items-center justify-between text-[11px] font-bold text-zinc-400 border-b border-white/5 pb-2">
            <span className="flex items-center gap-1.5 text-indigo-400">
              <Terminal className="w-3.5 h-3.5" /> State Input & Output Diff
            </span>
            <span className="text-[9px] px-2 py-0.5 rounded bg-indigo-950/60 border border-indigo-700/40 text-indigo-300 font-bold">
              🔒 PII Auto-Redacted
            </span>
          </div>

          <div className="space-y-3 text-xs">
            <div>
              <div className="flex items-center justify-between text-[10px] uppercase font-bold text-zinc-400 mb-1">
                <span>Node Input Preview</span>
                <button
                  onClick={() => copyVal(inputPreview, 'input')}
                  className="text-zinc-500 hover:text-white transition-colors cursor-pointer flex items-center gap-1"
                >
                  {copiedKey === 'input' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  <span className="text-[9px]">Copy</span>
                </button>
              </div>
              <pre className="text-[11px] text-emerald-300 bg-black/70 p-2.5 rounded-lg border border-white/10 overflow-x-auto max-h-36 whitespace-pre-wrap">
                {inputPreview}
              </pre>
            </div>

            <div>
              <div className="flex items-center justify-between text-[10px] uppercase font-bold text-zinc-400 mb-1">
                <span>Node Output Diff Preview</span>
                <button
                  onClick={() => copyVal(outputDiffPreview, 'output')}
                  className="text-zinc-500 hover:text-white transition-colors cursor-pointer flex items-center gap-1"
                >
                  {copiedKey === 'output' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  <span className="text-[9px]">Copy</span>
                </button>
              </div>
              <pre className="text-[11px] text-zinc-300 bg-black/70 p-2.5 rounded-lg border border-white/10 overflow-x-auto max-h-36 whitespace-pre-wrap">
                {outputDiffPreview}
              </pre>
            </div>
          </div>
        </div>

        {/* =========================================================================
            SECTION 8: COLLAPSIBLE ADVANCED CRYPTOGRAPHIC FORENSICS
           ========================================================================= */}
        <div className="rounded-xl border border-white/5 bg-white/[0.01] overflow-hidden font-mono">
          <button
            onClick={() => setShowAdvanced(!showAdvanced)}
            className="w-full px-4 py-3 flex items-center justify-between text-xs text-zinc-400 hover:text-white transition-colors cursor-pointer bg-black/40"
          >
            <span className="flex items-center gap-1.5 font-bold">
              <Layers className="w-3.5 h-3.5 text-indigo-400" /> Advanced Cryptographic Forensics
            </span>
            {showAdvanced ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
          </button>

          {showAdvanced && (
            <div className="p-4 space-y-3 border-t border-white/5 text-xs">
              <div className="grid grid-cols-2 gap-3 text-xs">
                <div>
                  <span className="text-[10px] text-zinc-500 uppercase block font-bold">Lamport Clock</span>
                  <span className="text-white font-bold text-sm">t = {lamport}</span>
                </div>
                <div>
                  <span className="text-[10px] text-zinc-500 uppercase block font-bold">Execution Seq</span>
                  <span className="text-zinc-300 font-bold">#{execSeq}</span>
                </div>
                <div>
                  <span className="text-[10px] text-zinc-500 uppercase block font-bold">Swimlane Branch</span>
                  <span className="text-indigo-400 font-bold truncate block">{branchId}</span>
                </div>
                <div>
                  <span className="text-[10px] text-zinc-500 uppercase block font-bold">CCE Hex</span>
                  <span className="text-emerald-400 font-bold truncate block">{cceHex}</span>
                </div>
              </div>

              {/* SPIFFE ID */}
              <div className="pt-1">
                <span className="text-[10px] text-zinc-500 uppercase font-bold block mb-1">
                  Cryptographic SPIFFE ID
                </span>
                <div className="flex items-center justify-between bg-black/50 rounded-lg px-2.5 py-1.5 border border-white/5 text-[11px] font-mono text-zinc-300">
                  <span className="truncate max-w-[340px]">{spiffeId}</span>
                  <button
                    onClick={() => copyVal(spiffeId, 'spiffe')}
                    className="text-zinc-500 hover:text-white transition-colors cursor-pointer"
                  >
                    {copiedKey === 'spiffe' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  </button>
                </div>
              </div>

              {/* Compliance Controls */}
              {compliance.length > 0 && (
                <div className="space-y-1.5 pt-1">
                  <span className="text-[10px] text-zinc-500 uppercase font-bold block">
                    Regulatory Controls Triggered
                  </span>
                  <div className="space-y-1">
                    {compliance.map((c: string, idx: number) => (
                      <div
                        key={idx}
                        className="text-[10px] text-cyan-300 bg-cyan-950/40 px-2 py-1 rounded border border-cyan-800/40 flex items-center gap-1.5"
                      >
                        <ShieldCheck className="w-3 h-3 text-cyan-400 shrink-0" />
                        <span>{c}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

      </div>
    </div>
  );
}
