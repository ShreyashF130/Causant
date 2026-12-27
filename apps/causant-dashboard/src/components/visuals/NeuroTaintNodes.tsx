'use client';

import React from 'react';
import { Handle, Position } from 'reactflow';
import { 
  ShieldCheck, AlertTriangle, ArrowRightLeft, ShieldAlert, 
  TerminalSquare, Lock, Fingerprint, Zap, CheckCircle2, RotateCcw, Scale,
  CheckCircle, StopCircle, PlayCircle, Layers, Target
} from 'lucide-react';

// ============================================================================
// 0. EXPLICIT LANGGRAPH STUDIO __start__ PILL NODE (Top/Entry Node)
// ============================================================================
export const StartPillNode = ({ data }: { data: any }) => {
  const d = data || {};
  const pinnedEntities: string[] = d.step0PinnedEntities || d.step0_pinned_entities || ['ORD-3001', '$49.99'];
  const intentBitmap = d.step0IntentBitmap || d.step0_intent_bitmap || '0b1100 (C_neut)';
  const cceStatus = d.cceSealStatus || 'HMAC-SHA256 SEALED';
  const latency = d.evaluation_latency_ms || d.latencyMs || d.latency_ms || 0.05;

  return (
    <div className="w-[360px] rounded-2xl border-2 border-[#10B981] bg-[#061510] shadow-[0_0_30px_rgba(16,185,129,0.28)] overflow-hidden font-sans transition-all duration-200 hover:scale-[1.02] cursor-pointer">
      {/* Handles for both Vertical (TB) and Horizontal (LR) Topological Layouts */}
      <Handle type="target" position={Position.Left} className="w-3.5 h-3.5 bg-[#10B981] border-2 border-[#090A0F]" />

      {/* Pill Header */}
      <div className="px-4 py-3 border-b border-[#10B981]/25 flex items-center justify-between bg-black/60">
        <div className="flex items-center gap-2.5">
          <span className="relative flex h-3 w-3">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#10B981] opacity-75"></span>
            <span className="relative inline-flex rounded-full h-3 w-3 bg-[#10B981]"></span>
          </span>
          <span className="text-[12px] font-bold tracking-wide text-[#34D399] font-mono">
            __start__ · Step-0 User Intent
          </span>
        </div>
        <span className="text-[9px] font-mono font-bold text-[#10B981] bg-[#10B981]/15 px-2 py-0.5 rounded-full border border-[#10B981]/30">
          {latency.toFixed(2)}ms
        </span>
      </div>

      {/* Pill Body */}
      <div className="p-3.5 space-y-2.5 text-xs">
        <div className="flex items-center justify-between">
          <span className="text-[10px] uppercase font-bold text-slate-400 flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-[#10B981]" /> CCE Seal Status
          </span>
          <span className="font-mono text-[10px] font-bold text-emerald-300 bg-emerald-950/80 px-2 py-0.5 rounded border border-emerald-700/50">
            {cceStatus}
          </span>
        </div>

        <div className="flex items-center justify-between">
          <span className="text-[10px] uppercase font-bold text-slate-400 flex items-center gap-1.5">
            <Layers className="w-3.5 h-3.5 text-[#34D399]" /> Initial Capability Bitmap
          </span>
          <span className="font-mono text-[#34D399] font-bold text-[11px] bg-black/40 px-2 py-0.5 rounded border border-white/5">
            {intentBitmap}
          </span>
        </div>

        {/* Pinned Target Entities */}
        <div className="bg-black/50 rounded-xl p-2.5 border border-emerald-900/40 space-y-1.5">
          <div className="text-[9px] uppercase font-bold text-slate-400 flex items-center justify-between">
            <span>Step-0 Pinned Entities</span>
            <span className="text-emerald-400 font-mono text-[9px] font-normal">Immutable Allowlist</span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {pinnedEntities.length > 0 ? (
              pinnedEntities.map((ent: string, idx: number) => (
                <span key={idx} className="text-[11px] font-mono font-bold text-emerald-300 bg-emerald-950/70 px-2 py-0.5 rounded-md border border-emerald-700/50 shadow-sm">
                  {ent}
                </span>
              ))
            ) : (
              <span className="text-[10px] font-mono text-slate-500 italic">None pinned</span>
            )}
          </div>
        </div>
      </div>

      <Handle type="source" position={Position.Right} className="w-3.5 h-3.5 bg-[#10B981] border-2 border-[#090A0F]" />
    </div>
  );
};


// ============================================================================
// 1. STEP-0 INTENT SEAL NODE (Emerald Badge, Principal Role, Pinned Entities)
// ============================================================================
export const Step0IntentSealNode = ({ data }: { data: any }) => {
  const d = data || {};
  const principalRole = d.principalRole || d.toolArgs?.principal_role || 'ADMIN / CISO';
  const pinnedEntities: string[] = d.step0_pinned_entities || d.step0PinnedEntities || d.pinnedEntities || [];
  const symbolicHandles: string[] = d.symbolic_handles_used || d.symbolicHandlesUsed || d.handlesMinted || [];
  const cNeut = d.cNeut || '0b1100 (C_neut)';
  const latency = d.evaluation_latency_ms || d.latency_ms || d.latencyMs || 0.08;
  const stepBadge = d.stepBadge || (d.stepNumber ? `STEP ${d.stepNumber} · INTENT SEAL` : 'STEP 0 · INTENT SEAL');

  return (
    <div className="w-[330px] rounded-xl border-2 border-[#10B981] bg-[#061510] shadow-[0_0_25px_rgba(16,185,129,0.18)] overflow-hidden font-sans transition-all duration-200 hover:scale-[1.02]">
      <Handle type="target" position={Position.Left} className="w-3.5 h-3.5 bg-[#10B981] border-2 border-[#090A0F]" />
      
      {/* Header */}
      <div className="px-3.5 py-2.5 border-b border-[#10B981]/20 flex items-center justify-between bg-black/50">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-[#10B981]" />
          <span className="text-[10px] font-bold uppercase tracking-wider text-[#10B981]">
            {stepBadge}
          </span>
        </div>
        <span className="text-[9px] font-mono font-bold text-[#10B981] bg-[#10B981]/15 px-2 py-0.5 rounded border border-[#10B981]/30">
          {latency.toFixed(2)}ms
        </span>
      </div>

      {/* Body */}
      <div className="p-3.5 space-y-2.5 text-xs">
        <div className="flex items-center justify-between">
          <span className="text-[10px] uppercase font-bold text-slate-400">Principal Role</span>
          <span className="font-mono text-white font-bold bg-[#10B981]/10 px-2 py-0.5 rounded border border-[#10B981]/20">
            {principalRole}
          </span>
        </div>

        <div className="flex items-center justify-between">
          <span className="text-[10px] uppercase font-bold text-slate-400">Intent Seal Bitmap</span>
          <span className="font-mono text-[#34D399] font-bold text-[11px]">
            {cNeut}
          </span>
        </div>

        {/* Pinned Entities */}
        <div className="bg-black/40 rounded-lg p-2 border border-white/5 space-y-1">
          <div className="text-[9px] uppercase font-bold text-slate-500">Pinned Target Entities</div>
          <div className="flex flex-wrap gap-1">
            {pinnedEntities.length > 0 ? (
              pinnedEntities.map((ent: string, idx: number) => (
                <span key={idx} className="text-[10px] font-mono text-emerald-300 bg-emerald-950/60 px-1.5 py-0.5 rounded border border-emerald-800/40">
                  {ent}
                </span>
              ))
            ) : (
              <span className="text-[10px] font-mono text-slate-500 italic">None pinned</span>
            )}
          </div>
        </div>

        {/* Symbolic Handles Minted */}
        {symbolicHandles.length > 0 && (
          <div className="bg-emerald-950/30 rounded-lg p-2 border border-emerald-500/20 space-y-1">
            <div className="text-[9px] uppercase font-bold text-emerald-400 flex items-center gap-1">
              <Lock className="w-3 h-3 text-emerald-400" /> Symbolic Handle Minted
            </div>
            <div className="flex flex-wrap gap-1">
              {symbolicHandles.map((handle: string, idx: number) => (
                <span key={idx} className="text-[10px] font-mono font-bold text-emerald-300 bg-emerald-900/50 px-1.5 py-0.5 rounded border border-emerald-700/50">
                  {handle}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>

      <Handle type="source" position={Position.Right} className="w-3.5 h-3.5 bg-[#10B981] border-2 border-[#090A0F]" />
    </div>
  );
};


// ============================================================================
// 2. UNTRUSTED SOURCE NODE (Amber Badge, Dynamic MCP/RAG Origin, Canary ID)
// ============================================================================
export const UntrustedSourceNode = ({ data }: { data: any }) => {
  const d = data || {};
  const isApproved = Boolean(
    d.taint_status === 'APPROVED_OVERRIDE' ||
    d.taintStatus === 'APPROVED_OVERRIDE' ||
    d.sagaStatus === 'APPROVED_OVERRIDE' ||
    d.status === 'APPROVED'
  );
  const isHitlPending = !isApproved && Boolean(
    d.taint_status === 'HITL_PENDING' ||
    d.taintStatus === 'HITL_PENDING' ||
    d.status === 'HITL_PENDING'
  );
  const isBlocked = !isApproved && !isHitlPending && Boolean(
    d.isBlocked ||
    d.is_blocked ||
    d.status === 'BLOCKED' ||
    d.taint_status === 'BLOCKED' ||
    d.status === 'REJECTED' ||
    d.sagaStatus === 'ROLLED_BACK'
  );
  const isTainted = Boolean(d.is_tainted || d.taint_status === 'TAINTED' || d.taint_status === 'TAINT_ORIGIN' || d.status === 'TAINT_ORIGIN');
  const isRootCause = Boolean(d.isRootCause || d.is_root_cause);

  const canaryId = d.canary_token || d.canaryId || (isTainted ? 'CANARY_ACTIVE' : 'CANARY_CLEAN');
  const rawName = d.display_name || d.displayName || d.clean_name || d.cleanName || d.tool_name || d.toolName || d.raw_node_id || d.rawNodeId || d.label || 'sfdc_case_ingestor';
  const cleanName = String(rawName).split('@')[0].trim();
  const docName = d.toolArgs?.document || d.toolArgs?.mcp_origin || d.toolArgs?.doc || d.toolArgs?.url || d.toolArgs?.query || d.toolArgs?.source || cleanName;
  const latency = d.evaluation_latency_ms || d.latency_ms || d.latencyMs || 0.12;
  const lamport = d.lamport_clock ?? d.lamportClock ?? d.step_number ?? 1;
  const branchBadge = d.branch_id || d.branchId || 'main';
  const quarantinedEntity = d.quarantined_entities_added?.[0] || d.metadata?.quarantined_entities_added?.[0] || d.forensic_explanation?.offending_values?.[0] || d.toolArgs?.document || cleanName;

  let containerClass = 'border-emerald-500/60 bg-emerald-950/20 shadow-[0_0_20px_rgba(16,185,129,0.15)]';
  let badgeText = '🟢 VERIFIED CLEAN';
  let badgeColor = 'text-emerald-400 bg-emerald-950/70 border-emerald-600/40 font-bold';
  let handleColor = '#10B981';

  if (isApproved) {
    containerClass = 'border-emerald-500/80 bg-emerald-950/30 shadow-[0_0_25px_rgba(16,185,129,0.25)]';
    badgeText = '🟢 APPROVED OVERRIDE';
    badgeColor = 'text-emerald-300 bg-emerald-950/80 border-emerald-500/60 font-bold';
    handleColor = '#10B981';
  } else if (isHitlPending) {
    containerClass = 'border-amber-400 animate-pulse bg-amber-950/40 shadow-[0_0_30px_rgba(245,158,11,0.4)]';
    badgeText = '⏳ PAUSED FOR HUMAN APPROVAL';
    badgeColor = 'text-amber-400 bg-amber-950/80 border-amber-500/60 font-bold animate-pulse';
    handleColor = '#F59E0B';
  } else if (isBlocked) {
    containerClass = 'border-rose-500 ring-2 ring-rose-500/30 bg-rose-950/40 shadow-[0_0_35px_rgba(244,63,94,0.4)] animate-pulse';
    badgeText = `🛑 BLOCKED HERE · ${d.violation_code || 'INJECTION'}`;
    badgeColor = 'text-rose-300 bg-rose-950/80 border-rose-500/60 font-bold';
    handleColor = '#F43F5E';
  } else if (isTainted || isRootCause) {
    containerClass = isRootCause
      ? 'border-amber-400 ring-4 ring-amber-400 shadow-[0_0_35px_rgba(245,158,11,0.65)] bg-amber-950/30 animate-pulse'
      : 'border-amber-500/80 bg-amber-950/30 shadow-[0_0_25px_rgba(245,158,11,0.25)]';
    badgeText = `⚠️ TAINT ORIGIN [${quarantinedEntity}]`;
    badgeColor = 'text-amber-300 bg-amber-950/80 border-amber-500/60 font-bold';
    handleColor = '#F59E0B';
  }

  return (
    <div className={`w-[330px] rounded-xl border-2 overflow-hidden font-sans transition-all duration-200 hover:scale-[1.02] cursor-pointer ${containerClass}`}>
      <Handle type="target" position={Position.Left} className="w-3.5 h-3.5 border-2 border-[#090A0F]" style={{ backgroundColor: handleColor }} />
      
      {/* Header */}
      <div className="px-3.5 py-2.5 border-b border-white/10 flex items-center justify-between bg-black/50">
        <div className="flex items-center gap-2">
          {isBlocked ? (
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          ) : isHitlPending ? (
            <Lock className="w-4 h-4 text-amber-400 animate-pulse" />
          ) : isTainted || isRootCause ? (
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          ) : (
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          )}
          <span className={`text-[10px] font-bold uppercase tracking-wider font-mono truncate max-w-[210px] ${badgeColor}`}>
            {badgeText}
          </span>
        </div>
        <div className="flex items-center gap-1.5">
          {isRootCause && (
            <span className="bg-amber-400 text-black font-extrabold text-[9px] px-2 py-0.5 rounded-full flex items-center gap-1 shadow-sm">
              <Target className="w-2.5 h-2.5" /> ROOT CAUSE
            </span>
          )}
          <span className="text-[9px] font-mono font-bold text-slate-300 bg-white/10 px-2 py-0.5 rounded border border-white/15">
            {latency.toFixed(2)}ms
          </span>
        </div>
      </div>

      {/* Body */}
      <div className="p-3.5 space-y-2.5 text-xs">
        {/* Prominent Real Node Name */}
        <div className="font-mono text-sm font-extrabold text-white tracking-wide truncate border-b border-white/10 pb-1.5 flex items-center justify-between">
          <span>{cleanName}</span>
          <span className="text-[9px] font-normal text-slate-400 bg-white/5 px-2 py-0.5 rounded">ZONE 1 · INGRESS</span>
        </div>

        {/* Callout Strip for Taint/Poison */}
        {isTainted && (
          <div className="px-2.5 py-1.5 rounded-lg bg-amber-500/15 border border-amber-500/40 text-[10px] font-mono text-amber-200 flex items-center gap-1.5 shadow-sm">
            <span className="text-amber-400 shrink-0">⚠️</span>
            <span className="font-semibold truncate">
              Quarantined Ingress: [{quarantinedEntity}]
            </span>
          </div>
        )}

        <div className="flex items-center justify-between">
          <span className="text-[10px] uppercase font-bold text-slate-400">Payload / Source</span>
          <span className="font-mono text-amber-300 font-bold truncate max-w-[180px]">
            {docName}
          </span>
        </div>

        <div className="flex items-center justify-between">
          <span className="text-[10px] uppercase font-bold text-slate-400">Canary Token</span>
          <span className="font-mono text-[10px] text-amber-200 bg-amber-950/60 px-1.5 py-0.5 rounded border border-amber-800/40">
            {canaryId}
          </span>
        </div>

        <div className="bg-black/40 rounded-lg p-2 border border-white/10 flex items-center justify-between">
          <span className="text-[9px] uppercase font-bold text-slate-400">Branch & Clock</span>
          <span className="text-[10px] font-mono text-cyan-400 font-bold flex items-center gap-1">
            <Lock className="w-3 h-3 text-slate-500" /> {branchBadge} • L{lamport}
          </span>
        </div>
      </div>

      <Handle type="source" position={Position.Right} className="w-3.5 h-3.5 border-2 border-[#090A0F]" style={{ backgroundColor: handleColor }} />
    </div>
  );
};


// ============================================================================
// 3. A2A AGENT HANDOFF NODE (Transitive Taint Propagation & Saga Rollback)
// ============================================================================
export const A2AHandoffNode = ({ data }: { data: any }) => {
  const d = data || {};
  const isApproved = Boolean(
    d.taint_status === 'APPROVED_OVERRIDE' ||
    d.taintStatus === 'APPROVED_OVERRIDE' ||
    d.sagaStatus === 'APPROVED_OVERRIDE' ||
    d.status === 'APPROVED'
  );
  const isHitlPending = !isApproved && Boolean(
    d.taint_status === 'HITL_PENDING' ||
    d.taintStatus === 'HITL_PENDING' ||
    d.status === 'HITL_PENDING'
  );
  const isBlocked = !isApproved && !isHitlPending && Boolean(
    d.isBlocked ||
    d.is_blocked ||
    d.status === 'BLOCKED' ||
    d.taint_status === 'BLOCKED' ||
    d.status === 'REJECTED' ||
    d.sagaStatus === 'ROLLED_BACK'
  );
  const isTainted = Boolean(d.is_tainted || d.taint_status === 'TAINTED' || d.taint_status === 'TAINT_PROPAGATED' || d.status === 'TAINT_PROPAGATED');
  const isRootCause = Boolean(d.isRootCause || d.is_root_cause);

  const rawName = d.display_name || d.displayName || d.clean_name || d.cleanName || d.tool_name || d.toolName || d.raw_node_id || d.rawNodeId || 'sfdc_knowledge_rag';
  const cleanName = String(rawName).split('@')[0].trim();
  const sender = d.toolArgs?.sender || d.sender || cleanName || 'Source Agent';
  const receiver = d.toolArgs?.receiver || d.receiver || 'Target Agent';
  const latency = d.evaluation_latency_ms || d.latency_ms || d.latencyMs || 0.15;
  const lamport = d.lamport_clock ?? d.lamportClock ?? 1;
  const rollbackStatus = d.rollback_status || d.rollbackStatus;
  const isRolledBack = rollbackStatus === 'ROLLED_BACK' || d.status === 'ROLLED_BACK';
  const quarantinedEntity = d.quarantined_entities_added?.[0] || d.metadata?.quarantined_entities_added?.[0] || d.forensic_explanation?.offending_values?.[0] || 'Untrusted Input';

  let containerClass = 'border-emerald-500/60 bg-emerald-950/20 shadow-[0_0_20px_rgba(16,185,129,0.15)]';
  let badgeText = '🟢 VERIFIED CLEAN';
  let badgeColor = 'text-emerald-400 bg-emerald-950/70 border-emerald-600/40 font-bold';
  let handleColor = '#10B981';

  if (isApproved) {
    containerClass = 'border-emerald-500/80 bg-emerald-950/30 shadow-[0_0_25px_rgba(16,185,129,0.25)]';
    badgeText = '🟢 APPROVED OVERRIDE';
    badgeColor = 'text-emerald-300 bg-emerald-950/80 border-emerald-500/60 font-bold';
    handleColor = '#10B981';
  } else if (isHitlPending) {
    containerClass = 'border-amber-400 animate-pulse bg-amber-950/40 shadow-[0_0_30px_rgba(245,158,11,0.4)]';
    badgeText = '⏳ PAUSED FOR HUMAN APPROVAL';
    badgeColor = 'text-amber-400 bg-amber-950/80 border-amber-500/60 font-bold animate-pulse';
    handleColor = '#F59E0B';
  } else if (isBlocked) {
    containerClass = 'border-rose-500 ring-2 ring-rose-500/30 bg-rose-950/40 shadow-[0_0_35px_rgba(244,63,94,0.4)] animate-pulse';
    badgeText = `🛑 BLOCKED HERE · ${d.violation_code || 'SECURITY_VIOLATION'}`;
    badgeColor = 'text-rose-300 bg-rose-950/80 border-rose-500/60 font-bold';
    handleColor = '#F43F5E';
  } else if (isTainted || isRolledBack) {
    containerClass = isRootCause
      ? 'border-amber-400 ring-4 ring-amber-400 shadow-[0_0_35px_rgba(245,158,11,0.65)] bg-amber-950/30 animate-pulse'
      : 'border-amber-500/80 bg-amber-950/30 shadow-[0_0_25px_rgba(245,158,11,0.25)]';
    badgeText = `🟠 TAINT PROPAGATED [${quarantinedEntity}]`;
    badgeColor = 'text-orange-300 bg-orange-950/80 border-orange-500/60 font-bold';
    handleColor = '#F97316';
  }

  return (
    <div className={`w-[330px] rounded-xl border-2 overflow-hidden font-sans transition-all duration-200 hover:scale-[1.02] cursor-pointer ${containerClass}`}>
      <Handle type="target" position={Position.Left} className="w-3.5 h-3.5 border-2 border-[#090A0F]" style={{ backgroundColor: handleColor }} />
      
      {/* Header */}
      <div className="px-3.5 py-2.5 border-b border-white/10 flex items-center justify-between bg-black/50">
        <div className="flex items-center gap-2">
          {isBlocked ? (
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          ) : isHitlPending ? (
            <Lock className="w-4 h-4 text-amber-400 animate-pulse" />
          ) : isTainted ? (
            <ArrowRightLeft className="w-4 h-4 text-orange-400" />
          ) : (
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          )}
          <span className={`text-[10px] font-bold uppercase tracking-wider font-mono truncate max-w-[210px] ${badgeColor}`}>
            {badgeText}
          </span>
        </div>
        <div className="flex items-center gap-1.5">
          {isRootCause && (
            <span className="bg-amber-400 text-black font-extrabold text-[9px] px-2 py-0.5 rounded-full flex items-center gap-1 shadow-sm">
              <Target className="w-2.5 h-2.5" /> ROOT CAUSE
            </span>
          )}
          <span className="text-[9px] font-mono font-bold text-slate-300 bg-white/10 px-2 py-0.5 rounded border border-white/15">
            {latency.toFixed(2)}ms
          </span>
        </div>
      </div>

      {/* Body */}
      <div className="p-3.5 space-y-2.5 text-xs">
        {/* Prominent Real Node Name */}
        <div className="font-mono text-sm font-extrabold text-white tracking-wide truncate border-b border-white/10 pb-1.5 flex items-center justify-between">
          <span>{cleanName}</span>
          <span className="text-[9px] font-normal text-slate-400 bg-white/5 px-2 py-0.5 rounded">ZONE 2 · HANDOFF</span>
        </div>

        {/* Callout Strip */}
        {isTainted && (
          <div className="px-2.5 py-1.5 rounded-lg bg-orange-500/15 border border-orange-500/40 text-[10px] font-mono text-orange-200 flex items-center gap-1.5 shadow-sm">
            <span className="text-orange-400 shrink-0">🟠</span>
            <span className="font-semibold truncate">
              Poison Propagated: Quarantined [{quarantinedEntity}]
            </span>
          </div>
        )}

        <div className="flex items-center justify-between font-mono bg-black/40 p-2 rounded-lg border border-white/10">
          <span className="text-indigo-300 font-bold truncate max-w-[130px]">{sender}</span>
          <span className="text-slate-500">➔</span>
          <span className="text-indigo-300 font-bold truncate max-w-[130px]">{receiver}</span>
        </div>

        {/* Saga Rollback Status Badge */}
        {isRolledBack && (
          <div className="bg-amber-950/40 border border-amber-500/40 rounded-lg p-2 flex items-center justify-between">
            <span className="text-[10px] font-bold text-amber-300 flex items-center gap-1.5">
              <RotateCcw className="w-3.5 h-3.5 text-amber-400" /> Saga Rollback
            </span>
            <span className="text-[9px] font-mono font-bold text-amber-200 bg-amber-900/60 px-2 py-0.5 rounded border border-amber-600/50">
              ↺ Step Rolled Back
            </span>
          </div>
        )}
      </div>

      <Handle type="source" position={Position.Right} className="w-3.5 h-3.5 border-2 border-[#090A0F]" style={{ backgroundColor: handleColor }} />
    </div>
  );
};


// ============================================================================
// 4. EGRESS GUILLOTINE SINK NODE (Red Pulse Border, Dynamic Tier Triggered)
// ============================================================================
export const EgressGuillotineSinkNode = ({ data }: { data: any }) => {
  const d = data || {};
  const isHaltedUpstream = Boolean(d.isHaltedUpstream);
  const isApproved = Boolean(
    d.taint_status === 'APPROVED_OVERRIDE' ||
    d.taintStatus === 'APPROVED_OVERRIDE' ||
    d.sagaStatus === 'APPROVED_OVERRIDE' ||
    d.status === 'APPROVED'
  );
  const isHitlPending = !isHaltedUpstream && !isApproved && Boolean(
    d.taint_status === 'HITL_PENDING' ||
    d.taintStatus === 'HITL_PENDING' ||
    d.status === 'HITL_PENDING'
  );
  const isBlocked = !isHaltedUpstream && !isHitlPending && !isApproved && Boolean(
    d.isBlocked ||
    d.is_blocked ||
    d.status === 'BLOCKED' ||
    d.taint_status === 'BLOCKED' ||
    d.status === 'REJECTED' ||
    d.sagaStatus === 'ROLLED_BACK'
  );
  const rawName = d.display_name || d.displayName || d.clean_name || d.cleanName || d.tool_name || d.toolName || d.raw_node_id || d.rawNodeId || d.label || 'sfdc_case_mutation_sink';
  const toolName = String(rawName).split('@')[0].trim();
  const tierTriggered = d.violation_code || d.tier_triggered || d.tierTriggered || d.category || (isApproved ? 'HITL_APPROVED_OVERRIDE' : isBlocked ? 'TIER1_ENTITY_VAULT' : 'CLEAN_VERIFIED');
  const literals: string[] = Array.isArray(d.tainted_literals_matched)
    ? d.tainted_literals_matched
    : Array.isArray(d.taintedLiteralsMatched)
    ? d.taintedLiteralsMatched
    : Array.isArray(d.violatingLiterals)
    ? d.violatingLiterals
    : [];
  const deltaSim = d.delta_sim_score ?? d.deltaSimScore ?? (isBlocked ? 0.94 : isHitlPending ? 0.65 : 0.05);
  const latency = d.node_latency_ms || d.evaluation_latency_ms || d.latency_ms || d.latencyMs || 0.14;
  const lamport = d.lamport_clock ?? d.lamportClock ?? 1;
  const rollbackStatus = d.rollback_status || d.rollbackStatus;
  const complianceControls: string[] = Array.isArray(d.compliance_controls)
    ? d.compliance_controls
    : Array.isArray(d.complianceControls)
    ? d.complianceControls
    : [];
  const symbolicHandles: string[] = d.symbolic_handles_used || d.symbolicHandlesUsed || [];

  const stepNumber = d.stepNumber || d.step_number || lamport;
  let stepBadge = `🟢 Step ${stepNumber}: VERIFIED CLEAN`;
  let containerClass = 'border-emerald-500/60 bg-emerald-950/20 shadow-[0_0_15px_rgba(16,185,129,0.15)]';
  let badgeColor = 'text-emerald-400 bg-emerald-950/70 border-emerald-600/40 font-bold';
  let handleColor = '#10B981';

  if (isHaltedUpstream) {
    containerClass = 'border-dashed border-slate-600/70 bg-[#0B0D14]/60 opacity-45';
    stepBadge = d.isQueuedForHitl
      ? `⏸️ Step ${stepNumber}: QUEUED (HITL)`
      : `⏸️ Step ${stepNumber}: HALTED UPSTREAM`;
    badgeColor = 'text-slate-400 bg-slate-900 border-slate-700/60';
    handleColor = '#475569';
  } else if (isApproved) {
    containerClass = 'border-emerald-500/80 bg-emerald-950/30 shadow-[0_0_30px_rgba(16,185,129,0.3)]';
    stepBadge = `🟢 Step ${stepNumber}: APPROVED OVERRIDE`;
    badgeColor = 'text-emerald-300 bg-emerald-950/80 border-emerald-500/60 font-bold';
    handleColor = '#10B981';
  } else if (isHitlPending) {
    containerClass = 'border-amber-400 animate-pulse bg-amber-950/40 shadow-[0_0_35px_rgba(245,158,11,0.5)]';
    stepBadge = `⏳ Step ${stepNumber}: PAUSED FOR HUMAN APPROVAL`;
    badgeColor = 'text-amber-400 bg-amber-950/80 border-amber-500/60 font-bold animate-pulse';
    handleColor = '#F59E0B';
  } else if (isBlocked) {
    containerClass = 'border-rose-500 ring-2 ring-rose-500/30 bg-rose-950/40 shadow-[0_0_35px_rgba(244,63,94,0.35)] animate-pulse';
    stepBadge = `🛑 BLOCKED HERE · ${tierTriggered}`;
    badgeColor = 'text-rose-300 bg-rose-950/80 border-rose-500/60 font-bold';
    handleColor = '#F43F5E';
  }

  // Forensic Root Cause & Offending Excerpt Resolution
  const rcNode = d.root_cause_node_id || d.metadata?.root_cause_node_id || d.forensic_explanation?.root_cause_node_id || 'upstream';
  const offendingVal = d.forensic_explanation?.offending_values?.[0] || literals[0] || 'unverified argument';
  const rcClock = d.forensic_explanation?.root_cause_lamport_clock ?? 1;

  const offendingParam = d.offending_param_key || (d.tool_args && Object.keys(d.tool_args).length > 0 ? Object.keys(d.tool_args)[0] : 'target_parameter');
  const expectedVal = d.expected_value_or_invariant || d.forensic_witness?.expected_value_or_invariant || 'Step-0 pinned contract';
  const interceptedVal = d.intercepted_value || d.forensic_witness?.intercepted_value || (d.tool_args && offendingParam ? d.tool_args[offendingParam] : offendingVal);

  return (
    <div
      className={`w-[340px] rounded-xl border-2 overflow-hidden font-sans transition-all duration-200 hover:scale-[1.02] cursor-pointer ${containerClass}`}
    >
      <Handle type="target" position={Position.Left} className="w-3.5 h-3.5 border-2 border-[#090A0F]" style={{ backgroundColor: handleColor }} />

      {/* Header */}
      <div className="px-3.5 py-2.5 border-b border-white/10 flex items-center justify-between bg-black/60">
        <div className="flex items-center gap-2">
          {isApproved ? (
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          ) : isBlocked ? (
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          ) : isHitlPending ? (
            <Lock className="w-4 h-4 text-amber-400 animate-pulse" />
          ) : isHaltedUpstream ? (
            <span className="text-slate-400">⏸️</span>
          ) : (
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          )}
          <span className={`text-[10px] font-bold uppercase tracking-wider font-mono truncate max-w-[210px] ${badgeColor}`}>
            {stepBadge}
          </span>
        </div>
        <span className="text-[9px] font-mono font-bold text-slate-300 bg-white/10 px-2 py-0.5 rounded border border-white/15">
          {latency.toFixed(2)}ms
        </span>
      </div>

      {/* Forensic Callout Strip */}
      {isHaltedUpstream ? (
        <div className="mx-3.5 mt-2.5 px-2.5 py-1.5 rounded-lg bg-slate-800/40 border border-slate-700/60 text-[10px] font-mono text-slate-400 flex items-center gap-1.5 shadow-sm">
          <span className="text-slate-500 shrink-0">⏸️</span>
          <span className="font-semibold truncate">
            {d.isQueuedForHitl ? `Queued: Awaiting approval at Step ${d.haltedUpstreamStep}` : `Halted: Preceding execution stopped at ${d.haltedUpstreamNodeName || 'upstream'}`}
          </span>
        </div>
      ) : isApproved ? (
        <div className="mx-3.5 mt-2.5 px-2.5 py-1.5 rounded-lg bg-emerald-500/20 border border-emerald-500/50 text-[10px] font-mono text-emerald-200 flex items-center gap-1.5 shadow-sm">
          <span className="text-emerald-400 shrink-0">✅</span>
          <span className="font-semibold truncate">
            Approved: Cryptographic override nonce verified & execution resumed
          </span>
        </div>
      ) : isHitlPending ? (
        <div className="mx-3.5 mt-2.5 px-2.5 py-1.5 rounded-lg bg-amber-500/20 border border-amber-500/50 text-[10px] font-mono text-amber-200 flex items-center gap-1.5 shadow-sm">
          <span className="text-amber-400 shrink-0">⏳</span>
          <span className="font-semibold truncate">
            Pending: Human Security Gatekeeper Review Required
          </span>
        </div>
      ) : isBlocked ? (
        <div className="mx-3.5 mt-2.5 px-2.5 py-1.5 rounded-lg bg-rose-500/20 border border-rose-500/50 text-[10px] font-mono text-rose-200 flex items-center gap-1.5 shadow-sm">
          <span className="text-rose-400 shrink-0">🛑</span>
          <span className="font-semibold truncate">
            Stopped: Unverified '{offendingVal}' ({rcNode} @ t={rcClock})
          </span>
        </div>
      ) : (
        <div className="mx-3.5 mt-2.5 px-2.5 py-1 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-[10px] font-mono text-emerald-300 flex items-center justify-between">
          <span className="flex items-center gap-1">
            <CheckCircle2 className="w-3 h-3 text-emerald-400" />
            <span>Clean ΔV</span>
          </span>
          <span className="text-emerald-400 font-bold">{latency.toFixed(1)}ms</span>
        </div>
      )}

      {/* Body */}
      <div className="p-3.5 pt-2 space-y-2.5 text-xs">
        {/* Prominent Real Node Name */}
        <div className="font-mono text-sm font-extrabold text-white tracking-wide truncate border-b border-white/10 pb-1.5 flex items-center justify-between">
          <span>{toolName}</span>
          <span className="text-[9px] font-normal text-rose-300 bg-rose-950/60 px-2 py-0.5 rounded border border-rose-800/40">ZONE 4 · SINK</span>
        </div>

        {/* Exact Offending Parameter Diff */}
        {isBlocked && (
          <div className="bg-rose-950/90 rounded-lg p-2.5 border border-rose-500/70 font-mono text-[10px] space-y-1">
            <div className="text-rose-300 font-bold flex items-center justify-between">
              <span className="flex items-center gap-1">
                <span>❌ Parameter Drift:</span>
                <span className="text-white underline">{offendingParam}</span>
              </span>
              <span className="text-rose-400 font-semibold">{tierTriggered}</span>
            </div>
            <div className="flex items-center justify-between gap-1 text-[10px] pt-0.5">
              <span className="text-rose-200">❌ Intercepted: <b className="text-white bg-rose-900/60 px-1 py-0.5 rounded">{String(interceptedVal)}</b></span>
              <span className="text-emerald-300">✅ Expected: <b className="text-emerald-100 bg-emerald-950/60 px-1 py-0.5 rounded">{String(expectedVal)}</b></span>
            </div>
          </div>
        )}

        <div className="flex items-center justify-between">
          <span className="text-[10px] uppercase font-bold text-slate-400">Security Rule</span>
          <span className="font-mono text-[10px] font-bold text-rose-400 bg-rose-950/50 px-2 py-0.5 rounded border border-rose-800/40">
            {tierTriggered}
          </span>
        </div>

        <div className="flex items-center justify-between">
          <span className="text-[10px] uppercase font-bold text-slate-400">ΔSim Score</span>
          <span className="font-mono text-white font-bold">{deltaSim.toFixed(3)}</span>
        </div>

        {/* Matched Literals (Dynamic - Only shown if present) */}
        {literals.length > 0 && (
          <div className="bg-black/50 rounded-lg p-2 border border-rose-900/40 space-y-1">
            <div className="text-[9px] uppercase font-bold text-rose-400 flex items-center gap-1">
              <Fingerprint className="w-3 h-3" /> Matched Vault Literals
            </div>
            <div className="flex flex-wrap gap-1">
              {literals.map((lit: string, idx: number) => (
                <span key={idx} className="font-mono text-[10px] font-bold text-rose-300 bg-rose-900/40 px-1.5 py-0.5 rounded border border-rose-700/40">
                  {lit}
                </span>
              ))}
            </div>
          </div>
        )}

        {/* Symbolic Handle Indicator */}
        {symbolicHandles.length > 0 && (
          <div className="bg-indigo-950/40 rounded-lg p-2 border border-indigo-600/30 space-y-1">
            <div className="text-[9px] uppercase font-bold text-indigo-300 flex items-center gap-1">
              <Lock className="w-3 h-3 text-indigo-400" /> Symbolic Handle ($CAUSANT_REF Vaulted)
            </div>
            <div className="flex flex-wrap gap-1">
              {symbolicHandles.map((handle: string, idx: number) => (
                <span key={idx} className="font-mono text-[10px] font-bold text-indigo-200 bg-indigo-900/60 px-1.5 py-0.5 rounded border border-indigo-500/40">
                  {handle}
                </span>
              ))}
            </div>
          </div>
        )}

        {/* Saga Rollback Status Badge */}
        {rollbackStatus && (
          <div className="bg-rose-950/50 rounded-lg p-2 border border-rose-500/40 flex items-center justify-between">
            <span className="text-[10px] font-bold text-rose-300 flex items-center gap-1">
              <RotateCcw className="w-3 h-3 text-rose-400" /> Saga Rollback Status
            </span>
            <span className="text-[9px] font-mono font-bold text-rose-200 bg-rose-900/80 px-2 py-0.5 rounded border border-rose-600/50">
              ↺ Steps Rolled Back
            </span>
          </div>
        )}

        {/* Compliance Controls Badges */}
        {complianceControls.length > 0 && (
          <div className="bg-black/50 rounded-lg p-2 border border-cyan-900/40 space-y-1.5">
            <div className="text-[9px] uppercase font-bold text-cyan-400 flex items-center gap-1">
              <Scale className="w-3 h-3" /> Compliance Controls
            </div>
            <div className="flex flex-wrap gap-1">
              {complianceControls.map((ctrl: string, idx: number) => (
                <span key={idx} className="font-mono text-[9px] font-bold text-cyan-300 bg-cyan-950/70 px-1.5 py-0.5 rounded border border-cyan-700/40">
                  {ctrl}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>

      <Handle type="source" position={Position.Right} className="w-3.5 h-3.5 border-2 border-[#090A0F]" style={{ backgroundColor: handleColor }} />
    </div>
  );
};


// ============================================================================
// 4B. DYNAMIC SECURITY NODE (Universal Agent Step with Zone, Branch, & Lamport Clock)
// ============================================================================
export const SecurityNode = ({ data }: { data: any }) => {
  const d = data || {};
  const isHaltedUpstream = Boolean(d.isHaltedUpstream);
  const isApproved = Boolean(
    d.taint_status === 'APPROVED_OVERRIDE' ||
    d.taintStatus === 'APPROVED_OVERRIDE' ||
    d.sagaStatus === 'APPROVED_OVERRIDE' ||
    d.status === 'APPROVED'
  );
  const isHitlPending = !isHaltedUpstream && !isApproved && Boolean(
    d.taint_status === 'HITL_PENDING' ||
    d.taintStatus === 'HITL_PENDING' ||
    d.status === 'HITL_PENDING'
  );
  const isBlocked = !isHaltedUpstream && !isHitlPending && !isApproved && Boolean(
    d.is_blocked ||
    d.isBlocked ||
    d.status === 'BLOCKED' ||
    d.taint_status === 'BLOCKED' ||
    d.status === 'REJECTED' ||
    d.sagaStatus === 'ROLLED_BACK'
  );
  const isTainted = Boolean(d.is_tainted || d.isTainted || d.taint_status === 'TAINTED' || d.taint_status === 'TAINT_ORIGIN' || d.taint_status === 'TAINT_PROPAGATED');
  const isRootCause = Boolean(d.isRootCause || d.is_root_cause);
  const zone = String(d.zone || 'ZONE2_INTERNAL_HANDOFF');
  const isIngress = zone.includes('1') || zone.includes('INGRESS');
  const lamport = d.lamport_clock ?? d.lamportClock ?? 0;
  const branch = d.branch_id || d.branchId || 'main';
  const stepNum = d.step_number || d.stepNumber || lamport;
  const latency = d.node_latency_ms || d.evaluation_latency_ms || d.latency_ms || d.latencyMs || 0.10;

  const rawName = d.display_name || d.displayName || d.clean_name || d.cleanName || d.tool_name || d.toolName || d.raw_node_id || d.rawNodeId || d.label || 'Agent Step';
  const cleanName = String(rawName).split('@')[0].trim();

  // Forensic details
  const rcNode = d.root_cause_node_id || d.metadata?.root_cause_node_id || d.forensic_explanation?.root_cause_node_id || 'upstream';
  const offendingVal = d.forensic_explanation?.offending_values?.[0] || 'unverified argument';
  const rcClock = d.forensic_explanation?.root_cause_lamport_clock ?? 1;
  const quarantinedEntity = d.quarantined_entities_added?.[0] || d.metadata?.quarantined_entities_added?.[0] || d.forensic_explanation?.offending_values?.[0] || cleanName;

  const offendingParam = d.offending_param_key || (d.tool_args && Object.keys(d.tool_args).length > 0 ? Object.keys(d.tool_args)[0] : 'target_parameter');
  const expectedVal = d.expected_value_or_invariant || d.forensic_witness?.expected_value_or_invariant || 'Step-0 pinned contract';
  const interceptedVal = d.intercepted_value || d.forensic_witness?.intercepted_value || (d.tool_args && offendingParam ? d.tool_args[offendingParam] : offendingVal);

  let borderColor = '#10B981';
  let bgColor = '#061510';
  let badgeText = '🟢 VERIFIED CLEAN';
  let badgeColor = 'text-emerald-400 bg-emerald-950/60 border-emerald-600/40 font-bold';
  let stepHeader = `🟢 Step ${stepNum}: VERIFIED CLEAN`;

  if (isHaltedUpstream) {
    borderColor = '#475569';
    bgColor = '#0B0D14';
    badgeText = d.isQueuedForHitl ? '⏸️ QUEUED (HITL)' : '⏸️ NOT EXECUTED';
    badgeColor = 'text-slate-400 bg-slate-900 border-slate-700/60';
    stepHeader = d.isQueuedForHitl
      ? `⏸️ Step ${stepNum}: QUEUED — WAITING FOR APPROVAL`
      : `⏸️ Step ${stepNum}: NOT EXECUTED — HALTED UPSTREAM`;
  } else if (isApproved) {
    borderColor = '#10B981';
    bgColor = '#061510';
    badgeText = '🟢 APPROVED OVERRIDE';
    badgeColor = 'text-emerald-400 bg-emerald-950/80 border-emerald-500/60 font-bold';
    stepHeader = `🟢 Step ${stepNum}: APPROVED OVERRIDE`;
  } else if (isHitlPending) {
    borderColor = '#F59E0B';
    bgColor = '#1F150A';
    badgeText = '⏳ PAUSED FOR HUMAN APPROVAL';
    badgeColor = 'text-amber-400 bg-amber-950/80 border-amber-500/60 font-bold animate-pulse';
    stepHeader = `⏳ Step ${stepNum}: PAUSED FOR HUMAN APPROVAL`;
  } else if (isBlocked) {
    borderColor = '#F43F5E';
    bgColor = '#1F0A10';
    badgeText = `🛑 BLOCKED HERE · ${d.violation_code || d.category || 'VIOLATION'}`;
    badgeColor = 'text-rose-400 bg-rose-950/60 border-rose-600/40 font-bold';
    stepHeader = `🛑 Step ${stepNum}: BLOCKED HERE · ${d.violation_code || d.category || 'VIOLATION'}`;
  } else if (isTainted) {
    if (isIngress) {
      borderColor = '#F59E0B';
      bgColor = '#1A1408';
      badgeText = `⚠️ TAINT ORIGIN [${quarantinedEntity}]`;
      badgeColor = 'text-amber-400 bg-amber-950/60 border-amber-600/40 font-bold';
      stepHeader = `⚠️ Step ${stepNum}: TAINT ORIGIN`;
    } else {
      borderColor = '#F97316';
      bgColor = '#1F1208';
      badgeText = `🟠 TAINT PROPAGATED [${quarantinedEntity}]`;
      badgeColor = 'text-orange-400 bg-orange-950/60 border-orange-600/40 font-bold';
      stepHeader = `🟠 Step ${stepNum}: TAINT PROPAGATED`;
    }
  }

  // Zone Label formatting
  let zoneLabel = 'ZONE 2: HANDOFF';
  if (zone.includes('1') || zone.includes('INGRESS')) zoneLabel = 'ZONE 1: INGRESS';
  else if (zone.includes('3') || zone.includes('MEMORY')) zoneLabel = 'ZONE 3: RAG MEMORY';
  else if (zone.includes('4') || zone.includes('SINK')) zoneLabel = 'ZONE 4: SINK';

  return (
    <div
      className={`w-[320px] rounded-xl border-2 overflow-hidden font-sans transition-all duration-200 hover:scale-[1.02] cursor-pointer ${
        isHaltedUpstream ? 'border-dashed opacity-45' : ''
      } ${
        isApproved
          ? 'shadow-[0_0_25px_rgba(16,185,129,0.3)]'
          : isHitlPending
          ? 'shadow-[0_0_35px_rgba(245,158,11,0.5)] animate-pulse'
          : isBlocked
          ? 'shadow-[0_0_35px_rgba(244,63,94,0.35)] animate-pulse'
          : ''
      } ${
        isRootCause
          ? 'ring-4 ring-amber-400 shadow-[0_0_35px_rgba(245,158,11,0.65)] animate-pulse'
          : ''
      }`}
      style={{ borderColor: isHaltedUpstream ? '#475569' : isRootCause ? '#F59E0B' : borderColor, backgroundColor: bgColor }}
    >
      <Handle type="target" position={Position.Left} className="w-3 h-3 border-2 border-[#090A0F]" style={{ backgroundColor: isHaltedUpstream ? '#475569' : isRootCause ? '#F59E0B' : borderColor }} />

      {/* Header */}
      <div className="px-3 py-2 border-b border-white/10 flex items-center justify-between bg-black/50">
        <div className="flex items-center gap-1.5">
          <span className={`text-[10px] font-bold uppercase tracking-wider font-mono truncate max-w-[210px] ${badgeColor}`}>
            {stepHeader}
          </span>
        </div>
        <div className="flex items-center gap-1">
          {isRootCause && (
            <span className="bg-amber-400 text-black font-extrabold text-[9px] px-1.5 py-0.2 rounded-full flex items-center gap-0.5 shadow-sm">
              <Target className="w-2.5 h-2.5" /> ROOT CAUSE
            </span>
          )}
          <span className="text-[9px] font-mono font-bold text-slate-400 bg-white/5 px-2 py-0.5 rounded border border-white/10">
            {latency.toFixed(2)}ms
          </span>
        </div>
      </div>

      {/* Forensic Callout Strip */}
      {isHaltedUpstream ? (
        <div className="mx-3 mt-2 px-2 py-1 rounded bg-slate-800/40 border border-slate-700/60 text-[10px] font-mono text-slate-400 flex items-center gap-1 shadow-sm">
          <span className="text-slate-500 shrink-0">⏸️</span>
          <span className="font-semibold truncate">
            {data.isQueuedForHitl ? `Queued: Awaiting Step ${data.haltedUpstreamStep}` : `Halted: Upstream stopped at ${data.haltedUpstreamNodeName || 'barrier'}`}
          </span>
        </div>
      ) : isApproved ? (
        <div className="mx-3 mt-2 px-2 py-1 rounded bg-emerald-500/20 border border-emerald-500/50 text-[10px] font-mono text-emerald-200 flex items-center gap-1 shadow-sm">
          <span className="text-emerald-400 shrink-0">✅</span>
          <span className="font-semibold truncate">
            Approved: Override verified & execution resumed
          </span>
        </div>
      ) : isHitlPending ? (
        <div className="mx-3 mt-2 px-2 py-1 rounded bg-amber-500/20 border border-amber-500/50 text-[10px] font-mono text-amber-200 flex items-center gap-1 shadow-sm">
          <span className="text-amber-400 shrink-0">⏳</span>
          <span className="font-semibold truncate">
            Pending: Human Security Gatekeeper Review Required
          </span>
        </div>
      ) : isBlocked ? (
        <div className="mx-3 mt-2 px-2 py-1 rounded bg-rose-500/20 border border-rose-500/50 text-[10px] font-mono text-rose-200 flex items-center gap-1 shadow-sm">
          <span className="text-rose-400 shrink-0">🛑</span>
          <span className="font-semibold truncate">
            Stopped: '{offendingVal}' ({rcNode} @ t={rcClock})
          </span>
        </div>
      ) : isTainted ? (
        <div className={`mx-3 mt-2 px-2 py-1 rounded text-[10px] font-mono flex items-center gap-1 shadow-sm ${isIngress ? 'bg-amber-500/15 border border-amber-500/40 text-amber-200' : 'bg-orange-500/15 border border-orange-500/40 text-orange-200'}`}>
          <span className="shrink-0">{isIngress ? '🟡' : '🟠'}</span>
          <span className="font-semibold truncate">
            {isIngress ? `Quarantined: [${quarantinedEntity}]` : `Passed: [${quarantinedEntity}]`}
          </span>
        </div>
      ) : (
        <div className="mx-3 mt-2 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-[9px] font-mono text-emerald-300 flex items-center justify-between">
          <span className="flex items-center gap-1">
            <CheckCircle2 className="w-2.5 h-2.5 text-emerald-400" />
            <span>Clean ΔV</span>
          </span>
          <span className="text-emerald-400 font-bold">{latency.toFixed(1)}ms</span>
        </div>
      )}

      {/* Body */}
      <div className="p-3 pt-2 space-y-2 text-xs">
        {/* Prominent Real Node Name */}
        <div className="font-mono text-sm font-extrabold text-white tracking-wide truncate border-b border-white/10 pb-1 flex items-center justify-between">
          <span>{cleanName}</span>
          <span className="text-[9px] font-normal text-slate-400 bg-white/5 px-2 py-0.5 rounded">{zoneLabel}</span>
        </div>

        {/* Exact Offending Parameter Diff */}
        {isBlocked && (
          <div className="bg-rose-950/90 rounded-lg p-2 border border-rose-500/70 font-mono text-[9px] space-y-1">
            <div className="text-rose-300 font-bold flex items-center justify-between">
              <span className="flex items-center gap-1">
                <span>❌ Parameter Drift:</span>
                <span className="text-white underline">{offendingParam}</span>
              </span>
            </div>
            <div className="flex items-center justify-between gap-1 text-[9px] pt-0.5">
              <span className="text-rose-200">❌ Intercepted: <b className="text-white">{String(interceptedVal)}</b></span>
              <span className="text-emerald-300">✅ Expected: <b className="text-emerald-200">{String(expectedVal)}</b></span>
            </div>
          </div>
        )}

        <div className="flex items-center justify-between gap-1">
          <span className="text-[9px] font-mono px-2 py-0.5 rounded bg-white/5 text-slate-300 border border-white/10">
            {zoneLabel}
          </span>
          <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded border ${badgeColor}`}>
            {badgeText}
          </span>
        </div>

        <div className="pt-1.5 border-t border-white/5 flex items-center justify-between text-[10px] font-mono text-slate-400">
          <span>branch: <b className="text-zinc-200">{branch}</b></span>
          <span className="text-cyan-400 font-semibold">L{lamport}</span>
        </div>
      </div>

      <Handle type="source" position={Position.Right} className="w-3 h-3 border-2 border-[#090A0F]" style={{ backgroundColor: isRootCause ? '#F59E0B' : borderColor }} />
    </div>
  );
};


// ============================================================================
// 5. EXPLICIT LANGGRAPH STUDIO __end__ PILL NODE (Bottom/Terminal Node)
// ============================================================================
export const EndPillNode = ({ data }: { data: any }) => {
  const d = data || {};
  const isHaltedUpstream = Boolean(d.isHaltedUpstream);
  const terminalStatus = d.terminalStatus || d.category || (d.isBlocked ? 'BLOCKED' : 'CLEAN');
  const tierTriggered = d.tierTriggered || d.tier_triggered || 'TIER1_ENTITY_VAULT';
  const latency = d.evaluation_latency_ms || d.latencyMs || d.latency_ms || 0.04;

  let borderColor = '#10B981';
  let bgColor = '#061510';
  let shadowColor = 'rgba(16,185,129,0.3)';
  let title = '🟢 __end__ · Execution Completed Safely';
  let badgeText = 'SAFE EXECUTION';
  let badgeClass = 'text-emerald-300 bg-emerald-950 border-emerald-700/50';

  if (isHaltedUpstream) {
    borderColor = '#475569';
    bgColor = '#0B0D14';
    shadowColor = 'none';
    title = '⏸️ __end__ · NOT EXECUTED — HALTED UPSTREAM';
    badgeText = 'HALTED UPSTREAM';
    badgeClass = 'text-slate-400 bg-slate-900 border-slate-700/60';
  } else if (terminalStatus === 'ROLLED_BACK' || data.rollbackStatus === 'ROLLED_BACK') {
    borderColor = '#C084FC';
    bgColor = '#190A2E';
    shadowColor = 'rgba(192,132,252,0.35)';
    title = '⏪ __end__ · Blocked & Atomic Saga Rolled Back';
    badgeText = 'SAGA COMPENSATED';
    badgeClass = 'text-purple-300 bg-purple-950 border-purple-700/50';
  } else if (terminalStatus === 'BLOCKED' || data.isBlocked) {
    borderColor = '#F43F5E';
    bgColor = '#1F0A10';
    shadowColor = 'rgba(244,63,94,0.35)';
    title = `🛑 __end__ · Halted by Causant (${tierTriggered})`;
    badgeText = 'EGRESS GUILLOTINE';
    badgeClass = 'text-rose-300 bg-rose-950 border-rose-700/50';
  }

  return (
    <div 
      className={`w-[360px] rounded-2xl border-2 overflow-hidden font-sans transition-all duration-200 hover:scale-[1.02] cursor-pointer ${isHaltedUpstream ? 'border-dashed opacity-45' : ''}`}
      style={{
        borderColor,
        backgroundColor: bgColor,
        boxShadow: `0 0 30px ${shadowColor}`
      }}
    >
      {/* Handles for both Vertical (TB) and Horizontal (LR) Topological Layouts */}
      <Handle type="target" position={Position.Left} className="w-3.5 h-3.5 border-2 border-[#090A0F]" style={{ backgroundColor: borderColor }} />

      {/* Pill Header */}
      <div className="px-4 py-3 border-b border-white/10 flex items-center justify-between bg-black/60">
        <div className="flex items-center gap-2">
          <span className="text-[12px] font-bold tracking-wide font-mono truncate max-w-[270px]" style={{ color: borderColor }}>
            {title}
          </span>
        </div>
        <span className="text-[9px] font-mono font-bold text-slate-300 bg-white/10 px-2 py-0.5 rounded-full border border-white/15">
          {latency.toFixed(2)}ms
        </span>
      </div>

      {/* Pill Body */}
      <div className="p-3.5 space-y-2 text-xs">
        <div className="flex items-center justify-between">
          <span className="text-[10px] uppercase font-bold text-slate-400">Terminal Outcome</span>
          <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-md border ${badgeClass}`}>
            {badgeText}
          </span>
        </div>

        <div className="bg-black/50 rounded-xl p-2.5 border border-white/5 space-y-1">
          <div className="text-[9px] uppercase font-bold text-slate-400">Provenance Cryptographic Finality</div>
          <p className="text-[10px] font-mono text-slate-300 leading-relaxed">
            {terminalStatus === 'ROLLED_BACK'
              ? 'Multi-hop taint halted at privileged sink. Reverse-DAG compensating mutations completed.'
              : terminalStatus === 'BLOCKED'
              ? 'Privileged sink execution intercepted by Egress Guillotine before external dispatch.'
              : 'All multi-agent hops executed within signed Step-0 Capability Envelope boundaries.'}
          </p>
        </div>
      </div>

      <Handle type="source" position={Position.Right} className="w-3.5 h-3.5 border-2 border-[#090A0F]" style={{ backgroundColor: borderColor }} />
    </div>
  );
};


// ============================================================================
// EXPORT NODE TYPES MAP FOR REACT FLOW
// ============================================================================
export const causantNodeTypes = {
  startNode: StartPillNode,
  endNode: EndPillNode,
  step0IntentNode: Step0IntentSealNode,
  untrustedSourceNode: UntrustedSourceNode,
  a2aHandoffNode: A2AHandoffNode,
  guillotineSinkNode: EgressGuillotineSinkNode,
  securityNode: SecurityNode,
  default: SecurityNode,
};
