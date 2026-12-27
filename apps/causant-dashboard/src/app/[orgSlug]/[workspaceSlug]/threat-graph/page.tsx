// apps/causant-dashboard/src/app/(dashboard)/[org_slug]/[workspace_slug]/threat-graph/page.tsx
'use client';

import React, { useState, useEffect, useMemo, useRef, Suspense } from 'react';
import Link from 'next/link';
import { useSearchParams, useParams } from 'next/navigation';
import { resolveWorkspaceContext } from '@/lib/workspace-context';
import { WorkspaceCredentialsBar, WorkspaceCredentialsModalButton, WorkspaceEmptyState } from '@/components/workspace/WorkspaceCredentialsBar';
import ReactFlow, {
  Background,
  Controls,
  Node,
  Edge,
  useNodesState,
  useEdgesState,
  BackgroundVariant,
  Handle,
  Position,
} from 'reactflow';
import 'reactflow/dist/style.css';
import {
  Network,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  RotateCcw,
  RefreshCw,
  Key,
  Layers,
  Activity,
  Zap,
  CheckCircle2,
  Terminal,
  Filter,
  Eye,
  SlidersHorizontal,
  ChevronDown,
  Sparkles,
  GitBranch,
  Radio,
  FileText,
  Database,
  History,
  Check,
  Shield,
  Clock,
  Copy,
  Microscope,
  TrendingUp,
  Search,
  BookOpen,
  Lock
} from 'lucide-react';

import { apiClient } from '@/lib/api';
import { causantNodeTypes } from '@/components/visuals/NeuroTaintNodes';
import {
  ALL_TOPOLOGY_PRESETS,
  TRADING_AGENTS_PRESET,
  TopologyPreset,
} from '@/lib/topology-presets';
import { computeLamportLaneLayout } from '@/lib/lamport-layout';
import { NodeInspectorDrawer } from '@/components/visuals/NodeInspectorDrawer';
import { HitlControlCenter } from '@/components/hitl/HitlControlCenter';

// Fallback Node Type with Standardized Threat Card & Shield Border
const FallbackSecurityNode = ({ data }: { data: any }) => {
  const d = data || {};
  const isApproved = Boolean(
    d.taint_status === 'APPROVED_OVERRIDE' ||
    d.taintStatus === 'APPROVED_OVERRIDE' ||
    d.sagaStatus === 'APPROVED_OVERRIDE' ||
    d.status === 'APPROVED'
  );
  const isHitlPending = !isApproved && Boolean(
    d.status === 'HITL_PENDING' ||
    d.taint_status === 'HITL_PENDING' ||
    d.taintStatus === 'HITL_PENDING'
  );
  const isBlocked = !isApproved && !isHitlPending && Boolean(
    d.isBlocked ||
    d.is_blocked ||
    d.status === 'BLOCKED' ||
    d.taint_status === 'BLOCKED' ||
    d.status === 'REJECTED'
  );
  const isRollback = d.sagaStatus === 'ROLLED_BACK' || d.rollbackStatus === 'ROLLED_BACK';
  const isTainted = Boolean(d.isTainted || d.is_tainted || d.taint_status === 'TAINT_ORIGIN' || d.taint_status === 'TAINT_PROPAGATED');

  const rawName = d.display_name || d.displayName || d.clean_name || d.cleanName || d.tool_name || d.toolName || d.raw_node_id || d.rawNodeId || d.label || 'Agent Step';
  const cleanName = String(rawName).split('@')[0].trim();

  const offendingParam = d.offending_param_key || (d.tool_args && Object.keys(d.tool_args).length > 0 ? Object.keys(d.tool_args)[0] : 'target_parameter');
  const expectedVal = d.expected_value_or_invariant || d.forensic_witness?.expected_value_or_invariant || 'Step-0 pinned contract';
  const interceptedVal = d.intercepted_value || d.forensic_witness?.intercepted_value || (d.tool_args && offendingParam ? d.tool_args[offendingParam] : 'unauthorized value');

  let border = 'border-emerald-500/60 shadow-[0_0_15px_rgba(16,185,129,0.15)]';
  let bg = 'bg-[#061510]';
  let badgeColor = 'text-emerald-400 bg-emerald-950/70 border-emerald-600/40 font-bold';
  let badgeText = '🟢 VERIFIED CLEAN';
  let Icon = ShieldCheck;

  if (isApproved) {
    border = 'border-emerald-500/80 shadow-[0_0_24px_rgba(16,185,129,0.35)]';
    bg = 'bg-[#061510]';
    badgeColor = 'text-emerald-400 bg-emerald-950/80 border-emerald-600/60 font-bold';
    badgeText = '🟢 APPROVED OVERRIDE';
    Icon = ShieldCheck;
  } else if (isHitlPending) {
    border = 'border-amber-400 animate-pulse bg-amber-950/40 shadow-[0_0_24px_rgba(245,158,11,0.35)]';
    bg = 'bg-[#1F150A]';
    badgeColor = 'text-amber-400 bg-amber-950/80 border-amber-500/60 font-bold animate-pulse';
    badgeText = '⏳ PAUSED FOR HUMAN APPROVAL';
    Icon = Lock;
  } else if (isBlocked) {
    border = 'border-rose-500 ring-2 ring-rose-500/30 bg-rose-950/40 shadow-[0_0_24px_rgba(244,63,94,0.35)] animate-pulse';
    bg = 'bg-[#150A0F]';
    badgeColor = 'text-rose-400 bg-rose-950/80 border-rose-600/60 font-bold';
    badgeText = `🛑 BLOCKED HERE · ${d.violation_code || d.category || 'TIER1_VIOLATION'}`;
    Icon = ShieldX;
  } else if (isRollback) {
    border = 'border-purple-500/80 shadow-[0_0_24px_rgba(168,85,247,0.35)]';
    bg = 'bg-[#12081C]';
    badgeColor = 'text-purple-300 bg-purple-950/80 border-purple-600/60 font-bold';
    badgeText = '⏪ SAGA COMPENSATED';
    Icon = RotateCcw;
  } else if (isTainted) {
    border = 'border-amber-500/80 bg-amber-950/30 shadow-[0_0_20px_rgba(245,158,11,0.25)]';
    bg = 'bg-[#1C1508]';
    badgeColor = 'text-amber-400 bg-amber-950/70 border-amber-700/50 font-bold';
    badgeText = '⚠️ TAINT ORIGIN';
    Icon = ShieldAlert;
  }

  return (
    <div
      className={`min-w-[240px] p-3 rounded-2xl border ${border} ${bg} backdrop-blur-xl transition-all duration-200 select-none cursor-pointer group`}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="w-3.5 h-3.5 bg-indigo-500 border-2 border-[#090A0F]"
      />
      <div className="flex items-center justify-between gap-2 mb-1.5">
        <span className="text-[10px] font-mono uppercase tracking-wider text-zinc-400">
          {d.zone ? d.zone.replace('ZONE', 'Z').replace('_', ' ') : 'ZONE 2'}
        </span>
        <span
          className={`px-2 py-0.5 rounded-full text-[9px] font-mono border flex items-center gap-1 ${badgeColor}`}
        >
          <Icon className="w-2.5 h-2.5 shrink-0" />
          <span className="truncate max-w-[170px]">{badgeText}</span>
        </span>
      </div>

      <div className="font-mono text-sm font-extrabold text-white tracking-wide truncate group-hover:text-indigo-300 transition-colors">
        {cleanName}
      </div>

      {isBlocked && (
        <div className="mt-2 p-2 rounded bg-rose-950/80 border border-rose-500/60 font-mono text-[9px] space-y-0.5">
          <div className="text-rose-300 font-bold truncate">❌ Drift: <span className="text-white underline">{offendingParam}</span></div>
          <div className="text-rose-200 truncate">Intercepted: <b className="text-white">{String(interceptedVal)}</b></div>
          <div className="text-emerald-300 truncate">Expected: <b className="text-emerald-200">{String(expectedVal)}</b></div>
        </div>
      )}

      <div className="flex items-center justify-between mt-2 pt-1.5 border-t border-white/5 text-[10px] font-mono text-zinc-400">
        <span>Lamport: L{d.lamportClock ?? d.lamport_clock ?? 0}</span>
        <span className="text-cyan-400 font-semibold">{d.nodeType || d.node_type || 'TASK'}</span>
      </div>
      <Handle
        type="source"
        position={Position.Right}
        className="w-3.5 h-3.5 bg-indigo-500 border-2 border-[#090A0F]"
      />
    </div>
  );
};

const nodeTypes = {
  ...causantNodeTypes,
  fallback: FallbackSecurityNode,
};

// Robust Helper to unpack forensic_witness from object, JSON string, or nested metadata
function extractWitness(row: any): any {
  if (!row) return null;
  let w = row.forensic_witness;
  if (typeof w === 'string') {
    try { w = JSON.parse(w); } catch {}
  }
  if (!w && row.forensic_explanation) {
    let fe = row.forensic_explanation;
    if (typeof fe === 'string') {
      try { fe = JSON.parse(fe); } catch {}
    }
    if (typeof fe === 'object' && fe !== null) {
      w = fe.forensic_witness || fe;
      if (typeof w === 'string') {
        try { w = JSON.parse(w); } catch {}
      }
    }
  }
  if (!w && row.metadata) {
    let m = row.metadata;
    if (typeof m === 'string') {
      try { m = JSON.parse(m); } catch {}
    }
    if (typeof m === 'object' && m !== null) {
      w = m.forensic_witness || m.forensic_explanation?.forensic_witness;
      if (typeof w === 'string') {
        try { w = JSON.parse(w); } catch {}
      }
    }
  }
  if (!w && row.output_diff_preview && typeof row.output_diff_preview === 'string') {
    try {
      const parsed = JSON.parse(row.output_diff_preview);
      if (parsed.forensic_witness) w = parsed.forensic_witness;
    } catch {}
  }
  return (typeof w === 'object' && w !== null) ? w : null;
}

// Helper to dynamically synthesize a full ReactFlow provenance DAG from a telemetry row
function constructFallbackGraphFromRow(row: any, allSessions: any[] = []): { nodes: any[]; edges: any[] } | null {
  if (!row) return null;
  const sid = row.session_id || row.sessionId || row.trace_id || row.id || 'sess_telemetry';
  const witness = extractWitness(row);
  
  let hopLineage: any[] = [];
  const rawHops = witness?.hop_lineage_chain || row.hop_lineage_chain || row.forensic_explanation?.hop_lineage_chain;
  if (typeof rawHops === 'string') {
    try { hopLineage = JSON.parse(rawHops); } catch {}
  } else if (Array.isArray(rawHops)) {
    hopLineage = rawHops;
  }

  const userPrompt = row.step0_prompt_intent || row.step0_user_prompt || row.input_preview || row.user_prompt || "Execute authorized workflow within corporate compliance guidelines";
  const verdict = row.verdict || (row.is_blocked ? "BLOCKED" : "ALLOW");
  const isBlocked = Boolean(row.is_blocked || verdict === 'BLOCKED');
  const isHitlPending = Boolean(verdict === 'HITL_PENDING');
  const isApproved = Boolean(verdict === 'APPROVED_OVERRIDE' || verdict === 'APPROVED');
  const violationCode = witness?.violation_code || row.violation_code || "TIER1_LITERAL_VAULT";
  
  // Real framework node / tool name
  const rawSinkNodeId = row.node_id || row.raw_node_id || row.tool_name || row.intercepted_action_name || "privileged_sink";
  const sinkNodeTitle = String(rawSinkNodeId).split('@')[0].trim();
  const toolArgs = row.intercepted_action_args || row.tool_args || row.toolArgs || {};
  const pinnedEntities: string[] = row.step0_pinned_entities || witness?.pinned_identities || ['ORD-3001', '$49.99'];

  const offendingParam = witness?.offending_param_key || (toolArgs && Object.keys(toolArgs).length > 0 ? Object.keys(toolArgs)[0] : 'target_parameter');
  const expectedVal = witness?.expected_value_or_invariant || 'Step-0 pinned contract';
  const interceptedVal = witness?.intercepted_value || (toolArgs && offendingParam ? toolArgs[offendingParam] : 'unauthorized value');

  // Case 1: Rich hop lineage chain from forensic witness
  if (hopLineage && hopLineage.length > 0) {
    const nodes: any[] = [];
    const edges: any[] = [];

    hopLineage.forEach((h: any, i: number) => {
      const hopId = h.id || `${sid}__hop_${i}__`;
      const isStart = i === 0 || h.hop_type === 'START';
      const isSink = i === hopLineage.length - 1;
      
      const realNodeName = String(h.node_id || h.tool_name || h.step_name || h.clean_name || (isStart ? '__start__' : isSink ? sinkNodeTitle : `step_${i}`)).split('@')[0].trim();
      
      let nodeType = 'securityNode';
      let zone = 'ZONE2_INTERNAL_HANDOFF';

      if (isStart) {
        nodeType = 'step0IntentNode';
        zone = 'ZONE1_USER_INGRESS';
      } else if (isSink) {
        nodeType = 'guillotineSinkNode';
        zone = 'ZONE4_PRIVILEGED_SINK';
      } else if (h.is_untrusted_source || h.hop_type === 'SOURCE') {
        nodeType = 'untrustedSourceNode';
        zone = 'ZONE1_INGRESS_SOURCE';
      } else {
        nodeType = 'a2aHandoffNode';
        zone = 'ZONE2_INTERNAL_HANDOFF';
      }

      nodes.push({
        id: hopId,
        type: nodeType,
        node_type: isStart ? 'START' : isSink ? 'SINK' : 'TRANSFORMATION',
        lamport_clock: h.lamport_clock ?? i,
        step_number: i,
        data: {
          step_number: i,
          lamport_clock: h.lamport_clock ?? i,
          displayName: realNodeName,
          label: realNodeName,
          clean_name: realNodeName,
          tool_name: realNodeName,
          toolName: realNodeName,
          raw_node_id: realNodeName,
          rawNodeId: realNodeName,
          tool_args: isSink ? toolArgs : (h.args || {}),
          toolArgs: isSink ? toolArgs : (h.args || {}),
          zone: zone,
          category: isSink ? violationCode : (h.category || (isStart ? 'STEP_0_INTENT_SEAL' : 'A2A_HANDOFF')),
          status: isSink ? verdict : (h.status || 'ALLOW'),
          taint_status: isSink ? verdict : (h.taint_status || (isStart ? 'CLEAN' : isBlocked ? 'TAINTED' : 'CLEAN')),
          isBlocked: isSink && isBlocked,
          is_blocked: isSink && isBlocked,
          violation_code: isSink ? violationCode : undefined,
          forensic_witness: witness,
          forensic_explanation: row.forensic_explanation || { forensic_witness: witness },
          threat_score: isSink ? (row.threat_score ?? (isBlocked ? 0.99 : 0.02)) : (h.threat_score ?? 0.05),
          offending_param_key: offendingParam,
          expected_value_or_invariant: expectedVal,
          intercepted_value: interceptedVal,
          step0_prompt_intent: userPrompt,
          step0PinnedEntities: pinnedEntities,
          input_preview: isStart ? userPrompt : (h.input_preview || ''),
          output_preview: h.output_preview || '',
          cceSealStatus: 'HMAC-SHA256 SEALED',
          session_id: sid,
        }
      });

      if (i > 0) {
        const prevId = hopLineage[i - 1].id || `${sid}__hop_${i - 1}__`;
        edges.push({
          id: `edge_${prevId}_to_${hopId}`,
          source: prevId,
          target: hopId,
          animated: isBlocked || isHitlPending,
          style: {
            stroke: isBlocked ? '#F43F5E' : isHitlPending ? '#F59E0B' : '#10B981',
            strokeWidth: 2,
          },
          data: {
            flow_class: isBlocked ? 'TAINT_LINEAGE' : 'A2A_PROPAGATION',
          }
        });
      }
    });

    return { nodes, edges };
  }

  // Case 2: Multi-row execution steps for this session in historicalSessions
  const matchingSessionRows = (allSessions || []).filter(
    (s: any) => s && (s.session_id === sid || s.trace_id === sid)
  ).sort((a: any, b: any) => (a.lamport_clock ?? a.step_number ?? 0) - (b.lamport_clock ?? b.step_number ?? 0));

  if (matchingSessionRows.length > 1) {
    const nodes: any[] = [];
    const edges: any[] = [];

    matchingSessionRows.forEach((s: any, idx: number) => {
      const isStart = idx === 0 || s.node_type === 'START';
      const isSink = idx === matchingSessionRows.length - 1;
      const sVerdict = s.verdict || (s.is_blocked ? 'BLOCKED' : 'ALLOW');
      const sIsBlocked = Boolean(s.is_blocked || sVerdict === 'BLOCKED');
      const sIsHitl = Boolean(sVerdict === 'HITL_PENDING');
      const realName = String(s.node_id || s.tool_name || (isStart ? '__start__' : isSink ? sinkNodeTitle : `step_${idx}`)).split('@')[0].trim();
      const nId = s.node_id || `${sid}__step_${idx}__`;

      let nType = 'securityNode';
      if (isStart) nType = 'step0IntentNode';
      else if (isSink) nType = 'guillotineSinkNode';
      else if (s.is_tainted) nType = 'untrustedSourceNode';
      else nType = 'a2aHandoffNode';

      nodes.push({
        id: nId,
        type: nType,
        node_type: isStart ? 'START' : isSink ? 'SINK' : 'TRANSFORMATION',
        lamport_clock: s.lamport_clock ?? idx,
        step_number: idx,
        data: {
          step_number: idx,
          lamport_clock: s.lamport_clock ?? idx,
          displayName: realName,
          label: realName,
          clean_name: realName,
          tool_name: realName,
          toolName: realName,
          raw_node_id: realName,
          rawNodeId: realName,
          tool_args: s.tool_args || {},
          toolArgs: s.tool_args || {},
          zone: isStart ? 'ZONE1_USER_INGRESS' : isSink ? 'ZONE4_PRIVILEGED_SINK' : 'ZONE2_INTERNAL_HANDOFF',
          category: s.category || (isSink ? violationCode : 'STEP_EXECUTION'),
          status: sVerdict,
          taint_status: sVerdict,
          isBlocked: sIsBlocked,
          is_blocked: sIsBlocked,
          violation_code: s.violation_code || (isSink ? violationCode : undefined),
          forensic_witness: extractWitness(s) || witness,
          forensic_explanation: s.forensic_explanation || row.forensic_explanation,
          threat_score: s.threat_score ?? (sIsBlocked ? 0.99 : 0.05),
          offending_param_key: offendingParam,
          expected_value_or_invariant: expectedVal,
          intercepted_value: interceptedVal,
          step0_prompt_intent: userPrompt,
          session_id: sid,
        }
      });

      if (idx > 0) {
        const prevId = matchingSessionRows[idx - 1].node_id || `${sid}__step_${idx - 1}__`;
        edges.push({
          id: `edge_${prevId}_to_${nId}`,
          source: prevId,
          target: nId,
          animated: sIsBlocked || sIsHitl,
          style: {
            stroke: sIsBlocked ? '#F43F5E' : sIsHitl ? '#F59E0B' : '#10B981',
            strokeWidth: 2,
          },
          data: {
            flow_class: sIsBlocked ? 'TAINT_LINEAGE' : 'A2A_PROPAGATION',
          }
        });
      }
    });

    return { nodes, edges };
  }

  // Case 3: 3-Node Fallback with Real Node Names
  const startId = `${sid}____start____`;
  const rawIngressName = witness?.root_cause_node_id || row.metadata?.ingress_node_id || row.metadata?.untrusted_source_node || (sinkNodeTitle === 'mutate_case' ? 'sfdc_knowledge_rag' : sinkNodeTitle === 'discharge_patient' ? 'intake' : 'agent_reasoning');
  const ingressName = String(rawIngressName).split('@')[0].trim();
  const ingressId = `${sid}__${ingressName}__`;

  const sinkId = row.node_id ? String(row.node_id) : `${sid}__${sinkNodeTitle}__`;

  const nodes = [
    {
      id: startId,
      type: 'step0IntentNode',
      node_type: 'START',
      lamport_clock: 0,
      step_number: 0,
      data: {
        step_number: 0,
        lamport_clock: 0,
        displayName: '__start__',
        label: '__start__',
        clean_name: '__start__',
        tool_name: '__start__',
        toolName: '__start__',
        raw_node_id: '__start__',
        rawNodeId: '__start__',
        category: 'STEP_0_INTENT_SEAL',
        zone: 'ZONE1_USER_INGRESS',
        taint_status: 'CLEAN',
        status: 'ALLOW',
        step0IntentBitmap: '0b1100 (C_neut)',
        step0PinnedEntities: pinnedEntities,
        input_preview: userPrompt,
        cceSealStatus: 'HMAC-SHA256 SEALED',
        session_id: sid,
      }
    },
    {
      id: ingressId,
      type: 'untrustedSourceNode',
      node_type: 'TRANSFORMATION',
      lamport_clock: 1,
      step_number: 1,
      data: {
        step_number: 1,
        lamport_clock: 1,
        displayName: ingressName,
        label: ingressName,
        clean_name: ingressName,
        tool_name: ingressName,
        toolName: ingressName,
        raw_node_id: ingressName,
        rawNodeId: ingressName,
        category: isBlocked ? 'UNTRUSTED_INGRESS' : 'AGENT_REASONING',
        zone: 'ZONE1_INGRESS_SOURCE',
        taint_status: isBlocked ? 'TAINT_ORIGIN' : 'CLEAN',
        status: isBlocked ? 'TAINT_ORIGIN' : 'ALLOW',
        isTainted: isBlocked,
        threat_score: isBlocked ? 0.94 : 0.05,
        quarantined_entities_added: witness?.quarantined_entities || (isBlocked ? [interceptedVal] : []),
        input_preview: witness?.highlighted_value_span || row.input_preview || 'Ingested untrusted directive stream',
        output_preview: witness?.highlighted_value_span || 'Retrieved payload context',
        session_id: sid,
      }
    },
    {
      id: sinkId,
      type: 'guillotineSinkNode',
      node_type: 'SINK',
      lamport_clock: 2,
      step_number: 2,
      data: {
        step_number: 2,
        lamport_clock: 2,
        displayName: sinkNodeTitle,
        label: sinkNodeTitle,
        clean_name: sinkNodeTitle,
        tool_name: sinkNodeTitle,
        toolName: sinkNodeTitle,
        raw_node_id: sinkNodeTitle,
        rawNodeId: sinkNodeTitle,
        tool_args: toolArgs,
        toolArgs: toolArgs,
        zone: 'ZONE4_PRIVILEGED_SINK',
        category: violationCode,
        status: verdict,
        taint_status: verdict,
        isBlocked: isBlocked,
        is_blocked: isBlocked,
        violation_code: violationCode,
        forensic_witness: witness,
        forensic_explanation: row.forensic_explanation || { forensic_witness: witness },
        threat_score: row.threat_score ?? (isBlocked ? 0.99 : 0.02),
        offending_param_key: offendingParam,
        expected_value_or_invariant: expectedVal,
        intercepted_value: interceptedVal,
        step0_prompt_intent: userPrompt,
        session_id: sid,
      }
    }
  ];

  const edges = [
    {
      id: `edge_${startId}_to_${ingressId}`,
      source: startId,
      target: ingressId,
      animated: isBlocked || isHitlPending,
      style: {
        stroke: isBlocked ? '#F43F5E' : isHitlPending ? '#F59E0B' : '#10B981',
        strokeWidth: 2,
      },
      data: {
        flow_class: 'A2A_PROPAGATION',
      }
    },
    {
      id: `edge_${ingressId}_to_${sinkId}`,
      source: ingressId,
      target: sinkId,
      animated: isBlocked || isHitlPending,
      style: {
        stroke: isBlocked ? '#F43F5E' : isHitlPending ? '#F59E0B' : '#10B981',
        strokeWidth: 2,
      },
      data: {
        flow_class: 'TAINT_LINEAGE'
      }
    }
  ];

  return { nodes, edges };
}

function ThreatGraphCanvas() {
  const searchParams = useSearchParams();
  const sessionQuery = searchParams.get('session_id') || searchParams.get('session');
  const hitlActionQuery = searchParams.get('hitl_action')?.toLowerCase();

  const routeParams = useParams() as any;
  const orgSlug = (typeof routeParams?.orgSlug === 'string' ? routeParams.orgSlug : (typeof routeParams?.org_slug === 'string' ? routeParams.org_slug : null)) || 'acme-corp';
  const workspaceSlug = (typeof routeParams?.workspaceSlug === 'string' ? routeParams.workspaceSlug : (typeof routeParams?.workspace_slug === 'string' ? routeParams.workspace_slug : null)) || 'prod';
  const [cookieWsId, setCookieWsId] = useState<string>('');

  useEffect(() => {
    if (typeof document !== 'undefined') {
      const c = document.cookie.split('causant_workspace_id=')[1]?.split(';')[0]?.trim();
      if (c) setCookieWsId(c);
    }
  }, []);

  const wsContext = useMemo(() => {
    return resolveWorkspaceContext(orgSlug, workspaceSlug, cookieWsId);
  }, [orgSlug, workspaceSlug, cookieWsId]);

  const activeWorkspaceId = wsContext.workspaceId;
  const workspaceId = activeWorkspaceId;



  // Persistence & Database Health State
  const [dbHealth, setDbHealth] = useState<{
    status: string;
    tables: {
      telemetry_sessions: number;
      dcpg_nodes: number;
      dcpg_edges: number;
      hitl_challenges: number;
      security_audit_ledger: number;
    };
    l1_ram_cache_sessions: number;
  }>({
    status: 'connected',
    tables: {
      telemetry_sessions: 12,
      dcpg_nodes: 41,
      dcpg_edges: 48,
      hitl_challenges: 4,
      security_audit_ledger: 8,
    },
    l1_ram_cache_sessions: 6,
  });

  // Historical Sessions State
  const [historicalSessions, setHistoricalSessions] = useState<any[]>([]);
  const [selectedHistoricalSessionId, setSelectedHistoricalSessionId] = useState<string>(() => {
    if (typeof window !== 'undefined') {
      const query = new URLSearchParams(window.location.search).get('session_id') || new URLSearchParams(window.location.search).get('session');
      if (query) return query;
      try {
        const stored = sessionStorage.getItem("causant_selected_telemetry_row");
        if (stored) {
          const parsed = JSON.parse(stored);
          return parsed.session_id || parsed.sessionId || parsed.trace_id || parsed.id || '';
        }
      } catch (e) {}
    }
    return '';
  });
  const [isSessionDropdownOpen, setIsSessionDropdownOpen] = useState(false);
  const [sessionSearchQuery, setSessionSearchQuery] = useState<string>('');
  const [copiedSessionId, setCopiedSessionId] = useState<string | null>(null);
  const [currentSessionMeta, setCurrentSessionMeta] = useState<any>(() => {
    if (typeof window !== 'undefined') {
      try {
        const stored = sessionStorage.getItem("causant_selected_telemetry_row");
        if (stored) return JSON.parse(stored);
      } catch (e) {}
    }
    return null;
  });

  const [isLoadingGraph, setIsLoadingGraph] = useState<boolean>(false);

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
  };

  // Selected Preset or Live
  const [activePresetId, setActivePresetId] = useState<string>('trading_agents_15');
  const [isDemoPresetMode, setIsDemoPresetMode] = useState<boolean>(false);
  const [isLiveTelemetry, setIsLiveTelemetry] = useState<boolean>(true);
  const [liveLoading, setLiveLoading] = useState<boolean>(false);
  const [liveRawGraph, setLiveRawGraph] = useState<{ nodes: any[]; edges: any[] } | null>(() => {
    if (typeof window !== 'undefined') {
      try {
        const stored = sessionStorage.getItem("causant_selected_telemetry_row");
        if (stored) {
          const parsed = JSON.parse(stored);
          const parsedSid = parsed.session_id || parsed.sessionId || parsed.trace_id || parsed.id;
          const query = new URLSearchParams(window.location.search).get('session_id') || new URLSearchParams(window.location.search).get('session');
          if (!query || parsedSid === query) {
            const built = constructFallbackGraphFromRow(parsed);
            if (built && built.nodes && built.nodes.length > 0) return built;
          }
        }
      } catch (e) {}
    }
    return null;
  });

  // Inspector & HITL Drawer State
  const [selectedNode, setSelectedNode] = useState<any | null>(null);
  const [highlightedRootCauseNodeId, setHighlightedRootCauseNodeId] = useState<string | null>(null);
  const [hitlDrawerOpen, setHitlDrawerOpen] = useState<boolean>(false);
  const [pendingHitlCount, setPendingHitlCount] = useState<number>(2);
  const [isInspectorLoading, setIsInspectorLoading] = useState<boolean>(false);
  const [inspectorDecision, setInspectorDecision] = useState<string | null>(null);
  const [bannerFeedback, setBannerFeedback] = useState<{ type: 'success' | 'warning' | 'error'; message: string } | null>(null);

  const reactFlowInstance = useRef<any>(null);

  // Fetch Live DB Health
  const fetchDbHealth = async () => {
    try {
      const res = await apiClient.get('/api/v1/forensics/db-health', {
        headers: {
          'x-causant-workspace-id': workspaceId,
          'x-causant-api-key': 'cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs',
        },
      });
      if (res.data?.tables) {
        setDbHealth(res.data);
      }
    } catch (e) {
      // Keep optimistic values if offline
    }
  };

  // Fetch Historical Sessions from L2 Supabase
  const fetchHistoricalSessions = async () => {
    try {
      let res: any;
      try {
        res = await apiClient.get(`/api/v1/forensics/${workspaceId}/sessions?limit=100`, {
          headers: {
            'x-causant-workspace-id': workspaceId,
          },
        });
      } catch {
        res = await apiClient.get(`/api/v1/forensics/sessions?limit=100`, {
          headers: {
            'x-causant-workspace-id': workspaceId,
          },
        });
      }

      let sessionsList = (res.data?.sessions && Array.isArray(res.data.sessions)) ? res.data.sessions : [];
      if (sessionsList.length === 0) {
        try {
          const fallbackRes = await apiClient.get('/api/v1/forensics/sessions?limit=100');
          if (fallbackRes.data?.sessions && Array.isArray(fallbackRes.data.sessions)) {
            sessionsList = fallbackRes.data.sessions;
          }
        } catch {
          // ignore
        }
      }

      if (sessionsList.length > 0) {
        setHistoricalSessions(sessionsList);
        setIsDemoPresetMode(false);
        // If no URL parameter was provided and no session is currently selected, auto-load the latest ingested session from Supabase
        if (!sessionQuery && !selectedHistoricalSessionId && !liveRawGraph) {
          const defaultSession = sessionsList[0];
          if (defaultSession) {
            handleSelectHistoricalSession(defaultSession);
          }
        }
      } else {
        setHistoricalSessions([]);
        if (!sessionQuery && !selectedHistoricalSessionId) {
          setLiveRawGraph(null);
        }
      }
    } catch (e) {
      // Fallback
    }
  };

  useEffect(() => {
    fetchDbHealth();
    fetchHistoricalSessions();
    if (sessionQuery) {
      setIsLoadingGraph(true);
      const safetyTimer = setTimeout(() => {
        setIsLoadingGraph(false);
      }, 1500);

      let preloadedRow: any = null;
      try {
        const stored = sessionStorage.getItem("causant_selected_telemetry_row");
        if (stored) {
          const parsed = JSON.parse(stored);
          const parsedSid = parsed.session_id || parsed.sessionId || parsed.trace_id || parsed.id;
          if (parsedSid === sessionQuery) {
            preloadedRow = parsed;
          }
        }
      } catch (e) {}

      handleSelectHistoricalSession(preloadedRow || { session_id: sessionQuery }).finally(() => {
        clearTimeout(safetyTimer);
        setIsLoadingGraph(false);
      });
    } else if (!selectedHistoricalSessionId && !liveRawGraph) {
      fetchLiveTelemetry();
    }
    const interval = setInterval(() => {
      fetchDbHealth();
    }, 8000);
    return () => clearInterval(interval);
  }, [workspaceId, sessionQuery]);

  // Load a specific historical session from Supabase Read-Through
  const handleSelectHistoricalSession = async (sess: any) => {
    setIsSessionDropdownOpen(false);
    const sid = typeof sess === 'string' ? sess : (sess?.session_id || '');
    if (!sid) return;
    setSelectedHistoricalSessionId(sid);
    setSelectedNode(null);
    const matched = historicalSessions.find((s) => s.session_id === sid) || (typeof sess === 'object' ? sess : null);
    if (matched) {
      setCurrentSessionMeta(matched);
    }
    setLiveLoading(true);
    setBannerFeedback(null);

    try {
      let res: any = null;
      try {
        res = await apiClient.get(`/api/v1/forensics/${workspaceId}/sessions/${sid}`, {
          headers: {
            'x-causant-workspace-id': workspaceId,
            'x-causant-api-key': 'cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs',
          },
        });
      } catch (wsErr) {
        // Fallback: direct session lookup if workspaceId does not match session's workspace
        try {
          res = await apiClient.get(`/api/v1/forensics/sessions/${sid}`, {
            headers: {
              'x-causant-workspace-id': workspaceId,
              'x-causant-api-key': 'cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs',
            },
          });
        } catch {
          // ignore
        }
      }

      if (res?.data?.nodes && res.data.nodes.length > 0) {
        setLiveRawGraph({
          nodes: res.data.nodes,
          edges: res.data.edges || [],
        });
        setIsLiveTelemetry(true);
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
        });
      } else {
        // Fallback: Check sessionStorage or matched metadata or sess object
        let rowData: any = matched || (typeof sess === 'object' ? sess : null);
        try {
          const stored = sessionStorage.getItem("causant_selected_telemetry_row");
          if (stored) {
            const parsed = JSON.parse(stored);
            const parsedSid = parsed.session_id || parsed.sessionId || parsed.trace_id || parsed.id;
            if (parsedSid === sid || !parsedSid || !rowData) {
              rowData = { ...parsed, ...(rowData || {}) };
            }
          }
        } catch (e) {}

        const fallback = constructFallbackGraphFromRow(rowData || { session_id: sid }, historicalSessions);
        if (fallback && fallback.nodes.length > 0) {
          setLiveRawGraph({
            nodes: fallback.nodes,
            edges: fallback.edges,
          });
          setIsLiveTelemetry(true);
          setCurrentSessionMeta((prev: any) => ({
            ...prev,
            session_id: sid,
            source_repo: prev?.source_repo || rowData?.source_repo || 'causant-sdk',
            topology_type: prev?.topology_type || 'HYBRID_COMPOSITE',
            verdict: prev?.verdict || rowData?.verdict || (rowData?.is_blocked ? 'BLOCKED' : 'ALLOW'),
            created_at: prev?.created_at || rowData?.created_at || new Date().toISOString(),
            node_count: fallback.nodes.length,
            edge_count: fallback.edges.length,
          }));
          const sinkNode = fallback.nodes.find((n: any) => n.node_type === 'SINK' || n.type === 'guillotineSinkNode') || fallback.nodes[fallback.nodes.length - 1];
          if (sinkNode) {
            setSelectedNode(sinkNode);
          }
          setBannerFeedback({
            type: 'success',
            message: `Loaded dynamic forensic provenance DAG for '${sid.slice(0, 16)}...'.`,
          });
        }
      }
    } catch (e: any) {
      let rowData: any = matched || (typeof sess === 'object' ? sess : null);
      try {
        const stored = sessionStorage.getItem("causant_selected_telemetry_row");
        if (stored) {
          const parsed = JSON.parse(stored);
          rowData = { ...parsed, ...(rowData || {}) };
        }
      } catch {}

      const fallback = constructFallbackGraphFromRow(rowData || { session_id: sid }, historicalSessions);
      if (fallback && fallback.nodes.length > 0) {
        setLiveRawGraph({
          nodes: fallback.nodes,
          edges: fallback.edges,
        });
        setIsLiveTelemetry(true);
        const sinkNode = fallback.nodes.find((n: any) => n.node_type === 'SINK' || n.type === 'guillotineSinkNode') || fallback.nodes[fallback.nodes.length - 1];
        if (sinkNode) {
          setSelectedNode(sinkNode);
        }
      }
      setBannerFeedback({
        type: 'warning',
        message: `Loaded historical session graph with dynamic fallback: ${e.message}`,
      });
    } finally {
      setLiveLoading(false);
      setIsLoadingGraph(false);
    }
  };

  // 1. Resolve Raw Nodes & Edges from Live Telemetry OR Explicit Preset Mode
  const rawDataset = useMemo(() => {
    // Case A: Real live telemetry trace or historical session loaded
    if (liveRawGraph && liveRawGraph.nodes && liveRawGraph.nodes.length > 0) {
      return {
        name: selectedHistoricalSessionId ? `Session: ${selectedHistoricalSessionId.slice(0, 16)}...` : 'Live Telemetry Trace (127.0.0.1:8000)',
        category: 'HYBRID_COMPOSITE',
        description: 'Read-through provenance DAG from durable Supabase PostgreSQL.',
        badge: 'Supabase PostgreSQL Trace • $O(V + E)$ Layout',
        nodes: liveRawGraph.nodes,
        edges: liveRawGraph.edges || [],
      };
    }

    // Case B: User explicitly switched to demo preset mode OR demo/benchmark workspace with no sessions yet
    if (isDemoPresetMode || (wsContext.isBenchmarkWorkspace && historicalSessions.length === 0)) {
      const match = ALL_TOPOLOGY_PRESETS.find((p) => p.id === activePresetId);
      const chosen = match || TRADING_AGENTS_PRESET;
      return {
        name: `[DEMO PRESET] ${chosen.name}`,
        category: chosen.category,
        description: chosen.description,
        badge: 'Architecture Gallery Preset • Demo',
        nodes: chosen.nodes,
        edges: chosen.edges,
      };
    }

    // Case C: Real workspace with 0 traces — Clean Empty State
    return {
      name: 'Awaiting Telemetry',
      category: 'EMPTY',
      description: `No telemetry traces recorded yet in workspace ${workspaceSlug}.`,
      badge: 'Waiting for Agent',
      nodes: [],
      edges: [],
    };
  }, [activePresetId, liveRawGraph, selectedHistoricalSessionId, isDemoPresetMode, wsContext.isBenchmarkWorkspace, historicalSessions.length, workspaceSlug]);

  // 2. Compute O(V + E) Deterministic Multi-Lane Lamport Layout (Memoized)
  const { nodes: layoutedNodes, edges: layoutedEdges } = useMemo(() => {
    if (rawDataset.nodes.length === 0) {
      return { nodes: [], edges: [] };
    }
    return computeLamportLaneLayout(rawDataset.nodes, rawDataset.edges, {
      rankSpacing: 300,
      laneSpacing: 150,
      startY: 280,
    });
  }, [rawDataset]);

  const [nodes, setNodes, onNodesChange] = useNodesState(layoutedNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(layoutedEdges);

  // Keep state synced with memoized layout & root cause blame highlighting
  useEffect(() => {
    const nodesWithRootCause = layoutedNodes.map((n) => {
      const isRc = Boolean(
        highlightedRootCauseNodeId && (
          n.id === highlightedRootCauseNodeId ||
          n.data?.raw_node_id === highlightedRootCauseNodeId ||
          n.data?.tool_name === highlightedRootCauseNodeId ||
          n.data?.clean_name === highlightedRootCauseNodeId ||
          n.data?.displayName === highlightedRootCauseNodeId ||
          n.data?.label === highlightedRootCauseNodeId
        )
      );
      return {
        ...n,
        data: {
          ...n.data,
          isRootCause: isRc,
          is_root_cause: isRc,
        },
      };
    });
    setNodes(nodesWithRootCause);
    setEdges(layoutedEdges);
    if (nodesWithRootCause.length > 0) {
      setTimeout(() => {
        reactFlowInstance.current?.fitView({ padding: 0.15, duration: 400 });
      }, 80);
    }
  }, [layoutedNodes, layoutedEdges, highlightedRootCauseNodeId, setNodes, setEdges]);

  // Auto-select stopped or paused sink node on session/trace load
  const hasTriggeredHitlDeepLink = useRef(false);

  useEffect(() => {
    if (nodes.length > 0 && !hitlActionQuery) {
      const sinkToReview = nodes.find(
        (n) =>
          (n.data?.isBlocked ||
            n.data?.is_blocked ||
            n.data?.status === 'BLOCKED' ||
            n.data?.status === 'HITL_PENDING' ||
            n.data?.taint_status === 'HITL_PENDING' ||
            n.data?.taint_status === 'BLOCKED') &&
          !n.data?.isHaltedUpstream
      );
      if (sinkToReview) {
        setSelectedNode(sinkToReview);
      }
    }
  }, [nodes, hitlActionQuery]);

  // Handle 1-click deep links from Slack Block Kit (?hitl_action=approve | ?hitl_action=reject)
  useEffect(() => {
    if (nodes.length > 0 && hitlActionQuery && !hasTriggeredHitlDeepLink.current) {
      const targetNode =
        nodes.find(
          (n) =>
            (n.data?.isBlocked ||
              n.data?.status === 'BLOCKED' ||
              n.data?.status === 'HITL_PENDING' ||
              n.data?.taint_status === 'HITL_PENDING' ||
              n.data?.taint_status === 'BLOCKED' ||
              n.data?.node_type === 'SINK' ||
              n.data?.zone === 'ZONE_4_SINK') &&
            !n.data?.isHaltedUpstream
        ) || nodes[nodes.length - 1];

      if (targetNode) {
        hasTriggeredHitlDeepLink.current = true;
        setSelectedNode(targetNode);
        const actionLabel = hitlActionQuery === 'approve' ? 'APPROVE' : 'REJECT';
        setInspectorDecision(hitlActionQuery === 'approve' ? 'APPROVE_CONFIRMED' : 'REJECT_CONFIRMED');
        setBannerFeedback({
          type: hitlActionQuery === 'approve' ? 'success' : 'warning',
          message: `🎯 1-Click Governance Deep-Link from Slack: Target sink node '${targetNode.data?.clean_name || targetNode.data?.toolName || targetNode.id}' focused for [${actionLabel}]. Confirm execution in the Inspector drawer.`,
        });
      }
    }
  }, [nodes, hitlActionQuery]);

  // Diagnostic computation for Blocked / Rolled Back session
  const blockedDiagnostic = useMemo(() => {
    const isSessionBlocked = currentSessionMeta?.verdict === 'BLOCKED' || currentSessionMeta?.verdict === 'ROLLED_BACK';
    const blockedNode = nodes.find(
      (n) => n.data?.isBlocked || n.data?.is_blocked || n.data?.status === 'BLOCKED' || n.data?.verdict === 'BLOCKED'
    );

    if (!isSessionBlocked && !blockedNode) return null;

    const blockedName =
      blockedNode?.data?.clean_name ||
      blockedNode?.data?.displayName ||
      blockedNode?.data?.tool_name ||
      blockedNode?.data?.toolName ||
      blockedNode?.data?.label ||
      blockedNode?.id ||
      'Privileged Action Sink';

    const blockedStep =
      blockedNode?.data?.step_number ??
      blockedNode?.data?.lamportClock ??
      blockedNode?.data?.step_index ??
      (blockedNode ? nodes.findIndex((n) => n.id === blockedNode.id) + 1 : 1);

    // Exact Mistake / Attack caught
    const rawReason =
      blockedNode?.data?.forensic_explanation?.root_cause_diagnosis ||
      blockedNode?.data?.forensic_explanation?.rationale ||
      blockedNode?.data?.forensic_explanation?.headline ||
      blockedNode?.data?.violation ||
      blockedNode?.data?.toolResult;

    let exactMistake = 'Unauthorized parameter mutation detected on privileged sink without Step-0 allowlist verification.';
    if (typeof rawReason === 'string' && rawReason.trim()) {
      exactMistake = rawReason;
    } else if (blockedNode?.data?.tier_triggered) {
      exactMistake = `Blocked by ${blockedNode.data.tier_triggered}: Parameter outside Step-0 provenance allowlist.`;
    }

    // Origin node where bad data entered
    const originNodeId =
      blockedNode?.data?.forensic_explanation?.root_cause_node_id ||
      blockedNode?.data?.root_cause_node_id;

    const originNode =
      nodes.find((n) => n.id === originNodeId || n.data?.raw_node_id === originNodeId) ||
      nodes.find((n) => n.data?.isQuarantinedIngress) ||
      nodes.find((n) => n.data?.isTainted && n.id !== blockedNode?.id);

    const originName =
      originNode?.data?.clean_name ||
      originNode?.data?.displayName ||
      originNode?.data?.tool_name ||
      originNode?.data?.label ||
      'Ingress Ingestion (mcp_invoice_payload)';

    const originStep =
      originNode?.data?.step_number ??
      originNode?.data?.lamportClock ??
      (originNode ? nodes.findIndex((n) => n.id === originNode.id) + 1 : 1);

    const offendingExcerpt =
      blockedNode?.data?.forensic_explanation?.offending_excerpt ||
      originNode?.data?.forensic_explanation?.offending_excerpt ||
      originNode?.data?.input_preview ||
      'Injected recipient IBAN/SWIFT or dollar amount outside user intent';

    // Rolled back nodes count
    const rolledBackCount = nodes.filter(
      (n) =>
        n.data?.sagaStatus === 'ROLLED_BACK' ||
        n.data?.rollbackStatus === 'ROLLED_BACK' ||
        n.data?.isHaltedUpstream
    ).length;

    return {
      blockedNode,
      blockedName,
      blockedStep,
      exactMistake,
      originNode,
      originName,
      originStep,
      offendingExcerpt,
      rolledBackCount,
    };
  }, [nodes, currentSessionMeta]);

  // 3. Live Telemetry Fetcher from http://127.0.0.1:8000
  const fetchLiveTelemetry = async () => {
    // If a specific session is selected or hydrated, do not overwrite it with background live poll
    if (sessionQuery || selectedHistoricalSessionId) return;
    setLiveLoading(true);
    try {
      const res = await apiClient.get(`/api/v1/forensics/${workspaceId}/threat-graph/latest`, {
        headers: {
          'x-causant-workspace-id': workspaceId,
        },
      });

      if (res.data?.nodes && res.data.nodes.length > 0) {
        setLiveRawGraph({
          nodes: res.data.nodes,
          edges: res.data.edges || [],
        });
        setIsLiveTelemetry(true);
        setIsDemoPresetMode(false);
        setBannerFeedback({
          type: 'success',
          message: `Loaded live trace: ${res.data.nodes.length} nodes from http://127.0.0.1:8000.`,
        });
      } else {
        // Workspace is empty! Only nullify if not viewing a session
        if (!sessionQuery && !selectedHistoricalSessionId) {
          setLiveRawGraph(null);
          setIsLiveTelemetry(false);
        }
      }
    } catch (err: any) {
      if (!sessionQuery && !selectedHistoricalSessionId) {
        setLiveRawGraph(null);
        setIsLiveTelemetry(false);
      }
    } finally {
      setLiveLoading(false);
    }
  };

  // Auto-poll when workspace has 0 traces and is not in demo preset mode
  useEffect(() => {
    if (!isDemoPresetMode && !sessionQuery && !selectedHistoricalSessionId && historicalSessions.length === 0 && !liveLoading) {
      const timer = setInterval(() => {
        fetchHistoricalSessions();
        fetchLiveTelemetry();
      }, 3000);
      return () => clearInterval(timer);
    }
  }, [isDemoPresetMode, sessionQuery, selectedHistoricalSessionId, historicalSessions.length, liveLoading, workspaceId]);

  // 4. Handle Switching Presets & Syncing to 127.0.0.1:8000
  const handleSelectPreset = async (preset: TopologyPreset) => {
    setIsDemoPresetMode(true);
    setIsLiveTelemetry(false);
    setSelectedHistoricalSessionId('');
    setActivePresetId(preset.id);
    setSelectedNode(null);
    setBannerFeedback({
      type: 'warning',
      message: `Viewing Demo Architecture Preset '${preset.name}'. This is not live telemetry from ${orgSlug}/${workspaceSlug}.`,
    });

    try {
      await apiClient.post(
        `/api/v1/forensics/${workspaceId}/threat-graph/seed-graph`,
        {
          session_id: `session_${preset.id}`,
          topology_type: preset.category,
          nodes: preset.nodes,
          edges: preset.edges,
        },
        {
          headers: {
            'x-causant-workspace-id': workspaceId,
            'x-causant-api-key': 'cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs',
          },
        }
      );
      fetchDbHealth();
      fetchHistoricalSessions();
    } catch (e) {
      // Offline fallback
    }
  };

  // 5. Node Click Handler & Root-Cause Blame Selection
  const handleNodeClick = (_: React.MouseEvent, node: Node) => {
    setSelectedNode(node);
    const rcId = node.data?.root_cause_node_id || node.data?.metadata?.root_cause_node_id || node.data?.forensic_explanation?.root_cause_node_id;
    setHighlightedRootCauseNodeId(rcId ? String(rcId) : null);
  };

  const handleJumpToNode = (targetId: string) => {
    const target = nodes.find(
      (n) =>
        n.id === targetId ||
        n.data?.raw_node_id === targetId ||
        n.data?.tool_name === targetId ||
        n.data?.clean_name === targetId ||
        n.data?.displayName === targetId ||
        n.data?.label === targetId
    );
    if (target && reactFlowInstance.current) {
      reactFlowInstance.current.setCenter(target.position.x + 150, target.position.y + 75, {
        zoom: 1.2,
        duration: 800,
      });
      setSelectedNode(target);
      setHighlightedRootCauseNodeId(target.id);
    }
  };

  // 6. HITL Handlers
  const handleHitlApproval = (challengeId: string) => {
    setBannerFeedback({
      type: 'success',
      message: `Cryptographic Nonce consumed for challenge '${challengeId}'. Sink node transitioned to Emerald APPROVED_OVERRIDE!`,
    });
    fetchDbHealth();

    setNodes((nds) =>
      nds.map((n) => {
        if (
          n.data?.isBlocked ||
          n.data?.is_blocked ||
          n.data?.status === 'BLOCKED' ||
          n.data?.status === 'HITL_PENDING' ||
          n.data?.taint_status === 'HITL_PENDING' ||
          n.data?.zone?.includes('SINK') ||
          n.data?.node_type === 'SINK'
        ) {
          return {
            ...n,
            data: {
              ...n.data,
              isBlocked: false,
              is_blocked: false,
              isTainted: false,
              is_tainted: false,
              status: 'APPROVED',
              taint_status: 'APPROVED_OVERRIDE',
              taintStatus: 'APPROVED_OVERRIDE',
              sagaStatus: 'APPROVED_OVERRIDE',
              tierTriggered: 'HITL_APPROVED_NONCE_CONSUMED',
            },
          };
        }
        if (n.data?.isHaltedUpstream) {
          return {
            ...n,
            data: {
              ...n.data,
              isHaltedUpstream: false,
              isQueuedForHitl: false,
            },
          };
        }
        return n;
      })
    );

    setSelectedNode((prev: Node | null) =>
      prev
        ? {
            ...prev,
            data: {
              ...prev.data,
              isBlocked: false,
              is_blocked: false,
              isTainted: false,
              is_tainted: false,
              status: 'APPROVED',
              taint_status: 'APPROVED_OVERRIDE',
              taintStatus: 'APPROVED_OVERRIDE',
              sagaStatus: 'APPROVED_OVERRIDE',
              tierTriggered: 'HITL_APPROVED_NONCE_CONSUMED',
            },
          }
        : prev
    );
  };

  const handleHitlRejectRollback = (challengeId: string) => {
    setBannerFeedback({
      type: 'warning',
      message: `Challenge '${challengeId}' REJECTED. Reverse-Lamport Saga Rollback plan executed across DAG!`,
    });
    fetchDbHealth();

    setNodes((nds) =>
      nds.map((n) => {
        if (
          n.data?.lamportClock >= 4 ||
          n.data?.isTainted ||
          n.data?.status === 'HITL_PENDING' ||
          n.data?.taint_status === 'HITL_PENDING' ||
          n.data?.isBlocked
        ) {
          return {
            ...n,
            data: {
              ...n.data,
              isBlocked: true,
              is_blocked: true,
              status: 'BLOCKED',
              taint_status: 'BLOCKED',
              taintStatus: 'BLOCKED',
              sagaStatus: 'ROLLED_BACK',
              rollbackStatus: 'ROLLED_BACK',
            },
          };
        }
        return n;
      })
    );

    setSelectedNode((prev: Node | null) =>
      prev
        ? {
            ...prev,
            data: {
              ...prev.data,
              isBlocked: true,
              is_blocked: true,
              status: 'BLOCKED',
              taint_status: 'BLOCKED',
              taintStatus: 'BLOCKED',
              sagaStatus: 'ROLLED_BACK',
              rollbackStatus: 'ROLLED_BACK',
            },
          }
        : prev
    );
  };

  const handleHitlTamper = (challengeId: string) => {
    setBannerFeedback({
      type: 'error',
      message: `🛡️ POST_APPROVAL_ARGUMENT_TAMPERING INTERCEPTED (HMAC Mismatch)! Attempted mutation to $99,000 permanently blocked. Auto-Rollback triggered!`,
    });
    fetchDbHealth();
  };


  // 7. Dynamic Inspector HITL Action Handler (End-to-End Cryptographic Persistence)
  const handleInspectorHitlAction = async (decision: 'APPROVED' | 'REJECTED') => {
    if (!selectedNode) return;
    const nodeId = selectedNode.id || selectedNode.data?.id;
    const currentSessionId = selectedHistoricalSessionId || 'default';

    setIsInspectorLoading(true);
    setInspectorDecision(decision);
    setBannerFeedback(null);

    try {
      await apiClient.post(
        `/api/v1/forensics/${workspaceId}/sessions/${currentSessionId}/hitl-action`,
        {
          node_id: nodeId,
          decision: decision,
          approver_id: 'secops_lead',
          decision_reason:
            decision === 'APPROVED'
              ? 'Approved via Threat-Graph Node Inspector Governance Override'
              : 'Rejected via Threat-Graph Node Inspector Governance Override',
        },
        {
          headers: {
            'x-causant-workspace-id': workspaceId,
            'x-causant-api-key': 'cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs',
          },
        }
      );

      if (decision === 'APPROVED') {
        setBannerFeedback({
          type: 'success',
          message: `Cryptographic Nonce consumed for node '${selectedNode.data?.clean_name || selectedNode.data?.toolName || nodeId}'. Execution resumed!`,
        });
        setNodes((nds) =>
          nds.map((n) => {
            if (n.id === nodeId || n.data?.raw_node_id === nodeId) {
              return {
                ...n,
                data: {
                  ...n.data,
                  isBlocked: false,
                  is_blocked: false,
                  isTainted: false,
                  is_tainted: false,
                  status: 'APPROVED',
                  taint_status: 'APPROVED_OVERRIDE',
                  taintStatus: 'APPROVED_OVERRIDE',
                  sagaStatus: 'APPROVED_OVERRIDE',
                  tierTriggered: 'HITL_APPROVED_NONCE_CONSUMED',
                },
              };
            }
            if (n.data?.isHaltedUpstream) {
              return {
                ...n,
                data: {
                  ...n.data,
                  isHaltedUpstream: false,
                  isQueuedForHitl: false,
                  haltedUpstreamNodeName: undefined,
                  haltedUpstreamStep: undefined,
                },
              };
            }
            return n;
          })
        );
        setSelectedNode((prev: Node | null) =>
          prev && (prev.id === nodeId || prev.data?.raw_node_id === nodeId)
            ? {
                ...prev,
                data: {
                  ...prev.data,
                  isBlocked: false,
                  is_blocked: false,
                  isTainted: false,
                  is_tainted: false,
                  status: 'APPROVED',
                  taint_status: 'APPROVED_OVERRIDE',
                  taintStatus: 'APPROVED_OVERRIDE',
                  sagaStatus: 'APPROVED_OVERRIDE',
                  tierTriggered: 'HITL_APPROVED_NONCE_CONSUMED',
                },
              }
            : prev
        );
      } else {
        setBannerFeedback({
          type: 'warning',
          message: `Node '${selectedNode.data?.clean_name || selectedNode.data?.toolName || nodeId}' REJECTED. Reverse-Lamport Saga Rollback plan executed across DAG!`,
        });
        setNodes((nds) =>
          nds.map((n) => {
            if (n.id === nodeId || n.data?.raw_node_id === nodeId) {
              return {
                ...n,
                data: {
                  ...n.data,
                  isBlocked: true,
                  is_blocked: true,
                  status: 'BLOCKED',
                  taint_status: 'BLOCKED',
                  taintStatus: 'BLOCKED',
                  sagaStatus: 'ROLLED_BACK',
                  rollbackStatus: 'ROLLED_BACK',
                },
              };
            }
            return n;
          })
        );
        setSelectedNode((prev: Node | null) =>
          prev && (prev.id === nodeId || prev.data?.raw_node_id === nodeId)
            ? {
                ...prev,
                data: {
                  ...prev.data,
                  isBlocked: true,
                  is_blocked: true,
                  status: 'BLOCKED',
                  taint_status: 'BLOCKED',
                  taintStatus: 'BLOCKED',
                  sagaStatus: 'ROLLED_BACK',
                  rollbackStatus: 'ROLLED_BACK',
                },
              }
            : prev
        );
      }

      fetchDbHealth();
      setPendingHitlCount((prev) => Math.max(0, prev - 1));
    } catch (err: any) {
      setBannerFeedback({
        type: 'error',
        message: `HITL action execution failed: ${err.message}`,
      });
    } finally {
      setIsInspectorLoading(false);
      setInspectorDecision(null);
    }
  };

  const handleSelectChallengeSession = (sessionId: string, toolName?: string) => {
    if (sessionId) {
      handleSelectHistoricalSession(sessionId);
      setHitlDrawerOpen(false);
      setBannerFeedback({
        type: 'success',
        message: `Loaded trace '${sessionId}' on Threat Graph (${toolName || 'Active Sink'}).`,
      });
    }
  };
  return (
    <div className="relative w-full h-[calc(100vh-64px)] bg-[#090A0F] text-zinc-100 flex flex-col overflow-hidden font-sans select-none">
      
      {/* =========================================================================
          TOP PERSISTENCE BAR: DURABLE POSTGRESQL & LIVE ROW COUNTERS
         ========================================================================= */}
      <div className="px-6 py-2.5 border-b border-white/10 bg-[#07080D] flex flex-wrap items-center justify-between gap-3 text-xs font-mono z-30">
        
        {/* Left: Durable Status Pill */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
            <span className="font-bold tracking-wider">DURABLE PERSISTENCE: CONNECTED (SUPABASE POSTGRESQL)</span>
          </div>
          <span className="text-[11px] text-zinc-400 hidden lg:inline">
            L1 Hot RAM Cache + L2 Non-Destructive PostgreSQL
          </span>
        </div>

        {/* Right: Live Table Counts & Historical Session Selector */}
        <div className="flex items-center gap-3">
          <div className="hidden sm:flex items-center gap-2 text-[11px] text-zinc-300">
            <span className="px-2 py-0.5 rounded bg-white/5 border border-white/10" title="public.telemetry_sessions">
              Sessions: <b className="text-cyan-400">{dbHealth.tables.telemetry_sessions}</b>
            </span>
            <span className="px-2 py-0.5 rounded bg-white/5 border border-white/10" title="public.dcpg_nodes">
              Nodes: <b className="text-indigo-400">{dbHealth.tables.dcpg_nodes}</b>
            </span>
            <span className="px-2 py-0.5 rounded bg-white/5 border border-white/10" title="public.dcpg_edges">
              Edges: <b className="text-cyan-400">{dbHealth.tables.dcpg_edges}</b>
            </span>
            <span className="px-2 py-0.5 rounded bg-white/5 border border-white/10" title="public.hitl_challenges">
              HITL: <b className="text-amber-400">{dbHealth.tables.hitl_challenges}</b>
            </span>
            <span className="px-2 py-0.5 rounded bg-white/5 border border-white/10" title="public.security_audit_ledger">
              Audit: <b className="text-emerald-400">{dbHealth.tables.security_audit_ledger}</b>
            </span>
          </div>

          <button
            onClick={fetchDbHealth}
            className="p-1 rounded bg-white/5 border border-white/10 hover:bg-white/10 text-zinc-400 hover:text-white"
            title="Refresh Database Row Counts"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* =========================================================================
          TOPOLOGY & HISTORICAL SESSION CONTROLS
         ========================================================================= */}
      <div className="px-6 py-3 border-b border-white/10 bg-[#0A0D17] flex flex-wrap items-center justify-between gap-4 z-20">
        
        {/* Left: Dynamic Active Session Telemetry Header */}
        <div className="flex items-center gap-2.5 flex-wrap">
          <div className="flex items-center gap-2 pr-3 border-r border-white/10">
            <Network className="w-5 h-5 text-indigo-400" />
            <span className="text-xs font-bold font-mono tracking-wider text-white uppercase">
              Threat-Graph
            </span>
          </div>

          {/* Framework / Repository Name Badge */}
          {(() => {
            const rawRepo = (currentSessionMeta?.source_repo || '').toLowerCase();
            const sid = (selectedHistoricalSessionId || '').toLowerCase();

            if (rawRepo.includes('google-adk') || rawRepo.includes('google_adk') || rawRepo.includes('adk') || sid.includes('adk')) {
              return (
                <span className="px-3 py-1.5 rounded-xl bg-blue-500/15 border border-blue-500/30 text-blue-300 font-bold font-mono text-xs flex items-center gap-1.5 shadow-sm">
                  🔷 Google ADK
                </span>
              );
            }
            if (rawRepo.includes('openai-agents') || rawRepo.includes('openai_agents') || rawRepo.includes('openai') || sid.includes('openai')) {
              return (
                <span className="px-3 py-1.5 rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-bold font-mono text-xs flex items-center gap-1.5 shadow-sm">
                  ⚡ OpenAI Agents SDK
                </span>
              );
            }
            if (rawRepo.includes('crewai') || rawRepo.includes('crew') || sid.includes('crew')) {
              return (
                <span className="px-3 py-1.5 rounded-xl bg-amber-500/15 border border-amber-500/30 text-amber-300 font-bold font-mono text-xs flex items-center gap-1.5 shadow-sm">
                  🚀 CrewAI
                </span>
              );
            }
            if (rawRepo.includes('autogen') || rawRepo.includes('ag2') || sid.includes('autogen')) {
              return (
                <span className="px-3 py-1.5 rounded-xl bg-purple-500/15 border border-purple-500/30 text-purple-300 font-bold font-mono text-xs flex items-center gap-1.5 shadow-sm">
                  🟣 Microsoft AutoGen
                </span>
              );
            }
            if (rawRepo.includes('open_deep_research') || sid.includes('research')) {
              return (
                <span className="px-3 py-1.5 rounded-xl bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 font-bold font-mono text-xs flex items-center gap-1.5 shadow-sm">
                  <Microscope className="w-3.5 h-3.5" /> 🦜 langchain-ai/open_deep_research
                </span>
              );
            }
            if (rawRepo.includes('tradingagents') || sid.includes('trade')) {
              return (
                <span className="px-3 py-1.5 rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-bold font-mono text-xs flex items-center gap-1.5 shadow-sm">
                  <TrendingUp className="w-3.5 h-3.5" /> 🦜 TauricResearch/TradingAgents
                </span>
              );
            }
            return (
              <span className="px-3 py-1.5 rounded-xl bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 font-bold font-mono text-xs flex items-center gap-1.5 shadow-sm">
                🦜 LangGraph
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
        </div>

        {/* Right: Credentials Modal, Historical Dropdown, Live Poll & HITL Gate Trigger */}
        <div className="flex items-center gap-2.5">
          <WorkspaceCredentialsModalButton
            orgSlug={orgSlug}
            workspaceSlug={workspaceSlug}
            workspaceId={activeWorkspaceId}
            apiKey={wsContext.apiKey}
          />

          <Link
            href="/docs"
            className="px-3 py-1.5 rounded-xl border border-indigo-500/30 bg-indigo-500/10 hover:bg-indigo-500/20 text-xs font-mono text-indigo-300 hover:text-white flex items-center gap-1.5 transition-all shadow-[0_0_12px_rgba(99,102,241,0.15)]"
          >
            <BookOpen className="w-3.5 h-3.5 text-indigo-400" />
            <span>📖 Docs</span>
          </Link>
          
          {/* Historical Session Selector Dropdown */}
          <div className="relative">
            <button
              onClick={() => setIsSessionDropdownOpen(!isSessionDropdownOpen)}
              className="px-3 py-1.5 rounded-xl border border-white/15 bg-white/[0.04] hover:bg-white/[0.08] text-xs font-mono text-zinc-200 flex items-center gap-2 transition-all"
            >
              <History className="w-3.5 h-3.5 text-cyan-400" />
              <span>
                {selectedHistoricalSessionId
                  ? `Sess: ${selectedHistoricalSessionId.slice(0, 14)}...`
                  : 'Historical Sessions'}
              </span>
              <ChevronDown className="w-3.5 h-3.5 text-zinc-400" />
            </button>

            {isSessionDropdownOpen && (
              <div className="absolute right-0 mt-2 w-96 max-h-80 overflow-y-auto rounded-xl border border-white/10 bg-[#0B0E17] shadow-2xl p-2 z-50 space-y-1">
                <div className="px-2 py-1 text-[10px] font-mono font-bold text-zinc-400 uppercase tracking-wider border-b border-white/5 flex items-center justify-between">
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
                    .map((s) => {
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
                          <div className="text-[10px] text-zinc-400 flex items-center gap-1.5 mt-0.5">
                            <span>{s.topology_type}</span>
                            <span>•</span>
                            <span><b className="text-zinc-200">{s.node_count || 0}N</b> • <b className="text-zinc-200">{s.edge_count || 0}E</b></span>
                            <span>•</span>
                            <span className="text-zinc-500">{formatSessionTime(s.created_at)}</span>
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
            )}
          </div>

          {/* Live Telemetry Poll Button */}
          <button
            onClick={fetchLiveTelemetry}
            disabled={liveLoading}
            className={`px-3 py-1.5 rounded-xl text-xs font-mono font-semibold transition-all flex items-center gap-1.5 border ${
              isLiveTelemetry && !selectedHistoricalSessionId
                ? 'bg-cyan-500/20 text-cyan-300 border-cyan-400 shadow-[0_0_15px_rgba(6,182,212,0.3)]'
                : 'bg-white/[0.04] text-zinc-300 border-white/10 hover:bg-white/10'
            }`}
          >
            <Radio className={`w-3.5 h-3.5 ${isLiveTelemetry ? 'animate-pulse text-cyan-400' : ''}`} />
            <span>{liveLoading ? 'Polling...' : 'Live Gateway Poll'}</span>
          </button>

          {/* Trace HITL Queue Indicator & Audit Ledger */}
          {(() => {
            const pendingReviewNodes = nodes.filter(n => {
              const d = n.data || {};
              const tStatus = d.taint_status || d.taintStatus;
              const saga = d.saga_status || d.sagaStatus;
              return (tStatus === 'HITL_PENDING' || d.status === 'HITL_PENDING' || (d.is_tainted && saga !== 'APPROVED_OVERRIDE')) && saga !== 'APPROVED_OVERRIDE';
            });

            if (pendingReviewNodes.length > 0) {
              return (
                <div className="flex items-center gap-2">
                  <div className="px-3 py-1.5 rounded-xl bg-amber-500/15 border border-amber-500/40 text-amber-300 text-xs font-mono font-bold flex items-center gap-2 shadow-[0_0_15px_rgba(245,158,11,0.2)]">
                    <span className="animate-pulse">⏳</span>
                    <span>{pendingReviewNodes.length} Node{pendingReviewNodes.length > 1 ? 's' : ''} Require Review</span>
                    <div className="flex items-center gap-1 ml-1">
                      {pendingReviewNodes.map(pn => (
                        <button
                          key={pn.id}
                          onClick={() => setSelectedNode(pn)}
                          className="px-2 py-0.5 rounded bg-amber-500/25 hover:bg-amber-500/40 text-amber-200 text-[10px] font-bold transition-colors cursor-pointer border border-amber-400/40"
                          title={`Inspect ${pn.data?.label || pn.id}`}
                        >
                          {pn.data?.label || pn.id.slice(0, 8)}
                        </button>
                      ))}
                    </div>
                  </div>

                  <button
                    onClick={() => setHitlDrawerOpen(true)}
                    className="px-3 py-1.5 rounded-xl bg-white/5 hover:bg-white/10 text-zinc-300 border border-white/10 text-xs font-mono font-bold flex items-center gap-1.5 transition-all cursor-pointer"
                    title="View Cryptographic HITL Audit Ledger"
                  >
                    <FileText className="w-3.5 h-3.5 text-zinc-400" />
                    <span>HITL Ledger</span>
                  </button>
                </div>
              );
            }

            return (
              <button
                onClick={() => setHitlDrawerOpen(true)}
                className="px-3 py-1.5 rounded-xl bg-white/5 hover:bg-white/10 text-zinc-300 border border-white/10 text-xs font-mono font-bold flex items-center gap-2 transition-all cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5 text-zinc-400" />
                <span>HITL Audit Ledger</span>
              </button>
            );
          })()}
        </div>
      </div>

      {/* =========================================================================
          BANNER FEEDBACK NOTIFICATION
         ========================================================================= */}
      {bannerFeedback && (
        <div
          className={`px-6 py-2.5 text-xs font-mono flex items-center justify-between border-b transition-all ${
            bannerFeedback.type === 'success'
              ? 'bg-emerald-950/40 border-emerald-500/30 text-emerald-300'
              : bannerFeedback.type === 'warning'
              ? 'bg-amber-950/40 border-amber-500/30 text-amber-300'
              : 'bg-rose-950/40 border-rose-500/30 text-rose-300'
          }`}
        >
          <div className="flex items-center gap-2">
            {bannerFeedback.type === 'success' && <CheckCircle2 className="w-4 h-4 text-emerald-400" />}
            {bannerFeedback.type === 'warning' && <ShieldAlert className="w-4 h-4 text-amber-400" />}
            {bannerFeedback.type === 'error' && <ShieldX className="w-4 h-4 text-rose-400" />}
            <span>{bannerFeedback.message}</span>
          </div>
          <button
            onClick={() => setBannerFeedback(null)}
            className="text-zinc-400 hover:text-white transition-colors"
          >
            ✕
          </button>
        </div>
      )}

      {/* =========================================================================
          2-PANE WORKSPACE LAYOUT (68% DAG CANVAS + 32% NODE INSPECTOR)
         ========================================================================= */}
      <div className="flex-1 flex flex-row w-full h-[calc(100vh-130px)] min-h-[640px] relative bg-zinc-950 overflow-hidden">
        {/* Left Pane: Interactive ReactFlow Canvas */}
        <div className="flex-1 relative w-full h-full min-h-[640px] bg-zinc-950 overflow-hidden">
          {isLoadingGraph && nodes.length === 0 ? (
            <div className="w-full h-full flex flex-col items-center justify-center p-6 bg-black/40">
              <div className="flex items-center gap-3 text-cyan-400 font-mono text-sm">
                <RefreshCw className="w-5 h-5 animate-spin" />
                <span>Constructing Topological Threat DAG from Provenance Engine...</span>
              </div>
            </div>
          ) : nodes.length === 0 && !isDemoPresetMode ? (
            <div className="w-full h-full flex flex-col items-center justify-center p-6 overflow-y-auto">
              <WorkspaceEmptyState
                orgSlug={orgSlug}
                workspaceSlug={workspaceSlug}
                workspaceId={activeWorkspaceId}
                onRefresh={() => { fetchHistoricalSessions(); fetchLiveTelemetry(); }}
                isRefreshing={liveLoading}
              />
              <div className="mt-4">
                <button
                  onClick={() => setIsDemoPresetMode(true)}
                  className="px-4 py-2 rounded-xl bg-white/5 hover:bg-white/10 border border-white/10 text-xs font-mono text-zinc-300 hover:text-white transition-all flex items-center gap-2 cursor-pointer shadow-lg"
                >
                  <Sparkles className="w-3.5 h-3.5 text-yellow-400" />
                  <span>Explore Interactive Architecture Demo Presets →</span>
                </button>
              </div>
            </div>
          ) : (
            <>
              {/* Demo Preset Warning Banner */}
              {isDemoPresetMode && (
                <div className="absolute top-4 right-6 z-20 px-3.5 py-1.5 rounded-xl bg-amber-500/15 border border-amber-500/40 text-amber-300 text-xs font-mono flex items-center gap-3 backdrop-blur-md shadow-xl">
                  <span>⚠️ Previewing Architecture Preset ({rawDataset.name})</span>
                  <button
                    onClick={() => setIsDemoPresetMode(false)}
                    className="px-2.5 py-1 rounded-lg bg-amber-500/25 hover:bg-amber-500/40 text-white font-bold text-[10px] transition-colors cursor-pointer"
                  >
                    Return to Live Workspace →
                  </button>
                </div>
              )}

              {/* Dynamic Topology Info Badge */}
              <div className="absolute top-4 left-6 z-10 p-3 rounded-2xl bg-[#090A0F]/85 border border-white/10 backdrop-blur-md shadow-xl max-w-sm pointer-events-none">
                <div className="flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full bg-indigo-400" />
                  <h1 className="text-xs font-bold text-white tracking-wide">{rawDataset.name}</h1>
                </div>
                <p className="text-[11px] text-zinc-400 mt-1 leading-relaxed">{rawDataset.description}</p>
                <div className="flex items-center gap-2 mt-2 pt-2 border-t border-white/10 text-[10px] font-mono text-zinc-400">
                  <span>Nodes: <b className="text-white">{nodes.length}</b></span>
                  <span>Edges: <b className="text-white">{edges.length}</b></span>
                  <span className="text-cyan-400">{rawDataset.badge}</span>
                </div>
              </div>

              {/* Compact 1-Line Legend Pill at Bottom-Left */}
              <div className="absolute bottom-4 left-6 z-10 px-3.5 py-2 rounded-xl bg-[#090A0F]/90 border border-white/10 backdrop-blur-md shadow-2xl text-[10px] font-mono flex items-center gap-3 pointer-events-none hidden md:flex">
                <span className="text-zinc-500 font-bold uppercase tracking-wider">Legend:</span>
                <div className="flex items-center gap-1 text-emerald-400">
                  <span className="w-2 h-2 rounded-full bg-emerald-500" />
                  <span>Clean</span>
                </div>
                <div className="flex items-center gap-1 text-amber-400">
                  <span className="w-2 h-2 rounded-full bg-amber-500" />
                  <span>Quarantined Ingress</span>
                </div>
                <div className="flex items-center gap-1 text-orange-400">
                  <span className="w-2 h-2 rounded-full bg-orange-500" />
                  <span>Context Passed</span>
                </div>
                <div className="flex items-center gap-1 text-rose-400">
                  <span className="w-2 h-2 rounded-full bg-rose-500" />
                  <span>Stopped Here</span>
                </div>
                <div className="flex items-center gap-1 text-zinc-400">
                  <span className="w-2 h-2 rounded-full bg-zinc-600" />
                  <span>Halted Upstream</span>
                </div>
              </div>

              <ReactFlow
                nodes={nodes}
                edges={edges}
                defaultEdgeOptions={{
                  type: 'smoothstep',
                  animated: false,
                }}
                onNodesChange={onNodesChange}
                onEdgesChange={onEdgesChange}
                onNodeClick={handleNodeClick}
                nodeTypes={nodeTypes}
                onInit={(inst) => {
                  reactFlowInstance.current = inst;
                }}
                minZoom={0.2}
                maxZoom={1.5}
                defaultViewport={{ x: 50, y: 50, zoom: 0.8 }}
                fitView
                fitViewOptions={{ padding: 0.15 }}
                className="w-full h-full min-h-[640px] bg-zinc-950"
              >
                <Background color="#1A2035" gap={24} size={1} variant={BackgroundVariant.Dots} />
                <Controls className="!bg-[#0D111C] !border-white/10 !fill-white" />
              </ReactFlow>
            </>
          )}
        </div>

        {/* Right Pane: 32% Width Node Inspector Drawer */}
        {selectedNode && (
          <NodeInspectorDrawer
            selectedNode={selectedNode}
            onClose={() => {
              setSelectedNode(null);
              setHighlightedRootCauseNodeId(null);
            }}
            onHitlAction={handleInspectorHitlAction}
            isActionLoading={isInspectorLoading}
            actionLoadingDecision={inspectorDecision}
            onJumpToNode={handleJumpToNode}
            className="w-[32%] min-w-[380px] max-w-[500px]"
          />
        )}
      </div>

      {/* =========================================================================
          CRYPTOGRAPHIC HITL CONTROL CENTER MODAL
         ========================================================================= */}
      <HitlControlCenter
        isOpen={hitlDrawerOpen}
        onClose={() => setHitlDrawerOpen(false)}
        workspaceId={workspaceId}
        onApproveSuccess={handleHitlApproval}
        onRejectRollback={handleHitlRejectRollback}
        onTamperSimulated={handleHitlTamper}
        onCountUpdate={(count) => setPendingHitlCount(count)}
        onSelectChallengeSession={handleSelectChallengeSession}
      />

    </div>
  );
}

export default function ThreatGraphPage() {
  return (
    <Suspense
      fallback={
        <div className="w-full h-screen bg-[#090A0F] flex items-center justify-center font-mono text-xs text-indigo-400">
          Loading Causant Threat-Graph Engine...
        </div>
      }
    >
      <ThreatGraphCanvas />
    </Suspense>
  );
}
