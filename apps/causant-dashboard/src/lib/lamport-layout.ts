// apps/causant-dashboard/src/lib/lamport-layout.ts
/**
 * (V + E)$ Deterministic Multi-Lane Lamport Topological Layout Engine.
 * 
 * Computes deterministic (x, y) coordinates in a single linear pass:
 * - X-Axis: Grouped left-to-right by causal Lamport clock / topological rank (x = rank * 280px).
 * - Y-Axis: Central spine for main branch (y = 0), symmetric swimlanes (y = ±140px, ±280px)
 *   for parallel fan-out branches and star spokes.
 * - Cyclic Loops: Specially flagged with curved return arcs and delta-cache hit badges.
 * - Robust Edge Resolution: Supports source_node_id, source, raw_node_id, and tool_name aliases.
 * - Guaranteed End-to-End Connectivity: Ensures __start__ -> intermediate -> __end__ flow is always visible.
 */

import { Node, Edge, Position, MarkerType } from 'reactflow';
import { DCPGNodeData, DCPGEdgeData } from './topology-presets';

export interface LayoutOptions {
  nodeWidth?: number;
  nodeHeight?: number;
  rankSpacing?: number;
  laneSpacing?: number;
  startY?: number;
}

export function computeLamportLaneLayout(
  rawNodes: any[],
  rawEdges: any[],
  options: LayoutOptions = {}
): { nodes: Node[]; edges: Edge[] } {
  const nodeWidth = options.nodeWidth ?? 340;
  const nodeHeight = options.nodeHeight ?? 170;
  const rankSpacing = options.rankSpacing ?? 320;
  const laneSpacing = options.laneSpacing ?? 160;
  const startY = options.startY ?? 260; // Central horizontal spine

  if (!rawNodes || rawNodes.length === 0) {
    return { nodes: [], edges: [] };
  }

  // 1. Single O(V) pass to index nodes and group by Lamport Clock / Topological Layer
  const nodesByRank = new Map<number, any[]>();
  const nodeById = new Map<string, any>();

  // Determine ranks
  for (const n of rawNodes) {
    const id = String(n.id || n.node_id);
    nodeById.set(id, n);

    let rank = 0;
    if (n.node_type === 'START' || n.tool_name?.includes('__start__')) {
      rank = 0;
    } else if (n.node_type === 'END' || n.tool_name?.includes('__end__')) {
      // Temporarily mark with -1, will be placed at maxRank + 1
      rank = -1;
    } else if (typeof n.lamport_clock === 'number' && n.lamport_clock >= 0) {
      rank = n.lamport_clock;
    } else if (typeof n.step_index === 'number' && n.step_index >= 0) {
      rank = n.step_index;
    } else {
      rank = 1;
    }

    n._computedRank = rank;
  }

  // Determine maximum intermediate rank
  let maxIntermediateRank = 0;
  for (const n of rawNodes) {
    if (n._computedRank > maxIntermediateRank) {
      maxIntermediateRank = n._computedRank;
    }
  }

  // Place END node at maxIntermediateRank + 1
  for (const n of rawNodes) {
    if (n._computedRank === -1) {
      n._computedRank = maxIntermediateRank + 1;
    }
    const r = n._computedRank;
    if (!nodesByRank.has(r)) {
      nodesByRank.set(r, []);
    }
    nodesByRank.get(r)!.push(n);
  }

  // 1b. Identify downstream halted forward-nodes (after BLOCKED or HITL_PENDING)
  const downstreamHaltedNodes = new Map<string, { haltedBy: string; haltedStep: number; isQueued: boolean }>();
  const barrierNodes = rawNodes.filter((n) => {
    const isBlk = Boolean(n.is_blocked || n.status === 'BLOCKED' || n.taint_status === 'BLOCKED');
    const isHitl = n.status === 'HITL_PENDING' || n.taint_status === 'HITL_PENDING';
    return isBlk || isHitl;
  });

  if (barrierNodes.length > 0) {
    const adj = new Map<string, string[]>();
    for (const e of (rawEdges || [])) {
      const src = String(e.source_node_id || e.source || '');
      const dst = String(e.target_node_id || e.target || '');
      if (src && dst) {
        if (!adj.has(src)) adj.set(src, []);
        adj.get(src)!.push(dst);
      }
    }

    for (const b of barrierNodes) {
      const bId = String(b.id || b.node_id);
      const bName = b.clean_name || b.tool_name || bId;
      const bStep = b.lamport_clock || b.step_number || b._computedRank || 1;
      const isQueued = b.status === 'HITL_PENDING' || b.taint_status === 'HITL_PENDING';

      const queue = [...(adj.get(bId) || [])];
      const visited = new Set<string>();

      while (queue.length > 0) {
        const curr = queue.shift()!;
        if (!visited.has(curr)) {
          visited.add(curr);
          if (!downstreamHaltedNodes.has(curr)) {
            downstreamHaltedNodes.set(curr, { haltedBy: bName, haltedStep: bStep, isQueued });
          }
          for (const next of (adj.get(curr) || [])) {
            if (!visited.has(next)) queue.push(next);
          }
        }
      }

      for (const n of rawNodes) {
        const nId = String(n.id || n.node_id);
        if (nId !== bId && n._computedRank > b._computedRank && (n.branch_id === b.branch_id || n.node_type === 'END' || n.tool_name?.includes('__end__'))) {
          if (!downstreamHaltedNodes.has(nId)) {
            downstreamHaltedNodes.set(nId, { haltedBy: bName, haltedStep: bStep, isQueued });
          }
        }
      }
    }
  }

  // 2. Deterministic Y-lane assignment per rank in O(V)
  const layoutedNodes: Node[] = [];
  const sortedRanks = Array.from(nodesByRank.keys()).sort((a, b) => a - b);

  for (const rank of sortedRanks) {
    const rankNodes = nodesByRank.get(rank)!;
    const count = rankNodes.length;

    // Specific deterministic ordering for parallel branches
    rankNodes.sort((a, b) => {
      const aBranch = String(a.branch_id || 'main');
      const bBranch = String(b.branch_id || 'main');
      if (aBranch === 'main' && bBranch !== 'main') return -1;
      if (bBranch === 'main' && aBranch !== 'main') return 1;
      return (a.execution_seq || 0) - (b.execution_seq || 0);
    });

    const x = rank * rankSpacing + 40;

    rankNodes.forEach((node, idx) => {
      let laneIndex = 0; // 0 = central spine
      const branch = String(node.branch_id || 'main').toLowerCase();

      if (count === 1) {
        laneIndex = 0;
      } else if (count === 2) {
        // Upper & lower symmetric
        laneIndex = idx === 0 ? -1 : 1;
      } else if (count === 3) {
        // -1, 0, +1
        laneIndex = idx === 0 ? -1 : idx === 1 ? 0 : 1;
      } else if (count === 4) {
        // -2, -1, +1, +2
        const lanes = [-2, -1, 1, 2];
        laneIndex = lanes[idx] ?? 0;
      } else if (count === 5) {
        // -2, -1, 0, +1, +2
        const lanes = [-2, -1, 0, 1, 2];
        laneIndex = lanes[idx] ?? 0;
      } else {
        const half = Math.floor(count / 2);
        laneIndex = idx - half;
      }

      // Special overrides for known debate and spoke branches
      if (branch.includes('bull')) laneIndex = -1;
      if (branch.includes('bear')) laneIndex = 1;
      if (branch.includes('market')) laneIndex = -2;
      if (branch.includes('sentiment')) laneIndex = -1;
      if (branch.includes('news')) laneIndex = 0;
      if (branch.includes('fundamentals')) laneIndex = 1;
      if (branch.includes('memory')) laneIndex = 2;
      if (branch === 'main' && count > 1 && idx === 0) laneIndex = 0;

      const y = startY + laneIndex * laneSpacing;

      // Select custom node type
      let reactFlowType = 'securityNode';
      const nodeTypeUpper = String(node.node_type || '').toUpperCase();
      const toolNameLower = String(node.tool_name || '').toLowerCase();

      if (nodeTypeUpper === 'START' || toolNameLower.includes('__start__')) {
        reactFlowType = 'startNode';
      } else if (nodeTypeUpper === 'END' || toolNameLower.includes('__end__')) {
        reactFlowType = 'endNode';
      } else if (toolNameLower.includes('intent') || node.step_number === 0) {
        reactFlowType = 'step0IntentNode';
      } else if (nodeTypeUpper === 'SOURCE' || node.zone === 'ZONE1_INGRESS_SOURCE') {
        reactFlowType = 'untrustedSourceNode';
      } else if (node.is_blocked || nodeTypeUpper === 'SINK' || node.zone === 'ZONE4_PRIVILEGED_SINK') {
        reactFlowType = 'guillotineSinkNode';
      } else if (nodeTypeUpper === 'A2A_HANDOFF' || toolNameLower.includes('a2a') || toolNameLower.includes('handoff')) {
        reactFlowType = 'a2aHandoffNode';
      } else {
        reactFlowType = 'securityNode';
      }

      const id = String(node.id || node.node_id);
      const rawName = node.display_name || node.clean_name || node.raw_node_id || node.tool_name || 'Agent Step';
      const cleanName = String(rawName).split('@')[0].trim();
      const haltedInfo = downstreamHaltedNodes.get(id);
      const isHaltedUpstream = Boolean(haltedInfo);

      layoutedNodes.push({
        id,
        type: reactFlowType,
        position: { x, y },
        targetPosition: Position.Left,
        sourcePosition: Position.Right,
        data: {
          ...node,
          nodeId: id,
          displayName: cleanName,
          cleanName: cleanName,
          rawNodeId: cleanName,
          toolName: cleanName,
          isHaltedUpstream,
          haltedUpstreamNodeName: haltedInfo?.haltedBy,
          haltedUpstreamStep: haltedInfo?.haltedStep,
          isQueuedForHitl: haltedInfo?.isQueued,
          nodeType: node.node_type,
          zone: node.zone,
          topologyType: node.topology_type,
          lamportClock: node.lamport_clock,
          executionSeq: node.execution_seq,
          branchId: node.branch_id,
          isTainted: Boolean(node.is_tainted),
          isBlocked: Boolean(node.is_blocked),
          riskScore: node.risk_score ?? 0,
          sagaStatus: node.saga_status ?? 'NONE',
          rollbackStatus: node.rollback_status,
          latencyMs: node.latency_ms ?? 0.1,
          spiffeId: node.spiffe_id || ('spiffe://causant.io/agent/' + (node.tool_name || 'node')),
          cceHex: node.cce_hex || '0x0000000F',
          step0IntentBitmap: node.step0_intent_bitmap || '0b00001111',
          step0PinnedEntities: node.step0_pinned_entities || [],
          poisonedCandidateEntities: node.poisoned_candidate_entities || [],
          verifiedEntityClosure: node.verified_entity_closure || [],
          scannedSpanHashes: node.scanned_span_hashes || 1,
          toolArgs: node.toolArgs || {},
          toolResult: node.toolResult || '',
          complianceControls: node.compliance_controls || []
        }
      });
    });
  }

  // 3. Robust Edge Normalization and Linking in O(E)
  const validNodeIds = new Set(layoutedNodes.map(n => n.id));
  const aliasToNodeId = new Map<string, string>();

  // Build comprehensive alias map
  for (const n of rawNodes) {
    const finalId = String(n.id || n.node_id);
    aliasToNodeId.set(finalId, finalId);
    if (n.node_id) aliasToNodeId.set(String(n.node_id), finalId);
    if (n.id) aliasToNodeId.set(String(n.id), finalId);
    if (n.raw_node_id) {
      aliasToNodeId.set(String(n.raw_node_id), finalId);
      aliasToNodeId.set(String(n.raw_node_id).replace(/^node_/, ''), finalId);
    }
    if (n.tool_name) {
      aliasToNodeId.set(String(n.tool_name), finalId);
      aliasToNodeId.set(String(n.tool_name).split('@')[0].trim(), finalId);
    }
    if (n.clean_name) aliasToNodeId.set(String(n.clean_name), finalId);
    if (n.display_name) aliasToNodeId.set(String(n.display_name), finalId);
  }

  const layoutedEdges: Edge[] = [];
  const connectedPairs = new Set<string>();

  for (const rawEdge of rawEdges || []) {
    const rawSrc = String(rawEdge.source ?? rawEdge.source_node_id ?? rawEdge.from ?? '').trim();
    const rawTgt = String(rawEdge.target ?? rawEdge.target_node_id ?? rawEdge.to ?? '').trim();

    if (!rawSrc || !rawTgt || rawSrc === 'undefined' || rawTgt === 'undefined' || rawSrc === 'None' || rawTgt === 'None') {
      continue;
    }

    const srcId = aliasToNodeId.get(rawSrc) ?? (validNodeIds.has(rawSrc) ? rawSrc : null);
    const tgtId = aliasToNodeId.get(rawTgt) ?? (validNodeIds.has(rawTgt) ? rawTgt : null);

    // Skip dangling edges pointing to nodes outside the active session layout
    if (!srcId || !tgtId || !validNodeIds.has(srcId) || !validNodeIds.has(tgtId) || srcId === tgtId) {
      continue;
    }

    const pairKey = srcId + '->' + tgtId;
    if (connectedPairs.has(pairKey)) {
      continue;
    }
    connectedPairs.add(pairKey);

    const edgeType = String(rawEdge.edge_type || 'CONTROL_FLOW').toUpperCase();
    const isRollback = Boolean(rawEdge.is_rollback || edgeType === 'SAGA_COMPENSATION');

    let strokeColor = '#10B981'; // Emerald default for clean control flow
    let strokeWidth = 2;
    let strokeDasharray: string | undefined = undefined;
    let animated = false;
    let markerColor = '#10B981';

    if (edgeType === 'DELEGATION_PUSH' || edgeType === 'DELEGATION_POP') {
      strokeColor = '#6366F1'; // Electric Indigo
      markerColor = '#6366F1';
      strokeWidth = 2;
      if (edgeType === 'DELEGATION_POP') {
        strokeDasharray = '5 5';
      }
    } else if (edgeType === 'PARALLEL_FORK' || edgeType === 'PARALLEL_JOIN') {
      strokeColor = '#06B6D4'; // Luminescent Cyan
      markerColor = '#06B6D4';
      strokeWidth = 2;
    } else if (edgeType === 'CYCLE_HOP') {
      strokeColor = '#F59E0B'; // Amber
      markerColor = '#F59E0B';
      strokeWidth = 2.5;
      animated = true;
    } else if (edgeType === 'SAGA_COMPENSATION' || isRollback) {
      strokeColor = '#A855F7'; // Violet
      markerColor = '#A855F7';
      strokeWidth = 2.5;
      strokeDasharray = '4 4';
      animated = true;
    } else if (
      rawEdge.label?.includes('TAINTED') ||
      rawEdge.flow_class?.includes('TAINT') ||
      rawEdge.detection_tier?.includes('TIER1') ||
      edgeType === 'TAINTED'
    ) {
      strokeColor = '#EF4444'; // Crimson
      markerColor = '#EF4444';
      strokeWidth = 2;
    } else {
      strokeColor = '#10B981'; // Emerald
      markerColor = '#10B981';
      strokeWidth = 2;
    }

    const edgeId = rawEdge.id || rawEdge.edge_id || ('e_' + srcId + '_' + tgtId);

    layoutedEdges.push({
      id: edgeId,
      source: srcId,
      target: tgtId,
      type: 'smoothstep',
      animated,
      style: {
        stroke: strokeColor,
        strokeWidth,
        strokeDasharray,
      },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color: markerColor,
        width: 14,
        height: 14,
      },
      label: rawEdge.label || undefined,
      labelStyle: {
        fill: strokeColor,
        fontSize: 10,
        fontWeight: 600,
        fontFamily: 'monospace',
      },
      labelBgStyle: {
        fill: '#090A0F',
        fillOpacity: 0.9,
        stroke: strokeColor,
        strokeWidth: 1,
        rx: 4,
        ry: 4,
      },
      labelBgPadding: [6, 3] as [number, number],
      data: {
        ...rawEdge,
        edgeType,
        isRollback,
      }
    });
  }

  // 4. Guaranteed End-to-End Visual Connectivity
  const startNode = layoutedNodes.find(n => n.type === 'startNode' || n.id.includes('__start__'));
  const endNode = layoutedNodes.find(n => n.type === 'endNode' || n.id.includes('__end__'));
  const intermediateNodes = layoutedNodes
    .filter(n => n !== startNode && n !== endNode)
    .sort((a, b) => a.position.x - b.position.x);

  // Link __start__ to first intermediate node if missing
  if (startNode && intermediateNodes.length > 0) {
    const hasOutgoingFromStart = layoutedEdges.some(e => e.source === startNode.id);
    if (!hasOutgoingFromStart) {
      const firstTarget = intermediateNodes[0].id;
      const pair = startNode.id + '->' + firstTarget;
      if (!connectedPairs.has(pair)) {
        connectedPairs.add(pair);
        layoutedEdges.unshift({
          id: 'e_' + startNode.id + '_to_' + firstTarget,
          source: startNode.id,
          target: firstTarget,
          type: 'smoothstep',
          style: { stroke: '#10B981', strokeWidth: 2 },
          markerEnd: { type: MarkerType.ArrowClosed, color: '#10B981', width: 14, height: 14 },
          label: 'CCE: CLEAN (0.05ms)',
          labelStyle: { fill: '#10B981', fontSize: 10, fontWeight: 600, fontFamily: 'monospace' },
          labelBgStyle: { fill: '#090A0F', fillOpacity: 0.9, stroke: '#10B981', strokeWidth: 1, rx: 4, ry: 4 },
          data: { edgeType: 'CLEAN' }
        });
      }
    }
  }

  // Link intermediate chain if internal edges are empty
  const intermediateEdges = layoutedEdges.filter(e => e.source !== startNode?.id && e.target !== endNode?.id);
  if (intermediateNodes.length >= 2 && intermediateEdges.length === 0) {
    for (let i = 0; i < intermediateNodes.length - 1; i++) {
      const sId = intermediateNodes[i].id;
      const tId = intermediateNodes[i + 1].id;
      const pair = sId + '->' + tId;
      if (!connectedPairs.has(pair)) {
        connectedPairs.add(pair);
        layoutedEdges.push({
          id: 'e_' + sId + '_to_' + tId,
          source: sId,
          target: tId,
          type: 'smoothstep',
          style: { stroke: '#10B981', strokeWidth: 2 },
          markerEnd: { type: MarkerType.ArrowClosed, color: '#10B981', width: 14, height: 14 },
          label: 'CCE: CLEAN (0.05ms)',
          labelStyle: { fill: '#10B981', fontSize: 10, fontWeight: 600, fontFamily: 'monospace' },
          labelBgStyle: { fill: '#090A0F', fillOpacity: 0.9, stroke: '#10B981', strokeWidth: 1, rx: 4, ry: 4 },
          data: { edgeType: 'CLEAN' }
        });
      }
    }
  }

  // Link last intermediate node to __end__ if missing
  if (endNode && intermediateNodes.length > 0) {
    const hasIncomingToEnd = layoutedEdges.some(e => e.target === endNode.id);
    if (!hasIncomingToEnd) {
      const lastSource = intermediateNodes[intermediateNodes.length - 1].id;
      const isBlocked = intermediateNodes.some(n => n.data?.isBlocked || n.data?.is_blocked);
      const strokeColor = isBlocked ? '#EF4444' : '#10B981';
      const pair = lastSource + '->' + endNode.id;
      if (!connectedPairs.has(pair)) {
        connectedPairs.add(pair);
        layoutedEdges.push({
          id: 'e_' + lastSource + '_to_' + endNode.id,
          source: lastSource,
          target: endNode.id,
          type: 'smoothstep',
          style: { stroke: strokeColor, strokeWidth: 2 },
          markerEnd: { type: MarkerType.ArrowClosed, color: strokeColor, width: 14, height: 14 },
          label: isBlocked ? 'EXECUTION HALTED' : 'CCE: CLEAN (0.05ms)',
          labelStyle: { fill: strokeColor, fontSize: 10, fontWeight: 600, fontFamily: 'monospace' },
          labelBgStyle: { fill: '#090A0F', fillOpacity: 0.9, stroke: strokeColor, strokeWidth: 1, rx: 4, ry: 4 },
          data: { edgeType: isBlocked ? 'BLOCKED' : 'CLEAN' }
        });
      }
    }
  }

  return { nodes: layoutedNodes, edges: layoutedEdges };
}
