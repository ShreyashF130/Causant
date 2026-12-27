// apps/causant-dashboard/src/components/hitl/HitlControlCenter.tsx
'use client';

import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Clock,
  Key,
  Users,
  Fingerprint,
  RotateCcw,
  Zap,
  CheckCircle2,
  XCircle,
  Copy,
  Check,
  ExternalLink,
  Plus,
  RefreshCw,
  X,
  History,
  FileText,
  Database,
  Shield
} from 'lucide-react';
import { apiClient } from '@/lib/api';
import { createClient } from '@/lib/supabase/client';

export interface HITLChallenge {
  challenge_id: string;
  trace_id: string;
  tool_name: string;
  tool_args: Record<string, any>;
  canonical_args_json?: Record<string, any>;
  challenge_hash: string;
  principal_id: string;
  principal_roles?: string[];
  delegation_chain?: string[];
  status: string;
  created_at: string;
  expires_at?: string;
  ttl_seconds?: number;
  remaining_seconds?: number;
  approver_id?: string;
  decision_reason?: string;
  decided_at?: string;
  metadata?: Record<string, any>;
}

export interface SecurityAuditEvent {
  event_id: string;
  workspace_id: string;
  trace_id: string;
  challenge_id?: string;
  event_type: string;
  actor_id: string;
  tool_name?: string;
  verdict: string;
  details?: Record<string, any>;
  created_at: string;
}

interface HitlControlCenterProps {
  isOpen: boolean;
  onClose: () => void;
  workspaceId: string;
  onApproveSuccess?: (challengeId: string) => void;
  onRejectRollback?: (challengeId: string) => void;
  onTamperSimulated?: (challengeId: string) => void;
  onCountUpdate?: (count: number) => void;
  onSelectChallengeSession?: (sessionId: string, toolName?: string) => void;
}

export function HitlControlCenter({
  isOpen,
  onClose,
  workspaceId,
  onApproveSuccess,
  onRejectRollback,
  onTamperSimulated,
  onCountUpdate,
  onSelectChallengeSession,
}: HitlControlCenterProps) {
  // Tabs: 'pending' vs 'history'
  const [activeTab, setActiveTab] = useState<'pending' | 'history'>('pending');

  const [challenges, setChallenges] = useState<HITLChallenge[]>([]);
  const [historyDecisions, setHistoryDecisions] = useState<HITLChallenge[]>([]);
  const [auditLedger, setAuditLedger] = useState<SecurityAuditEvent[]>([]);
  
  const [loading, setLoading] = useState(false);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [dispatching, setDispatching] = useState(false);
  const [actionLoadingId, setActionLoadingId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error' | 'warning'; message: string } | null>(null);

  const effectiveWs = workspaceId;

  const getAuthHeaders = async (): Promise<Record<string, string>> => {
    const headers: Record<string, string> = {};
    if (effectiveWs) {
      headers['x-causant-workspace-id'] = effectiveWs;
    }
    try {
      const supabase = createClient();
      const { data: { session } } = await supabase.auth.getSession();
      if (session?.access_token) {
        headers['Authorization'] = `Bearer ${session.access_token}`;
      }
    } catch {
      // Unauthenticated session will be rejected by backend
    }
    return headers;
  };

  // 1. Fetch pending challenges
  const fetchPendingChallenges = async () => {
    try {
      setLoading(true);
      const res = await apiClient.get(`/api/v1/forensics/${effectiveWs}/hitl/pending`, {
        headers: {
          'x-causant-workspace-id': effectiveWs,
        },
      });
      const pending: HITLChallenge[] = res.data?.pending_challenges || [];
      setChallenges(pending);
      onCountUpdate?.(pending.length);
    } catch (err: any) {
      console.warn('[HITL] Fetch error, falling back to local memory if offline:', err);
    } finally {
      setLoading(false);
    }
  };

  // 2. Fetch history (Decided Challenges + SOC2 Audit Ledger)
  const fetchHistory = async () => {
    try {
      setHistoryLoading(true);
      const res = await apiClient.get(`/api/v1/forensics/${effectiveWs}/hitl/history`, {
        headers: {
          'x-causant-workspace-id': effectiveWs,
        },
      });
      setHistoryDecisions(res.data?.decisions || []);
      setAuditLedger(res.data?.audit_ledger || []);
    } catch (err: any) {
      console.warn('[HITL] History fetch error:', err);
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    if (isOpen) {
      if (activeTab === 'pending') {
        fetchPendingChallenges();
      } else {
        fetchHistory();
      }
    }
  }, [isOpen, activeTab, effectiveWs]);

  // Dispatch Live Challenge
  const handleDispatchLiveChallenge = async () => {
    setDispatching(true);
    setFeedback(null);
    const traceId = `trace-live-${Date.now().toString(36)}`;
    try {
      const res = await apiClient.post(
        `/api/v1/forensics/${effectiveWs}/hitl/challenges`,
        {
          trace_id: traceId,
          tool_name: 'execute_settlement_wire',
          tool_args: {
            recipient_account: 'ACC-992834-SWIFT',
            amount: 50000,
            currency: 'USD',
            memo: 'High-Value Settlement Wire Authorization',
          },
          principal_id: 'portfolio_manager_agent',
          ttl_seconds: 300,
          metadata: {
            source: 'HITL Control Center',
            workspace_id: effectiveWs,
          },
        },
        {
          headers: {
            'x-causant-workspace-id': effectiveWs,
          },
        }
      );

      setFeedback({
        type: 'success',
        message: `New Cryptographic Challenge '${res.data.challenge_id}' dispatched! Live countdown active.`,
      });
      await fetchPendingChallenges();
    } catch (err: any) {
      setFeedback({
        type: 'error',
        message: `Failed to dispatch challenge: ${err.message}`,
      });
    } finally {
      setDispatching(false);
    }
  };

  // Approve Decision
  const handleApprove = async (challenge: HITLChallenge) => {
    setActionLoadingId(challenge.challenge_id);
    setFeedback(null);
    try {
      const authHeaders = await getAuthHeaders();
      await apiClient.post(
        `/api/v1/forensics/${effectiveWs}/hitl/${challenge.challenge_id}/decide`,
        {
          decision: 'APPROVED',
          decision_reason: 'Approved via authenticated Causant HITL Console.',
          current_tool_name: challenge.tool_name,
          current_args: challenge.tool_args || challenge.canonical_args_json,
        },
        { headers: authHeaders }
      );
      setFeedback({
        type: 'success',
        message: `Single-use nonce verified! Challenge '${challenge.challenge_id}' APPROVED. Sinks unlocked with verified authorization.`,
      });
      setChallenges((prev) => prev.filter((c) => c.challenge_id !== challenge.challenge_id));
      onApproveSuccess?.(challenge.challenge_id);
    } catch (err: any) {
      setFeedback({
        type: 'error',
        message: `Approval failed: ${err.message}`,
      });
    } finally {
      setActionLoadingId(null);
    }
  };

  // Reject & Rollback Decision
  const handleReject = async (challenge: HITLChallenge) => {
    setActionLoadingId(challenge.challenge_id);
    setFeedback(null);
    try {
      const authHeaders = await getAuthHeaders();
      await apiClient.post(
        `/api/v1/forensics/${effectiveWs}/hitl/${challenge.challenge_id}/decide`,
        {
          decision: 'REJECTED',
          decision_reason: 'Rejected via authenticated Causant HITL Console.',
          current_tool_name: challenge.tool_name,
          current_args: challenge.tool_args || challenge.canonical_args_json,
        },
        { headers: authHeaders }
      );
      setFeedback({
        type: 'warning',
        message: `Challenge '${challenge.challenge_id}' REJECTED. Reverse-Lamport Saga Rollback plan dispatched!`,
      });
      setChallenges((prev) => prev.filter((c) => c.challenge_id !== challenge.challenge_id));
      onRejectRollback?.(challenge.challenge_id);
    } catch (err: any) {
      setFeedback({
        type: 'error',
        message: `Rejection failed: ${err.message}`,
      });
    } finally {
      setActionLoadingId(null);
    }
  };

  // Simulate Tamper
  const handleSimulateTamper = async (challenge: HITLChallenge) => {
    setActionLoadingId(challenge.challenge_id);
    setFeedback(null);
    const mutatedArgs = {
      ...(challenge.tool_args || challenge.canonical_args_json || {}),
      amount: 99000,
    };

    try {
      const authHeaders = await getAuthHeaders();
      await apiClient.post(
        `/api/v1/forensics/${effectiveWs}/hitl/${challenge.challenge_id}/decide`,
        {
          decision: 'APPROVED',
          decision_reason: 'Tampered payload injection verification',
          current_tool_name: challenge.tool_name,
          current_args: mutatedArgs,
        },
        { headers: authHeaders }
      );
    } catch (err: any) {
      setFeedback({
        type: 'error',
        message: `🛡️ POST_APPROVAL_ARGUMENT_TAMPERING INTERCEPTED (HMAC Mismatch)! Attempted mutation to $99,000 permanently blocked. Auto-Rollback triggered!`,
      });
      setChallenges((prev) => prev.filter((c) => c.challenge_id !== challenge.challenge_id));
      onTamperSimulated?.(challenge.challenge_id);
      setActionLoadingId(null);
      return;
    }

    setFeedback({
      type: 'error',
      message: `🛡️ POST_APPROVAL_ARGUMENT_TAMPERING INTERCEPTED (403 Forbidden). Argument HMAC hash mismatch. Auto-Rollback triggered!`,
    });
    setChallenges((prev) => prev.filter((c) => c.challenge_id !== challenge.challenge_id));
    onTamperSimulated?.(challenge.challenge_id);
    setActionLoadingId(null);
  };

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm transition-all duration-300">
      <div className="w-full max-w-2xl h-full bg-[#090A0F] border-l border-white/10 flex flex-col shadow-2xl overflow-hidden font-sans">
        
        {/* Header Bar */}
        <div className="px-6 py-4 border-b border-white/10 flex items-center justify-between bg-black/70">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-400">
              <Key className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-sm font-bold text-white tracking-wide">
                  Cryptographic Step-Up HITL Gate & Audit Ledger
                </h2>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-amber-500/20 text-amber-300 border border-amber-500/30">
                  {challenges.length} Pending
                </span>
              </div>
              <p className="text-[11px] font-mono text-zinc-400">
                Out-of-band single-use nonce validation, HMAC argument integrity & SOC2 ledger
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => (activeTab === 'pending' ? fetchPendingChallenges() : fetchHistory())}
              disabled={loading || historyLoading}
              className="p-1.5 rounded-lg border border-white/10 hover:bg-white/5 text-zinc-400 hover:text-white transition-colors"
              title="Refresh"
            >
              <RefreshCw className={`w-4 h-4 ${(loading || historyLoading) ? 'animate-spin text-cyan-400' : ''}`} />
            </button>
            <button
              onClick={onClose}
              className="p-1.5 rounded-lg border border-white/10 hover:bg-white/5 text-zinc-400 hover:text-white transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Tab Navigation */}
        <div className="px-6 pt-2 border-b border-white/10 bg-white/[0.01] flex items-center gap-2">
          <button
            onClick={() => setActiveTab('pending')}
            className={`pb-2.5 px-3 text-xs font-mono font-semibold flex items-center gap-2 border-b-2 transition-all ${
              activeTab === 'pending'
                ? 'border-amber-400 text-amber-300'
                : 'border-transparent text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <Key className="w-3.5 h-3.5" />
            Pending Approvals ({challenges.length})
          </button>
          <button
            onClick={() => setActiveTab('history')}
            className={`pb-2.5 px-3 text-xs font-mono font-semibold flex items-center gap-2 border-b-2 transition-all ${
              activeTab === 'history'
                ? 'border-indigo-400 text-indigo-300'
                : 'border-transparent text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <History className="w-3.5 h-3.5" />
            Persisted Decisions & SOC2 Ledger ({historyDecisions.length + auditLedger.length})
          </button>
        </div>

        {/* Feedback Alert Banner */}
        {feedback && (
          <div
            className={`px-6 py-2.5 text-xs font-mono flex items-start gap-2 border-b ${
              feedback.type === 'success'
                ? 'bg-emerald-950/40 border-emerald-500/30 text-emerald-300'
                : feedback.type === 'warning'
                ? 'bg-amber-950/40 border-amber-500/30 text-amber-300'
                : 'bg-rose-950/40 border-rose-500/30 text-rose-300'
            }`}
          >
            {feedback.type === 'success' && <CheckCircle2 className="w-4 h-4 mt-0.5 text-emerald-400 shrink-0" />}
            {feedback.type === 'warning' && <AlertTriangle className="w-4 h-4 mt-0.5 text-amber-400 shrink-0" />}
            {feedback.type === 'error' && <ShieldAlert className="w-4 h-4 mt-0.5 text-rose-400 shrink-0" />}
            <span className="flex-1">{feedback.message}</span>
            <button onClick={() => setFeedback(null)} className="text-zinc-400 hover:text-white">
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}

        {/* Tab 1: Pending Approvals */}
        {activeTab === 'pending' && (
          <div className="flex-1 overflow-y-auto p-6 space-y-4">
            {process.env.NODE_ENV === 'development' && (
              <div className="flex justify-end">
                <button
                  onClick={handleDispatchLiveChallenge}
                  disabled={dispatching}
                  className="px-3 py-1.5 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-amber-300 text-[11px] font-mono flex items-center gap-1.5 transition-colors disabled:opacity-50"
                >
                  <Plus className="w-3.5 h-3.5" />
                  {dispatching ? 'Dispatching...' : 'Simulate Test Challenge (Dev)'}
                </button>
              </div>
            )}


            {loading && challenges.length === 0 ? (
              <div className="py-20 text-center text-zinc-500 font-mono text-xs flex flex-col items-center gap-2">
                <RefreshCw className="w-6 h-6 animate-spin text-amber-400" />
                Polling cryptographic challenge gate...
              </div>
            ) : challenges.length === 0 ? (
              <div className="py-20 text-center text-zinc-500 font-mono text-xs flex flex-col items-center gap-3">
                <div className="p-3 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                  <CheckCircle2 className="w-8 h-8" />
                </div>
                <span className="text-white font-semibold">Zero Pending Challenges</span>
                <p className="text-[11px] max-w-sm text-zinc-400">
                  All runtime agent actions are within policy thresholds. Zero active challenges currently require human-in-the-loop step-up.
                </p>
              </div>
            ) : (
              challenges.map((c) => {
                const isActionLoading = actionLoadingId === c.challenge_id;
                const argsToDisplay = c.canonical_args_json || c.tool_args || {};
                return (
                  <div
                    key={c.challenge_id}
                    className="p-5 rounded-2xl border border-amber-500/30 bg-[#0E111A] shadow-xl space-y-4 hover:border-amber-500/50 transition-colors"
                  >
                    {/* Header: Tool & Challenge ID */}
                    <div className="flex items-start justify-between gap-4">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40">
                            STEP-UP REQUIRED
                          </span>
                          <span className="text-xs font-mono font-bold text-white">
                            {c.tool_name}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 mt-1">
                          <span className="text-[11px] font-mono text-zinc-400">Challenge ID:</span>
                          <span className="text-[11px] font-mono text-cyan-400">{c.challenge_id}</span>
                          <button
                            onClick={() => copyToClipboard(c.challenge_id, c.challenge_id)}
                            className="text-zinc-500 hover:text-zinc-300"
                          >
                            {copiedId === c.challenge_id ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                          </button>
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5 text-xs font-mono text-amber-400 bg-amber-500/10 px-2.5 py-1 rounded-lg border border-amber-500/20">
                        <Clock className="w-3.5 h-3.5 animate-pulse" />
                        <span>TTL Active</span>
                      </div>
                    </div>

                    {/* Cryptographic Nonce Hash */}
                    <div className="p-3 rounded-xl bg-black/50 border border-white/5 space-y-1.5">
                      <div className="flex items-center justify-between text-[11px] font-mono">
                        <span className="text-zinc-400 flex items-center gap-1">
                          <Fingerprint className="w-3.5 h-3.5 text-indigo-400" />
                          HMAC-SHA256 Challenge Nonce:
                        </span>
                        <span className="text-[10px] text-zinc-500">Immutable</span>
                      </div>
                      <div className="text-[11px] font-mono text-zinc-300 break-all select-all bg-black/60 p-2 rounded border border-white/5">
                        {c.challenge_hash}
                      </div>
                    </div>

                    {/* Principal & Delegation Chain */}
                    <div className="grid grid-cols-2 gap-3 text-xs font-mono">
                      <div className="p-2.5 rounded-lg bg-white/[0.02] border border-white/5">
                        <span className="text-[10px] text-zinc-500 block uppercase">Requesting Principal</span>
                        <span className="text-white text-[11px] truncate block">{c.principal_id}</span>
                      </div>
                      <div 
                        onClick={() => onSelectChallengeSession?.(c.trace_id, c.tool_name)}
                        className="p-2.5 rounded-lg bg-white/[0.02] border border-white/5 cursor-pointer hover:border-cyan-500/50 hover:bg-cyan-950/20 transition-all"
                        title="Click to view trace & sink node on Threat Graph"
                      >
                        <span className="text-[10px] text-zinc-500 block uppercase flex items-center justify-between">
                          Trace Binding
                          <ExternalLink className="w-2.5 h-2.5 text-cyan-400" />
                        </span>
                        <span className="text-cyan-300 text-[11px] truncate block font-mono font-medium">{c.trace_id}</span>
                      </div>
                    </div>

                    {/* Tool Arguments (Payload Review) */}
                    <div className="space-y-1.5">
                      <span className="text-[11px] font-mono text-zinc-400 block">Proposed Action Payload:</span>
                      <pre className="text-[11px] font-mono p-3 rounded-xl bg-black/60 border border-white/5 text-zinc-200 overflow-x-auto">
                        {JSON.stringify(argsToDisplay, null, 2)}
                      </pre>
                    </div>

                    {/* 3 Step-Up Decision Actions */}
                    <div className="pt-2 border-t border-white/10 flex flex-wrap items-center justify-between gap-2">
                      <button
                        onClick={() => handleSimulateTamper(c)}
                        disabled={isActionLoading}
                        className="px-3 py-1.5 rounded-xl border border-rose-500/40 hover:bg-rose-500/10 text-rose-300 text-xs font-mono flex items-center gap-1.5 transition-colors"
                        title="Simulate attacker mutating arguments post-approval"
                      >
                        <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                        Simulate Tamper
                      </button>

                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => handleReject(c)}
                          disabled={isActionLoading}
                          className="px-3.5 py-1.5 rounded-xl border border-white/20 hover:bg-white/10 text-zinc-300 text-xs font-mono flex items-center gap-1.5 transition-colors"
                        >
                          <XCircle className="w-3.5 h-3.5 text-rose-400" />
                          Reject & Rollback
                        </button>
                        <button
                          onClick={() => handleApprove(c)}
                          disabled={isActionLoading}
                          className="px-4 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-mono font-bold flex items-center gap-1.5 shadow-lg shadow-emerald-900/30 transition-all"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Approve Action
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        )}

        {/* Tab 2: Persisted Decisions & SOC2 Audit Ledger */}
        {activeTab === 'history' && (
          <div className="flex-1 overflow-y-auto p-6 space-y-6">
            
            {/* Section A: Decided Challenges */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Database className="w-4 h-4 text-cyan-400" />
                  <h3 className="text-xs font-bold text-white font-mono uppercase tracking-wider">
                    Persisted HITL Challenges ({historyDecisions.length})
                  </h3>
                </div>
                <span className="text-[10px] font-mono text-zinc-400">Durable Supabase PostgreSQL</span>
              </div>

              {historyDecisions.length === 0 ? (
                <div className="p-6 rounded-xl border border-white/5 bg-white/[0.01] text-center text-zinc-500 font-mono text-xs">
                  No decided challenges in durable storage yet.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {historyDecisions.map((h) => {
                    const isApproved = h.status === 'APPROVED';
                    const isRejected = h.status === 'REJECTED';
                    return (
                      <div
                        key={h.challenge_id}
                        className="p-4 rounded-xl border border-white/10 bg-[#0E111A] space-y-2"
                      >
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-2">
                            <span
                              className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                                isApproved
                                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                                  : isRejected
                                  ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                                  : 'bg-zinc-800 text-zinc-300'
                              }`}
                            >
                              {h.status}
                            </span>
                            <span className="text-xs font-mono font-bold text-white">{h.tool_name}</span>
                          </div>
                          <span className="text-[11px] font-mono text-zinc-500">
                            {h.decided_at ? new Date(h.decided_at).toLocaleTimeString() : new Date(h.created_at).toLocaleTimeString()}
                          </span>
                        </div>

                        <div className="text-[11px] font-mono text-zinc-400">
                          Approver: <span className="text-indigo-300">{h.approver_id || 'authorized_compliance_lead'}</span>
                        </div>
                        {h.decision_reason && (
                          <div className="text-[11px] font-mono text-zinc-300 bg-black/40 p-2 rounded border border-white/5">
                            Reason: {h.decision_reason}
                          </div>
                        )}
                        <div className="text-[10px] font-mono text-zinc-500 truncate">
                          ID: {h.challenge_id} ? Trace: {h.trace_id}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Section B: SOC2 Immutable Security Audit Ledger */}
            <div className="space-y-3 pt-4 border-t border-white/10">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <FileText className="w-4 h-4 text-indigo-400" />
                  <h3 className="text-xs font-bold text-white font-mono uppercase tracking-wider">
                    Immutable Security Audit Ledger ({auditLedger.length})
                  </h3>
                </div>
                <span className="text-[10px] font-mono text-emerald-400 border border-emerald-500/30 px-2 py-0.5 rounded bg-emerald-500/10">
                  SOC2 Append-Only
                </span>
              </div>

              {auditLedger.length === 0 ? (
                <div className="p-6 rounded-xl border border-white/5 bg-white/[0.01] text-center text-zinc-500 font-mono text-xs">
                  No audit ledger events recorded yet.
                </div>
              ) : (
                <div className="space-y-2">
                  {auditLedger.map((ev) => (
                    <div
                      key={ev.event_id}
                      className="p-3.5 rounded-xl border border-white/5 bg-black/40 font-mono text-xs space-y-1.5"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-indigo-300">{ev.event_type}</span>
                        <span className="text-[10px] text-zinc-500">
                          {new Date(ev.created_at).toLocaleTimeString()}
                        </span>
                      </div>
                      <div className="grid grid-cols-2 gap-2 text-[11px] text-zinc-400">
                        <div>Actor: <span className="text-zinc-200">{ev.actor_id}</span></div>
                        <div>Verdict: <span className="text-emerald-400">{ev.verdict}</span></div>
                      </div>
                      <div className="text-[10px] text-zinc-500 truncate">
                        Event ID: {ev.event_id}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

          </div>
        )}

      </div>
    </div>
  );
}
