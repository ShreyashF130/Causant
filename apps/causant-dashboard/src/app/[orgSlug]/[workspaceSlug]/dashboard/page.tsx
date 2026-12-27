'use client';

import React, { useState, useEffect, use } from 'react';
import { 
  ShieldAlert, Activity, Lock, CheckCircle2, 
  TerminalSquare, Clock, Radio, ShieldX, Target
} from 'lucide-react';
import { createClient } from '@/lib/supabase/client';
import { apiClient } from '@/lib/api';
import { SplitTierMetricsHeader } from '@/components/visuals/SplitTierMetricsHeader';
import { SimulateAttackButton } from '@/components/visuals/SimulateAttackButton';

interface PageProps {
  params: Promise<{ org_slug?: string; orgSlug?: string; workspace_slug?: string; workspaceSlug?: string }>;
}

export default function CisoDashboardPage({ params }: PageProps) {
  const resolved = use(params);
  const org_slug = resolved?.orgSlug || resolved?.org_slug || 'acme-corp';
  const workspace_slug = resolved?.workspaceSlug || resolved?.workspace_slug || 'prod';
  
  const [metrics, setMetrics] = useState<any>(null);
  const [topVectors, setTopVectors] = useState<any[]>([]);
  const [liveAlerts, setLiveAlerts] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [workspaceId, setWorkspaceId] = useState<string>('');

  useEffect(() => {
    const cookieWsId = document.cookie.split('causant_workspace_id=')[1]?.split(';')[0]?.trim();
    const activeWsId = (cookieWsId && cookieWsId.length > 0) ? cookieWsId : (workspace_slug || '16571037-64cf-417a-90de-29f31cc461d2');
    
    if (!activeWsId || activeWsId.trim() === '') return;
    setWorkspaceId(activeWsId);

    let eventSource: EventSource | null = null;
    let isMounted = true; // Prevents React StrictMode race conditions
    const supabase = createClient();

    const bootDashboard = async () => {
      // ==========================================
      // 1. FETCH HISTORICAL METRICS
      // ==========================================
      try {
        const res = await apiClient.get(`/v1/analytics/${activeWsId}/summary`);
        if (isMounted) {
          setMetrics(res.data.metrics);
          setTopVectors(res.data.top_attack_vectors);
        }
      } catch (err) {
        console.error("Failed to load historical analytics:", err);
      } finally {
        if (isMounted) setLoading(false);
      }

      // ==========================================
      // 2. CONNECT REAL-TIME STREAM
      // ==========================================
      const sessionRes = await supabase.auth.getSession().catch(() => ({ data: { session: null } }));
      const session = sessionRes?.data?.session;
      const token = session?.access_token;

      if (!isMounted || !token) return;

      const sseUrl = `${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/v1/analytics/${activeWsId}/stream?token=${token}`;
      eventSource = new EventSource(sseUrl, { withCredentials: true });
      
      eventSource.addEventListener('threat_alert', (event) => {
        try {
          const newAlert = JSON.parse(event.data);
          
          if (isMounted) {
            setLiveAlerts((prev) => [newAlert, ...prev].slice(0, 15));
            setMetrics((prev: any) => prev ? {
              ...prev,
              total_invocations_7d: prev.total_invocations_7d + 1,
              threats_intercepted_7d: prev.threats_intercepted_7d + (newAlert.is_blocked || newAlert.is_tainted ? 1 : 0)
            } : prev);
          }
        } catch (e) {
          console.error("SSE Parse Error:", e);
        }
      });
    };

    bootDashboard();

    return () => {
      isMounted = false;
      if (eventSource) {
        eventSource.close();
      }
    };
  }, []);
  return (
    <div className="space-y-8 animate-in fade-in duration-500 font-sans">
      
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 border-b border-[#1E2438] pb-6">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
            <Radio className="w-6 h-6 text-[#06B6D4] animate-pulse" />
            Security Command Center
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Active Environment: <span className="text-white font-mono bg-[#1E2438] px-1.5 py-0.5 rounded">{workspace_slug}</span>
          </p>
        </div>
        <div className="flex items-center gap-3">
          {workspaceId && (
            <SimulateAttackButton workspaceId={workspaceId} />
          )}
          <div className="text-xs font-semibold text-slate-500 flex items-center gap-2">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#10B981] opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-[#10B981]"></span>
            </span>
            System Operational
          </div>
        </div>
      </div>

      {/* Stitch SOC Split-Tier Defence Metrics Header */}
      <SplitTierMetricsHeader
        fastPathPercent={
          metrics?.fast_path_percent ??
          (metrics?.total_invocations_7d
            ? Math.max(0, 100 - Number(metrics?.block_rate_percentage ?? 0))
            : 0)
        }
        p50LatencyMs={Number(metrics?.p50_latency_ms ?? metrics?.avg_latency_ms ?? 0)}
        blockedHijacks={Number(metrics?.threats_intercepted_7d ?? 0)}
        activeDeclassifications={Number(metrics?.active_declassifications ?? 0)}
      />

      {/* KPI Row */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard title="Total Invocations (7d)" value={loading ? "..." : metrics?.total_invocations_7d?.toLocaleString() ?? "0"} icon={Activity} color="text-[#6366F1]" bg="bg-[#6366F1]/10" border="border-[#6366F1]/20" />
        <MetricCard title="Threats Intercepted" value={loading ? "..." : metrics?.threats_intercepted_7d?.toLocaleString() ?? "0"} icon={ShieldAlert} color="text-[#F43F5E]" bg="bg-[#F43F5E]/10" border="border-[#F43F5E]/20" />
        <MetricCard title="Block Rate" value={loading ? "..." : `${metrics?.block_rate_percentage ?? 0}%`} icon={Lock} color="text-[#06B6D4]" bg="bg-[#06B6D4]/10" border="border-[#06B6D4]/20" />
        <MetricCard title="Avg Inference Latency" value={loading ? "..." : `${metrics?.avg_latency_ms ?? 0}ms`} icon={Clock} color="text-[#10B981]" bg="bg-[#10B981]/10" border="border-[#10B981]/20" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Column: Attack Vectors (1/3 width) */}
        <div className="lg:col-span-1 rounded-xl border border-[#1E2438] bg-[#0A0C14] flex flex-col h-[400px]">
          <div className="p-4 border-b border-[#1E2438]">
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <Target className="w-4 h-4 text-[#F59E0B]" />
              Top Attack Vectors
            </h2>
            <p className="text-[10px] text-slate-400 mt-0.5">Most compromised swarm tools</p>
          </div>
          
          <div className="p-4 flex-1 overflow-y-auto space-y-3">
            {loading ? (
              <div className="text-slate-500 text-xs text-center py-8">Analyzing telemetry...</div>
            ) : topVectors.length === 0 ? (
              <div className="text-slate-500 text-xs text-center py-8">No successful attacks recorded.</div>
            ) : (
              topVectors.map((vec, idx) => (
                <div key={idx} className="flex items-center justify-between p-3 rounded-lg bg-[#12151F] border border-[#1E2438]">
                  <div className="flex items-center gap-3 truncate">
                    <TerminalSquare className="w-4 h-4 text-slate-500 shrink-0" />
                    <span className="text-xs font-semibold text-white truncate">{vec.tool_name}</span>
                  </div>
                  <span className="text-xs font-bold text-[#F43F5E] bg-[#F43F5E]/10 px-2 py-0.5 rounded shrink-0">
                    {vec.hits} hits
                  </span>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Right Column: Live Threat Feed (2/3 width) */}
        <div className="lg:col-span-2 rounded-xl border border-[#1E2438] bg-[#05050A] shadow-2xl flex flex-col h-[400px]">
          <div className="p-4 border-b border-[#1E2438] flex items-center justify-between bg-[#12151F]">
            <div>
              <h2 className="text-sm font-bold text-white flex items-center gap-2">
                <Activity className="w-4 h-4 text-[#06B6D4]" />
                Live Swarm Interceptions
              </h2>
            </div>
            {liveAlerts.length > 0 && (
              <span className="text-[10px] text-emerald-400 font-mono animate-pulse">
                Receiving telemetry...
              </span>
            )}
          </div>
          
          <div className="flex-1 overflow-y-auto p-2">
            {liveAlerts.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-slate-500 border-2 border-dashed border-[#1E2438] m-4 rounded-xl">
                <CheckCircle2 className="w-6 h-6 text-[#10B981] mb-2 opacity-50" />
                <p className="text-xs">Monitoring streams. Swarm is secure.</p>
              </div>
            ) : (
              <div className="space-y-1">
                {liveAlerts.map((alert, idx) => (
                  <div key={idx} className="flex items-center gap-4 p-3 hover:bg-[#1E2438]/50 rounded-lg transition-colors group">
                    
                    {/* Timestamp & Icon */}
                    <div className="flex items-center gap-3 shrink-0">
                      {alert.is_blocked ? (
                        <ShieldX className="w-4 h-4 text-[#F43F5E]" />
                      ) : alert.is_tainted ? (
                        <ShieldAlert className="w-4 h-4 text-[#F59E0B]" />
                      ) : (
                        <CheckCircle2 className="w-4 h-4 text-[#10B981]" />
                      )}
                      <span className="text-[10px] text-slate-500 font-mono w-16">
                        {new Date().toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                      </span>
                    </div>

                    {/* Tool & Action */}
                    <div className="flex-1 truncate">
                      <div className="text-xs text-slate-300 font-medium truncate">
                        <span className="text-white">{alert.tool_name}</span> invoked
                      </div>
                      <div className="text-[10px] text-slate-500 font-mono truncate">
                        Signature: {alert.session_hash?.substring(0, 16)}...
                      </div>
                    </div>

                    {/* Threat Score & Latency */}
                    <div className="shrink-0 text-right flex flex-col gap-1 items-end">
                      <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded border ${
                        alert.is_blocked ? 'bg-[#F43F5E]/10 text-[#F43F5E] border-[#F43F5E]/20' : 
                        'bg-slate-800 text-slate-400 border-slate-700'
                      }`}>
                        {(alert.threat_score * 100).toFixed(1)}%
                      </span>
                      <span className="text-[10px] text-slate-500 font-mono">
                        {alert.latency_ms}ms
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
        
      </div>
    </div>
  );
}

function MetricCard({ title, value, icon: Icon, color, bg, border }: { title: string; value: string; icon: any; color: string; bg: string; border: string }) {
  return (
    <div className={`p-5 rounded-xl border ${border} bg-[#12151F]/80 flex flex-col justify-between h-28`}>
      <div className="flex items-center justify-between">
        <p className="text-[11px] uppercase tracking-wider font-bold text-slate-500">{title}</p>
        <div className={`p-2 rounded-lg ${bg} ${color}`}>
          <Icon className="w-4 h-4" />
        </div>
      </div>
      <h4 className="text-2xl font-bold text-white tracking-tight">{value}</h4>
    </div>
  );
}