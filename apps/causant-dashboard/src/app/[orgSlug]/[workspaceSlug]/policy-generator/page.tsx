'use client';

import React, { useState, useEffect } from 'react';
import { useParams } from 'next/navigation';
import {
  Shield,
  Play,
  UploadCloud,
  AlertTriangle,
  CheckCircle2,
  FileCode,
  Copy,
  Check,
} from 'lucide-react';
import { apiClient } from '@/lib/api';

interface SimulationResult {
  total_calls: number;
  allowed_calls: number;
  blocked_calls: number;
  impacted_calls: number;
  blocked_attacks: number;
  false_positives: number;
  lethal_trifecta_count: number;
}

export default function PolicyGeneratorPage() {
  const routeParams = useParams();
  const wsParam = (routeParams?.workspaceSlug || routeParams?.workspace_slug) as string | undefined;
  const [workspaceId, setWorkspaceId] = useState<string>(wsParam || '');
  const [yamlText, setYamlText] = useState<string>(`version: "1.0"
models:
  agent_sentry: "default"
policies:
  default_enforcement_mode: "BLOCK"
  threat_threshold: 0.85
  block_lethal_trifecta: true
  allowed_destination_domains:
    - "internal-api.corp.example"
`);
  const [simResult, setSimResult] = useState<SimulationResult | null>(null);
  const [trifectaPaths, setTrifectaPaths] = useState<any[]>([]);
  const [simulating, setSimulating] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const cookieWsId =
      typeof document !== 'undefined'
        ? document.cookie.split('causant_workspace_id=')[1]?.split(';')[0]?.trim()
        : '';
    const activeWs = cookieWsId || wsParam || '';
    setWorkspaceId(activeWs);
    if (!activeWs) return;

    apiClient
      .get(`/v1/forensics/${activeWs}/lethal-trifecta`)
      .then((res) => {
        setTrifectaPaths(res.data?.lethal_trifecta_paths || []);
      })
      .catch(() => {});
  }, [wsParam]);

  const handleSimulate = async () => {
    if (!workspaceId) return;
    setSimulating(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await apiClient.post(`/v1/policies/${workspaceId}/simulate`, {
        policy: {
          policies: {
            block_lethal_trifecta: true,
            allowed_destination_domains: yamlText
              .split('\n')
              .map((l) => l.trim())
              .filter((l) => l.startsWith('- "') || l.startsWith('- '))
              .map((l) => l.replace(/^- "?/, '').replace(/"?$/, '').trim())
              .filter(Boolean),
          },
        },
      });
      setSimResult(res.data);
      setStatusMsg('Policy Impact Simulation completed against workspace telemetry.');
    } catch (err: any) {
      setErrorMsg(err?.response?.data?.detail || 'Policy simulation failed.');
    } finally {
      setSimulating(false);
    }
  };

  const handleUpload = async () => {
    if (!workspaceId) return;
    setUploading(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const blob = new Blob([yamlText], { type: 'text/yaml' });
      const formData = new FormData();
      formData.append('file', blob, 'causant.yaml');
      const res = await apiClient.post(`/v1/policies/${workspaceId}/upload`, formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      setStatusMsg(`Policy applied (${res.data?.enforcement_mode || 'ACTIVE'}).`);
    } catch (err: any) {
      setErrorMsg(err?.response?.data?.detail || 'Policy upload failed.');
    } finally {
      setUploading(false);
    }
  };

  const handleCopy = () => {
    navigator.clipboard?.writeText(yamlText);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="p-6 max-w-6xl mx-auto space-y-6 text-slate-200">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#1E2438] pb-4">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Shield className="w-5 h-5 text-emerald-400" />
            FIDES Policy Generator &amp; Impact Simulator
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Compile Shadow observations into declarative `causant.yaml`, simulate impact, and deploy to workspace.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={handleSimulate}
            disabled={simulating || !workspaceId}
            className="px-4 py-2 rounded-lg bg-indigo-600/20 border border-indigo-500/40 text-indigo-300 hover:bg-indigo-600/30 text-xs font-semibold flex items-center gap-2 disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            {simulating ? 'Simulating...' : 'Simulate Impact'}
          </button>
          <button
            onClick={handleUpload}
            disabled={uploading || !workspaceId}
            className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold flex items-center gap-2 disabled:opacity-50"
          >
            <UploadCloud className="w-3.5 h-3.5" />
            {uploading ? 'Deploying...' : 'Deploy Policy'}
          </button>
        </div>
      </div>

      {statusMsg && (
        <div className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-500/40 text-emerald-300 text-xs flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          {statusMsg}
        </div>
      )}
      {errorMsg && (
        <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/40 text-rose-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          {errorMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 rounded-xl border border-[#1E2438] bg-[#0A0C14] overflow-hidden">
          <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#1E2438] bg-[#0E111D]">
            <span className="text-xs font-mono text-slate-300 flex items-center gap-2">
              <FileCode className="w-4 h-4 text-cyan-400" />
              causant.yaml
            </span>
            <button
              onClick={handleCopy}
              className="text-xs text-slate-400 hover:text-white flex items-center gap-1"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
          <textarea
            value={yamlText}
            onChange={(e) => setYamlText(e.target.value)}
            rows={16}
            className="w-full p-4 bg-transparent font-mono text-xs text-slate-200 focus:outline-none resize-y"
          />
        </div>

        <div className="space-y-4">
          <div className="rounded-xl border border-[#1E2438] bg-[#0A0C14] p-4 space-y-3">
            <h2 className="text-xs font-mono uppercase tracking-wider text-slate-400 font-semibold">
              Policy Impact Simulation
            </h2>
            {simResult ? (
              <div className="grid grid-cols-2 gap-3 text-xs">
                <div className="p-2.5 rounded-lg bg-[#0E111D] border border-[#1E2438]">
                  <div className="text-slate-400">Total Calls</div>
                  <div className="text-lg font-mono font-bold text-white">{simResult.total_calls}</div>
                </div>
                <div className="p-2.5 rounded-lg bg-[#0E111D] border border-[#1E2438]">
                  <div className="text-slate-400">Impacted</div>
                  <div className="text-lg font-mono font-bold text-amber-400">{simResult.impacted_calls}</div>
                </div>
                <div className="p-2.5 rounded-lg bg-[#0E111D] border border-[#1E2438]">
                  <div className="text-slate-400">Blocked Attacks</div>
                  <div className="text-lg font-mono font-bold text-emerald-400">{simResult.blocked_attacks}</div>
                </div>
                <div className="p-2.5 rounded-lg bg-[#0E111D] border border-[#1E2438]">
                  <div className="text-slate-400">False Positives</div>
                  <div className="text-lg font-mono font-bold text-rose-400">{simResult.false_positives}</div>
                </div>
              </div>
            ) : (
              <p className="text-xs text-slate-500">
                Click &ldquo;Simulate Impact&rdquo; to evaluate this policy against live workspace telemetry.
              </p>
            )}
          </div>

          <div className="rounded-xl border border-[#1E2438] bg-[#0A0C14] p-4 space-y-2">
            <h2 className="text-xs font-mono uppercase tracking-wider text-slate-400 font-semibold">
              Lethal Trifecta Paths ({trifectaPaths.length})
            </h2>
            {trifectaPaths.length === 0 ? (
              <p className="text-xs text-slate-500">No active Lethal Trifecta intersections detected.</p>
            ) : (
              <ul className="space-y-2 max-h-48 overflow-y-auto">
                {trifectaPaths.map((p, idx) => (
                  <li key={idx} className="p-2 rounded bg-rose-950/30 border border-rose-500/30 text-[11px] font-mono text-rose-200">
                    Trace {String(p.trace_id || '').slice(0, 12)} · Risk {p.max_risk ?? 0}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
