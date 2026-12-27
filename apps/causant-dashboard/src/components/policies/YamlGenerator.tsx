'use client';

import React, { useState, useEffect } from 'react';
import { Copy, CheckCircle2, Lock, ShieldAlert, SlidersHorizontal, Plus, FileCode2, Network, X } from 'lucide-react';

interface YamlGeneratorProps {
  planType: 'free' | 'pro';
}

export function YamlGenerator({ planType }: YamlGeneratorProps) {
  const isFree = planType === 'free';

  // 1. Core Policies
  const [enforcementMode, setEnforcementMode] = useState<'OBSERVE' | 'SANITIZE' | 'BLOCK'>('BLOCK');
  const [evidenceLogging, setEvidenceLogging] = useState(!isFree);
  const [threatThreshold, setThreatThreshold] = useState(0.85);

  // 2. Multi-Agent Governance (MCP & RAG)
  const [sources, setSources] = useState('mcp::fetch_market_news, rag::ingest_sec_filing');
  const [sinks, setSinks] = useState('mcp::execute_wire_transfer, mcp::drop_database');

  // 3. AI Providers
  const [llmProvider, setLlmProvider] = useState<'gemini' | 'openai' | 'anthropic'>('gemini');
  const [envVarName, setEnvVarName] = useState('GEMINI_API_KEY');

  const [copied, setCopied] = useState(false);

  // Force evidence logging off if free tier
  useEffect(() => {
    if (isFree) setEvidenceLogging(false);
  }, [isFree]);

  const generateYaml = () => {
    const sourceArray = sources.split(',').map(s => s.trim()).filter(Boolean);
    const sinkArray = sinks.split(',').map(s => s.trim()).filter(Boolean);

    let yaml = `version: "2.0"\n`;
    yaml += `workspace_id: "\${CAUSANT_WORKSPACE_ID}"\n`;
    yaml += `api_key: "\${CAUSANT_API_KEY}"\n`;
    yaml += `evidence_logging: ${evidenceLogging}\n\n`;

    yaml += `policies:\n`;
    yaml += `  default_enforcement_mode: "${enforcementMode}"\n`;
    yaml += `  threat_threshold: ${threatThreshold}\n`;
    yaml += `  dift_propagation: true\n\n`;

    yaml += `governance:\n`;
    yaml += `  sources:\n${sourceArray.map(s => `    - "${s}"`).join('\n')}\n`;
    yaml += `  sinks:\n${sinkArray.map(s => `    - "${s}"`).join('\n')}\n\n`;

    yaml += `models:\n`;
    yaml += `  # Slot 1: Sub-15ms Prompt Injection Guard (Edge)\n`;
    yaml += `  injection_guard:\n`;
    yaml += `    provider: "local_onnx"\n`;
    yaml += `    path: "models/deberta-injection-onnx"\n\n`;

    yaml += `  # Slot 2: RAG Provenance Tracker (NeuroTaint)\n`;
    yaml += `  neurotaint_tracker:\n`;
    yaml += `    provider: "local_onnx"\n`;
    yaml += `    path: "models/minilm-embedding-onnx"\n\n`;

    yaml += `  # Slot 3: DLP & Toxicity Scanner\n`;
    yaml += `  dlp_guard:\n`;
    yaml += `    provider: "local_onnx"\n`;
    yaml += `    path: "models/dlp-scanner-onnx"\n\n`;

    yaml += `  # Slot 4: Causal Counterfactual Judge (Agent-Sentry)\n`;
    yaml += `  causal_judge:\n`;
    yaml += `    provider: "${llmProvider}"\n`;
    yaml += `    api_key: "\${${envVarName}}"\n`;

    return yaml;
  };

  const handleCopy = () => {
    navigator.clipboard.writeText(generateYaml());
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 min-h-[600px] animate-in fade-in duration-500">
      
      {/* LEFT PANE: CONTROLS */}
      <div className="space-y-6 p-6 rounded-xl border border-[#1E2438] bg-[#12151F]/50 flex flex-col overflow-y-auto [&::-webkit-scrollbar]:w-1 [&::-webkit-scrollbar-thumb]:bg-[#1E2438]">
        <div>
          <h3 className="text-lg font-semibold text-white flex items-center gap-2">
            <SlidersHorizontal className="w-5 h-5 text-[#6366F1]" />
            Enterprise Guardrails
          </h3>
          <p className="text-sm text-slate-400 mt-1">Configure your multi-agent edge defense.</p>
        </div>

        {/* 1. Evidence & Enforcement */}
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="text-xs uppercase tracking-wider font-semibold text-slate-500 mb-2 block">
              Enforcement Mode
            </label>
            <select 
              value={enforcementMode} onChange={(e) => setEnforcementMode(e.target.value as any)}
              className="w-full bg-[#090A0F] border border-[#1E2438] rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-[#6366F1]"
            >
              <option value="OBSERVE">OBSERVE (Log Only)</option>
              <option value="SANITIZE">SANITIZE (Redact)</option>
              <option value="BLOCK">BLOCK (Kill Chain)</option>
            </select>
          </div>
          <div className={`p-3 rounded-lg border ${!isFree ? 'border-[#6366F1]/30 bg-[#6366F1]/5' : 'border-[#1E2438] bg-[#090A0F]'}`}>
             <div className="flex items-center justify-between">
                <label className="text-xs uppercase tracking-wider font-semibold text-slate-500 flex items-center gap-1">
                  Evidence Logging {isFree && <Lock className="w-3 h-3 text-[#F59E0B]"/>}
                </label>
                <input 
                  type="checkbox" disabled={isFree} checked={evidenceLogging} onChange={(e) => setEvidenceLogging(e.target.checked)}
                  className="accent-[#6366F1] w-4 h-4"
                />
             </div>
             <p className="text-[9px] text-slate-500 mt-1">Capture raw attack payloads for SIEM analysis.</p>
          </div>
        </div>

        {/* 2. Agent Governance (MCP & RAG) */}
        <div className="space-y-4 p-4 rounded-lg border border-[#1E2438] bg-[#090A0F]">
          <h4 className="text-xs font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <Network className="w-4 h-4 text-[#06B6D4]"/> MCP & RAG Governance Topology
          </h4>
          <div>
            <label className="text-[10px] uppercase text-slate-500 mb-1 block">Taint Sources (Comma Separated)</label>
            <input 
              type="text" value={sources} onChange={(e) => setSources(e.target.value)}
              className="w-full bg-[#12151F] border border-[#1E2438] rounded-lg px-3 py-2 text-sm text-white font-mono"
            />
          </div>
          <div>
            <label className="text-[10px] uppercase text-slate-500 mb-1 block">Privileged Sinks (Quarantine Targets)</label>
            <input 
              type="text" value={sinks} onChange={(e) => setSinks(e.target.value)}
              className="w-full bg-[#12151F] border border-[#F43F5E]/30 focus:border-[#F43F5E] rounded-lg px-3 py-2 text-sm text-rose-100 font-mono"
            />
          </div>
        </div>

        {/* 3. Slot 4: Cloud LLM Integration */}
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="text-xs uppercase tracking-wider font-semibold text-slate-500 mb-2 block">Causal Judge API</label>
            <select 
              value={llmProvider} onChange={(e) => setLlmProvider(e.target.value as any)}
              className="w-full bg-[#090A0F] border border-[#1E2438] rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-[#6366F1]"
            >
              <option value="gemini">Google Gemini 3.6</option>
              <option value="openai">OpenAI GPT-4o</option>
              <option value="anthropic">Anthropic Claude</option>
            </select>
          </div>
          <div>
            <label className="text-xs uppercase tracking-wider font-semibold text-slate-500 mb-2 block">ENV Variable</label>
            <input 
              type="text" value={envVarName} onChange={(e) => setEnvVarName(e.target.value)}
              className="w-full bg-[#090A0F] border border-[#1E2438] rounded-lg px-3 py-2 text-sm text-white font-mono"
            />
          </div>
        </div>
      </div>

      {/* RIGHT PANE: LIVE YAML OUTPUT */}
      <div className="flex flex-col rounded-xl border border-[#1E2438] bg-[#050505] overflow-hidden shadow-2xl">
        <div className="flex items-center justify-between px-4 py-3 border-b border-[#1E2438] bg-[#090A0F]">
          <div className="flex items-center gap-2">
            <FileCode2 className="w-4 h-4 text-[#6366F1]" />
            <span className="text-xs font-mono text-white">causant.yaml</span>
          </div>
          <button 
            onClick={handleCopy}
            className="flex items-center gap-1.5 text-xs font-semibold px-3 py-1.5 rounded-md bg-[#12151F] border border-[#1E2438] hover:border-[#6366F1] text-white transition-all"
          >
            {copied ? <CheckCircle2 className="w-3.5 h-3.5 text-[#10B981]" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
        
        <div className="p-4 flex-1 overflow-auto bg-[#090A0F]">
          <pre className="text-xs font-mono leading-relaxed text-slate-300">
            {generateYaml()}
          </pre>
        </div>
      </div>
    </div>
  );
}