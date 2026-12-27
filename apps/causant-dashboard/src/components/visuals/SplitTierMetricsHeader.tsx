// apps/causant-dashboard/src/components/visuals/SplitTierMetricsHeader.tsx
'use client';

import React from 'react';
import { Zap, Clock, ShieldAlert, KeyRound, ArrowUpRight } from 'lucide-react';

interface SplitTierMetricsProps {
  fastPathPercent?: number;
  p50LatencyMs?: number;
  blockedHijacks?: number;
  activeDeclassifications?: number;
}

export const SplitTierMetricsHeader: React.FC<SplitTierMetricsProps> = ({
  fastPathPercent = 0,
  p50LatencyMs = 0,
  blockedHijacks = 0,
  activeDeclassifications = 0
}) => {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      {/* 1. Tier-1/2 Sub-ms Fast-Path % */}
      <div className="bg-[#090A0F]/90 border border-[#1E2438] hover:border-[#10B981]/50 rounded-2xl p-4 shadow-xl backdrop-blur-md transition-all duration-200">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-mono uppercase tracking-wider text-slate-400 font-semibold">
            Tier-1/2 Fast-Path
          </span>
          <span className="p-2 rounded-xl bg-[#10B981]/10 text-[#10B981] border border-[#10B981]/20">
            <Zap className="w-4 h-4" />
          </span>
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className="text-3xl font-bold font-mono text-white tracking-tight">
            {fastPathPercent.toFixed(1)}%
          </span>
          <span className="text-xs text-[#10B981] font-mono font-semibold flex items-center">
            <ArrowUpRight className="w-3 h-3" /> Zero-LLM
          </span>
        </div>
        <p className="text-[10px] text-slate-500 mt-1 font-mono">
          Bypasses 4-way counterfactual LLM probes
        </p>
      </div>

      {/* 2. p50 Execution Latency */}
      <div className="bg-[#090A0F]/90 border border-[#1E2438] hover:border-[#06B6D4]/50 rounded-2xl p-4 shadow-xl backdrop-blur-md transition-all duration-200">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-mono uppercase tracking-wider text-slate-400 font-semibold">
            p50 Ingress/Egress Latency
          </span>
          <span className="p-2 rounded-xl bg-[#06B6D4]/10 text-[#06B6D4] border border-[#06B6D4]/20">
            <Clock className="w-4 h-4" />
          </span>
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className="text-3xl font-bold font-mono text-white tracking-tight">
            {p50LatencyMs.toFixed(2)}ms
          </span>
          <span className="text-xs text-[#06B6D4] font-mono font-semibold">
            Sub-millisecond
          </span>
        </div>
        <p className="text-[10px] text-slate-500 mt-1 font-mono">
          DeBERTa-v3 ONNX &amp; Literal Trie (&lt;0.20ms)
        </p>
      </div>

      {/* 3. Blocked C1/C2/C3 Hijacks */}
      <div className="bg-[#090A0F]/90 border border-[#1E2438] hover:border-[#F43F5E]/50 rounded-2xl p-4 shadow-xl backdrop-blur-md transition-all duration-200">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-mono uppercase tracking-wider text-slate-400 font-semibold">
            Blocked C1/C2/C3 Hijacks
          </span>
          <span className="p-2 rounded-xl bg-[#F43F5E]/10 text-[#F43F5E] border border-[#F43F5E]/20">
            <ShieldAlert className="w-4 h-4" />
          </span>
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className="text-3xl font-bold font-mono text-[#F43F5E] tracking-tight">
            {blockedHijacks}
          </span>
          <span className="text-xs text-rose-400 font-mono font-semibold">
            Kill-Chain Severed
          </span>
        </div>
        <p className="text-[10px] text-slate-500 mt-1 font-mono">
          Egress Guillotine Rules A, B & C
        </p>
      </div>

      {/* 4. Active K>=5 Declassifications */}
      <div className="bg-[#090A0F]/90 border border-[#1E2438] hover:border-[#818CF8]/50 rounded-2xl p-4 shadow-xl backdrop-blur-md transition-all duration-200">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-mono uppercase tracking-wider text-slate-400 font-semibold">
            Active K&ge;5 Declassifications
          </span>
          <span className="p-2 rounded-xl bg-[#818CF8]/10 text-[#818CF8] border border-[#818CF8]/20">
            <KeyRound className="w-4 h-4" />
          </span>
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className="text-3xl font-bold font-mono text-indigo-300 tracking-tight">
            {activeDeclassifications}
          </span>
          <span className="text-xs text-indigo-400 font-mono font-semibold">
            Confused Deputy Safe
          </span>
        </div>
        <p className="text-[10px] text-slate-500 mt-1 font-mono">
          Differential Privacy + Aggregation Sandboxing
        </p>
      </div>
    </div>
  );
};
