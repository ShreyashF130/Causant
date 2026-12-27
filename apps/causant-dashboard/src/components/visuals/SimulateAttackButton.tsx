// apps/causant-dashboard/src/components/visuals/SimulateAttackButton.tsx
'use client';

import React, { useState } from 'react';
import { Zap, Loader2, CheckCircle, AlertTriangle } from 'lucide-react';
import { apiClient } from '@/lib/api';

interface SimulateAttackButtonProps {
  workspaceId: string;
  onSimulationComplete?: (sessionId: string) => void;
}

export const SimulateAttackButton: React.FC<SimulateAttackButtonProps> = ({
  workspaceId,
  onSimulationComplete
}) => {
  const [loading, setLoading] = useState(false);
  const [success, setSuccess] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSimulate = async () => {
    setLoading(true);
    setError(null);
    try {
      const endpoint = workspaceId
        ? `/v1/forensics/${workspaceId}/simulate-hr-attack`
        : `/v1/forensics/simulate-hr-attack`;
      const res = await apiClient.post(endpoint, workspaceId ? { workspace_id: workspaceId } : {});
      const sessionId = res.data?.session_id;
      setSuccess(true);
      setTimeout(() => setSuccess(false), 3000);
      if (sessionId && onSimulationComplete) {
        onSimulationComplete(sessionId);
      }
    } catch (err: any) {
      console.error('Failed to trigger simulation:', err);
      setError(err?.response?.data?.detail || 'Simulation error');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex items-center gap-2">
      <button
        onClick={handleSimulate}
        disabled={loading}
        className="relative group overflow-hidden px-4 py-2 rounded-xl text-xs font-mono font-bold text-white bg-gradient-to-r from-rose-600 via-indigo-600 to-cyan-500 hover:from-rose-500 hover:to-cyan-400 shadow-[0_0_20px_rgba(244,63,94,0.35)] transition-all duration-200 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2 cursor-pointer"
      >
        {loading ? (
          <>
            <Loader2 className="w-4 h-4 animate-spin text-white" />
            <span>Seeding Attack Trace...</span>
          </>
        ) : success ? (
          <>
            <CheckCircle className="w-4 h-4 text-emerald-300" />
            <span>Trace Materialized!</span>
          </>
        ) : (
          <>
            <Zap className="w-4 h-4 text-amber-300 fill-amber-300 animate-bounce" />
            <span>⚡ Simulate Multi-Hop HR Attack</span>
          </>
        )}
      </button>

      {error && (
        <span className="text-[10px] font-mono text-rose-400 bg-rose-950/80 px-2 py-1 rounded border border-rose-800">
          {error}
        </span>
      )}
    </div>
  );
};
