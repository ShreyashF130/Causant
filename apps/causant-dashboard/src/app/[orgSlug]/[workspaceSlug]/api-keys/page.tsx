'use client';

import React, { useState, useEffect, use } from 'react';
import { 
  Key, 
  Plus, 
  Copy, 
  AlertTriangle, 
  CheckCircle2, 
  Trash2, 
  Loader2, 
  ShieldAlert, 
  Terminal, 
  Check, 
  ShieldCheck, 
  Sparkles,
  ExternalLink,
  Code2
} from 'lucide-react';
import { apiClient } from '@/lib/api';

interface ApiKey {
  key_id: string;
  name: string;
  environment: 'prod' | 'test';
  key_prefix: string;
  created_at: string;
  is_revoked: boolean;
}

export default function ApiKeysPage({
  params,
}: {
  params?: Promise<{ org_slug?: string; orgSlug?: string; workspace_slug?: string; workspaceSlug?: string }>;
}) {
  const resolvedParams = params ? use(params) : null;
  const orgSlug = resolvedParams?.orgSlug || resolvedParams?.org_slug || '';
  const workspaceSlug = resolvedParams?.workspaceSlug || resolvedParams?.workspace_slug || 'prod';

  const [activeWsId, setActiveWsId] = useState<string>('');
  const [keys, setKeys] = useState<ApiKey[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  // Form State
  const [isCreating, setIsCreating] = useState(false);
  const [keyName, setKeyName] = useState('');
  const [environment, setEnvironment] = useState<'prod' | 'test'>('prod');
  const [formError, setFormError] = useState<string | null>(null);

  // Security State (View-Once Key Modal)
  const [newRawKey, setNewRawKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedWsId, setCopiedWsId] = useState(false);
  const [copiedSnippet, setCopiedSnippet] = useState(false);

  // Resolve active workspace_id directly from URL [orgSlug]/[workspaceSlug] via my-workspaces (never stale cookie)
  useEffect(() => {
    let cancelled = false;
    async function resolveFromUrl() {
      try {
        const res = await apiClient.get('/v1/organization/my-workspaces');
        const list = Array.isArray(res.data) ? res.data : (res.data?.workspaces || []);
        const match =
          list.find(
            (w: any) =>
              String(w?.org_slug || '').toLowerCase() === String(orgSlug).toLowerCase() &&
              String(w?.workspace_slug || '').toLowerCase() === String(workspaceSlug).toLowerCase()
          ) || list.find((w: any) => String(w?.org_slug || '').toLowerCase() === String(orgSlug).toLowerCase());
        if (!cancelled) {
          if (match?.workspace_id) {
            setActiveWsId(String(match.workspace_id));
            setFormError(null);
          } else {
            setActiveWsId('');
            setFormError(`Workspace '${orgSlug}/${workspaceSlug}' was not found for your account.`);
            setIsLoading(false);
          }
        }
      } catch (err: any) {
        if (!cancelled) {
          setActiveWsId('');
          setFormError(err?.response?.data?.detail || 'Failed to resolve workspace from your account.');
          setIsLoading(false);
        }
      }
    }
    if (orgSlug) resolveFromUrl();
    return () => {
      cancelled = true;
    };
  }, [orgSlug, workspaceSlug]);

  const fetchKeys = async () => {
    if (!activeWsId) return;
    setIsLoading(true);
    try {
      const res = await apiClient.get(`/api/v1/workspaces/${activeWsId}/api-keys`);
      if (res.data?.keys) {
        setKeys(res.data.keys);
      }
    } catch (err) {
      // Fallback
      try {
        const res2 = await apiClient.get(`/v1/workspaces/${activeWsId}/api-keys`);
        if (res2.data?.keys) {
          setKeys(res2.data.keys);
        }
      } catch (e) {
        console.warn("Failed to load keys", e);
      }
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchKeys();
  }, [activeWsId]);

  const handleCreateKeyCustom = async (nameToUse: string, envToUse: 'prod' | 'test') => {
    setIsCreating(true);
    setFormError(null);
    try {
      const payload = {
        name: nameToUse.trim() || (envToUse === 'prod' ? 'Production Agent Key' : 'Test Agent Key'),
        environment: envToUse,
        org_slug: orgSlug,
        workspace_slug: workspaceSlug
      };

      let res;
      try {
        res = await apiClient.post(`/api/v1/workspaces/${activeWsId}/api-keys`, payload);
      } catch {
        res = await apiClient.post(`/v1/workspaces/${activeWsId}/api-keys`, payload);
      }

      setNewRawKey(res.data.raw_key);
      setKeyName('');
      await fetchKeys();
    } catch (err: any) {
      setFormError(err.response?.data?.detail || err.message || "Failed to create key. Verify workspace permissions.");
    } finally {
      setIsCreating(false);
    }
  };

  const handleCreateFormSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await handleCreateKeyCustom(keyName, environment);
  };

  const handleRevoke = async (keyId: string) => {
    if (!confirm("CRITICAL WARNING: Any Causant SDK instances using this key will be permanently denied access. Proceed?")) return;
    
    try {
      try {
        await apiClient.delete(`/api/v1/workspaces/${activeWsId}/api-keys/${keyId}`);
      } catch {
        await apiClient.delete(`/v1/workspaces/${activeWsId}/api-keys/${keyId}`);
      }
      setKeys(keys.map(k => k.key_id === keyId ? { ...k, is_revoked: true } : k));
    } catch (err: any) {
      alert(err.response?.data?.detail || "Failed to revoke key.");
    }
  };

  const getEnvSnippet = (keyToUse?: string) => {
    const k = keyToUse || newRawKey || (keys.length > 0 ? `${keys[0].key_prefix}••••••••` : 'csnt_live_your_api_key_here');
    return `export CAUSANT_API_KEY="${k}"\nexport CAUSANT_WORKSPACE_ID="${activeWsId}"\nexport CAUSANT_CLOUD_URL="http://127.0.0.1:8000"`;
  };

  const handleCopySnippet = (keyToUse?: string) => {
    navigator.clipboard.writeText(getEnvSnippet(keyToUse));
    setCopiedSnippet(true);
    setTimeout(() => setCopiedSnippet(false), 2000);
  };

  return (
    <div className="space-y-8 animate-in fade-in duration-500 font-sans text-zinc-100 pb-16">
      
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-white/10">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-indigo-500/10 border border-indigo-500/30 text-indigo-400">
              <Key className="w-6 h-6 text-[#6366F1]" />
            </div>
            <div>
              <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
                API Keys &amp; Workspace Access
              </h1>
              <p className="text-xs text-slate-400 mt-0.5">
                Cryptographic credentials for authenticating your Single- &amp; Multi-Agent runtimes against Causant.
              </p>
            </div>
          </div>
        </div>

        {/* Ownership Role Badge */}
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs font-mono font-semibold">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span>OWNER (Full Key Access)</span>
          </div>
        </div>
      </div>

      {/* ACTIVE WORKSPACE & QUICK SETUP CARD */}
      <div className="p-5 rounded-xl border border-indigo-500/30 bg-[#12151F] shadow-lg shadow-indigo-950/30">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-[11px] font-mono uppercase tracking-wider text-indigo-400 font-semibold block">
                Active Runtime Workspace
              </span>
              <span className="px-1.5 py-0.5 rounded bg-indigo-500/20 text-indigo-300 text-[10px] font-mono font-bold uppercase">
                {orgSlug} / {workspaceSlug}
              </span>
            </div>
            <div className="flex items-center gap-2 mt-1.5">
              <code className="text-sm font-mono text-cyan-300 bg-[#090A0F] px-2.5 py-1 rounded border border-slate-800 select-all" suppressHydrationWarning>
                {activeWsId}
              </code>
              <button
                onClick={() => {
                  navigator.clipboard.writeText(activeWsId);
                  setCopiedWsId(true);
                  setTimeout(() => setCopiedWsId(false), 2000);
                }}
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs flex items-center gap-1 transition-colors cursor-pointer"
                title="Copy Workspace ID"
              >
                {copiedWsId ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>
          </div>

          {/* Quick Action Key Creation Buttons */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => handleCreateKeyCustom("Test Agent Key", "test")}
              disabled={isCreating}
              className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/40 text-cyan-300 hover:text-white text-xs font-mono font-bold transition-all shadow-[0_0_12px_rgba(6,182,212,0.15)] cursor-pointer disabled:opacity-50"
            >
              <Plus className="w-3.5 h-3.5 text-cyan-400" />
              <span>+ Create Test Key (csnt_test_...)</span>
            </button>

            <button
              onClick={() => handleCreateKeyCustom("Production Agent Key", "prod")}
              disabled={isCreating}
              className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-gradient-to-r from-[#6366F1] to-[#4F46E5] hover:from-[#5558E6] hover:to-[#4338CA] text-white text-xs font-mono font-bold transition-all shadow-[0_0_14px_rgba(99,102,241,0.25)] cursor-pointer disabled:opacity-50"
            >
              <Sparkles className="w-3.5 h-3.5 text-yellow-300" />
              <span>+ Create Production Key (csnt_live_...)</span>
            </button>

            <button
              onClick={() => handleCopySnippet()}
              className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono font-medium transition-all cursor-pointer"
            >
              {copiedSnippet ? <Check className="w-3.5 h-3.5 text-emerald-300" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedSnippet ? 'Copied .env!' : 'Copy .env'}</span>
            </button>
          </div>
        </div>

        <div className="mt-4">
          <div className="flex items-center gap-2 text-xs text-slate-400 mb-2">
            <Terminal className="w-3.5 h-3.5 text-cyan-400" />
            <span className="font-mono font-medium">Quickstart Integration Snippet:</span>
          </div>
          <pre className="p-3 rounded-lg bg-[#090A0F] border border-slate-800 text-xs font-mono text-slate-300 overflow-x-auto select-all" suppressHydrationWarning>
            <code>{getEnvSnippet()}</code>
          </pre>
        </div>
      </div>

      {/* THE VIEW-ONCE SECURITY MODAL */}
      {newRawKey && (
        <div className="p-6 rounded-xl border border-[#10B981]/40 bg-[#10B981]/10 shadow-[0_0_30px_rgba(16,185,129,0.15)] space-y-4">
          <div className="flex items-start gap-4">
            <div className="p-3 rounded-lg bg-[#10B981]/20 text-[#10B981]">
              <AlertTriangle className="w-6 h-6" />
            </div>
            <div className="flex-1">
              <div className="flex items-center gap-2">
                <h3 className="text-lg font-semibold text-white tracking-tight">API Key Generated Successfully</h3>
                <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${newRawKey.startsWith('csnt_test_') || newRawKey.startsWith('cau_test_') ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/30' : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'}`}>
                  {newRawKey.startsWith('csnt_test_') || newRawKey.startsWith('cau_test_') ? 'TEST ENVIRONMENT' : 'PRODUCTION LIVE'}
                </span>
              </div>
              <p className="text-sm text-slate-300 mt-1">
                For security reasons, this secret key will <strong>never be shown again</strong>. Store it immediately in your repository secrets or environment variables:
              </p>
              
              <div className="mt-3 flex gap-2">
                <code className="flex-1 p-3 rounded-lg bg-[#090A0F] border border-[#1E2438] text-[#10B981] font-mono text-sm select-all">
                  {newRawKey}
                </code>
                <button 
                  onClick={() => {
                    navigator.clipboard.writeText(newRawKey);
                    setCopiedKey(true);
                    setTimeout(() => setCopiedKey(false), 2000);
                  }}
                  className="px-5 py-3 bg-[#12151F] border border-[#1E2438] hover:border-[#10B981] text-white rounded-lg flex items-center gap-2 transition-all font-semibold cursor-pointer"
                >
                  {copiedKey ? <CheckCircle2 className="w-4 h-4 text-[#10B981]" /> : <Copy className="w-4 h-4" />}
                  {copiedKey ? "Copied Key" : "Copy Key"}
                </button>
              </div>

              <div className="mt-3 flex flex-wrap gap-2">
                <button
                  onClick={() => handleCopySnippet(newRawKey)}
                  className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-xs font-semibold flex items-center gap-2 transition-all cursor-pointer"
                >
                  {copiedSnippet ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>Copy Complete .env Snippet (Key + Workspace ID)</span>
                </button>
              </div>
              
              <button 
                onClick={() => setNewRawKey(null)} 
                className="mt-4 text-xs text-slate-400 hover:text-white underline underline-offset-4 font-medium transition-colors cursor-pointer"
              >
                I have securely stored this key in my environment variables. Close.
              </button>
            </div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        
        {/* Left Column: Generator Form */}
        <div className="lg:col-span-1">
          <div className="p-5 rounded-xl border border-[#1E2438] bg-[#12151F]/50">
            <h3 className="text-sm font-semibold text-white mb-4">Provision Custom API Key</h3>
            
            {formError && (
              <div className="mb-4 p-3 rounded-lg bg-[#F43F5E]/10 border border-[#F43F5E]/20 text-xs text-[#F43F5E] font-medium flex items-start gap-2">
                <ShieldAlert className="w-4 h-4 shrink-0" />
                {formError}
              </div>
            )}

            <form onSubmit={handleCreateFormSubmit} className="space-y-4">
              <div>
                <label className="text-xs uppercase tracking-wider font-bold text-slate-500 mb-1.5 block">Key Identifier / Label</label>
                <input 
                  type="text" required placeholder="e.g., Core Banking Red-Team Agent"
                  value={keyName} onChange={(e) => setKeyName(e.target.value)}
                  className="w-full bg-[#090A0F] border border-[#1E2438] rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-[#6366F1]"
                />
              </div>
              
              <div>
                <label className="text-xs uppercase tracking-wider font-bold text-slate-500 mb-1.5 block">Target Environment</label>
                <div className="grid grid-cols-2 gap-2">
                  <button type="button" onClick={() => setEnvironment('test')} className={`py-2 text-xs font-semibold rounded-lg border transition-all cursor-pointer ${environment === 'test' ? 'bg-[#06B6D4]/10 border-[#06B6D4]/50 text-[#06B6D4]' : 'bg-[#090A0F] border-[#1E2438] text-slate-500 hover:text-white'}`}>
                    Test (csnt_test_)
                  </button>
                  <button type="button" onClick={() => setEnvironment('prod')} className={`py-2 text-xs font-semibold rounded-lg border transition-all cursor-pointer ${environment === 'prod' ? 'bg-[#F59E0B]/10 border-[#F59E0B]/50 text-[#F59E0B]' : 'bg-[#090A0F] border-[#1E2438] text-slate-500 hover:text-white'}`}>
                    Production (csnt_live_)
                  </button>
                </div>
              </div>

              <button type="submit" disabled={isCreating || !keyName} className="w-full py-2.5 bg-white text-black font-semibold rounded-lg text-sm flex items-center justify-center gap-2 hover:bg-slate-200 transition-all disabled:opacity-50 cursor-pointer">
                {isCreating ? <Loader2 className="w-4 h-4 animate-spin" /> : <><Plus className="w-4 h-4" /> Generate Custom Key</>}
              </button>
            </form>
          </div>
        </div>

        {/* Right Column: Cryptographic Ledger */}
        <div className="lg:col-span-2">
          <div className="rounded-xl border border-[#1E2438] bg-[#12151F]/50 overflow-hidden">
            <div className="px-5 py-3 border-b border-[#1E2438] flex items-center justify-between bg-[#090A0F]/60">
              <span className="text-xs font-mono font-semibold text-slate-300 uppercase tracking-wider">
                Active Cryptographic Ledger ({keys.length} keys)
              </span>
              <button 
                onClick={fetchKeys}
                className="text-xs text-indigo-400 hover:text-indigo-300 font-mono transition-colors cursor-pointer"
              >
                Refresh
              </button>
            </div>
            <table className="w-full text-left text-sm">
              <thead className="bg-[#090A0F]/80 text-xs uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="px-5 py-4 font-semibold">Key Identifier</th>
                  <th className="px-5 py-4 font-semibold">Environment</th>
                  <th className="px-5 py-4 font-semibold">Prefix</th>
                  <th className="px-5 py-4 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2438]">
                {isLoading ? (
                  <tr><td colSpan={4} className="px-5 py-8 text-center text-slate-500"><Loader2 className="w-5 h-5 animate-spin mx-auto" /></td></tr>
                ) : keys.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-5 py-8 text-center text-slate-500 font-mono text-xs">
                      No API keys yet in this workspace. Click <strong className="text-cyan-400">+ Create Test Key</strong> or <strong className="text-indigo-400">+ Create Production Key</strong> above to provision your first key.
                    </td>
                  </tr>
                ) : keys.map((key) => (
                  <tr key={key.key_id} className={`transition-colors ${key.is_revoked ? 'opacity-40 bg-[#090A0F]' : 'hover:bg-[#1E2438]/30'}`}>
                    <td className="px-5 py-4 text-white font-medium">
                      {key.name}
                      {key.is_revoked && <span className="ml-2 text-[9px] font-bold bg-[#F43F5E]/10 text-[#F43F5E] px-2 py-0.5 rounded-full border border-[#F43F5E]/20 uppercase">Revoked</span>}
                    </td>
                    <td className="px-5 py-4">
                      <span className={`px-2.5 py-1 rounded-full text-[10px] uppercase font-bold tracking-wider ${key.environment === 'prod' ? 'bg-[#F59E0B]/10 text-[#F59E0B] border border-[#F59E0B]/20' : 'bg-[#06B6D4]/10 text-[#06B6D4] border border-[#06B6D4]/20'}`}>
                        {key.environment}
                      </span>
                    </td>
                    <td className="px-5 py-4 text-slate-400 font-mono text-xs">
                      {key.key_prefix}••••••••
                    </td>
                    <td className="px-5 py-4 text-right">
                      {!key.is_revoked && (
                        <button onClick={() => handleRevoke(key.key_id)} className="text-slate-500 hover:text-[#F43F5E] transition-colors p-1.5 rounded-md hover:bg-[#F43F5E]/10 cursor-pointer" title="Revoke Key">
                          <Trash2 className="w-4 h-4" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

      </div>
    </div>
  );
}
