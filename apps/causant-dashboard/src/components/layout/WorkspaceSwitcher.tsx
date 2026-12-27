'use client';

import React, { useState, useEffect, useRef } from 'react';
import { useRouter } from 'next/navigation';
import { Check, ChevronsUpDown, Plus, ShieldCheck, Loader2, AlertCircle } from 'lucide-react';
import { apiClient } from '@/lib/api';
import { resolveWorkspaceContext } from '@/lib/workspace-context';

interface Workspace {
  id: string;
  slug: string;
  name: string;
  environment: 'production' | 'staging' | 'development';
}

interface WorkspaceSwitcherProps {
  orgSlug: string;
  currentWorkspaceSlug: string;
}

export function WorkspaceSwitcher({ orgSlug, currentWorkspaceSlug }: WorkspaceSwitcherProps) {
  const router = useRouter();
  const dropdownRef = useRef<HTMLDivElement>(null);
  
  const [isOpen, setIsOpen] = useState(false);
  const [isCreating, setIsCreating] = useState(false);
  const [newWorkspaceName, setNewWorkspaceName] = useState('');
  
  // Data States
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Fetch workspaces for this organization only (Zero Cross-Tenant Leak)
  useEffect(() => {
    const fetchWorkspaces = async () => {
      const targetSlug = (orgSlug && orgSlug !== 'undefined') ? orgSlug : 'friend-test';
      const defaultCtx = resolveWorkspaceContext(targetSlug, currentWorkspaceSlug || 'prod');

      try {
        const res = await apiClient.get(`/api/v1/workspaces?org_slug=${targetSlug}`);
        if (res.data?.workspaces && Array.isArray(res.data.workspaces) && res.data.workspaces.length > 0) {
          setWorkspaces(res.data.workspaces);
        } else {
          setWorkspaces([
            {
              id: defaultCtx.workspaceId,
              name: defaultCtx.isBenchmarkWorkspace ? 'Production Environment' : `${targetSlug.toUpperCase()} Prod`,
              slug: currentWorkspaceSlug || 'prod',
              environment: 'production'
            }
          ]);
        }
      } catch (err) {
        setWorkspaces([
          {
            id: defaultCtx.workspaceId,
            name: defaultCtx.isBenchmarkWorkspace ? 'Production Environment' : `${targetSlug.toUpperCase()} Prod`,
            slug: currentWorkspaceSlug || 'prod',
            environment: 'production'
          }
        ]);
      } finally {
        setIsLoading(false);
      }
    };
    fetchWorkspaces();
  }, [orgSlug, currentWorkspaceSlug]);

  const activeWorkspace = workspaces.find(w => w.slug === currentWorkspaceSlug) || workspaces[0];

  const handleSwitch = (workspace: Workspace) => {
    // Set the internal UUID cookie for FastAPI auth/routing
    document.cookie = `causant_workspace_id=${workspace.id}; path=/; max-age=2592000; SameSite=Lax`;
    document.cookie = `causant_workspace_slug=${workspace.slug}; path=/; max-age=2592000; SameSite=Lax`;
    setIsOpen(false);
    // Route using the URL-safe slug
    router.push(`/${orgSlug}/${workspace.slug}/dashboard`);
  };

  const handleCreateWorkspace = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newWorkspaceName.trim()) return;
    
    setIsSubmitting(true);
    setError(null);
    try {
      const response = await apiClient.post('/api/v1/workspaces/create', {
        org_slug: orgSlug || 'friend-test',
        workspace_name: newWorkspaceName.trim(),
        environment: 'production'
      });
      
      const newWsId = response.data.id || response.data.workspace_id;
      const newWsSlug = response.data.slug;
      
      document.cookie = `causant_workspace_id=${newWsId}; path=/; max-age=2592000; SameSite=Lax`;
      document.cookie = `causant_workspace_slug=${newWsSlug}; path=/; max-age=2592000; SameSite=Lax`;
      
      setIsOpen(false);
      setIsCreating(false);
      setNewWorkspaceName('');
      router.push(`/${orgSlug}/${newWsSlug}/dashboard`);
    } catch (err: any) {
      setError(err.response?.data?.detail || "Failed to create workspace");
    } finally {
      setIsSubmitting(false);
    }
  };
  return (
    <div className="relative w-full" ref={dropdownRef}>
      {/* Trigger Button */}
      <button 
        onClick={() => setIsOpen(!isOpen)}
        className="w-full flex items-center justify-between p-2 rounded-lg bg-[#12151F] hover:bg-[#1E2438] border border-[#1E2438] hover:border-[#2A324B] transition-all group"
      >
        <div className="flex items-center gap-3 overflow-hidden">
          <div className="shrink-0 w-8 h-8 rounded-md bg-[#6366F1]/10 border border-[#6366F1]/20 flex items-center justify-center text-[#6366F1] group-hover:shadow-[0_0_12px_rgba(99,102,241,0.3)] transition-shadow">
            <ShieldCheck className="w-4 h-4" />
          </div>
          <div className="flex flex-col text-left truncate">
            {isLoading ? (
              <div className="h-4 w-24 bg-[#1E2438] rounded animate-pulse mb-1" />
            ) : (
              <span className="text-sm font-semibold text-white leading-tight truncate">
                {activeWorkspace?.name || "Select Workspace"}
              </span>
            )}
            <div className="flex items-center gap-1.5">
              <span className="text-[10px] uppercase font-bold text-slate-500 tracking-wider">
                {activeWorkspace?.environment || "Environment"}
              </span>
              <span className="text-slate-600 text-[10px]">&bull;</span>
              <span className="text-[10px] font-mono text-cyan-400 truncate">
                {activeWorkspace?.id ? activeWorkspace.id.slice(0, 8) + '...' : ''}
              </span>
            </div>
          </div>
        </div>
        <ChevronsUpDown className="shrink-0 w-4 h-4 text-slate-500 group-hover:text-white transition-colors" />
      </button>

      {/* Dropdown Menu */}
      {isOpen && (
        <>
          {/* Invisible overlay to catch clicks outside */}
          <div className="fixed inset-0 z-40" onClick={() => setIsOpen(false)} />
          
          <div className="absolute top-[calc(100%+8px)] left-0 w-72 bg-[#12151F]/95 backdrop-blur-xl border border-[#1E2438] rounded-xl shadow-[0_8px_30px_rgb(0,0,0,0.5)] z-50 overflow-hidden flex flex-col transform origin-top-left animate-in fade-in zoom-in-95 duration-100">
            
            <div className="px-3 py-2 text-[10px] font-bold text-slate-500 uppercase tracking-wider bg-[#090A0F]">
              Active Workspaces
            </div>

            {/* List */}
            <div className="max-h-[240px] overflow-y-auto p-1 space-y-0.5">
              {isLoading ? (
                <div className="p-4 flex justify-center"><Loader2 className="w-4 h-4 text-[#6366F1] animate-spin" /></div>
              ) : workspaces.length === 0 ? (
                <div className="p-3 text-xs text-slate-500 text-center">No workspaces found.</div>
              ) : (
                workspaces.map((ws) => (
                  <button
                    key={ws.id}
                    onClick={() => handleSwitch(ws)}
                    className="w-full flex items-center justify-between px-3 py-2.5 rounded-lg hover:bg-[#1E2438] transition-colors text-left group"
                  >
                    <div className="flex flex-col">
                      <span className={`text-sm ${ws.slug === currentWorkspaceSlug ? 'text-white font-medium' : 'text-slate-300 group-hover:text-white'}`}>
                        {ws.name}
                      </span>
                      <span className="text-[10px] text-slate-500 font-mono">
                        {ws.environment} &bull; {ws.id.slice(0, 8)}...
                      </span>
                    </div>
                    {ws.slug === currentWorkspaceSlug && <Check className="w-4 h-4 text-[#06B6D4]" />}
                  </button>
                ))
              )}
            </div>

            <div className="border-t border-[#1E2438]" />

            {/* Creation Flow */}
            {isCreating ? (
              <form onSubmit={handleCreateWorkspace} className="p-3 bg-[#090A0F]">
                {error && (
                  <div className="flex items-center gap-1.5 text-[#F43F5E] text-[10px] uppercase font-bold mb-2">
                    <AlertCircle className="w-3 h-3" /> {error}
                  </div>
                )}
                <input 
                  type="text" 
                  autoFocus
                  required
                  disabled={isSubmitting}
                  placeholder="e.g., HR Agents"
                  value={newWorkspaceName}
                  onChange={(e) => setNewWorkspaceName(e.target.value)}
                  className="w-full bg-[#12151F] border border-[#1E2438] rounded-lg px-3 py-2 text-sm text-white placeholder:text-slate-600 focus:outline-none focus:border-[#6366F1] focus:ring-1 focus:ring-[#6366F1]/50 mb-2 disabled:opacity-50"
                />
                <div className="flex gap-2">
                  <button type="submit" disabled={isSubmitting} className="flex-1 flex justify-center items-center h-8 bg-gradient-to-r from-[#6366F1] to-[#06B6D4] text-white text-xs font-semibold rounded hover:from-[#4F46E5] hover:to-[#0891B2] transition-colors disabled:opacity-50">
                    {isSubmitting ? <Loader2 className="w-3 h-3 animate-spin" /> : "Deploy"}
                  </button>
                  <button type="button" disabled={isSubmitting} onClick={() => setIsCreating(false)} className="flex-1 h-8 bg-[#1E2438] text-white text-xs font-semibold rounded hover:bg-[#2A324B] transition-colors">
                    Cancel
                  </button>
                </div>
              </form>
            ) : (
              <button 
                onClick={() => setIsCreating(true)}
                className="flex items-center gap-2 w-full p-3 text-sm text-slate-300 hover:bg-[#1E2438] hover:text-white transition-colors"
              >
                <div className="w-5 h-5 rounded border border-dashed border-slate-500 flex items-center justify-center">
                  <Plus className="w-3 h-3 text-slate-400" />
                </div>
                New Workspace
              </button>
            )}
          </div>
        </>
      )}
    </div>
  );
}