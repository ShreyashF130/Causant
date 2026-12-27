'use client';

import React, { useState, useEffect, Suspense } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { createBrowserClient } from '@supabase/ssr';
import { apiClient } from '@/lib/api';
import Link from 'next/link';
import { Loader2, Shield, CheckCircle2 } from 'lucide-react';

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const registered = searchParams.get('registered') === 'true';

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(
    registered ? 'Account created successfully! Please sign in with your credentials.' : null
  );

  const handleAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setErrorMsg(null);
    setInfoMsg(null);

    try {
      const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
      const supabaseKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;

      if (!supabaseUrl || !supabaseKey) {
        throw new Error("Supabase credentials missing from environment. Verify NEXT_PUBLIC_SUPABASE_URL and NEXT_PUBLIC_SUPABASE_ANON_KEY.");
      }

      const supabase = createBrowserClient(supabaseUrl, supabaseKey);

      const { data: authData, error } = await supabase.auth.signInWithPassword({
        email,
        password,
      });

      if (error) {
        if (error.message?.toLowerCase().includes("email not confirmed")) {
          throw new Error("Email confirmation is required by your Supabase project. To allow instant login, disable 'Confirm email' under Supabase Dashboard > Authentication > Providers > Email, or click the confirmation link sent to your inbox.");
        }
        throw error;
      }

      if (!authData.session) throw new Error("Failed to initialize session.");

      // 1. Fetch workspaces from backend
      let resolvedWorkspaces: any[] = [];
      let networkErrorEncountered = false;

      try {
        const response = await apiClient.get('/v1/organization/my-workspaces', {
          headers: {
            'Authorization': `Bearer ${authData.session.access_token}`
          }
        });
        if (Array.isArray(response.data) && response.data.length > 0) {
          resolvedWorkspaces = response.data;
        }
      } catch (wsErr: any) {
        console.warn("Primary workspace lookup notice:", wsErr);
        if (wsErr.code === 'ERR_NETWORK' || wsErr.message?.includes('Network Error')) {
          networkErrorEncountered = true;
        }
      }

      // Secondary fallback: Try /v1/workspaces endpoint if primary was empty
      if (resolvedWorkspaces.length === 0 && !networkErrorEncountered) {
        try {
          const fbResponse = await apiClient.get('/v1/workspaces', {
            params: {
              user_id: authData.session.user.id,
              user_email: authData.session.user.email
            },
            headers: {
              'Authorization': `Bearer ${authData.session.access_token}`
            }
          });
          const wsList = fbResponse.data?.workspaces;
          if (Array.isArray(wsList) && wsList.length > 0) {
            resolvedWorkspaces = wsList.map((w: any) => ({
              org_id: fbResponse.data?.org_id || w.org_id,
              org_slug: fbResponse.data?.org_slug || 'acme-corp',
              workspace_id: w.id || w.workspace_id,
              workspace_name: w.name,
              workspace_slug: w.slug || 'prod'
            }));
          }
        } catch (fbErr: any) {
          console.warn("Secondary workspace lookup notice:", fbErr);
          if (fbErr.code === 'ERR_NETWORK' || fbErr.message?.includes('Network Error')) {
            networkErrorEncountered = true;
          }
        }
      }

      // 2. If workspaces found, route immediately to existing workspace
      if (resolvedWorkspaces.length > 0) {
        const primaryWorkspace = resolvedWorkspaces[0];
        const targetOrgId = primaryWorkspace.org_id;
        const targetWorkspaceId = primaryWorkspace.workspace_id;
        const targetOrgSlug = primaryWorkspace.org_slug || 'acme-corp';
        const targetWorkspaceSlug = primaryWorkspace.workspace_slug || 'prod';

        if (targetOrgId) document.cookie = `causant_org_id=${targetOrgId}; path=/; max-age=2592000; SameSite=Lax`;
        if (targetWorkspaceId) document.cookie = `causant_workspace_id=${targetWorkspaceId}; path=/; max-age=2592000; SameSite=Lax`;
        if (targetOrgSlug) document.cookie = `causant_org_slug=${targetOrgSlug}; path=/; max-age=2592000; SameSite=Lax`;
        if (targetWorkspaceSlug) document.cookie = `causant_workspace_slug=${targetWorkspaceSlug}; path=/; max-age=2592000; SameSite=Lax`;

        router.push(`/${targetOrgSlug}/${targetWorkspaceSlug}/dashboard`);
        return;
      }

      // If genuine network failure to backend, warn user clearly instead of stranding in onboarding
      if (networkErrorEncountered) {
        throw new Error("Unable to reach Causant backend at http://127.0.0.1:8000. Please ensure the backend server is running.");
      }

      // 3. User genuinely has no organization or workspace yet -> onboarding
      router.push('/onboarding');

    } catch (err: any) {
      console.error("Auth Exception:", err);
      setErrorMsg(err.response?.data?.detail || err.message || 'Invalid email or password.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#090A0F] flex flex-col justify-center items-center font-sans antialiased p-4 relative overflow-hidden">
      
      {/* Causal Beam Ambient Glows */}
      <div className="absolute top-1/2 left-1/2 -translate-x-[80%] -translate-y-1/2 w-[500px] h-[500px] bg-[#6366F1] opacity-[0.04] blur-[120px] rounded-full pointer-events-none" />
      <div className="absolute top-1/2 left-1/2 -translate-x-[20%] -translate-y-[40%] w-[400px] h-[400px] bg-[#06B6D4] opacity-[0.03] blur-[100px] rounded-full pointer-events-none" />

      <div className="w-full max-w-[400px] relative z-10">
        <div className="text-center mb-8 flex flex-col items-center">
          <div className="w-12 h-12 bg-white/[0.03] border border-white/10 rounded-xl flex items-center justify-center mb-6 shadow-2xl">
            <Shield className="w-6 h-6 text-[#6366F1]" />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-white mb-2">
            Sign in to Causant
          </h1>
          <p className="text-sm text-slate-400">
            Access your Zero-Trust Agentic Security Perimeter.
          </p>
        </div>

        <div className="bg-[#12151F]/80 border border-[#1E2438] rounded-2xl p-6 md:p-8 shadow-2xl backdrop-blur-xl">
          {infoMsg && (
            <div className="p-3 rounded-lg border text-sm mb-6 bg-emerald-500/10 border-emerald-500/20 text-emerald-400 font-medium flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{infoMsg}</span>
            </div>
          )}

          {errorMsg && (
            <div className="p-3 rounded-lg border text-sm mb-6 bg-[#F43F5E]/10 border-[#F43F5E]/20 text-[#F43F5E] font-medium">
              {errorMsg}
            </div>
          )}

          <form onSubmit={handleAuth} className="space-y-5">
            <div>
              <label className="text-xs text-slate-400 font-semibold block mb-2 uppercase tracking-wider">Email Address</label>
              <input 
                type="email" 
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="developer@enterprise.com" 
                className="w-full bg-[#090A0F] border border-[#1E2438] rounded-lg px-4 py-3 text-slate-200 focus:outline-none focus:border-[#6366F1] focus:ring-1 focus:ring-[#6366F1]/50 transition-all placeholder:text-slate-600 text-sm"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-2">
                <label className="text-xs text-slate-400 font-semibold uppercase tracking-wider">Password</label>
              </div>
              <input 
                type="password" 
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••" 
                className="w-full bg-[#090A0F] border border-[#1E2438] rounded-lg px-4 py-3 text-slate-200 focus:outline-none focus:border-[#6366F1] focus:ring-1 focus:ring-[#6366F1]/50 transition-all placeholder:text-slate-600 text-sm font-mono"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-3 bg-white hover:bg-slate-200 text-slate-950 font-semibold rounded-lg text-sm flex items-center justify-center gap-2 transition-all shadow-[0_0_20px_rgba(255,255,255,0.05)] disabled:opacity-50 mt-2"
            >
              {loading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Verifying Credentials...</span>
                </>
              ) : (
                'Authenticate'
              )}
            </button>
          </form>

          <div className="mt-6 pt-6 border-t border-[#1E2438] text-center">
            <p className="text-xs text-slate-500">
              Need to initialize a new perimeter?{' '}
              <Link href="/signup" className="text-white hover:text-[#6366F1] font-medium transition-colors">
                Sign up
              </Link>
            </p>
          </div>
        </div>

      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={
      <div className="min-h-screen bg-[#090A0F] flex items-center justify-center">
        <Loader2 className="w-6 h-6 text-indigo-400 animate-spin" />
      </div>
    }>
      <LoginForm />
    </Suspense>
  );
}
