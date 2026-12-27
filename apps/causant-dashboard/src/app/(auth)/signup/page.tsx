'use client';

import React, { useState } from 'react';
import { useRouter } from 'next/navigation';
import { createBrowserClient } from '@supabase/ssr';
import { apiClient } from '@/lib/api';
import Link from 'next/link';
import { Loader2, ShieldAlert } from 'lucide-react';

export default function SignupPage() {
  const router = useRouter();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleSignup = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setErrorMsg(null);

    try {
      const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
      const supabaseKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;

      if (!supabaseUrl || !supabaseKey) {
        throw new Error("Supabase credentials missing from environment. Verify NEXT_PUBLIC_SUPABASE_URL and NEXT_PUBLIC_SUPABASE_ANON_KEY.");
      }

      const supabase = createBrowserClient(supabaseUrl, supabaseKey);

      // 1. Sign up the user in Supabase
      const { data: authData, error: authError } = await supabase.auth.signUp({
        email,
        password,
      });

      if (authError) throw authError;

      // 2. Resilient session retrieval:
      // If authData.session is not returned immediately (e.g. Supabase client awaiting confirmation),
      // we immediately sign in with password to obtain the JWT session.
      let session = authData.session;
      if (!session) {
        const { data: signInData, error: signInError } = await supabase.auth.signInWithPassword({
          email,
          password,
        });
        if (signInError) {
          // If Supabase still reports unconfirmed, guide user
          if (signInError.message?.toLowerCase().includes("email not confirmed")) {
            throw new Error("Supabase requires email confirmation. Please confirm your email address or disable 'Confirm email' in Supabase Auth settings.");
          }
          throw signInError;
        }
        session = signInData.session;
      }

      if (!session) {
        // Fallback: Account created, redirect to login page
        router.push('/login?registered=true');
        return;
      }

      // 3. Automatically bootstrap their first organization/workspace
      let targetOrgSlug = 'acme-corp';
      let targetWorkspaceSlug = 'prod';

      try {
        const createOrgRes = await apiClient.post(
          '/v1/organization/bootstrap', 
          { name: "My Security Workspace" },
          {
            headers: { 'Authorization': `Bearer ${session.access_token}` }
          }
        );

        const data = createOrgRes.data;
        if (data?.org_slug && data?.workspace_slug) {
          targetOrgSlug = data.org_slug;
          targetWorkspaceSlug = data.workspace_slug;
        } else if (data?.id) {
          targetOrgSlug = data.slug || data.id;
          targetWorkspaceSlug = 'prod';
        }

        const targetOrgId = data?.org_id || data?.id;
        const targetWorkspaceId = data?.workspace_id;

        if (targetOrgId) {
          document.cookie = `causant_org_id=${targetOrgId}; path=/; max-age=2592000; SameSite=Lax`;
        }
        if (targetWorkspaceId) {
          document.cookie = `causant_workspace_id=${targetWorkspaceId}; path=/; max-age=2592000; SameSite=Lax`;
        }
        if (targetOrgSlug) {
          document.cookie = `causant_org_slug=${targetOrgSlug}; path=/; max-age=2592000; SameSite=Lax`;
        }
        if (targetWorkspaceSlug) {
          document.cookie = `causant_workspace_slug=${targetWorkspaceSlug}; path=/; max-age=2592000; SameSite=Lax`;
        }
      } catch (bootErr) {
        console.warn("Bootstrap organization notice (continuing to workspace):", bootErr);
      }

      router.push(`/${targetOrgSlug}/${targetWorkspaceSlug}/dashboard`);

    } catch (err: any) {
      console.error("Signup Exception:", err);
      setErrorMsg(err.response?.data?.detail || err.message || 'Failed to create account.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#090A0F] flex flex-col justify-center items-center font-sans antialiased p-4 relative overflow-hidden">
      
      {/* Causal Beam Ambient Glows */}
      <div className="absolute top-1/2 left-1/2 -translate-x-[20%] -translate-y-1/2 w-[500px] h-[500px] bg-[#06B6D4] opacity-[0.04] blur-[120px] rounded-full pointer-events-none" />

      <div className="w-full max-w-[400px] relative z-10">
        <div className="text-center mb-8 flex flex-col items-center">
          <div className="w-12 h-12 bg-white/[0.03] border border-white/10 rounded-xl flex items-center justify-center mb-6 shadow-2xl">
            <ShieldAlert className="w-6 h-6 text-[#06B6D4]" />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-white mb-2">
            Deploy Causant
          </h1>
          <p className="text-sm text-slate-400">
            Initialize your enterprise security perimeter.
          </p>
        </div>

        <div className="bg-[#12151F]/80 border border-[#1E2438] rounded-2xl p-6 md:p-8 shadow-2xl backdrop-blur-xl">
          {errorMsg && (
            <div className="p-3 rounded-lg border text-sm mb-6 bg-[#F43F5E]/10 border-[#F43F5E]/20 text-[#F43F5E] font-medium">
              {errorMsg}
            </div>
          )}

          <form onSubmit={handleSignup} className="space-y-5">
            <div>
              <label className="text-xs text-slate-400 font-semibold block mb-2 uppercase tracking-wider">Work Email</label>
              <input 
                type="email" 
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="ciso@enterprise.com" 
                className="w-full bg-[#090A0F] border border-[#1E2438] rounded-lg px-4 py-3 text-slate-200 focus:outline-none focus:border-[#06B6D4] focus:ring-1 focus:ring-[#06B6D4]/50 transition-all placeholder:text-slate-600 text-sm"
              />
            </div>

            <div>
              <label className="text-xs text-slate-400 font-semibold block mb-2 uppercase tracking-wider">Password</label>
              <input 
                type="password" 
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••" 
                className="w-full bg-[#090A0F] border border-[#1E2438] rounded-lg px-4 py-3 text-slate-200 focus:outline-none focus:border-[#06B6D4] focus:ring-1 focus:ring-[#06B6D4]/50 transition-all placeholder:text-slate-600 text-sm font-mono"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-3 bg-[#06B6D4] hover:bg-[#0891B2] text-slate-950 font-semibold rounded-lg text-sm flex items-center justify-center gap-2 transition-all shadow-[0_0_20px_rgba(6,182,212,0.15)] disabled:opacity-50 mt-2"
            >
              {loading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Provisioning Account...</span>
                </>
              ) : (
                'Create Enterprise Account'
              )}
            </button>
          </form>

          <div className="mt-6 pt-6 border-t border-[#1E2438] text-center">
            <p className="text-xs text-slate-500">
              Already have an active perimeter?{' '}
              <Link href="/login" className="text-white hover:text-[#06B6D4] font-medium transition-colors">
                Sign in
              </Link>
            </p>
          </div>
        </div>

      </div>
    </div>
  );
}
