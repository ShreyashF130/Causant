'use client';

import React, { useState, useEffect } from 'react';
import { useRouter } from 'next/navigation';
import { createClient } from '@/lib/supabase/client';
import { apiClient } from '@/lib/api';
import { Loader2, Building2, ArrowRight } from 'lucide-react';

export default function OnboardingPage() {
  const router = useRouter();
  const supabase = createClient();
  const [orgName, setOrgName] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Auto-fill org name from email domain if possible
  useEffect(() => {
    const fetchUser = async () => {
      const { data: { session } } = await supabase.auth.getSession();
      if (session?.user?.email) {
        const domain = session.user.email.split('@')[1];
        if (domain && !['gmail.com', 'yahoo.com', 'hotmail.com'].includes(domain)) {
          setOrgName(domain.split('.')[0].toUpperCase());
        }
      }
    };
    fetchUser();
  }, [supabase.auth]);

  const handleCreateInfrastructure = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setErrorMsg(null);

    try {
      const { data: { session } } = await supabase.auth.getSession();
      if (!session) throw new Error("Authentication missing. Please log in again.");

      // 1. THE FIX: Hit the exact backend route, strip out "/api"
      const response = await apiClient.post(
        '/v1/organization/bootstrap', 
        { organization_name: orgName },
        { headers: { Authorization: `Bearer ${session.access_token}` } }
      );

      // 2. THE FIX: Extract the exact variable names returned by BootstrapResponse
      const { org_id, workspace_id, org_slug, workspace_slug } = response.data;

      // 3. Set the active routing cookies
// Store opaque UUIDs for FastAPI DB lookups
      document.cookie = `causant_org_id=${org_id}; path=/; max-age=2592000; SameSite=Lax`;
      document.cookie = `causant_workspace_id=${workspace_id}; path=/; max-age=2592000; SameSite=Lax`;
      
      // Store URL-safe Slugs for Next.js Middleware routing
      document.cookie = `causant_org_slug=${org_slug}; path=/; max-age=2592000; SameSite=Lax`;
      document.cookie = `causant_workspace_slug=${workspace_slug}; path=/; max-age=2592000; SameSite=Lax`;

      // 4. THE FIX: Route the user to the URL-safe slug, which is hardcoded to "prod" on bootstrap
      // (Your layout expects [org_slug]/[workspace_slug])
      router.push(`/${org_slug}/${workspace_slug}/dashboard`);
    } catch (err: any) {
      console.error(err);
      setErrorMsg(err.response?.data?.detail || "Failed to provision infrastructure.");
      setLoading(false);
    }
  };
  return (
    <div className="min-h-screen bg-[#090A0F] flex flex-col justify-center items-center font-sans p-4 relative overflow-hidden">
      {/* Electric Indigo Beam */}
      <div className="absolute top-0 left-1/2 -translate-x-1/2 w-[800px] h-[300px] bg-[#6366F1] opacity-[0.05] blur-[100px] pointer-events-none" />

      <div className="w-full max-w-[450px] relative z-10">
        <div className="mb-8 text-center">
          <div className="w-12 h-12 bg-[#6366F1]/10 border border-[#6366F1]/20 rounded-xl flex items-center justify-center mx-auto mb-6">
            <Building2 className="w-6 h-6 text-[#6366F1]" />
          </div>
          <h1 className="text-2xl font-bold text-white mb-2">Initialize Organization</h1>
          <p className="text-sm text-slate-400">
            Define your enterprise perimeter. We will automatically provision your first production workspace.
          </p>
        </div>

        <div className="bg-[#12151F]/80 border border-[#1E2438] rounded-2xl p-6 md:p-8 backdrop-blur-xl">
          {errorMsg && (
            <div className="p-3 rounded-lg border text-sm mb-6 bg-[#F43F5E]/10 border-[#F43F5E]/20 text-[#F43F5E]">
              {errorMsg}
            </div>
          )}

          <form onSubmit={handleCreateInfrastructure} className="space-y-6">
            <div>
              <label className="text-xs text-slate-400 font-semibold block mb-2 uppercase tracking-wider">
                Organization Name
              </label>
              <input 
                type="text" 
                required
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                placeholder="Acme Corp" 
                className="w-full bg-[#090A0F] border border-[#1E2438] rounded-lg px-4 py-3 text-slate-200 focus:outline-none focus:border-[#6366F1] focus:ring-1 focus:ring-[#6366F1]/50 transition-all text-sm"
              />
            </div>

            <button 
              type="submit" 
              disabled={loading || !orgName.trim()}
              className="w-full py-3 bg-gradient-to-r from-[#6366F1] to-[#06B6D4] hover:from-[#4F46E5] hover:to-[#0891B2] text-white font-semibold rounded-lg text-sm transition-all flex items-center justify-center gap-2 disabled:opacity-50"
            >
              {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : (
                <>Provision Infrastructure <ArrowRight className="w-4 h-4" /></>
              )}
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}