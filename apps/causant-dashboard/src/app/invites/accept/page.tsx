'use client';

import { Suspense, useState } from 'react';
import { useSearchParams, useRouter } from 'next/navigation';
import { apiClient } from '@/lib/api';
import { Shield } from 'lucide-react';

function AcceptInviteContent() {
  const searchParams = useSearchParams();
  const token = searchParams.get('token');
  const router = useRouter();
  
  const [status, setStatus] = useState<'IDLE' | 'PROCESSING' | 'ERROR'>('IDLE');
  const [errorMsg, setErrorMsg] = useState('');

  const acceptHandshake = async () => {
    setStatus('PROCESSING');
    try {
      const res = await apiClient.post('/v1/orgs/accept-invite', { token });
      const orgSlug = res.data?.org_slug;
      let wsSlug = res.data?.workspace_slug;
      if (!wsSlug && orgSlug) {
        try {
          const wsRes = await apiClient.get('/v1/organization/my-workspaces');
          const list = Array.isArray(wsRes.data) ? wsRes.data : (wsRes.data?.workspaces || []);
          const match = list.find((w: any) => w?.org_slug === orgSlug) || list[0];
          wsSlug = match?.workspace_slug || match?.slug || 'prod';
        } catch {
          wsSlug = 'prod';
        }
      }
      if (orgSlug && wsSlug) {
        router.push(`/${orgSlug}/${wsSlug}/dashboard`);
      } else {
        router.push('/onboarding');
      }
    } catch (err: any) {
      setStatus('ERROR');
      setErrorMsg(err?.response?.data?.detail || "Cryptographic token is invalid, expired, or claimed.");
    }
  };

  if (!token) return <div className="text-white p-10 font-mono text-sm">Fatal: No secure token provided.</div>;

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#05050A]">
      <div className="p-8 rounded-xl border border-[#1E2438] bg-[#0A0C14] max-w-md w-full text-center space-y-6">
        <Shield className="w-12 h-12 text-[#6366F1] mx-auto" />
        <div>
          <h1 className="text-xl font-bold text-white">Pending Security Clearance</h1>
          <p className="text-sm text-slate-400 mt-2">Redeem this cryptographic token to onboard into the Causant security perimeter.</p>
        </div>
        
        {status === 'ERROR' ? (
          <div className="p-4 bg-rose-500/10 border border-rose-500/20 rounded text-sm text-rose-400 font-mono">
            {errorMsg}
          </div>
        ) : (
          <button 
            onClick={acceptHandshake} 
            disabled={status === 'PROCESSING'}
            className="w-full py-3 rounded-lg bg-[#6366F1] hover:bg-[#4F46E5] text-white font-bold transition-all"
          >
            {status === 'PROCESSING' ? 'Validating Handshake...' : 'Accept Identity & Enter'}
          </button>
        )}
      </div>
    </div>
  );
}

export default function AcceptInvitePage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-[#05050A] text-slate-400 flex items-center justify-center font-mono text-xs">Loading clearance verification...</div>}>
      <AcceptInviteContent />
    </Suspense>
  );
}