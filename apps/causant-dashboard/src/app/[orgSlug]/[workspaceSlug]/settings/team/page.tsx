'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { useParams } from 'next/navigation'; // <-- THE BULLETPROOF FIX
import { 
  Users, Mail, ShieldAlert, Trash2, UserPlus, 
  Clock, Shield, CheckCircle2 
} from 'lucide-react';
import { apiClient } from '@/lib/api';

// --- Types ---
type UserRole = 'OWNER' | 'ADMIN' | 'DEVELOPER' | 'VIEWER';

interface Member {
  user_id: string;
  email: string;
  name: string;
  role: UserRole;
  joined_at: string;
}

interface PendingInvite {
  id: string;
  email: string;
  role: UserRole;
  expires_at: string;
}

export default function EnterpriseTeamSettings() {
  // 1. DYNAMIC ROUTING: Extract directly from Next.js internal router context
  const routeParams = useParams();
  
  // Safely catch camelCase, snake_case, and hyphenated folder structures
  const orgSlug = (routeParams?.orgSlug || routeParams?.org_slug || routeParams?.['org-slug']) as string; 
  
  // State
  const [members, setMembers] = useState<Member[]>([]);
  const [invites, setInvites] = useState<PendingInvite[]>([]);
  const [currentUserRole, setCurrentUserRole] = useState<UserRole>('DEVELOPER');
  
  const [isInviting, setIsInviting] = useState(false);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<UserRole>('DEVELOPER');
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  // RBAC UI Guard
  const canManageTeam = currentUserRole === 'OWNER' || currentUserRole === 'ADMIN';

  const fetchTeamData = useCallback(async () => {
    if (!orgSlug) return; // Prevent firing if router hasn't mounted yet
    try {
      const res = await apiClient.get(`/v1/orgs/${orgSlug}/team`);
      setMembers(res.data.members || []);
      setInvites(res.data.invites || []);
      setCurrentUserRole(res.data.my_role || 'DEVELOPER');
    } catch (err) {
      console.error("Failed to load team data", err);
    }
  }, [orgSlug]);

  useEffect(() => {
    fetchTeamData();
  }, [fetchTeamData]);

  const handleSendInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inviteEmail || !orgSlug) return;
    setError(null);
    setSuccess(null);
    setIsInviting(true);

    try {
      await apiClient.post(`/v1/orgs/${orgSlug}/team/invite`, {
        email: inviteEmail,
        role: inviteRole
      });
      setSuccess(`Secure invitation dispatched to ${inviteEmail}.`);
      setInviteEmail('');
      fetchTeamData(); 
    } catch (err: any) {
      setError(err?.response?.data?.detail || "Failed to send invitation. Verify the user is not already in the organization.");
    } finally {
      setIsInviting(false);
    }
  };

  const handleRevokeInvite = async (inviteId: string) => {
    if (!orgSlug) return;
    if (!confirm("Are you sure you want to revoke this invitation token?")) return;
    try {
      await apiClient.delete(`/v1/orgs/${orgSlug}/team/invites/${inviteId}`);
      fetchTeamData();
    } catch (err: any) {
      alert(err?.response?.data?.detail || "Failed to revoke invite.");
    }
  };

  const handleRemoveMember = async (userId: string) => {
    if (!orgSlug) return;
    if (!confirm("Irreversible Action: Remove this user from the organization? They will immediately lose access to Causant telemetry and Vault keys.")) return;
    try {
      await apiClient.delete(`/v1/orgs/${orgSlug}/team/members/${userId}`);
      fetchTeamData();
    } catch (err: any) {
      alert(err?.response?.data?.detail || "Failed to remove member.");
    }
  };

  const handleUpdateRole = async (userId: string, newRole: UserRole) => {
    if (!orgSlug) return;
    try {
      await apiClient.patch(`/v1/orgs/${orgSlug}/team/members/${userId}`, { role: newRole });
      fetchTeamData();
    } catch (err: any) {
      alert(err?.response?.data?.detail || "Failed to update role clearance.");
    }
  };

  const RoleBadge = ({ role }: { role: UserRole }) => {
    const styles = {
      OWNER: 'bg-rose-500/10 text-rose-400 border-rose-500/20',
      ADMIN: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
      DEVELOPER: 'bg-indigo-500/10 text-indigo-400 border-indigo-500/20',
      VIEWER: 'bg-slate-500/10 text-slate-400 border-slate-500/20'
    };
    return (
      <span className={`px-2.5 py-1 text-[10px] font-bold tracking-wider rounded border ${styles[role]}`}>
        {role}
      </span>
    );
  };

  // Prevent UI rendering crash if router is still hydrating
  if (!orgSlug) return <div className="p-10 text-slate-500 text-sm animate-pulse">Synchronizing Enterprise Perimeter...</div>;

  return (
    <div className="space-y-8 animate-in fade-in duration-500 font-sans max-w-5xl mx-auto pb-20">
      
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#1E2438] pb-6">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
            <Users className="w-6 h-6 text-[#6366F1]" />
            Organization Identity & Access
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Manage your SOC2-compliant engineering boundary. Current clearance: <strong className="text-white">{currentUserRole}</strong>.
          </p>
        </div>
      </div>

      {/* --- INVITATION MODULE (RBAC Guarded) --- */}
      {canManageTeam && (
        <div className="p-6 rounded-xl border border-[#1E2438] bg-[#0A0C14] space-y-4">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <UserPlus className="w-4 h-4 text-[#10B981]" />
            Provision New Seat
          </h3>
          <p className="text-[11px] text-slate-400">
            Dispatch a secure, time-limited cryptographic token to onboard a new engineer.
          </p>

          <form onSubmit={handleSendInvite} className="flex flex-col md:flex-row gap-3 items-start">
            <div className="flex-1 w-full">
              <input
                type="email" required placeholder="engineer@your-company.com"
                value={inviteEmail} onChange={(e) => setInviteEmail(e.target.value)}
                className="w-full bg-[#12151F] border border-[#1E2438] rounded-lg px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#6366F1]"
              />
            </div>
            <div className="w-full md:w-48">
              <select
                value={inviteRole} onChange={(e) => setInviteRole(e.target.value as UserRole)}
                className="w-full bg-[#12151F] border border-[#1E2438] rounded-lg px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#6366F1]"
              >
                <option value="ADMIN">ADMIN</option>
                <option value="DEVELOPER">DEVELOPER</option>
                <option value="VIEWER">VIEWER (Auditor)</option>
              </select>
            </div>
            <button
              type="submit" disabled={isInviting}
              className="w-full md:w-auto px-6 py-2.5 rounded-lg bg-[#6366F1] hover:bg-[#4F46E5] text-white text-sm font-bold transition-all disabled:opacity-50"
            >
              {isInviting ? 'Generating Token...' : 'Dispatch Invite'}
            </button>
          </form>

          {error && <div className="text-xs text-rose-400 bg-rose-500/10 p-3 rounded border border-rose-500/20">{error}</div>}
          {success && <div className="text-xs text-emerald-400 bg-emerald-500/10 p-3 rounded border border-emerald-500/20 flex items-center gap-2"><CheckCircle2 className="w-4 h-4" /> {success}</div>}
        </div>
      )}

      {!canManageTeam && (
        <div className="p-4 rounded-xl border border-amber-900/50 bg-amber-950/20 flex items-start gap-3">
          <ShieldAlert className="w-5 h-5 text-amber-500 mt-0.5" />
          <div>
            <h4 className="text-sm font-bold text-amber-500">Restricted Clearance</h4>
            <p className="text-xs text-amber-500/80 mt-1">You require ADMIN or OWNER privileges to provision new seats or modify access control lists.</p>
          </div>
        </div>
      )}

      {/* --- PENDING INVITATIONS --- */}
      {invites.length > 0 && (
        <div className="space-y-4">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Clock className="w-4 h-4 text-amber-500" />
            Pending Handshakes
          </h3>
          <div className="border border-[#1E2438] rounded-xl overflow-hidden bg-[#0A0C14]">
            <table className="w-full text-left text-sm">
              <thead className="bg-[#12151F] border-b border-[#1E2438] text-xs text-slate-400">
                <tr>
                  <th className="px-6 py-3 font-semibold">Target Email</th>
                  <th className="px-6 py-3 font-semibold">Provisioned Role</th>
                  <th className="px-6 py-3 font-semibold">Expires</th>
                  {canManageTeam && <th className="px-6 py-3 text-right font-semibold">Action</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2438]">
                {invites.map((invite) => (
                  <tr key={invite.id} className="hover:bg-[#12151F]/50 transition-colors">
                    <td className="px-6 py-4 text-slate-300 flex items-center gap-2">
                      <Mail className="w-4 h-4 text-slate-500" /> {invite.email}
                    </td>
                    <td className="px-6 py-4"><RoleBadge role={invite.role} /></td>
                    <td className="px-6 py-4 text-xs text-slate-500">{new Date(invite.expires_at).toLocaleDateString()}</td>
                    {canManageTeam && (
                      <td className="px-6 py-4 text-right">
                        <button onClick={() => handleRevokeInvite(invite.id)} className="text-xs font-bold text-rose-400 hover:text-rose-300">
                          Revoke Token
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* --- ACTIVE WORKSPACE MEMBERS --- */}
      <div className="space-y-4">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <Shield className="w-4 h-4 text-[#6366F1]" />
          Active Cryptographic Identities
        </h3>
        <div className="border border-[#1E2438] rounded-xl overflow-hidden bg-[#0A0C14]">
          <table className="w-full text-left text-sm">
            <thead className="bg-[#12151F] border-b border-[#1E2438] text-xs text-slate-400">
              <tr>
                <th className="px-6 py-3 font-semibold">Engineer Identity</th>
                <th className="px-6 py-3 font-semibold">Access Clearance</th>
                <th className="px-6 py-3 font-semibold">Onboarded</th>
                {canManageTeam && <th className="px-6 py-3 text-right font-semibold">Management</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2438]">
              {members.map((member) => (
                <tr key={member.user_id} className="hover:bg-[#12151F]/50 transition-colors">
                  <td className="px-6 py-4">
                    <div className="font-semibold text-white">{member.name || "Enterprise User"}</div>
                    <div className="text-xs text-slate-500">{member.email}</div>
                  </td>
                  <td className="px-6 py-4">
                    {canManageTeam && member.role !== 'OWNER' ? (
                      <select
                        value={member.role}
                        onChange={(e) => handleUpdateRole(member.user_id, e.target.value as UserRole)}
                        className="bg-[#12151F] border border-[#1E2438] rounded px-2 py-1 text-xs text-white focus:outline-none focus:border-[#6366F1]"
                      >
                        <option value="ADMIN">ADMIN</option>
                        <option value="DEVELOPER">DEVELOPER</option>
                        <option value="VIEWER">VIEWER</option>
                      </select>
                    ) : (
                      <RoleBadge role={member.role} />
                    )}
                  </td>
                  <td className="px-6 py-4 text-xs text-slate-500">{new Date(member.joined_at).toLocaleDateString()}</td>
                  {canManageTeam && (
                    <td className="px-6 py-4 text-right">
                      {member.role !== 'OWNER' && (
                        <button onClick={() => handleRemoveMember(member.user_id)} className="p-1.5 text-slate-500 hover:text-rose-400 transition-colors" title="Sever Access">
                          <Trash2 className="w-4 h-4" />
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

    </div>
  );
}