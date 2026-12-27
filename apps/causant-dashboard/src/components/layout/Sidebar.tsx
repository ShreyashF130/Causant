'use client';

import React from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { 
  LayoutDashboard, 
  Network, 
  Key, 
  FileCode2, 
  Blocks, 
  Settings, 
  Lock,
  LogOut,
  TelescopeIcon,
  BookOpen
} from 'lucide-react';
import { WorkspaceSwitcher } from './WorkspaceSwitcher';
import { createClient } from '@/lib/supabase/client';

interface SidebarProps {
  orgSlug: string;
  workspaceSlug: string;
}

export function Sidebar({ orgSlug, workspaceSlug }: SidebarProps) {
  const pathname = usePathname();
  const basePath = `/${orgSlug}/${workspaceSlug}`;
  const supabase = createClient();

  const handleSignOut = async () => {
    try {
      // 1. Invoke server-side logout route to clear all HTTP-only and session cookies
      await fetch('/api/auth/logout', { method: 'POST' });
    } catch (err) {
      console.error('Server logout error:', err);
    }

    try {
      // 2. Clear Supabase browser client session
      await supabase.auth.signOut();
    } catch (err) {
      console.error('Client signOut error:', err);
    }

    // 3. Clear all client-accessible routing and auth cookies
    const cookiesToWipe = [
      'causant_org_slug',
      'causant_workspace_slug',
      'causant_org_id',
      'causant_workspace_id',
      'causant_token',
      'sb-access-token',
      'sb-refresh-token',
    ];
    for (const name of cookiesToWipe) {
      document.cookie = `${name}=; path=/; max-age=0; expires=Thu, 01 Jan 1970 00:00:00 GMT`;
    }

    // 4. Perform a hard redirect to purge Next.js App Router cache
    window.location.href = '/login';
  };

  const navGroups = [
    {
      label: "Security Console",
      items: [
        { name: 'Overview', path: `${basePath}/dashboard`, icon: LayoutDashboard, pro: false },
        { name: 'HITL Approvals', path: `${basePath}/threat-graph`, icon: Network, pro: false },
        { name: 'Alerts', path: `${basePath}/integrations`, icon: Blocks, pro: false },
        { name: 'API Keys', path: `${basePath}/api-keys`, icon: Key, pro: false },
      ]
    },
    {
      label: "Resources",
      items: [
        { name: 'Docs & Quickstart', path: '/docs', icon: BookOpen, pro: false },
      ]
    }
  ];

  return (
    <aside className="w-64 h-screen flex flex-col bg-[#090A0F] border-r border-[#1E2438] shrink-0 select-none">
      
      {/* 1. Workspace Switcher */}
      <div className="p-3 border-b border-[#1E2438]">
        <WorkspaceSwitcher 
          orgSlug={orgSlug} 
          currentWorkspaceSlug={workspaceSlug} 
        />
      </div>

      {/* 2. Navigation Links (with hidden custom scrollbars) */}
      {/* Note: The [&::-webkit-scrollbar] classes hide the ugly default scrollbar while keeping scroll functionality */}
      <div className="flex-1 overflow-y-auto py-6 px-3 space-y-8 [&::-webkit-scrollbar]:w-1 [&::-webkit-scrollbar-track]:bg-transparent [&::-webkit-scrollbar-thumb]:bg-[#1E2438] [&::-webkit-scrollbar-thumb]:rounded-full hover:[&::-webkit-scrollbar-thumb]:bg-[#2A324B]">
        {navGroups.map((group) => (
          <div key={group.label}>
            <div className="px-3 mb-2 text-[10px] font-bold uppercase tracking-widest text-slate-500">
              {group.label}
            </div>
            <div className="space-y-1">
              {group.items.map((item) => {
                const isActive = pathname.includes(item.path);
                
                return (
                  <Link 
                    key={item.name} 
                    href={item.path}
                    className={`group flex items-center justify-between px-3 py-2.5 rounded-lg transition-all text-sm ${
                      isActive 
                        ? 'bg-[#6366F1]/10 text-[#6366F1] font-medium shadow-[inset_2px_0_0_0_#6366F1]' 
                        : 'text-slate-400 hover:bg-[#12151F] hover:text-white'
                    }`}
                  >
                    <div className="flex items-center gap-3 truncate">
                      <item.icon className={`shrink-0 w-4 h-4 ${isActive ? 'text-[#6366F1]' : 'text-slate-500 group-hover:text-[#06B6D4]'}`} />
                      <span className="truncate">{item.name}</span>
                    </div>
                    
                    {/* Pro Badge */}
                    {item.pro && (
                      <div className="shrink-0 flex items-center gap-1 text-[10px] uppercase font-bold text-[#F59E0B]">
                        <Lock className="w-3 h-3" />
                        <span className="hidden group-hover:inline transition-opacity duration-200">Pro</span>
                      </div>
                    )}
                  </Link>
                );
              })}
            </div>
          </div>
        ))}
      </div>

      {/* 3. Bottom User Profile & Logout */}
      <div className="p-4 border-t border-[#1E2438] bg-[#090A0F]">
        <div className="flex items-center justify-between group p-2 -m-2 rounded-lg hover:bg-[#12151F] transition-colors border border-transparent hover:border-[#1E2438]">
          <div className="flex items-center gap-3 truncate">
            <div className="shrink-0 w-8 h-8 rounded-full bg-gradient-to-br from-[#1E2438] to-[#090A0F] border border-[#2A324B] flex items-center justify-center text-xs text-white font-bold group-hover:border-[#6366F1] transition-colors shadow-inner">
              U
            </div>
            <div className="flex flex-col truncate">
              {/* In production, replace with actual user email/name fetched from Supabase auth session */}
              <span className="text-xs font-semibold text-white truncate">CISO Admin</span>
              <span className="text-[10px] text-[#06B6D4] font-medium tracking-wide">Developer Tier</span>
            </div>
          </div>
          
          <button 
            onClick={handleSignOut}
            title="Sign Out"
            className="shrink-0 p-1.5 rounded-md text-slate-500 hover:text-[#F43F5E] hover:bg-[#F43F5E]/10 transition-colors"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    </aside>
  );
}