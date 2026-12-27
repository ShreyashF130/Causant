'use client';

import React, { useState } from 'react';
import { usePathname } from 'next/navigation';
import Link from 'next/link';
import { ChevronRight, Activity, Rocket, BookOpen } from 'lucide-react';
import { AgentOnboardingModal } from '@/components/modals/AgentOnboardingModal';

interface TopnavProps {
  orgSlug: string;
  workspaceSlug: string;
}

export function TopNav({ orgSlug, workspaceSlug }: TopnavProps) {
  const pathname = usePathname();
  const [isOnboardingOpen, setIsOnboardingOpen] = useState(false);
  
  // Extract the current page name from the URL path
  const segments = pathname.split('/').filter(Boolean);
  const currentPage = segments[segments.length - 1] || 'dashboard';
  const formattedPage = currentPage.charAt(0).toUpperCase() + currentPage.slice(1).replace('-', ' ');

  return (
    <>
      <header className="h-16 w-full flex items-center justify-between px-6 bg-[#090A0F]/80 backdrop-blur-md border-b border-[#1E2438] sticky top-0 z-30">
        
        {/* Breadcrumbs */}
        <div className="flex items-center text-sm font-medium">
          <span className="text-slate-400 hover:text-white cursor-pointer transition-colors">
            {orgSlug}
          </span>
          <ChevronRight className="w-4 h-4 mx-2 text-slate-600" />
          <span className="text-slate-400 hover:text-white cursor-pointer transition-colors">
            {workspaceSlug}
          </span>
          <ChevronRight className="w-4 h-4 mx-2 text-slate-600" />
          <span className="text-white">
            {formattedPage}
          </span>
        </div>

        {/* Actions & Global Status */}
        <div className="flex items-center gap-3">
          {/* Docs & Architecture Button */}
          <Link
            href="/docs"
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-indigo-500/10 hover:bg-indigo-500/20 border border-indigo-500/30 text-indigo-300 hover:text-white font-semibold text-xs transition-all shadow-[0_0_12px_rgba(99,102,241,0.15)] cursor-pointer group"
          >
            <BookOpen className="w-3.5 h-3.5 text-indigo-400 group-hover:scale-110 transition-transform" />
            <span>📖 Docs & Architecture</span>
          </Link>

          {/* 🚀 Connect Agent Button */}
          <button
            onClick={() => setIsOnboardingOpen(true)}
            className="flex items-center gap-2 px-3.5 py-1.5 rounded-xl bg-gradient-to-r from-cyan-500/20 to-blue-600/20 hover:from-cyan-500/30 hover:to-blue-600/30 border border-cyan-500/40 text-cyan-300 hover:text-white font-semibold text-xs transition-all shadow-[0_0_12px_rgba(6,182,212,0.15)] cursor-pointer group"
          >
            <Rocket className="w-3.5 h-3.5 text-cyan-400 group-hover:scale-110 transition-transform" />
            <span>Connect Agent</span>
          </button>

          {/* Engine Active Indicator */}
          <div className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-full bg-[#10B981]/10 border border-[#10B981]/20">
            <div className="w-2 h-2 rounded-full bg-[#10B981] animate-pulse shadow-[0_0_8px_#10B981]" />
            <span className="text-xs font-bold uppercase tracking-wider text-[#10B981]">
              Engine Active
            </span>
          </div>
          
          {/* Help / Docs Button */}
          <button className="text-slate-400 hover:text-white transition-colors p-1 rounded-lg hover:bg-[#1E2438]">
            <Activity className="w-5 h-5" />
          </button>
        </div>
      </header>

      {/* 60-Second Agent Onboarding Modal */}
      <AgentOnboardingModal
        isOpen={isOnboardingOpen}
        onClose={() => setIsOnboardingOpen(false)}
        workspaceSlug={workspaceSlug}
      />
    </>
  );
}
