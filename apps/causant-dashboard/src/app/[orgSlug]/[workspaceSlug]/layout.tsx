import React from 'react';
import { Sidebar } from '@/components/layout/Sidebar';
import { TopNav } from '@/components/layout/TopNav';

export const dynamic = 'force-dynamic';

interface WorkspaceLayoutProps {
  children: React.ReactNode;
  params: Promise<{
    orgSlug?: string;
    org_slug?: string;
    workspaceSlug?: string;
    workspace_slug?: string;
  }>;
}

export default async function WorkspaceLayout({ children, params }: WorkspaceLayoutProps) {
  // Await params to support modern Next.js 16 Server Components
  const resolvedParams = await params;
  const orgSlug = resolvedParams?.orgSlug || resolvedParams?.org_slug || 'acme-corp';
  const workspaceSlug = resolvedParams?.workspaceSlug || resolvedParams?.workspace_slug || 'prod';

  return (
    <div className="flex h-screen w-full bg-[#090A0F] text-slate-200 font-sans overflow-hidden">
      
      {/* 1. Left Navigation Sidebar */}
      <Sidebar 
        orgSlug={orgSlug} 
        workspaceSlug={workspaceSlug} 
      />

      {/* 2. Main Content Viewport */}
      <div className="flex flex-col flex-1 min-w-0 relative">
        
        {/* Ambient Glow Gradients */}
        <div className="absolute top-0 left-1/4 w-[600px] h-[300px] bg-[#6366F1] opacity-[0.03] blur-[120px] pointer-events-none -z-10" />
        <div className="absolute bottom-0 right-1/4 w-[500px] h-[300px] bg-[#06B6D4] opacity-[0.02] blur-[100px] pointer-events-none -z-10" />

        {/* 3. Top Header Bar */}
        <TopNav 
          orgSlug={orgSlug} 
          workspaceSlug={workspaceSlug} 
        />
        
        {/* 4. Dynamic Route Content (Dashboard, API Keys, Policies) */}
        <main className="flex-1 overflow-y-auto p-6 md:p-8 z-10">
          <div className="max-w-6xl mx-auto w-full">
            {children}
          </div>
        </main>
      </div>
      
    </div>
  );
}