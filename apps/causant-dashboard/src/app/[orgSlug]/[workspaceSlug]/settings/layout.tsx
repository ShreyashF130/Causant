'use client';

import React, { use } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { Sliders, Users, CreditCard, ShieldAlert } from 'lucide-react';

interface SettingsLayoutProps {
  children: React.ReactNode;
  params?: any;
}

export default function SettingsLayout({ children, params }: SettingsLayoutProps) {
  const unwrappedParams = params ? (typeof params.then === 'function' ? use(params) : params) : {};
  const org_slug = unwrappedParams?.orgSlug || unwrappedParams?.org_slug || 'acme-corp';
  const workspace_slug = unwrappedParams?.workspaceSlug || unwrappedParams?.workspace_slug || 'prod';
  const pathname = usePathname();
  const basePath = `/${org_slug}/${workspace_slug}/settings`;

  const navigationTabs = [
    { name: 'General', href: basePath, icon: Sliders, exact: true },
    { name: 'Team & RBAC', href: `${basePath}/team`, icon: Users, exact: false },
    { name: 'Billing & Usage', href: `${basePath}/billing`, icon: CreditCard, exact: false },
  ];

  return (
    <div className="space-y-6 max-w-5xl font-sans animate-in fade-in duration-300">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
          <ShieldAlert className="w-6 h-6 text-[#6366F1]" />
          Workspace Administration
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          Manage your environment infrastructure, team access controls, and subscription limits.
        </p>
      </div>

      <div className="flex border-b border-[#1E2438] gap-2 overflow-x-auto pb-px">
        {navigationTabs.map((tab) => {
          const isActive = tab.exact ? pathname === tab.href : pathname.startsWith(tab.href);
          const Icon = tab.icon;

          return (
            <Link
              key={tab.name}
              href={tab.href}
              className={`flex items-center gap-2 px-4 py-2.5 text-xs font-bold border-b-2 whitespace-nowrap transition-all ${
                isActive
                  ? 'border-[#6366F1] text-white bg-[#6366F1]/5'
                  : 'border-transparent text-slate-400 hover:text-slate-200 hover:border-slate-700'
              }`}
            >
              <Icon className={`w-4 h-4 ${isActive ? 'text-[#6366F1]' : 'text-slate-500'}`} />
              {tab.name}
            </Link>
          );
        })}
      </div>

      <div className="pt-2">
        {children}
      </div>
    </div>
  );
}