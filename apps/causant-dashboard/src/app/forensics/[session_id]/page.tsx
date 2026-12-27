// apps/causant-dashboard/src/app/forensics/[session_id]/page.tsx
'use client';

import React, { use } from 'react';
import ThreatGraphPage from '../../[orgSlug]/[workspaceSlug]/threat-graph/page';

interface PageProps {
  params: Promise<{ session_id: string }>;
}

export default function ForensicDeepLinkPage({ params }: PageProps) {
  const { session_id } = use(params);
  return (
    <div className="min-h-screen bg-[#05050A] p-6">
      <ThreatGraphPage />
    </div>
  );
}
