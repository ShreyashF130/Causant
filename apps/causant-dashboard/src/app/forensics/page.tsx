// apps/causant-dashboard/src/app/forensics/page.tsx
'use client';

import ThreatGraphPage from '../[orgSlug]/[workspaceSlug]/threat-graph/page';

export default function ForensicIndexPage() {
  return (
    <div className="min-h-screen bg-[#05050A] p-6">
      <ThreatGraphPage />
    </div>
  );
}
