// apps/causant-dashboard/src/app/threat-graph/page.tsx
'use client';

import React, { Suspense } from 'react';
import ThreatGraphPage from '../[orgSlug]/[workspaceSlug]/threat-graph/page';

export default function DirectThreatGraphPage() {
  return (
    <Suspense
      fallback={
        <div className="w-full h-[calc(100vh-130px)] min-h-[640px] bg-zinc-950 flex items-center justify-center font-mono text-xs text-indigo-400">
          Loading Causant Threat-Graph Engine...
        </div>
      }
    >
      <ThreatGraphPage />
    </Suspense>
  );
}
