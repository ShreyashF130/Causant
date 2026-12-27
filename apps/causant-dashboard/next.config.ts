import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  async rewrites() {
    return [
      {
        source: '/telemetry',
        destination: '/acme-corp/prod/telemetry',
      },
      {
        source: '/dashboard',
        destination: '/acme-corp/prod/dashboard',
      },
      {
        source: '/threat-graph',
        destination: '/acme-corp/prod/threat-graph',
      },
      {
        source: '/forensics',
        destination: '/acme-corp/prod/forensics',
      },
      {
        source: '/policies',
        destination: '/acme-corp/prod/policy-generator',
      },
      {
        source: '/policy-generator',
        destination: '/acme-corp/prod/policy-generator',
      },
      {
        source: '/api-keys',
        destination: '/acme-corp/prod/api-keys',
      },
      {
        source: '/integrations',
        destination: '/acme-corp/prod/integrations',
      },
      {
        source: '/settings',
        destination: '/acme-corp/prod/settings',
      },
      {
        source: '/keys',
        destination: '/acme-corp/prod/keys',
      },
    ];
  },
};

export default nextConfig;
