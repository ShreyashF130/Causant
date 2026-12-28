import { createBrowserClient } from '@supabase/ssr';

// Safe non-privileged placeholders used only during static Next.js build when
// Phase 2 Supabase env vars are intentionally omitted on Phase 1 deployments.
const FALLBACK_SUPABASE_URL = 'https://placeholder.supabase.co';
const FALLBACK_SUPABASE_ANON_KEY = 'public-anon-placeholder';

/**
 * Creates a browser Supabase client without crashing static prerendering of
 * quarantined Phase 2 routes (e.g., /onboarding, /login) when env vars are unset.
 */
export function createClient() {
  const supabaseUrl =
    process.env.NEXT_PUBLIC_SUPABASE_URL || FALLBACK_SUPABASE_URL;
  const supabaseAnonKey =
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY || FALLBACK_SUPABASE_ANON_KEY;

  return createBrowserClient(supabaseUrl, supabaseAnonKey);
}