// apps/causant-dashboard/src/lib/api.ts
import axios from 'axios';
import { createClient } from '@/lib/supabase/client';

export const apiClient = axios.create({
  baseURL: process.env.NEXT_PUBLIC_CAUSANT_API_URL || process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:8000',
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Always read fresh Supabase SSR session token per request.
// Never attach stale workspace_id cookies from a previous account.
apiClient.interceptors.request.use(
  async (config) => {
    try {
      const supabase = createClient();
      const { data: { session } } = await supabase.auth.getSession();
      const token = session?.access_token;
      if (token) {
        config.headers.Authorization = `Bearer ${token}`;
      }
    } catch {
      // Request proceeds without Authorization header if unauthenticated
    }
    return config;
  },
  (error) => Promise.reject(error)
);

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.code === 'ECONNABORTED' || error.message?.includes('timeout')) {
      console.error('[API Error] Request timed out. Verify backend is reachable.');
    } else if (error.response) {
      console.error(`[API Error] ${error.response.status} -`, error.response.data?.detail || error.response.statusText);
    } else {
      console.error('[API Error] Network or Setup Failure.');
    }
    return Promise.reject(error);
  }
);
