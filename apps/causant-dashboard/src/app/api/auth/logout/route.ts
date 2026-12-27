// apps/causant-dashboard/src/app/api/auth/logout/route.ts
import { NextResponse } from 'next/server';
import { cookies } from 'next/headers';
import { createServerClient } from '@supabase/ssr';

export async function POST() {
  const cookieStore = await cookies();

  // 1. Initialize Supabase Server Client with cookie handling
  const supabase = createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
    {
      cookies: {
        getAll() {
          return cookieStore.getAll();
        },
        setAll(cookiesToSet) {
          try {
            cookiesToSet.forEach(({ name, value, options }) => {
              cookieStore.set(name, value, options);
            });
          } catch {
            // Ignored if called during response construction
          }
        },
      },
    }
  );

  // 2. Call Supabase server-side signOut
  try {
    await supabase.auth.signOut();
  } catch (err) {
    console.error('Supabase server signOut error:', err);
  }

  // 3. Construct response and explicitly clear all auth and tenant cookies
  const response = NextResponse.json(
    { success: true, message: 'Logged out successfully' },
    { status: 200 }
  );

  // Explicitly wipe known auth & tenant cookies
  const explicitCookies = [
    'sb-access-token',
    'sb-refresh-token',
    'causant_token',
    'causant_org_slug',
    'causant_workspace_slug',
    'causant_org_id',
    'causant_workspace_id',
  ];

  for (const name of explicitCookies) {
    response.cookies.set(name, '', {
      path: '/',
      maxAge: 0,
      expires: new Date(0),
    });
  }

  // Scan and clear all Supabase project-specific cookies (e.g., sb-<ref>-auth-token, chunked cookies)
  const allCookies = cookieStore.getAll();
  for (const cookie of allCookies) {
    if (cookie.name.startsWith('sb-') || cookie.name.startsWith('causant_')) {
      response.cookies.set(cookie.name, '', {
        path: '/',
        maxAge: 0,
        expires: new Date(0),
      });
    }
  }

  return response;
}

export async function GET(request: Request) {
  // Support GET request for direct navigation fallback with redirect to /login
  const cookieStore = await cookies();

  const supabase = createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
    {
      cookies: {
        getAll() {
          return cookieStore.getAll();
        },
        setAll(cookiesToSet) {
          try {
            cookiesToSet.forEach(({ name, value, options }) => {
              cookieStore.set(name, value, options);
            });
          } catch {}
        },
      },
    }
  );

  try {
    await supabase.auth.signOut();
  } catch (err) {
    console.error('Supabase server signOut error:', err);
  }

  const response = NextResponse.redirect(new URL('/login', request.url));

  const allCookies = cookieStore.getAll();
  for (const cookie of allCookies) {
    if (cookie.name.startsWith('sb-') || cookie.name.startsWith('causant_')) {
      response.cookies.set(cookie.name, '', {
        path: '/',
        maxAge: 0,
        expires: new Date(0),
      });
    }
  }

  const explicitCookies = [
    'sb-access-token',
    'sb-refresh-token',
    'causant_token',
    'causant_org_slug',
    'causant_workspace_slug',
    'causant_org_id',
    'causant_workspace_id',
  ];

  for (const name of explicitCookies) {
    response.cookies.set(name, '', {
      path: '/',
      maxAge: 0,
      expires: new Date(0),
    });
  }

  return response;
}
