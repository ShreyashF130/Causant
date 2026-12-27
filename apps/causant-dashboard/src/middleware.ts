// apps/causant-dashboard/src/middleware.ts
import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { createServerClient } from '@supabase/ssr';

const ENABLE_CLOUD_CONSOLE = process.env.NEXT_PUBLIC_ENABLE_CLOUD_CONSOLE === 'true';

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  // 1. Zero-overhead public product routes (never invoke Supabase SSR network calls)
  if (
    pathname === '/' ||
    pathname === '/demo' ||
    pathname.startsWith('/demo/') ||
    pathname === '/docs' ||
    pathname.startsWith('/docs/')
  ) {
    return NextResponse.next();
  }

  // 2. Phase 1 Vercel launch: quarantine legacy multi-tenant cloud console routes to /demo
  //    unless NEXT_PUBLIC_ENABLE_CLOUD_CONSOLE === "true". Legacy files remain intact for Phase 2.
  if (!ENABLE_CLOUD_CONSOLE) {
    if (pathname.startsWith('/api/')) {
      return NextResponse.next();
    }
    return NextResponse.redirect(new URL('/demo', request.url));
  }

  // 3. Full Cloud Console auth mode (Phase 2)
  if (pathname.includes('/undefined')) {
    return NextResponse.redirect(new URL('/login', request.url));
  }

  let response = NextResponse.next({
    request: {
      headers: request.headers,
    },
  });

  const isPublicRoute =
    pathname.startsWith('/login') ||
    pathname.startsWith('/signup') ||
    pathname.startsWith('/accept') ||
    pathname.startsWith('/invites') ||
    pathname.startsWith('/auth/callback') ||
    pathname.startsWith('/api/auth');

  const withRefreshedCookies = (redirectRes: NextResponse) => {
    response.cookies.getAll().forEach((c) => {
      redirectRes.cookies.set(c);
    });
    return redirectRes;
  };

  let user: any = null;

  try {
    const supabase = createServerClient(
      process.env.NEXT_PUBLIC_SUPABASE_URL!,
      process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
      {
        cookies: {
          getAll() {
            return request.cookies.getAll();
          },
          setAll(cookiesToSet) {
            cookiesToSet.forEach(({ name, value }) => request.cookies.set(name, value));
            response = NextResponse.next({
              request: {
                headers: request.headers,
              },
            });
            cookiesToSet.forEach(({ name, value, options }) =>
              response.cookies.set(name, value, options)
            );
          },
        },
      }
    );

    const { data, error } = await supabase.auth.getUser();
    if (!error && data?.user) {
      user = data.user;
    }
  } catch {
    user = null;
  }

  if (!user) {
    if (!isPublicRoute) {
      return withRefreshedCookies(NextResponse.redirect(new URL('/login', request.url)));
    }
    return response;
  }

  if (pathname === '/login' || pathname === '/signup') {
    return withRefreshedCookies(NextResponse.redirect(new URL('/onboarding', request.url)));
  }

  return response;
}

export const config = {
  matcher: [
    '/((?!_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp)$).*)',
  ],
};
