// "use client";

// import React, { useState } from "react";
// import { useRouter } from "next/navigation";
// import Link from "next/link";
// import { createClient } from "@/lib/supabase/client";

// interface AuthFormProps {
//   mode: "login" | "signup";
// }

// export function AuthForm({ mode }: AuthFormProps) {
//   const router = useRouter();
//   const supabase = createClient();

//   const [email, setEmail] = useState("");
//   const [password, setPassword] = useState("");
//   const [orgName, setOrgName] = useState("");
//   const [loading, setLoading] = useState(false);
//   const [errorMsg, setErrorMsg] = useState<string | null>(null);

//   const handleOAuthSignIn = async (provider: "github" | "google") => {
//     try {
//       setLoading(true);
//       setErrorMsg(null);
//       const { error } = await supabase.auth.signInWithOAuth({
//         provider,
//         options: {
//           redirectTo: `${window.location.origin}/auth/callback`,
//         },
//       });
//       if (error) throw error;
//     } catch (err: any) {
//       setErrorMsg(err.message || "Failed to initiate single sign-on.");
//       setLoading(false);
//     }
//   };

//   const handleEmailAuth = async (e: React.FormEvent) => {
//     e.preventDefault();
//     setLoading(true);
//     setErrorMsg(null);

//     try {
//       if (mode === "signup") {
//         const { data, error } = await supabase.auth.signUp({
//           email,
//           password,
//           options: {
//             data: {
//               organization_name: orgName,
//             },
//           },
//         });
//         if (error) throw error;
//         router.push("/dashboard");
//       } else {
//         const { error } = await supabase.auth.signInWithPassword({
//           email,
//           password,
//         });
//         if (error) throw error;
//         router.push("/dashboard");
//       }
//     } catch (err: any) {
//       setErrorMsg(err.message || "Authentication failed. Please verify credentials.");
//     } finally {
//       setLoading(false);
//     }
//   };

//   return (
//     <div className="w-full max-w-md p-8 rounded-2xl bg-white/70 dark:bg-causant-surface/80 backdrop-blur-xl border border-slate-200 dark:border-causant-border shadow-2xl shadow-causant-primary/5">
//       {/* Header */}
//       <div className="mb-8">
//         <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
//           {mode === "login" ? "Welcome back to Causant" : "Create your security workspace"}
//         </h1>
//         <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
//           {mode === "login"
//             ? "Enter your credentials to access the CISO console."
//             : "Deploy real-time runtime guardrails and sub-15ms taint tracking."}
//         </p>
//       </div>

//       {/* Error Alert */}
//       {errorMsg && (
//         <div className="mb-6 p-3.5 rounded-lg bg-causant-threat/10 border border-causant-threat/30 text-causant-threat text-sm flex items-center gap-2">
//           <svg className="w-4 h-4 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
//             <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
//           </svg>
//           <span>{errorMsg}</span>
//         </div>
//       )}

//       {/* OAuth Buttons */}
//       <div className="grid grid-cols-2 gap-3 mb-6">
//         <button
//           type="button"
//           onClick={() => handleOAuthSignIn("github")}
//           disabled={loading}
//           className="flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-slate-100 dark:bg-causant-surface-subtle hover:bg-slate-200 dark:hover:bg-causant-surface-hover border border-slate-200 dark:border-causant-border text-sm font-medium text-slate-800 dark:text-slate-200 transition-colors disabled:opacity-50"
//         >
//           <svg className="w-4 h-4" fill="currentColor" viewBox="0 0 24 24">
//             <path fillRule="evenodd" clipRule="evenodd" d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z" />
//           </svg>
//           GitHub
//         </button>
//         <button
//           type="button"
//           onClick={() => handleOAuthSignIn("google")}
//           disabled={loading}
//           className="flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-slate-100 dark:bg-causant-surface-subtle hover:bg-slate-200 dark:hover:bg-causant-surface-hover border border-slate-200 dark:border-causant-border text-sm font-medium text-slate-800 dark:text-slate-200 transition-colors disabled:opacity-50"
//         >
//           <svg className="w-4 h-4" viewBox="0 0 24 24">
//             <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" />
//             <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" />
//             <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l2.85-2.22.81-.63z" />
//             <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84c.87-2.6 3.3-4.52 6.16-4.52z" />
//           </svg>
//           Google
//         </button>
//       </div>

//       <div className="relative flex items-center justify-center mb-6">
//         <div className="border-t border-slate-200 dark:border-causant-border w-full" />
//         <span className="bg-white dark:bg-causant-surface px-3 text-xs uppercase tracking-wider text-slate-500 font-mono">
//           or continue with email
//         </span>
//       </div>

//       {/* Form */}
//       <form onSubmit={handleEmailAuth} className="space-y-4">
//         {mode === "signup" && (
//           <div>
//             <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">
//               Organization Name
//             </label>
//             <input
//               type="text"
//               required
//               placeholder="Acme Corp / SecOps"
//               value={orgName}
//               onChange={(e) => setOrgName(e.target.value)}
//               className="w-full px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-causant-surface-subtle border border-slate-200 dark:border-causant-border text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-causant-primary/50 focus:border-causant-primary transition-all text-sm"
//             />
//           </div>
//         )}

//         <div>
//           <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">
//             Work Email
//           </label>
//           <input
//             type="email"
//             required
//             placeholder="ciso@enterprise.com"
//             value={email}
//             onChange={(e) => setEmail(e.target.value)}
//             className="w-full px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-causant-surface-subtle border border-slate-200 dark:border-causant-border text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-causant-primary/50 focus:border-causant-primary transition-all text-sm"
//           />
//         </div>

//         <div>
//           <div className="flex items-center justify-between mb-1.5">
//             <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider">
//               Password
//             </label>
//             {mode === "login" && (
//               <Link href="/forgot-password" className="text-xs text-causant-primary-light hover:underline">
//                 Forgot password?
//               </Link>
//             )}
//           </div>
//           <input
//             type="password"
//             required
//             minLength={8}
//             placeholder="••••••••••••"
//             value={password}
//             onChange={(e) => setPassword(e.target.value)}
//             className="w-full px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-causant-surface-subtle border border-slate-200 dark:border-causant-border text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-causant-primary/50 focus:border-causant-primary transition-all text-sm"
//           />
//         </div>

//         <button
//           type="submit"
//           disabled={loading}
//           className="w-full mt-2 py-3 px-4 rounded-lg bg-gradient-to-r from-causant-primary to-causant-accent hover:from-causant-primary-hover hover:to-causant-accent-hover text-white font-medium text-sm transition-all duration-200 shadow-indigo-glow flex items-center justify-center gap-2 disabled:opacity-50"
//         >
//           {loading ? (
//             <svg className="animate-spin h-4 w-4 text-white" fill="none" viewBox="0 0 24 24">
//               <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
//               <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
//             </svg>
//           ) : mode === "login" ? (
//             "Authenticate Workspace"
//           ) : (
//             "Deploy Guardrails"
//           )}
//         </button>
//       </form>

//       {/* Footer link */}
//       <div className="mt-6 text-center text-xs text-slate-500 dark:text-slate-400">
//         {mode === "login" ? (
//           <>
//             Need an enterprise account?{" "}
//             <Link href="/signup" className="text-causant-primary-light font-semibold hover:underline">
//               Create workspace
//             </Link>
//           </>
//         ) : (
//           <>
//             Already have an active workspace?{" "}
//             <Link href="/login" className="text-causant-primary-light font-semibold hover:underline">
//               Sign in
//             </Link>
//           </>
//         )}
//       </div>
//     </div>
//   );
// }




"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { createClient } from "@/lib/supabase/client";
import { apiClient } from "@/lib/api";

export function AuthForm({ mode }: { mode: "login" | "signup" }) {
  const router = useRouter();
  const supabase = createClient();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState<{ text: string; type: "error" | "success" } | null>(null);

  const resolveAndRedirect = async (accessToken?: string) => {
    const res = await apiClient.get("/v1/organization/my-workspaces", {
      headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : undefined,
    });
    const list = Array.isArray(res.data) ? res.data : (res.data?.workspaces || []);
    if (list.length === 0) {
      router.push("/onboarding");
      return;
    }
    const first = list[0];
    const orgSlug = first?.org_slug || first?.organization_slug;
    const wsSlug = first?.workspace_slug || first?.slug;
    if (orgSlug && wsSlug) {
      router.push(`/${orgSlug}/${wsSlug}/dashboard`);
      return;
    }
    throw new Error("Workspace metadata is incomplete. Please contact support.");
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setMessage(null);

    try {
      if (mode === "signup") {
        const { data, error } = await supabase.auth.signUp({ email, password });
        if (error) throw error;
        if (data?.session?.access_token) {
          router.push("/onboarding");
        } else {
          setMessage({ text: "Account created! Verify your email, then sign in to create your workspace.", type: "success" });
        }
      } else {
        const { data, error } = await supabase.auth.signInWithPassword({ email, password });
        if (error) throw error;
        await resolveAndRedirect(data?.session?.access_token);
      }
    } catch (err: any) {
      const detail = err?.response?.data?.detail || err?.message || "Authentication failed. Please try again.";
      setMessage({ text: detail, type: "error" });
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="w-full max-w-md p-8 rounded-2xl bg-causant-surface/80 backdrop-blur-xl border border-causant-border shadow-2xl shadow-causant-primary/5">
      <div className="mb-8">
        <h1 className="text-2xl font-bold tracking-tight text-white">
          {mode === "login" ? "Access Causant" : "Create Workspace"}
        </h1>
      </div>

      {message && (
        <div className={`mb-6 p-3.5 rounded-lg text-sm border ${
          message.type === "error" 
            ? "bg-causant-threat/10 border-causant-threat/30 text-causant-threat" 
            : "bg-causant-clean/10 border-causant-clean/30 text-causant-clean"
        }`}>
          {message.text}
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
            Email
          </label>
          <input
            type="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="w-full px-3.5 py-2.5 rounded-lg bg-causant-void border border-causant-border text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-causant-primary/50 transition-all text-sm"
            placeholder="ciso@enterprise.com"
          />
        </div>

        <div>
          <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
            Password
          </label>
          <input
            type="password"
            required
            minLength={6}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full px-3.5 py-2.5 rounded-lg bg-causant-void border border-causant-border text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-causant-primary/50 transition-all text-sm"
            placeholder="••••••••"
          />
        </div>

        <button
          type="submit"
          disabled={loading}
          className="w-full mt-2 py-3 px-4 rounded-lg bg-causant-primary hover:bg-causant-primary-hover text-white font-medium text-sm transition-all shadow-indigo-glow disabled:opacity-50"
        >
          {loading ? "Processing..." : mode === "login" ? "Sign In" : "Sign Up"}
        </button>
      </form>

      <div className="mt-6 text-center text-xs text-slate-400">
        {mode === "login" ? (
          <Link href="/signup" className="text-causant-accent hover:underline">Don't have an account? Sign up</Link>
        ) : (
          <Link href="/login" className="text-causant-accent hover:underline">Already have an account? Sign in</Link>
        )}
      </div>
    </div>
  );
}