'use client';

import React, { useState, useEffect } from 'react';
import { 
  CreditCard, 
  Zap, 
  CheckCircle2, 
  AlertTriangle, 
  Loader2, 
  TrendingUp, 
  ShieldCheck 
} from 'lucide-react';
import { apiClient } from '@/lib/api';

interface UsageData {
  plan_type: string;
  events_this_month: number;
  event_limit: number | null;
  is_exhausted: boolean;
  billing_period_start: string;
}

export default function BillingSettingsPage() {
  const [usage, setUsage] = useState<UsageData | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isCheckoutLoading, setIsCheckoutLoading] = useState(false);

  useEffect(() => {
    const fetchUsage = async () => {
      try {
        const workspaceId = document.cookie.split('causant_workspace_id=')[1]?.split(';')[0];
        if (!workspaceId) return;
        
        const res = await apiClient.get(`/v1/billing/usage/${workspaceId}`);
        setUsage(res.data);
      } catch (err) {
        console.error("Failed to load billing usage", err);
      } finally {
        setIsLoading(false);
      }
    };
    fetchUsage();
  }, []);

  const handleUpgrade = async () => {
    setIsCheckoutLoading(true);
    try {
      const workspaceId = document.cookie.split('causant_workspace_id=')[1]?.split(';')[0];
      const res = await apiClient.post(`/v1/billing/checkout/${workspaceId}`, {
        success_url: window.location.origin + window.location.pathname + '?checkout=success',
        cancel_url: window.location.origin + window.location.pathname + '?checkout=canceled'
      });
      
      // Redirect to Stripe Checkout
      window.location.href = res.data.checkout_url;
    } catch (err) {
      alert("Failed to initialize secure checkout. Please try again.");
      setIsCheckoutLoading(false);
    }
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <Loader2 className="w-8 h-8 animate-spin text-[#6366F1]" />
      </div>
    );
  }

  const isPro = usage?.plan_type === 'PRO' || usage?.plan_type === 'ENTERPRISE';
  const limit = usage?.event_limit || 10000;
  const consumed = usage?.events_this_month || 0;
  const percentage = isPro ? 0 : Math.min((consumed / limit) * 100, 100);
  const isNearLimit = percentage >= 85;

  return (
    <div className="space-y-8 animate-in fade-in duration-500 max-w-5xl">
      
      {/* 1. Usage Metering */}
      <div className="p-6 rounded-xl border border-[#1E2438] bg-[#0A0C14] space-y-6">
        <div>
          <h2 className="text-base font-bold text-white flex items-center gap-2">
            <TrendingUp className="w-4 h-4 text-[#06B6D4]" />
            Telemetry Consumption
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Usage resets on the 1st of every calendar month. Current cycle started:{' '}
            {new Date(usage?.billing_period_start || Date.now()).toLocaleDateString()}.
          </p>
        </div>

        <div className="space-y-3">
          <div className="flex justify-between text-sm font-bold">
            <span className="text-slate-300">Swarm Events Ingested</span>
            <span className="text-white font-mono">
              {consumed.toLocaleString()} {isPro ? '' : `/ ${limit.toLocaleString()}`}
            </span>
          </div>
          
          {/* Progress Bar */}
          <div className="h-3 w-full bg-[#12151F] rounded-full overflow-hidden border border-[#1E2438]">
            {isPro ? (
              <div className="h-full bg-gradient-to-r from-emerald-500 to-teal-400 w-full" />
            ) : (
              <div 
                className={`h-full transition-all duration-1000 ${
                  percentage >= 100 ? 'bg-rose-500' : isNearLimit ? 'bg-amber-500' : 'bg-[#6366F1]'
                }`}
                style={{ width: `${percentage}%` }}
              />
            )}
          </div>

          {/* Warning Banner */}
          {!isPro && isNearLimit && (
            <div className={`p-3 rounded-lg flex items-start gap-3 mt-4 border ${
              percentage >= 100 ? 'bg-rose-500/10 border-rose-500/20 text-rose-400' : 'bg-amber-500/10 border-amber-500/20 text-amber-400'
            }`}>
              <AlertTriangle className="w-5 h-5 shrink-0" />
              <div className="text-xs leading-relaxed">
                <strong className="block font-bold mb-0.5">
                  {percentage >= 100 ? 'Free Tier Exhausted' : 'Approaching Free Tier Limit'}
                </strong>
                {percentage >= 100 
                  ? 'Your agent swarms are no longer being actively monitored. Telemetry ingestion is paused until the next billing cycle.' 
                  : 'You have consumed over 85% of your free tier event allowance. Upgrade to Pro to prevent a lapse in threat monitoring.'}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* 2. Subscription Management */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        
        {/* Free Tier Card */}
        <div className={`p-6 rounded-xl border ${!isPro ? 'border-[#6366F1] shadow-[0_0_20px_rgba(99,102,241,0.1)]' : 'border-[#1E2438] opacity-50'} bg-[#0A0C14] flex flex-col`}>
          <div className="flex-1">
            <h3 className="text-lg font-bold text-white mb-2">Developer Tier</h3>
            <div className="text-3xl font-bold text-white mb-4">$0 <span className="text-sm font-normal text-slate-500">/ month</span></div>
            <ul className="space-y-3 text-sm text-slate-300">
              <li className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-emerald-500" /> 10,000 telemetry events/mo</li>
              <li className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-emerald-500" /> Default ONNX Model Execution</li>
              <li className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-emerald-500" /> 3-Day Threat Retention</li>
            </ul>
          </div>
          {!isPro && (
            <div className="mt-6 pt-4 border-t border-[#1E2438]">
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-[#6366F1]/10 text-[#6366F1] text-xs font-bold border border-[#6366F1]/20">
                <Zap className="w-3.5 h-3.5" /> Active Plan
              </span>
            </div>
          )}
        </div>

        {/* Pro Tier Card */}
        <div className={`p-6 rounded-xl border ${isPro ? 'border-emerald-500 shadow-[0_0_20px_rgba(16,185,129,0.1)]' : 'border-[#1E2438]'} bg-gradient-to-b from-[#0A0C14] to-[#12151F] flex flex-col relative overflow-hidden`}>
          {!isPro && (
            <div className="absolute top-0 right-0 bg-[#6366F1] text-white text-[10px] font-bold px-3 py-1 rounded-bl-lg uppercase tracking-wider">
              Recommended
            </div>
          )}
          
          <div className="flex-1">
            <h3 className="text-lg font-bold text-white mb-2">Enterprise Pro</h3>
            <div className="text-3xl font-bold text-white mb-4">$299 <span className="text-sm font-normal text-slate-500">/ month</span></div>
            <ul className="space-y-3 text-sm text-slate-300">
              <li className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-[#6366F1]" /> Unlimited Telemetry Events</li>
              <li className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-[#6366F1]" /> Bring Your Own Model (BYOM) Vault</li>
              <li className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-[#6366F1]" /> Splunk & Datadog Integration</li>
              <li className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-[#6366F1]" /> 30-Day Threat Trace Retention</li>
            </ul>
          </div>
          
          <div className="mt-6 pt-4 border-t border-[#1E2438]">
            {isPro ? (
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-emerald-500/10 text-emerald-400 text-xs font-bold border border-emerald-500/20">
                <ShieldCheck className="w-3.5 h-3.5" /> Active Plan
              </span>
            ) : (
              <button
                onClick={handleUpgrade}
                disabled={isCheckoutLoading}
                className="w-full py-2.5 rounded-lg bg-white hover:bg-slate-200 text-black text-sm font-bold transition-all flex items-center justify-center gap-2 disabled:opacity-50"
              >
                {isCheckoutLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <CreditCard className="w-4 h-4" />}
                Upgrade to Pro
              </button>
            )}
          </div>
        </div>

      </div>
    </div>
  );
}