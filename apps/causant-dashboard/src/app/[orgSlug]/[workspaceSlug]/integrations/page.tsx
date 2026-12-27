'use client';

import React, { useState, useEffect } from 'react';
import { Activity, ShieldCheck, Server, AlertCircle, Bell, Webhook, Send } from 'lucide-react';
import { apiClient } from '@/lib/api';

export default function IntegrationsPage() {
  const [workspaceId, setWorkspaceId] = useState('');

  // Splunk HEC
  const [hecUrl, setHecUrl] = useState('');
  const [hecToken, setHecToken] = useState('');
  const [isEnabled, setIsEnabled] = useState(true);
  const [isTesting, setIsTesting] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{ type: 'error' | 'success'; text: string } | null>(null);

  // Slack & Generic Webhook
  const [slackWebhookUrl, setSlackWebhookUrl] = useState('');
  const [customWebhookUrl, setCustomWebhookUrl] = useState('');
  const [webhookSecret, setWebhookSecret] = useState('');
  const [notifyOnBlocked, setNotifyOnBlocked] = useState(true);
  const [notifyOnHitl, setNotifyOnHitl] = useState(true);
  const [isSavingWebhooks, setIsSavingWebhooks] = useState(false);
  const [isTestingWebhook, setIsTestingWebhook] = useState(false);
  const [webhookStatus, setWebhookStatus] = useState<{ type: 'error' | 'success'; text: string } | null>(null);

  useEffect(() => {
    const wsId =
      typeof document !== 'undefined'
        ? document.cookie.split('causant_workspace_id=')[1]?.split(';')[0]?.trim() || ''
        : '';
    setWorkspaceId(wsId);
    if (!wsId) return;

    apiClient
      .get(`/v1/integrations/${wsId}`)
      .then((res) => {
        const d = res.data || {};
        if (d.slack_webhook_url) setSlackWebhookUrl(d.slack_webhook_url);
        if (d.custom_webhook_url) setCustomWebhookUrl(d.custom_webhook_url);
        if (typeof d.notify_on_blocked === 'boolean') setNotifyOnBlocked(d.notify_on_blocked);
        if (typeof d.notify_on_hitl === 'boolean') setNotifyOnHitl(d.notify_on_hitl);
      })
      .catch(() => {});
  }, []);

  const handleSaveSplunk = async () => {
    if (!hecUrl || !hecToken) {
      setStatusMsg({ type: 'error', text: 'URL and Token are required.' });
      return;
    }
    setIsTesting(true);
    setStatusMsg(null);
    try {
      await apiClient.post(`/v1/integrations/${workspaceId}/splunk`, {
        splunk_hec_url: hecUrl,
        splunk_hec_token: hecToken,
        is_enabled: isEnabled,
      });
      setStatusMsg({ type: 'success', text: 'Splunk HEC verified and securely vaulted.' });
      setHecToken('');
    } catch (err: any) {
      setStatusMsg({ type: 'error', text: err?.response?.data?.detail || 'Integration failed.' });
    } finally {
      setIsTesting(false);
    }
  };

  const handleSaveWebhooks = async () => {
    if (!workspaceId) {
      setWebhookStatus({ type: 'error', text: 'No active workspace selected.' });
      return;
    }
    setIsSavingWebhooks(true);
    setWebhookStatus(null);
    try {
      await apiClient.post(`/v1/integrations/${workspaceId}`, {
        slack_webhook_url: slackWebhookUrl.trim() || null,
        custom_webhook_url: customWebhookUrl.trim() || null,
        webhook_secret: webhookSecret.trim() || null,
        notify_on_blocked: notifyOnBlocked,
        notify_on_hitl: notifyOnHitl,
      });
      setWebhookSecret('');
      setWebhookStatus({
        type: 'success',
        text: 'Slack & Generic Webhook settings encrypted at rest (AES-256-GCM) and saved.',
      });
    } catch (err: any) {
      setWebhookStatus({
        type: 'error',
        text: err?.response?.data?.detail || 'Failed to save webhook integrations.',
      });
    } finally {
      setIsSavingWebhooks(false);
    }
  };

  const handleTestWebhook = async () => {
    if (!workspaceId) {
      setWebhookStatus({ type: 'error', text: 'No active workspace selected.' });
      return;
    }
    setIsTestingWebhook(true);
    setWebhookStatus(null);
    try {
      await apiClient.post(`/v1/integrations/${workspaceId}/test`, {
        slack_webhook_url: slackWebhookUrl.trim() || null,
        custom_webhook_url: customWebhookUrl.trim() || null,
        webhook_secret: webhookSecret.trim() || null,
      });
      setWebhookStatus({ type: 'success', text: 'Test alert dispatched successfully.' });
    } catch (err: any) {
      setWebhookStatus({
        type: 'error',
        text: err?.response?.data?.detail || 'Test alert dispatch failed.',
      });
    } finally {
      setIsTestingWebhook(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-8 animate-in fade-in duration-500 font-sans">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
          <Server className="w-6 h-6 text-[#6366F1]" />
          SIEM, Alerting &amp; Log Forwarding
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          Receive authenticated Slack HITL alerts, signed webhook events, and SIEM logs encrypted at rest.
        </p>
      </div>

      {/* Slack Block Kit & Generic Webhook Card */}
      <div className="p-6 rounded-xl border border-[#1E2438] bg-[#0A0C14] space-y-6">
        <div className="flex items-center gap-3 border-b border-[#1E2438] pb-4">
          <div className="p-2 bg-indigo-500/10 rounded-lg">
            <Bell className="w-6 h-6 text-indigo-400" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white">Slack &amp; Generic Webhooks</h2>
            <p className="text-xs text-slate-400">
              Block Kit HITL step-up links &amp; HMAC-signed JSON security events
            </p>
          </div>
        </div>

        <div className="space-y-4">
          <div>
            <label className="block text-xs font-bold text-slate-400 mb-1">
              Slack Incoming Webhook URL (Block Kit Alerts)
            </label>
            <input
              type="url"
              placeholder="https://hooks.slack.com/services/T.../B.../..."
              value={slackWebhookUrl}
              onChange={(e) => setSlackWebhookUrl(e.target.value)}
              className="w-full bg-[#12151F] border border-[#1E2438] rounded-lg px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#6366F1]"
            />
          </div>

          <div>
            <label className="block text-xs font-bold text-slate-400 mb-1 flex items-center gap-1.5">
              <Webhook className="w-3.5 h-3.5 text-cyan-400" />
              Generic Webhook URL
            </label>
            <input
              type="url"
              placeholder="https://alerts.yourcompany.com/causant-events"
              value={customWebhookUrl}
              onChange={(e) => setCustomWebhookUrl(e.target.value)}
              className="w-full bg-[#12151F] border border-[#1E2438] rounded-lg px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#6366F1]"
            />
          </div>

          <div>
            <label className="block text-xs font-bold text-slate-400 mb-1">
              Webhook HMAC Signing Secret (optional — auto-generated if empty)
            </label>
            <input
              type="password"
              placeholder="Leave blank to keep existing or auto-generate"
              value={webhookSecret}
              onChange={(e) => setWebhookSecret(e.target.value)}
              className="w-full bg-[#12151F] border border-[#1E2438] rounded-lg px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#6366F1]"
            />
            <p className="text-[10px] text-slate-500 mt-1.5 flex items-center gap-1">
              <ShieldCheck className="w-3 h-3 text-emerald-500" />
              Webhook URLs and signing secrets are encrypted at rest with AES-256-GCM.
            </p>
          </div>

          <div className="flex flex-wrap gap-6 pt-1 text-xs text-slate-300">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={notifyOnBlocked}
                onChange={(e) => setNotifyOnBlocked(e.target.checked)}
                className="rounded border-[#1E2438]"
              />
              Notify on BLOCK verdicts
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={notifyOnHitl}
                onChange={(e) => setNotifyOnHitl(e.target.checked)}
                className="rounded border-[#1E2438]"
              />
              Notify on HITL step-up challenges
            </label>
          </div>

          {webhookStatus && (
            <div
              className={`p-3 rounded-lg text-xs font-medium flex items-center gap-2 ${
                webhookStatus.type === 'error'
                  ? 'bg-red-500/10 text-red-400 border border-red-500/20'
                  : 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
              }`}
            >
              {webhookStatus.type === 'error' ? (
                <AlertCircle className="w-4 h-4" />
              ) : (
                <ShieldCheck className="w-4 h-4" />
              )}
              {webhookStatus.text}
            </div>
          )}

          <div className="flex flex-wrap gap-3 pt-2">
            <button
              onClick={handleSaveWebhooks}
              disabled={isSavingWebhooks}
              className="px-6 py-2.5 rounded-lg bg-[#6366F1] hover:bg-[#4F46E5] disabled:opacity-50 text-sm font-bold text-white transition-all"
            >
              {isSavingWebhooks ? 'Encrypting & Saving...' : 'Save Webhooks'}
            </button>
            <button
              onClick={handleTestWebhook}
              disabled={isTestingWebhook}
              className="px-5 py-2.5 rounded-lg bg-[#12151F] hover:bg-[#1E2438] border border-[#1E2438] disabled:opacity-50 text-sm font-semibold text-cyan-300 transition-all flex items-center gap-2"
            >
              <Send className="w-4 h-4" />
              {isTestingWebhook ? 'Sending Test Alert...' : 'Send Test Alert'}
            </button>
          </div>
        </div>
      </div>

      {/* Splunk Enterprise HEC Card */}
      <div className="p-6 rounded-xl border border-[#1E2438] bg-[#0A0C14] space-y-6">
        <div className="flex items-center justify-between border-b border-[#1E2438] pb-4">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-orange-500/10 rounded-lg">
              <Activity className="w-6 h-6 text-orange-500" />
            </div>
            <div>
              <h2 className="text-lg font-bold text-white">Splunk Enterprise</h2>
              <p className="text-xs text-slate-400">Forward JSON events via HTTP Event Collector (HEC)</p>
            </div>
          </div>
          <label className="relative inline-flex items-center cursor-pointer">
            <input
              type="checkbox"
              className="sr-only peer"
              checked={isEnabled}
              onChange={() => setIsEnabled(!isEnabled)}
            />
            <div className="w-11 h-6 bg-[#1E2438] peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-[#10B981]"></div>
          </label>
        </div>

        <div className="space-y-4">
          <div>
            <label className="block text-xs font-bold text-slate-400 mb-1">Splunk HEC URL</label>
            <input
              type="text"
              placeholder="https://http-inputs-acme.splunkcloud.com/services/collector/event"
              value={hecUrl}
              onChange={(e) => setHecUrl(e.target.value)}
              className="w-full bg-[#12151F] border border-[#1E2438] rounded-lg px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#6366F1]"
              disabled={!isEnabled}
            />
          </div>

          <div>
            <label className="block text-xs font-bold text-slate-400 mb-1">HEC Token</label>
            <input
              type="password"
              placeholder="00000000-0000-0000-0000-000000000000"
              value={hecToken}
              onChange={(e) => setHecToken(e.target.value)}
              className="w-full bg-[#12151F] border border-[#1E2438] rounded-lg px-4 py-2.5 text-sm text-white focus:outline-none focus:border-[#6366F1]"
              disabled={!isEnabled}
            />
            <p className="text-[10px] text-slate-500 mt-1.5 flex items-center gap-1">
              <ShieldCheck className="w-3 h-3 text-emerald-500" />
              Token will be encrypted at rest using AES-256-GCM.
            </p>
          </div>

          {statusMsg && (
            <div
              className={`p-3 rounded-lg text-xs font-medium flex items-center gap-2 ${
                statusMsg.type === 'error'
                  ? 'bg-red-500/10 text-red-400 border border-red-500/20'
                  : 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
              }`}
            >
              {statusMsg.type === 'error' ? (
                <AlertCircle className="w-4 h-4" />
              ) : (
                <ShieldCheck className="w-4 h-4" />
              )}
              {statusMsg.text}
            </div>
          )}

          <div className="pt-4">
            <button
              onClick={handleSaveSplunk}
              disabled={isTesting || !isEnabled}
              className="px-6 py-2.5 rounded-lg bg-[#6366F1] hover:bg-[#4F46E5] disabled:opacity-50 text-sm font-bold text-white transition-all w-full md:w-auto"
            >
              {isTesting ? 'Sending Ping & Vaulting...' : 'Test Connection & Save'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
