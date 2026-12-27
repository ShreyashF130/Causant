// apps/causant-dashboard/src/app/(dashboard)/[org_slug]/[workspace_slug]/settings/page.tsx
'use client';

import React, { useState, useEffect, useMemo, use } from 'react';
import {
  Copy,
  Check,
  Database,
  TerminalSquare,
  AlertTriangle,
  RefreshCw,
  ShieldCheck,
  Loader2,
  Server,
  Layers,
  Cpu,
  MessageSquare,
  Activity,
  Key,
  Lock,
  Send,
  HelpCircle,
  CheckCircle2,
  XCircle,
  Info,
  ExternalLink,
  ChevronRight,
  ShieldAlert,
  Zap,
} from 'lucide-react';
import { apiClient } from '@/lib/api';
import { resolveWorkspaceContext } from '@/lib/workspace-context';

export default function GeneralSettingsPage({
  params,
}: {
  params: Promise<{ org_slug?: string; orgSlug?: string; workspace_slug?: string; workspaceSlug?: string }>;
}) {
  const resolved = use(params);
  const org_slug = resolved?.orgSlug || resolved?.org_slug || 'friend-test';
  const workspace_slug = resolved?.workspaceSlug || resolved?.workspace_slug || 'prod';

  const [cookieWsId, setCookieWsId] = useState<string>('');

  useEffect(() => {
    if (typeof document !== 'undefined') {
      const c = document.cookie.split('causant_workspace_id=')[1]?.split(';')[0]?.trim();
      if (c) setCookieWsId(c);
    }
  }, []);

  const wsContext = useMemo(() => {
    return resolveWorkspaceContext(org_slug, workspace_slug, cookieWsId);
  }, [org_slug, workspace_slug, cookieWsId]);

  const workspaceId = wsContext.workspaceId;

  const [workspaceName, setWorkspaceName] = useState<string>('Production Environment');
  const [planType, setPlanType] = useState<string>('ENTERPRISE');
  const [retentionDays, setRetentionDays] = useState<number>(30);
  const [copiedId, setCopiedId] = useState(false);
  const [copiedSnippet, setCopiedSnippet] = useState(false);
  const [copiedOtelSnippet, setCopiedOtelSnippet] = useState(false);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [statusMessage, setStatusMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Tab State
  const [deployTab, setDeployTab] = useState<'proxy' | 'rag' | 'sdk'>('sdk');
  const [integrationTab, setIntegrationTab] = useState<'slack' | 'datadog' | 'webhook'>('slack');

  // Integrations State
  const [slackWebhookUrl, setSlackWebhookUrl] = useState<string>('');
  const [customWebhookUrl, setCustomWebhookUrl] = useState<string>('');
  const [webhookSecret, setWebhookSecret] = useState<string>('csnt_whsec_7f9c144d2849');
  const [notifyOnBlocked, setNotifyOnBlocked] = useState<boolean>(true);
  const [notifyOnHitl, setNotifyOnHitl] = useState<boolean>(true);
  const [datadogJsonEnabled, setDatadogJsonEnabled] = useState<boolean>(true);

  // Testing State
  const [isTestingSlack, setIsTestingSlack] = useState(false);
  const [slackTestResult, setSlackTestResult] = useState<any>(null);
  const [isTestingWebhook, setIsTestingWebhook] = useState(false);
  const [webhookTestResult, setWebhookTestResult] = useState<any>(null);

  // Tooltip & Guide toggle
  const [showSlackGuide, setShowSlackGuide] = useState(false);

  // Load existing integration settings from Causant Cloud
  useEffect(() => {
    if (!workspaceId) return;

    const fetchIntegrations = async () => {
      try {
        const res = await apiClient.get(`/api/v1/workspaces/${workspaceId}/integrations`, {
          headers: { 'x-causant-workspace-id': workspaceId },
        });
        if (res.data) {
          if (res.data.slack_webhook_url !== undefined) setSlackWebhookUrl(res.data.slack_webhook_url || '');
          if (res.data.custom_webhook_url !== undefined) setCustomWebhookUrl(res.data.custom_webhook_url || '');
          if (res.data.webhook_secret) setWebhookSecret(res.data.webhook_secret);
          if (res.data.notify_on_blocked !== undefined) setNotifyOnBlocked(Boolean(res.data.notify_on_blocked));
          if (res.data.notify_on_hitl !== undefined) setNotifyOnHitl(Boolean(res.data.notify_on_hitl));
          if (res.data.datadog_json_enabled !== undefined) setDatadogJsonEnabled(Boolean(res.data.datadog_json_enabled));
        }
      } catch (err) {
        // Fallback gracefully to default state
      }
    };

    fetchIntegrations();
  }, [workspaceId]);

  const handleCopyId = () => {
    navigator.clipboard.writeText(workspaceId);
    setCopiedId(true);
    setTimeout(() => setCopiedId(false), 2000);
  };

  const handleCopySecret = () => {
    navigator.clipboard.writeText(webhookSecret);
    setCopiedSecret(true);
    setTimeout(() => setCopiedSecret(false), 2000);
  };

  const handleRegenerateSecret = () => {
    const randomHex = Array.from(crypto.getRandomValues(new Uint8Array(12)))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    setWebhookSecret(`csnt_whsec_${randomHex}`);
  };

  const proxySnippet = `# Docker Compose for In-VPC Reverse Proxy (Zero Code Modification)
version: '3.8'
services:
  causant-mcp-proxy:
    image: ghcr.io/causant/in-vpc-proxy:latest
    environment:
      - CAUSANT_API_KEY=cau_live_your_key_here
      - UPSTREAM_MCP_SERVER_URL=http://internal-stripe-mcp:3000
      - CAUSANT_GATEWAY_URL=http://127.0.0.1:8000/v1
    ports:
      - "8080:8080"
    restart: always`;

  const ragSnippet = `# Python Shift-Left RAG Vector Hook (LangChain / Pinecone)
from causant.client import CausantClient
from langchain_community.vectorstores import Pinecone

causant = CausantClient(api_key="cau_live_your_key_here")

# Wrap your existing vector database store in 1 line
raw_store = Pinecone.from_existing_index("customer-kb")
secured_store = causant.instrument_rag(raw_store)

# Clean documents retrieved; tainted chunks dropped at DB hardware level
clean_context = secured_store.similarity_search("What is the account balance?")`;

  const sdkSnippet = `# Python Zero-Sidecar In-Process Enforcement (LangGraph / Swarm / CrewAI)
from causant.neurotaint.topology import protect_agent

# Pass your compiled agent graph or entry point directly
# Automatically enforces Step-0 intent closures, MCP safety, and schema-agnostic sink isolation!
secured_agent = protect_agent(agent_workflow, workspace_id="${workspaceId}")

# Run your agent normally:
result = secured_agent.invoke({"messages": [...]})`;

  const otelSnippet = `# .env Configuration for Zero-URL Telemetry Auto-Enrichment
CAUSANT_LOG_FORMAT=json
CAUSANT_OTEL_ENABLED=true
CAUSANT_WORKSPACE_ID=${workspaceId}
CAUSANT_CLOUD_URL=http://127.0.0.1:8000`;

  const activeSnippet = deployTab === 'proxy' ? proxySnippet : deployTab === 'rag' ? ragSnippet : sdkSnippet;

  const handleCopySnippet = () => {
    navigator.clipboard.writeText(activeSnippet);
    setCopiedSnippet(true);
    setTimeout(() => setCopiedSnippet(false), 2000);
  };

  const handleCopyOtelSnippet = () => {
    navigator.clipboard.writeText(otelSnippet);
    setCopiedOtelSnippet(true);
    setTimeout(() => setCopiedOtelSnippet(false), 2000);
  };

  // Save Integrations Config to causant-cloud
  const handleSaveIntegrations = async () => {
    setIsSaving(true);
    setStatusMessage(null);
    try {
      const payload = {
        slack_webhook_url: slackWebhookUrl.trim(),
        custom_webhook_url: customWebhookUrl.trim(),
        webhook_secret: webhookSecret.trim(),
        notify_on_blocked: notifyOnBlocked,
        notify_on_hitl: notifyOnHitl,
        datadog_json_enabled: datadogJsonEnabled,
      };

      await apiClient.post(`/api/v1/workspaces/${workspaceId}/integrations`, payload, {
        headers: { 'x-causant-workspace-id': workspaceId },
      });

      setStatusMessage({
        type: 'success',
        text: 'Enterprise integrations saved and live in Causant Cloud.',
      });
      setTimeout(() => setStatusMessage(null), 4000);
    } catch (err: any) {
      setStatusMessage({
        type: 'error',
        text: `Failed to save integrations: ${err.message || 'Network error'}`,
      });
    } finally {
      setIsSaving(false);
    }
  };

  // Trigger Live Test Alert to Slack
  const handleTestSlack = async () => {
    setIsTestingSlack(true);
    setSlackTestResult(null);
    try {
      // First save the current URL if entered
      if (slackWebhookUrl.trim()) {
        await apiClient.post(
          `/api/v1/workspaces/${workspaceId}/integrations`,
          {
            slack_webhook_url: slackWebhookUrl.trim(),
            notify_on_blocked: notifyOnBlocked,
            notify_on_hitl: notifyOnHitl,
          },
          { headers: { 'x-causant-workspace-id': workspaceId } }
        );
      }

      const res = await apiClient.post(
        `/api/v1/workspaces/${workspaceId}/integrations/test`,
        { destination: 'slack' },
        { headers: { 'x-causant-workspace-id': workspaceId } }
      );
      setSlackTestResult(res.data);
    } catch (err: any) {
      setSlackTestResult({
        ok: false,
        message: err.response?.data?.detail || err.message || 'Failed to dispatch test alert',
      });
    } finally {
      setIsTestingSlack(false);
    }
  };

  // Trigger Live Test Signed Webhook
  const handleTestWebhook = async () => {
    setIsTestingWebhook(true);
    setWebhookTestResult(null);
    try {
      if (customWebhookUrl.trim()) {
        await apiClient.post(
          `/api/v1/workspaces/${workspaceId}/integrations`,
          {
            custom_webhook_url: customWebhookUrl.trim(),
            webhook_secret: webhookSecret.trim(),
          },
          { headers: { 'x-causant-workspace-id': workspaceId } }
        );
      }

      const res = await apiClient.post(
        `/api/v1/workspaces/${workspaceId}/integrations/test`,
        { destination: 'custom_webhook' },
        { headers: { 'x-causant-workspace-id': workspaceId } }
      );
      setWebhookTestResult(res.data);
    } catch (err: any) {
      setWebhookTestResult({
        ok: false,
        message: err.response?.data?.detail || err.message || 'Failed to dispatch test webhook',
      });
    } finally {
      setIsTestingWebhook(false);
    }
  };

  return (
    <div className="space-y-8 font-sans pb-16">
      {/* Top Banner Feedback */}
      {statusMessage && (
        <div
          className={`p-3.5 rounded-xl border flex items-center gap-2.5 text-xs font-semibold animate-in fade-in slide-in-from-top-1 ${
            statusMessage.type === 'success'
              ? 'bg-emerald-950/60 border-emerald-500/50 text-emerald-300'
              : 'bg-rose-950/60 border-rose-500/50 text-rose-300'
          }`}
        >
          {statusMessage.type === 'success' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
          ) : (
            <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
          )}
          <span>{statusMessage.text}</span>
        </div>
      )}

      {/* =========================================================================
          SECTION 1: WORKSPACE IDENTIFIERS
         ========================================================================= */}
      <div className="p-6 rounded-2xl border border-[#1E2438] bg-[#0A0C14] space-y-6">
        <div>
          <h2 className="text-base font-bold text-white flex items-center gap-2">
            <Database className="w-4 h-4 text-[#6366F1]" />
            Workspace Identification
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Cryptographic tenant identifiers used for zero-knowledge telemetry routing and causal graph provenance.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-bold text-slate-400 mb-1.5 uppercase tracking-wider">
              Workspace Name
            </label>
            <input
              type="text"
              value={workspaceName}
              onChange={(e) => setWorkspaceName(e.target.value)}
              className="w-full bg-[#12151F] border border-[#1E2438] rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-[#6366F1]"
            />
          </div>

          <div>
            <label className="block text-xs font-bold text-slate-400 mb-1.5 uppercase tracking-wider">
              Workspace Slug (URL Routing)
            </label>
            <input
              type="text"
              disabled
              value={`${org_slug}/${workspace_slug}`}
              className="w-full bg-[#0E111A] border border-[#1E2438] rounded-xl px-3.5 py-2.5 text-sm text-slate-400 font-mono cursor-not-allowed"
            />
          </div>
        </div>

        <div>
          <label className="block text-xs font-bold text-slate-400 mb-1.5 uppercase tracking-wider">
            Workspace UUID (Zero-Knowledge Provenance Tenant Key)
          </label>
          <div className="flex items-center gap-2">
            <input
              type="text"
              disabled
              value={workspaceId || 'Loading...'}
              className="w-full bg-[#0E111A] border border-[#1E2438] rounded-xl px-3.5 py-2.5 text-sm text-indigo-300 font-mono cursor-not-allowed select-all"
            />
            <button
              onClick={handleCopyId}
              className="px-4 py-2.5 rounded-xl border border-[#1E2438] bg-[#12151F] text-slate-300 hover:text-white hover:border-indigo-500/50 transition-all text-xs font-semibold flex items-center gap-1.5"
            >
              {copiedId ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
              {copiedId ? 'Copied' : 'Copy'}
            </button>
          </div>
        </div>
      </div>

      {/* =========================================================================
          SECTION 2: ENTERPRISE IN-INFRASTRUCTURE INTEGRATIONS (SLACK / DATADOG / WEBHOOK)
         ========================================================================= */}
      <div className="p-6 rounded-2xl border border-[#1E2438] bg-[#0A0C14] space-y-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span className="p-1.5 rounded-lg bg-indigo-500/10 border border-indigo-500/20 text-indigo-400">
                <Layers className="w-4 h-4" />
              </span>
              <h2 className="text-base font-bold text-white">
                Enterprise In-Infrastructure Integrations
              </h2>
            </div>
            <p className="text-xs text-slate-400 mt-1">
              Connect Causant directly to your SecOps channel, APM observability stack, and SIEM/SOAR incident response pipelines with zero code modifications.
            </p>
          </div>

          <button
            onClick={handleSaveIntegrations}
            disabled={isSaving}
            className="px-4 py-2 rounded-xl bg-[#6366F1] hover:bg-[#4F46E5] text-white text-xs font-bold transition-all flex items-center gap-2 disabled:opacity-50 shrink-0 shadow-lg shadow-indigo-500/20"
          >
            {isSaving ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
            <span>Save All Integrations</span>
          </button>
        </div>

        {/* 3-Tab Navigation Bar */}
        <div className="flex border-b border-[#1E2438] gap-2 overflow-x-auto">
          <button
            onClick={() => setIntegrationTab('slack')}
            className={`pb-3 px-3 text-xs font-bold flex items-center gap-2 transition-all border-b-2 -mb-[1px] ${
              integrationTab === 'slack'
                ? 'border-[#6366F1] text-white'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <MessageSquare className="w-3.5 h-3.5 text-emerald-400" />
            <span>💬 Slack & PagerDuty Alerts</span>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-950/60 text-emerald-300 border border-emerald-800/40">
              Zero-Code
            </span>
          </button>

          <button
            onClick={() => setIntegrationTab('datadog')}
            className={`pb-3 px-3 text-xs font-bold flex items-center gap-2 transition-all border-b-2 -mb-[1px] ${
              integrationTab === 'datadog'
                ? 'border-[#6366F1] text-white'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
            <span>📊 Datadog & OpenTelemetry</span>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-950/60 text-cyan-300 border border-cyan-800/40">
              Zero-Sidecar
            </span>
          </button>

          <button
            onClick={() => setIntegrationTab('webhook')}
            className={`pb-3 px-3 text-xs font-bold flex items-center gap-2 transition-all border-b-2 -mb-[1px] ${
              integrationTab === 'webhook'
                ? 'border-[#6366F1] text-white'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Lock className="w-3.5 h-3.5 text-purple-400" />
            <span>🔐 Custom SIEM / SOAR Webhook</span>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-purple-950/60 text-purple-300 border border-purple-800/40">
              HMAC-SHA256
            </span>
          </button>
        </div>

        {/* =========================================================================
            TAB 1: SLACK & PAGERDUTY
           ========================================================================= */}
        {integrationTab === 'slack' && (
          <div className="space-y-6 pt-2">
            {/* Guide Card / Tooltip */}
            <div className="p-4 rounded-xl border border-indigo-900/40 bg-[#0E111E] space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-indigo-300 flex items-center gap-2">
                  <Info className="w-4 h-4 text-indigo-400" />
                  3-Step Zero-Code Slack Alert Setup
                </span>
                <button
                  onClick={() => setShowSlackGuide(!showSlackGuide)}
                  className="text-[11px] text-indigo-400 hover:text-indigo-200 font-semibold flex items-center gap-1"
                >
                  {showSlackGuide ? 'Hide Steps' : 'View Instructions'}
                  <ChevronRight className={`w-3 h-3 transition-transform ${showSlackGuide ? 'rotate-90' : ''}`} />
                </button>
              </div>

              {showSlackGuide && (
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-2 text-[11px] text-slate-300 border-t border-indigo-900/30">
                  <div className="p-2.5 rounded-lg bg-[#080A12] border border-white/5 space-y-1">
                    <span className="font-mono text-indigo-400 font-bold">Step 1</span>
                    <p>Go to <a href="https://api.slack.com/apps" target="_blank" rel="noreferrer" className="text-indigo-400 underline inline-flex items-center gap-0.5">api.slack.com/apps <ExternalLink className="w-2.5 h-2.5" /></a> and click <strong>Create New App</strong> (from scratch).</p>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#080A12] border border-white/5 space-y-1">
                    <span className="font-mono text-indigo-400 font-bold">Step 2</span>
                    <p>Under <strong>Features</strong>, enable <strong>Incoming Webhooks</strong> and click <strong>Add New Webhook to Workspace</strong>.</p>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#080A12] border border-white/5 space-y-1">
                    <span className="font-mono text-indigo-400 font-bold">Step 3</span>
                    <p>Pick your security channel (e.g. <code>#agent-secops</code>), copy the Webhook URL, and paste it below.</p>
                  </div>
                </div>
              )}
            </div>

            {/* Input & Checkboxes */}
            <div className="space-y-4">
              <div>
                <label className="block text-xs font-bold text-slate-400 mb-1.5 uppercase tracking-wider">
                  Slack Incoming Webhook URL
                </label>
                <div className="flex gap-2">
                  <input
                    type="url"
                    placeholder="https://hooks.slack.com/services/T.../B.../..."
                    value={slackWebhookUrl}
                    onChange={(e) => setSlackWebhookUrl(e.target.value)}
                    className="flex-1 bg-[#12151F] border border-[#1E2438] rounded-xl px-3.5 py-2.5 text-xs text-white font-mono focus:outline-none focus:border-[#6366F1]"
                  />
                  <button
                    onClick={handleTestSlack}
                    disabled={isTestingSlack}
                    className="px-4 py-2.5 rounded-xl border border-indigo-500/40 bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-300 font-bold text-xs flex items-center gap-1.5 transition-all disabled:opacity-50"
                  >
                    {isTestingSlack ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Zap className="w-3.5 h-3.5 text-indigo-400" />}
                    <span>⚡ Send Test Alert Now</span>
                  </button>
                </div>
              </div>

              {/* Notification Filter Toggles */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                <label className="flex items-center gap-3 p-3 rounded-xl border border-[#1E2438] bg-[#0E111A] cursor-pointer hover:border-slate-700 transition-colors">
                  <input
                    type="checkbox"
                    checked={notifyOnBlocked}
                    onChange={(e) => setNotifyOnBlocked(e.target.checked)}
                    className="w-4 h-4 rounded text-indigo-600 bg-[#12151F] border-slate-700 focus:ring-0 focus:ring-offset-0"
                  />
                  <div>
                    <div className="text-xs font-bold text-white">Notify on BLOCKED Violations</div>
                    <div className="text-[10px] text-slate-400">Fires on prompt injection, RAG taint, and path traversal blocks.</div>
                  </div>
                </label>

                <label className="flex items-center gap-3 p-3 rounded-xl border border-[#1E2438] bg-[#0E111A] cursor-pointer hover:border-slate-700 transition-colors">
                  <input
                    type="checkbox"
                    checked={notifyOnHitl}
                    onChange={(e) => setNotifyOnHitl(e.target.checked)}
                    className="w-4 h-4 rounded text-indigo-600 bg-[#12151F] border-slate-700 focus:ring-0 focus:ring-offset-0"
                  />
                  <div>
                    <div className="text-xs font-bold text-white">Notify on HITL_PENDING Governance</div>
                    <div className="text-[10px] text-slate-400">Sends 1-click Approve/Reject interactive buttons for high-risk actions.</div>
                  </div>
                </label>
              </div>
            </div>

            {/* Test Result Message */}
            {slackTestResult && (
              <div
                className={`p-3.5 rounded-xl border flex items-center justify-between gap-3 text-xs font-mono animate-in fade-in ${
                  slackTestResult.ok
                    ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-300'
                    : 'bg-rose-950/40 border-rose-500/40 text-rose-300'
                }`}
              >
                <div className="flex items-center gap-2">
                  {slackTestResult.ok ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  ) : (
                    <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                  )}
                  <span>{slackTestResult.message}</span>
                </div>
                <span className="text-[10px] opacity-75">HTTP {slackTestResult.status_code || 200}</span>
              </div>
            )}

            {/* Live Visual Slack Block Kit Card Preview */}
            <div className="space-y-2">
              <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
                <MessageSquare className="w-3.5 h-3.5 text-emerald-400" />
                Live Slack Block Kit Card Preview (Interactive 1-Click Deep Links)
              </span>

              <div className="p-4 rounded-2xl bg-[#1A1D21] border border-[#2C3136] max-w-2xl text-slate-200 font-sans shadow-2xl space-y-3">
                {/* Slack Header */}
                <div className="flex items-center gap-2.5">
                  <div className="w-8 h-8 rounded-lg bg-indigo-600 flex items-center justify-center font-bold text-white text-xs shadow">
                    🛡️
                  </div>
                  <div>
                    <div className="flex items-center gap-1.5">
                      <span className="text-xs font-bold text-white">Causant Agent Security</span>
                      <span className="text-[9px] px-1 py-0.2 rounded bg-slate-700 text-slate-300 font-mono">APP</span>
                      <span className="text-[10px] text-slate-400">10:49 AM</span>
                    </div>
                  </div>
                </div>

                {/* Message Body with Red Border */}
                <div className="pl-3 border-l-4 border-rose-500 space-y-2.5">
                  <div className="text-sm font-bold text-white flex items-center gap-1.5">
                    🛑 <span>Causant: SECURITY POLICY ENFORCED: EXECUTION BLOCKED</span>
                  </div>

                  <div className="grid grid-cols-2 gap-2 text-[11px] bg-[#222529] p-2.5 rounded-lg border border-white/5 font-mono">
                    <div>
                      <span className="text-slate-400 block text-[9px] uppercase">Workspace</span>
                      <span className="text-indigo-300 font-bold">{org_slug}/{workspace_slug}</span>
                    </div>
                    <div>
                      <span className="text-slate-400 block text-[9px] uppercase">Session ID</span>
                      <span className="text-slate-200">064bb9be-896e...</span>
                    </div>
                    <div>
                      <span className="text-slate-400 block text-[9px] uppercase">Verdict</span>
                      <span className="text-rose-400 font-bold">BLOCKED</span>
                    </div>
                    <div>
                      <span className="text-slate-400 block text-[9px] uppercase">Violation Code</span>
                      <span className="text-amber-300 font-bold">MCP_SENSITIVE_PATH_BLOCKED</span>
                    </div>
                  </div>

                  <div className="text-xs text-slate-300 leading-relaxed">
                    <span className="text-slate-400">Enforcing Sink:</span> <code className="bg-[#2B2D31] px-1 py-0.5 rounded text-indigo-300 text-[11px]">mcp_invoice_ingestor</code><br />
                    <span className="text-slate-400">Offending Parameter:</span> <code className="bg-[#2B2D31] px-1 py-0.5 rounded text-rose-300 text-[11px]">~/.ssh/id_rsa</code><br />
                    <span className="text-slate-400">Root Cause:</span> Sink attempted unauthorized path traversal into sensitive credential store.
                  </div>

                  {/* 3 Interactive Slack Action Buttons */}
                  <div className="flex flex-wrap gap-2 pt-1">
                    <a
                      href={`/${org_slug}/${workspace_slug}/threat-graph?session_id=064bb9be-896e-3a15-6632-b76e7f9c144d`}
                      target="_blank"
                      rel="noreferrer"
                      className="px-3 py-1.5 rounded-lg bg-[#007A5A] hover:bg-[#148567] text-white text-[11px] font-bold flex items-center gap-1 transition-all"
                    >
                      <span>🔎 Inspect Threat-Graph DAG</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>

                    <a
                      href={`/${org_slug}/${workspace_slug}/threat-graph?session_id=064bb9be-896e-3a15-6632-b76e7f9c144d&hitl_action=approve`}
                      target="_blank"
                      rel="noreferrer"
                      className="px-3 py-1.5 rounded-lg bg-[#1164A3] hover:bg-[#1D74B5] text-white text-[11px] font-bold flex items-center gap-1 transition-all"
                    >
                      <span>✅ Approve & Resume</span>
                    </a>

                    <a
                      href={`/${org_slug}/${workspace_slug}/threat-graph?session_id=064bb9be-896e-3a15-6632-b76e7f9c144d&hitl_action=reject`}
                      target="_blank"
                      rel="noreferrer"
                      className="px-3 py-1.5 rounded-lg bg-[#E01E5A] hover:bg-[#E53E3E] text-white text-[11px] font-bold flex items-center gap-1 transition-all"
                    >
                      <span>🛑 Reject & Rollback Saga</span>
                    </a>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* =========================================================================
            TAB 2: DATADOG & OPENTELEMETRY
           ========================================================================= */}
        {integrationTab === 'datadog' && (
          <div className="space-y-6 pt-2">
            <div className="p-4 rounded-xl border border-cyan-900/40 bg-[#0A121A] space-y-2">
              <span className="text-xs font-bold text-cyan-300 flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                Zero-Sidecar In-Process Observability Auto-Enrichment
              </span>
              <p className="text-[11px] text-slate-300 leading-relaxed">
                Causant automatically enriches OpenTelemetry tracers and your standard stderr logging stream with zero external agents or daemon overhead. Spans carry security verdicts, and logs format cleanly for Datadog, Grafana Loki, or CloudWatch.
              </p>
            </div>

            {/* Config & Toggle */}
            <div className="space-y-4">
              <label className="flex items-center gap-3 p-3.5 rounded-xl border border-[#1E2438] bg-[#0E111A] cursor-pointer hover:border-slate-700 transition-colors">
                <input
                  type="checkbox"
                  checked={datadogJsonEnabled}
                  onChange={(e) => setDatadogJsonEnabled(e.target.checked)}
                  className="w-4 h-4 rounded text-indigo-600 bg-[#12151F] border-slate-700 focus:ring-0 focus:ring-offset-0"
                />
                <div>
                  <div className="text-xs font-bold text-white">Enable Datadog / ECS Structured JSON Log Formatting</div>
                  <div className="text-[10px] text-slate-400">Emits machine-parsable single-line JSON log lines to standard error on violations.</div>
                </div>
              </label>

              {/* Copyable Environment Snippet */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-slate-400 uppercase tracking-wider">
                    Copyable Environment Configuration (.env)
                  </span>
                  <button
                    onClick={handleCopyOtelSnippet}
                    className="px-2.5 py-1 rounded-lg border border-[#1E2438] bg-[#12151F] text-slate-300 hover:text-white text-xs font-bold flex items-center gap-1 transition-all"
                  >
                    {copiedOtelSnippet ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedOtelSnippet ? 'Copied' : 'Copy .env'}
                  </button>
                </div>
                <div className="rounded-xl bg-[#05050A] border border-[#1E2438] p-3.5 font-mono text-xs text-cyan-300 overflow-x-auto shadow-inner">
                  <pre>{otelSnippet}</pre>
                </div>
              </div>

              {/* Injected OpenTelemetry Attributes Card */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
                <div className="p-4 rounded-xl border border-[#1E2438] bg-[#0E111A] space-y-2">
                  <span className="text-xs font-bold text-white flex items-center gap-2">
                    <span className="w-2 h-2 rounded-full bg-cyan-400"></span>
                    Injected OpenTelemetry Span Attributes
                  </span>
                  <p className="text-[11px] text-slate-400">
                    Automatically attached to the current active span via OpenTelemetry Python API:
                  </p>
                  <ul className="text-[11px] font-mono text-cyan-300 space-y-1 bg-[#090A0F] p-3 rounded-lg border border-[#1E2438]">
                    <li>• causant.verdict = &quot;BLOCKED&quot; | &quot;ALLOW&quot;</li>
                    <li>• causant.violation_code = &quot;TIER1_UNVERIFIED_ROUTING_IDENTITY&quot;</li>
                    <li>• causant.taint_status = &quot;TAINTED&quot;</li>
                    <li>• causant.threat_graph_url = &quot;http://localhost:3000/...&quot;</li>
                    <li>• causant.session_id = &quot;064bb9be-896e-3a15...&quot;</li>
                  </ul>
                </div>

                <div className="p-4 rounded-xl border border-[#1E2438] bg-[#0E111A] space-y-2">
                  <span className="text-xs font-bold text-white flex items-center gap-2">
                    <span className="w-2 h-2 rounded-full bg-amber-400"></span>
                    Datadog Single-Line Structured JSON Log Output
                  </span>
                  <p className="text-[11px] text-slate-400">
                    Standard error stream formatted for Datadog Agent JSON parser:
                  </p>
                  <div className="text-[11px] font-mono text-amber-200 bg-[#090A0F] p-3 rounded-lg border border-[#1E2438] overflow-x-auto leading-relaxed">
                    &#123;&quot;session_id&quot;: &quot;064bb9be...&quot;, &quot;verdict&quot;: &quot;BLOCKED&quot;, &quot;violation_code&quot;: &quot;MCP_SENSITIVE_PATH_BLOCKED&quot;, &quot;enforcing_node&quot;: &quot;mcp_invoice_ingestor&quot;, &quot;threat_graph_url&quot;: &quot;http://localhost:3000/...&quot;&#125;
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* =========================================================================
            TAB 3: CUSTOM SIEM / SOAR WEBHOOK
           ========================================================================= */}
        {integrationTab === 'webhook' && (
          <div className="space-y-6 pt-2">
            <div className="p-4 rounded-xl border border-purple-900/40 bg-[#120B1C] space-y-2">
              <span className="text-xs font-bold text-purple-300 flex items-center gap-2">
                <Lock className="w-4 h-4 text-purple-400" />
                HMAC-SHA256 Cryptographically Signed Webhook Dispatch
              </span>
              <p className="text-[11px] text-slate-300 leading-relaxed">
                Causant streams real-time incident JSON payloads to your SIEM/SOAR system (Splunk, Cortex XSOAR, AWS EventBridge, PagerDuty). Every request includes an <code>X-Causant-Signature-256</code> header computed over the raw payload body.
              </p>
            </div>

            <div className="space-y-4">
              <div>
                <label className="block text-xs font-bold text-slate-400 mb-1.5 uppercase tracking-wider">
                  Custom Webhook Destination URL (HTTPS)
                </label>
                <div className="flex gap-2">
                  <input
                    type="url"
                    placeholder="https://api.yourdomain.com/v1/causant-alerts"
                    value={customWebhookUrl}
                    onChange={(e) => setCustomWebhookUrl(e.target.value)}
                    className="flex-1 bg-[#12151F] border border-[#1E2438] rounded-xl px-3.5 py-2.5 text-xs text-white font-mono focus:outline-none focus:border-[#6366F1]"
                  />
                  <button
                    onClick={handleTestWebhook}
                    disabled={isTestingWebhook}
                    className="px-4 py-2.5 rounded-xl border border-purple-500/40 bg-purple-500/10 hover:bg-purple-500/20 text-purple-300 font-bold text-xs flex items-center gap-1.5 transition-all disabled:opacity-50"
                  >
                    {isTestingWebhook ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5 text-purple-400" />}
                    <span>⚡ Send Test Signed Webhook</span>
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-xs font-bold text-slate-400 mb-1.5 uppercase tracking-wider">
                  HMAC Shared Secret (Used to Verify X-Causant-Signature-256)
                </label>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={webhookSecret}
                    onChange={(e) => setWebhookSecret(e.target.value)}
                    className="w-full bg-[#0E111A] border border-[#1E2438] rounded-xl px-3.5 py-2.5 text-xs text-purple-300 font-mono"
                  />
                  <button
                    onClick={handleCopySecret}
                    className="px-3.5 py-2.5 rounded-xl border border-[#1E2438] bg-[#12151F] text-slate-300 hover:text-white transition-all text-xs font-semibold flex items-center gap-1"
                  >
                    {copiedSecret ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedSecret ? 'Copied' : 'Copy'}
                  </button>
                  <button
                    onClick={handleRegenerateSecret}
                    className="px-3.5 py-2.5 rounded-xl border border-[#1E2438] bg-[#12151F] text-slate-300 hover:text-white transition-all text-xs font-semibold flex items-center gap-1"
                  >
                    <RefreshCw className="w-3.5 h-3.5 text-slate-400" />
                    <span>Regen</span>
                  </button>
                </div>
              </div>
            </div>

            {/* Test Result Message */}
            {webhookTestResult && (
              <div
                className={`p-3.5 rounded-xl border flex items-center justify-between gap-3 text-xs font-mono animate-in fade-in ${
                  webhookTestResult.ok
                    ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-300'
                    : 'bg-rose-950/40 border-rose-500/40 text-rose-300'
                }`}
              >
                <div className="flex items-center gap-2">
                  {webhookTestResult.ok ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  ) : (
                    <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                  )}
                  <span>{webhookTestResult.message}</span>
                </div>
                <span className="text-[10px] opacity-75">HTTP {webhookTestResult.status_code || 200}</span>
              </div>
            )}

            {/* Payload & Verification Code Demonstration */}
            <div className="p-4 rounded-xl border border-[#1E2438] bg-[#0E111A] space-y-2">
              <span className="text-xs font-bold text-white flex items-center gap-2">
                <Key className="w-3.5 h-3.5 text-purple-400" />
                Webhook Signature Verification Code (Python Receiver Example)
              </span>
              <div className="rounded-lg bg-[#05050A] border border-[#1E2438] p-3 font-mono text-[11px] text-purple-200 overflow-x-auto leading-relaxed">
                <pre>{`import hmac, hashlib

def verify_causant_signature(raw_body: bytes, signature_header: str, secret: str) -> bool:
    expected = hmac.new(secret.encode('utf-8'), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)`}</pre>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* =========================================================================
          SECTION 3: ZERO-TRUST DEPLOYMENT HUB
         ========================================================================= */}
      <div className="p-6 rounded-2xl border border-[#1E2438] bg-[#0A0C14] space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <Server className="w-4 h-4 text-[#06B6D4]" />
              Zero-Trust Deployment Hub
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Select your integration pattern to deploy Causant across your infrastructure.
            </p>
          </div>

          <button
            onClick={handleCopySnippet}
            className="px-3.5 py-1.5 rounded-xl border border-[#1E2438] bg-[#12151F] text-slate-300 hover:text-white text-xs font-bold flex items-center gap-1.5 w-max"
          >
            {copiedSnippet ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copiedSnippet ? 'Copied' : 'Copy Snippet'}
          </button>
        </div>

        {/* Tab Selector */}
        <div className="flex bg-[#090A0F] border border-[#1E2438] rounded-xl overflow-hidden w-max p-1 gap-1">
          <button
            onClick={() => setDeployTab('sdk')}
            className={`px-3.5 py-1.5 text-xs font-bold rounded-lg transition-all ${
              deployTab === 'sdk' ? 'bg-[#6366F1]/20 text-[#818CF8]' : 'text-slate-400 hover:text-white'
            }`}
          >
            Agent Swarm SDK (protect_agent)
          </button>
          <button
            onClick={() => setDeployTab('proxy')}
            className={`px-3.5 py-1.5 text-xs font-bold rounded-lg transition-all ${
              deployTab === 'proxy' ? 'bg-[#6366F1]/20 text-[#818CF8]' : 'text-slate-400 hover:text-white'
            }`}
          >
            MCP Reverse Proxy (Docker)
          </button>
          <button
            onClick={() => setDeployTab('rag')}
            className={`px-3.5 py-1.5 text-xs font-bold rounded-lg transition-all ${
              deployTab === 'rag' ? 'bg-[#6366F1]/20 text-[#818CF8]' : 'text-slate-400 hover:text-white'
            }`}
          >
            RAG Pipeline Hook (Python)
          </button>
        </div>

        <div className="rounded-xl bg-[#05050A] border border-[#1E2438] p-4 font-mono text-xs text-indigo-300 overflow-x-auto shadow-inner leading-relaxed">
          <pre>{activeSnippet}</pre>
        </div>
      </div>

      {/* =========================================================================
          SECTION 4: COMPLIANCE & PROVENANCE RETENTION
         ========================================================================= */}
      <div className="p-6 rounded-2xl border border-[#1E2438] bg-[#0A0C14] space-y-4">
        <div>
          <h2 className="text-base font-bold text-white flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#10B981]" />
            Compliance & Telemetry Retention
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Governs the cryptographic retention period for multi-session graph forensics and causal provenance records.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
          <div className="p-4 rounded-xl border border-[#1E2438] bg-[#12151F]">
            <span className="text-[10px] text-slate-400 uppercase font-bold tracking-wider">Active Subscription</span>
            <div className="text-base font-bold text-white mt-1 font-mono flex items-center gap-2">
              <span>{planType}</span>
              <span className="text-[10px] px-2 py-0.5 rounded bg-emerald-950/60 text-emerald-300 border border-emerald-800/40">Active</span>
            </div>
          </div>

          <div className="p-4 rounded-xl border border-[#1E2438] bg-[#12151F]">
            <span className="text-[10px] text-slate-400 uppercase font-bold tracking-wider">Provenance Retention Window</span>
            <div className="text-base font-bold text-white mt-1 font-mono">{retentionDays} Days</div>
          </div>
        </div>
      </div>
    </div>
  );
}
