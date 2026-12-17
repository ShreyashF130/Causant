-- ============================================================================
-- Migration 003: Causant Production Schema Hardening & PostgreSQL RLS
-- Reconciles dcpg_nodes drift, adds missing tables, and enforces workspace_id RLS
-- ============================================================================

-- 1. Reconcile missing dcpg_nodes columns
ALTER TABLE public.dcpg_nodes
    ADD COLUMN IF NOT EXISTS raw_node_id text NULL,
    ADD COLUMN IF NOT EXISTS zone text NULL,
    ADD COLUMN IF NOT EXISTS topology_type text NULL,
    ADD COLUMN IF NOT EXISTS lamport_clock integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS execution_seq bigint NULL,
    ADD COLUMN IF NOT EXISTS branch_id text NOT NULL DEFAULT 'main',
    ADD COLUMN IF NOT EXISTS taint_status text NOT NULL DEFAULT 'CLEAN',
    ADD COLUMN IF NOT EXISTS risk_score double precision NOT NULL DEFAULT 0.0,
    ADD COLUMN IF NOT EXISTS saga_status text NULL,
    ADD COLUMN IF NOT EXISTS rollback_status text NULL,
    ADD COLUMN IF NOT EXISTS is_blocked boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS symbolic_handles_used jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS compliance_controls jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS metadata jsonb NOT NULL DEFAULT '{}'::jsonb;

-- 2. Ensure telemetry_sessions, security_audit_ledger, hitl_challenges,
--    workspace_integrations, and organization_invitations exist
CREATE TABLE IF NOT EXISTS public.telemetry_sessions (
    session_id text NOT NULL PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES public.workspaces (workspace_id) ON DELETE CASCADE,
    source_repo text NOT NULL DEFAULT 'causant-sdk',
    topology_type text NOT NULL DEFAULT 'STAR',
    principal_id text NOT NULL DEFAULT 'anonymous',
    session_taint text NOT NULL DEFAULT 'CLEAN',
    verdict text NOT NULL DEFAULT 'ALLOW',
    violation_code text NULL,
    node_count integer NOT NULL DEFAULT 0,
    edge_count integer NOT NULL DEFAULT 0,
    saga_rollback_plan jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    updated_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.security_audit_ledger (
    event_id text NOT NULL PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES public.workspaces (workspace_id) ON DELETE CASCADE,
    trace_id text NOT NULL,
    challenge_id text NULL,
    event_type text NOT NULL,
    actor_id text NOT NULL,
    tool_name text NOT NULL,
    verdict text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.hitl_challenges (
    challenge_id text NOT NULL PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES public.workspaces (workspace_id) ON DELETE CASCADE,
    trace_id text NOT NULL,
    node_id text NULL,
    tool_name text NOT NULL,
    tool_args jsonb NOT NULL DEFAULT '{}'::jsonb,
    canonical_args_json text NOT NULL,
    principal_id text NOT NULL,
    challenge_hash text NOT NULL,
    status text NOT NULL DEFAULT 'PENDING',
    approver_id text NULL,
    decision text NULL,
    consumed boolean NOT NULL DEFAULT false,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.workspace_integrations (
    workspace_id uuid NOT NULL PRIMARY KEY REFERENCES public.workspaces (workspace_id) ON DELETE CASCADE,
    slack_webhook_url text NULL,
    custom_webhook_url text NULL,
    webhook_secret text NULL,
    notify_on_blocked boolean NOT NULL DEFAULT true,
    notify_on_hitl boolean NOT NULL DEFAULT true,
    datadog_json_enabled boolean NOT NULL DEFAULT true,
    splunk_hec_url text NULL,
    encrypted_splunk_token bytea NULL,
    splunk_crypto_nonce bytea NULL,
    is_splunk_enabled boolean NOT NULL DEFAULT false,
    updated_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.organization_invitations (
    invitation_id uuid NOT NULL PRIMARY KEY DEFAULT extensions.uuid_generate_v4(),
    org_id uuid NOT NULL REFERENCES public.organizations (org_id) ON DELETE CASCADE,
    workspace_id uuid NULL REFERENCES public.workspaces (workspace_id) ON DELETE CASCADE,
    email text NOT NULL,
    role public.user_role NOT NULL DEFAULT 'DEVELOPER'::user_role,
    token text NOT NULL UNIQUE,
    invited_by uuid NULL REFERENCES public.user_profiles (user_id) ON DELETE SET NULL,
    status text NOT NULL DEFAULT 'PENDING',
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL DEFAULT now()
);

-- 3. Enable PostgreSQL Row-Level Security (RLS) on all tenant-scoped tables
DO $$
DECLARE
    tbl text;
    ws_tables text[] := ARRAY[
        'workspaces',
        'workspace_policies',
        'api_keys',
        'agent_sessions',
        'agent_gateways',
        'model_registry',
        'dcpg_nodes',
        'dcpg_edges',
        'boundary_diagnostics',
        'persistent_memory_taint_registry',
        'telemetry_events',
        'telemetry_sessions',
        'vector_chunk_provenance',
        'smcp_tool_manifests',
        'security_audit_ledger',
        'hitl_challenges',
        'workspace_integrations'
    ];
BEGIN
    FOREACH tbl IN ARRAY ws_tables LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('DROP POLICY IF EXISTS causant_ws_isolation ON public.%I;', tbl);
        EXECUTE format(
            'CREATE POLICY causant_ws_isolation ON public.%I USING (workspace_id = NULLIF(current_setting(''app.current_workspace_id'', true), '''')::uuid) WITH CHECK (workspace_id = NULLIF(current_setting(''app.current_workspace_id'', true), '''')::uuid);',
            tbl
        );
    END LOOP;
END $$;

ALTER TABLE public.organization_invitations ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS causant_org_invitations_isolation ON public.organization_invitations;
CREATE POLICY causant_org_invitations_isolation ON public.organization_invitations
    USING (
        workspace_id IS NULL
        OR workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid
    )
    WITH CHECK (
        workspace_id IS NULL
        OR workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid
    );
