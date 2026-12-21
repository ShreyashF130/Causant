-- ============================================================================
-- CAUSANT V2 IDEMPOTENT SUPABASE MIGRATION SCRIPT
-- Safe for copy-pasting directly into Supabase SQL Editor on live databases.
-- ============================================================================

-- 1. Enable Required Extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "vector";

-- 2. Custom Enums for Causant v2
DO $$ BEGIN
    CREATE TYPE public.origin_trust_tier_enum AS ENUM ('INTERNAL_VERIFIED', 'EXTERNAL_UNTRUSTED');
EXCEPTION WHEN duplicate_object THEN null; END $$;

DO $$ BEGIN
    CREATE TYPE public.causant_tier_triggered_enum AS ENUM (
        'CLEAN_FAST_PATH',
        'TIER1_ENTITY_VAULT',
        'TIER2_CANONICAL_LCS',
        'TIER3_CONTRASTIVE_MINILM',
        'TIER4_ONLINE_C2_BITMAP',
        'SMCP_RUG_PULL',
        'K_ANONYMITY_DECLASSIFIER',
        'JEV_INTENT_GATE'
    );
EXCEPTION WHEN duplicate_object THEN null; END $$;

-- 3. Upgrade AGENT_SESSIONS Table
ALTER TABLE public.agent_sessions
    ADD COLUMN IF NOT EXISTS cce_hex VARCHAR(128) DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS step0_intent_bitmap BIGINT DEFAULT 0,
    ADD COLUMN IF NOT EXISTS step0_pinned_entities JSONB DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS origin_trust_tier VARCHAR(64) DEFAULT 'INTERNAL_VERIFIED';

-- 4. Upgrade DCPG_NODES Table
ALTER TABLE public.dcpg_nodes
    ADD COLUMN IF NOT EXISTS cce_hex VARCHAR(128) DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS step0_intent_bitmap BIGINT DEFAULT 0,
    ADD COLUMN IF NOT EXISTS step0_pinned_entities JSONB DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS origin_trust_tier VARCHAR(64) DEFAULT 'INTERNAL_VERIFIED',
    ADD COLUMN IF NOT EXISTS tier_triggered VARCHAR(64) DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS delta_sim_score DOUBLE PRECISION DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS lcs_score DOUBLE PRECISION DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS jev_noul_score DOUBLE PRECISION DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS evaluation_latency_ms DOUBLE PRECISION DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS tainted_literals_matched JSONB DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS rollback_status VARCHAR(32) DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS symbolic_handles_used JSONB DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS compliance_controls JSONB DEFAULT '[]'::jsonb;

-- 5. Upgrade DCPG_EDGES Table
ALTER TABLE public.dcpg_edges
    ADD COLUMN IF NOT EXISTS cce_hex VARCHAR(128) DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS tier_triggered VARCHAR(64) DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS delta_sim_score DOUBLE PRECISION DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS lcs_score DOUBLE PRECISION DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS jev_noul_score DOUBLE PRECISION DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS evaluation_latency_ms DOUBLE PRECISION DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS tainted_literals_matched JSONB DEFAULT '[]'::jsonb;

-- 6. Upgrade VECTOR_CHUNK_PROVENANCE Table
ALTER TABLE public.vector_chunk_provenance
    ADD COLUMN IF NOT EXISTS cce_hex VARCHAR(128) DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS origin_trust_tier VARCHAR(64) DEFAULT 'INTERNAL_VERIFIED',
    ADD COLUMN IF NOT EXISTS step0_pinned_entities JSONB DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS tainted_literals_matched JSONB DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS tier_triggered VARCHAR(64) DEFAULT NULL;

-- 7. Upgrade TELEMETRY_EVENTS Table
ALTER TABLE public.telemetry_events
    ADD COLUMN IF NOT EXISTS cce_hex VARCHAR(128) DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS step0_intent_bitmap BIGINT DEFAULT 0,
    ADD COLUMN IF NOT EXISTS step0_pinned_entities JSONB DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS tier_triggered VARCHAR(64) DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS delta_sim_score DOUBLE PRECISION DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS lcs_score DOUBLE PRECISION DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS jev_noul_score DOUBLE PRECISION DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS evaluation_latency_ms DOUBLE PRECISION DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS tainted_literals_matched JSONB DEFAULT '[]'::jsonb;

-- 8. Create SMCP_TOOL_MANIFESTS Table
CREATE TABLE IF NOT EXISTS public.smcp_tool_manifests (
    manifest_id uuid NOT NULL DEFAULT extensions.uuid_generate_v4(),
    workspace_id uuid NOT NULL,
    server_name text NOT NULL,
    tool_name text NOT NULL,
    schema_sha256 text NOT NULL,
    status text NOT NULL DEFAULT 'PINNED', -- 'PINNED' | 'VERIFIED' | 'SMCP_RUG_PULL'
    last_verified_at timestamp with time zone NOT NULL DEFAULT now(),
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    CONSTRAINT smcp_tool_manifests_pkey PRIMARY KEY (manifest_id),
    CONSTRAINT smcp_tool_manifests_workspace_server_tool_unique UNIQUE (workspace_id, server_name, tool_name),
    CONSTRAINT smcp_tool_manifests_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES public.workspaces (workspace_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_smcp_tool_manifests_workspace_status 
    ON public.smcp_tool_manifests USING btree (workspace_id, status);

-- 9. Add Specialized Indexes for Fast Forensics & Filtering
CREATE INDEX IF NOT EXISTS idx_dcpg_nodes_tier_triggered 
    ON public.dcpg_nodes USING btree (workspace_id, tier_triggered);

CREATE INDEX IF NOT EXISTS idx_dcpg_nodes_cce_hex 
    ON public.dcpg_nodes USING btree (session_id, cce_hex);

CREATE INDEX IF NOT EXISTS idx_dcpg_edges_tier_triggered 
    ON public.dcpg_edges USING btree (session_id, tier_triggered);
