# CAUSANT REPOSITORY — EXHAUSTIVE GROUND-TRUTH TECHNICAL INVENTORY

> **Audit Scope:** Full read-only source audit of `packages/`, `apps/`, `infrastructure/`, `models/`, `scripts/`, and root/test suites on disk.  
> **Status Legend (Runtime Call-Path Reality):**
> - `[ACTIVE & WIRED]` — Imported and automatically invoked in primary live runtime pipelines (`protect_langgraph` / `protect_agent` / `TopologicalAutoRouter` / `NeuroTaintEngine` / `causant-cloud` / `causant-dashboard`) and verified by tests.
> - `[IMPLEMENTED BUT UNWIRED]` — Code exists on disk (and may pass isolated unit tests), but is **NOT** called by the main live runtime pipeline (`topology.py` / `protect_langgraph` / `protect_agent` / mounted `causant-cloud` routes).
> - `[PARTIAL / IN-MEMORY ONLY]` — Wired at runtime, but stores state strictly in process-local Python RAM (breaks on multi-pod/restart) or relies on partial stubs/mocks/asymmetric read-write wiring.

---

## 1. Complete Repository & Module Map

Exact line counts reflect files on disk at audit time (`packages/causant-core`, `apps/causant-cloud`, `apps/causant-dashboard`, `apps/causant-sidecar`, `infrastructure`, `models`, `scripts`, `tests`).

### 1.1 Root & Auxiliary Files
| File | Lines | Primary Responsibility |
| --- | ---: | --- |
| `pyproject.toml` (`packages/causant-core/pyproject.toml`) | 84 | Package metadata (`causant-core==2.0.0`), dependencies (`pydantic`, `numpy`, `requests`, `onnxruntime`, `cryptography`), console entrypoints (`causant`, `causant-run`). |
| `SUPABASE_V2_MIGRATION.sql` | 107 | Idempotent SQL migration adding Causant v2 provenance columns (`cce_hex`, `step0_intent_bitmap`, `delta_sim_score`, etc.) + `smcp_tool_manifests`. |
| `verify_live_fullstack_e2e.py` | 435 | End-to-end verification harness exercising split-chunk RAG, silent contract drift, HITL pause/approve, strict privacy, and Supabase ingestion. |
| `query_supabase_audit.py` | 57 | Ad-hoc script querying Supabase audit/telemetry tables. |
| `CAUSANT_V2_MIGRATION_MAP.md` | 345 | Architecture migration reference doc (non-authoritative vs source code). |
| `ARCHITECTURE_AUDIT.md` | 0 | Empty file (0 bytes). |
| `scripts/quantize_models_int8.py` | 41 | Offline ONNX dynamic INT8 quantization script (`model.onnx` -> `model_int8.onnx`). |
| `tests/test_causant_v2_hr_scenarios.py` | 409 | Root integration test for HR split-tier scenarios. |
| `tests/test_zero_knowledge_split_plane.py` | 366 | Root integration test for split control/data plane privacy. |
| `causant-test-suite/` (`swarm_benchmark.py`, `run_benchmark_suite.py`, `target_api.py`, `mcp_finance_server.py`, `rag_vector_store.py`) | 498 total (code) | Standalone benchmark harness, mock finance MCP, mock vector DB, CSV datasets. |
| `Text_document/` | ~448 total (`.py`) | Historical design notes, scratch scripts (`dummy_mcp.py`, `export_onnx.py`, `test_*_pipeline.py`), local `.db` artifacts. |

### 1.2 `packages/causant-core/src/causant/` (Core SDK & Runtime Engine)
| File | Lines | Primary Responsibility |
| --- | ---: | --- |
| `src/causant/__init__.py` | 205 | Top-level public SDK exports (`protect_*`, `NeuroTaintEngine`, `CausantContextEnvelope`, `WorkspacePolicyStore`, security gates, `warmup`, `privacy`). |
| `src/causant/auto.py` | 383 | Zero-code import/monkeypatch instrumentation (`CausantMetaPathFinder`, `httpx`, `BaseTool`, `mcp.ClientSession`, `causant-run` CLI). |
| `src/causant/cli.py` | 163 | CLI tool (`causant`: `run`, `check`, `download-models`, `cache`, `sidecar` [broken import]). |
| `src/causant/client.py` | 624 | Explicit `CausantClient` v2 SDK wrapper (`intercept_and_evaluate`, `instrument_tools`, `instrument_rag`, in-memory telemetry outbox). |
| `src/causant/privacy.py` | 443 | PII/secret regex scrubbing (`standard`/`strict`/`off`), HKDF key derivation, client-side AES-256-GCM payload encryption (`enc:aes256gcm:v1:`). |
| `src/causant/sidecar_server.py` | 174 | Standalone FastAPI microservice serving Zone-1 ONNX scan (`/v1/zone1/scan`) & Zone-4 judge (`/v1/zone4/judge`) on port `8090`. |
| `src/causant/warmup.py` | 73 | Pre-boots `PyTorchFreeModelManager`, runs DeBERTa/MiniLM probes, warms prototype caches & LangGraph hook. |
| `src/causant/neurotaint/topology.py` | 5,425 | Core topological analyzer, `TopologicalAutoRouter`, `protect_langgraph`, `protect_topology`, $P_{sys}$ extractor, intra-node proxy, sync/async node wrappers, HITL polling, telemetry shipper. |
| `src/causant/neurotaint/engine.py` | 2,364 | 5-tier `NeuroTaintEngine` (`evaluate_action`, `record_untrusted_input`, `register_step0_intent`, FIDES loci, LCS, MiniLM $\Delta\text{Sim}$, reverse-origin 3-zone verdict). |
| `src/causant/neurotaint/adapters.py` | 1,473 | Active framework adapters (`protect_agent`, `protect_google_adk`, `protect_openai_agents`, `protect_crewai`, `protect_autogen`). |
| `src/causant/neurotaint/normalizer.py` | 905 | Canonical token/literal extraction, hex/base64 decoding, `#ID == ID`, word-numbers, structural threat scanner, `is_instructional_or_command_clause`, `slice_origin_sentence`. |
| `src/causant/neurotaint/model_provider.py` | 869 | Model inference abstraction (`CausantModelRouter`, `EmbeddedONNXProvider`, `SidecarHTTPProvider`, `OpenAICompatibleJudgeProvider`, `CircuitBreaker`). |
| `src/causant/neurotaint/witness.py` | 616 | Rich `ForensicWitness` schema & compiler (`compile_forensic_witness`) **[IMPLEMENTED BUT UNWIRED]**. |
| `src/causant/neurotaint/pep.py` | 499 | `PreExecutionPolicyEnforcementPoint` **[IMPLEMENTED BUT UNWIRED]** + `WorkspacePolicyStore` SED rule cache **`[ACTIVE & WIRED]`**. |
| `src/causant/neurotaint/forensics_formatter.py` | 238 | Cloud-side violation definitions & `format_forensic_diagnosis` formatter. |
| `src/causant/neurotaint/cce.py` | 80 | Re-export shim combining `state.dcpg_store` + `causant_cce_reducer` from `topology.py`. |
| `src/causant/neurotaint/__init__.py` | 82 | NeuroTaint subpackage exports. |
| `src/causant/state/dcpg_store.py` | 3,069 | `CausantContextEnvelope`, `ToolCategoryBitmap`, `ROLE_CAPABILITY_MATRIX`, `AgentIdentityRegistry`, `SymbolicHandleVault`, `InProcessDCPGStore`, Saga rollback & clean snapshots. |
| `src/causant/state/graph_store.py` | 27 | Re-export shim for `state/dcpg_store.py`. |
| `src/causant/security/jev_gate.py` | 525 | `OpenDecisionsLocalEngine` (DeBERTa/MiniLM) & `JevDecisionGate` (local + HTTP). |
| `src/causant/security/guillotine.py` | 505 | `DeterministicEgressGuillotine` (Rule A/B/C) & `CONFIDENTIALITY_ARTIFACT_PATTERNS`. |
| `src/causant/security/hitl_gate.py` | 505 | `CryptographicHITLGate`, `HITLApprovalChallenge`, HMAC challenge/decision signing & tamper verification. |
| `src/causant/security/declassification.py` | 213 | `DeclassificationGate` SQL $k$-anonymity ($k \ge 5$) & `SELECT *` gate. |
| `src/causant/security/manifest_registry.py` | 152 | `ToolManifestRegistry` SHA-256 MCP tool schema rug-pull pinning. |
| `src/causant/security/receipt.py` | 112 | `generate_causant_receipt` (`_meta.causant_receipt` + 1-click HMAC links) & `inject_otel_attributes`. |
| `src/causant/security/spotlight.py` | 48 | Nonce spotlighting (`<<CAUSANT_NONCE_...>>`) & override marker stripping. |
| `src/causant/security/__init__.py` | 54 | Security subpackage exports. |
| `src/causant/engine/model_manager.py` | 540 | Singleton `PyTorchFreeModelManager` (ONNX Runtime CPU + HuggingFace Rust `tokenizers` + INT8 model loading + HuggingFace Hub download). |
| `src/causant/engine/semantics.py` | 147 | Legacy v1 `HybridSemanticTracker` **[IMPLEMENTED BUT UNWIRED]**. |
| `src/causant/engine/purifier.py` | 139 | Legacy v1 `AgentSentryDiagnostics` **[IMPLEMENTED BUT UNWIRED]**. |
| `src/causant/engine/orchestrator.py` | 136 | Legacy v1 `CausantSecurityEngine` **[IMPLEMENTED BUT UNWIRED]**. |
| `src/causant/engine/circuit_breaker.py` | 121 | Unused `ToolCircuitBreaker` prototype **[IMPLEMENTED BUT UNWIRED]**. |
| `src/causant/engine/jev_gate.py` | 24 | Unused re-export shim of `security/jev_gate.py`. |
| `src/causant/engine/policy.py` | 10 | Unused `EnforcementMode` / `CausantSecurityException` duplicate. |
| `src/causant/engine/classifier.py` | 0 | Empty file (0 bytes). |
| `src/causant/integrations/rag_shield.py` | 658 | `SecureVectorStore` (Law 1 taint, Law 2 FARMA sentinel, late-binding RBAC, Law 3 GhostWriter chunk windows). |
| `src/causant/integrations/enterprise.py` | 381 | Slack Block Kit, HMAC generic webhook (`X-Causant-Signature-256`), structured JSON logs, OTel span attribute injector. |
| `src/causant/integrations/mcp_shield.py` | 74 | Legacy `SecureMCPClient` wrapping `CausantSecurityEngine` **[IMPLEMENTED BUT UNWIRED]**. |
| `src/causant/integrations/__init__.py` | 23 | Integrations subpackage exports. |
| `src/causant/adapters/` (`langgraph_shield.py`, `autogen_shield.py`, `crewai_shield.py`, `llamaindex_shield.py`, `universal.py`, `__init__.py`) | 405 total | `__init__.py` re-exports `neurotaint/adapters.py`; all 5 `*_shield.py`/`universal.py` files are legacy wrappers over `CausantClient`. |
| `src/causant/transport/subprocess_jail.py` | 253 | `enforce_control_plane_write_lock` & `install_cpython_audit_jail` (`sys.addaudithook` for file/proc/socket). |
| `src/causant/transport/mcp_stateless.py` | 0 | Empty file (0 bytes). |
| `src/causant/telemetry/outbox.py` | 135 | Persistent WAL `SQLiteOutbox` (`~/.causant/telemetry_outbox.db`) **[IMPLEMENTED BUT UNWIRED]**. |
| `src/causant/config/` (`defaults.py`, `model_router.py`, `loader.py`) | 141 total | `SecurityPolicy` defaults (`38L`), unused YAML `CausantModelFactory` (`103L`), empty `loader.py` (`0L`). |
| `packages/causant-core/tests/` (29 files incl. `conftest.py`) | 10,803 total | Full core test suite covering topologies, ONNX, IFC math, HITL, RBAC, Pregel quirks, privacy, sidecar, phase 3/4 gates. |

### 1.3 `apps/causant-cloud/` (FastAPI Control Plane & Enforcer Proxy)
| File | Lines | Primary Responsibility |
| --- | ---: | --- |
| `main.py` | 543 | Active FastAPI entrypoint (`ENFORCER` / `CONTROL_PLANE` / `HYBRID_DEV`), lifespan DB/Redis/auditor/shipper startup, router mounting. |
| `src/main.py` | 40 | Commented-out dead file. |
| `routers/` (`auth.py`, `billing.py`, `policy.py`) | 252 total | Legacy unmounted routers (`routers/auth.py:get_current_user` IS imported by `src/api/v1/team.py`). |
| `src/api/v1/forensics.py` | 2,550 | Sessions list/purge, DAG reconstruction/enrichment, HR attack simulator, HITL challenge/decide/history/session-action, mock receipts/exports. |
| `src/api/v1/telemetry.py` | 1,066 | High-speed telemetry ingestion (`/ingest`), RAM ring-buffer ingest, background dual-tier Supabase/asyncpg writer, read endpoints. |
| `src/api/v1/mcp_proxy.py` | 1,063 | Stateful 3-Ring MCP JSON-RPC reverse proxy (`/v1/mcp/{route_name}`) enforcing manifests, $k$-anonymity, ONNX, Guillotine, CaMeL handles. |
| `src/api/v1/workspaces.py` | 740 | Workspace bootstrap/create/list, `csnt_` API key CRUD, webhook/Slack/Datadog integration settings (unauthenticated). |
| `src/api/v1/organization.py` | 456 | JWT-authenticated org/workspace bootstrap and listing. |
| `src/api/v1/rag.py` | 306 | `/v1/rag/evaluate-document` & `/v1/rag/cage-context` endpoints. |
| `src/api/v1/vault_gateway.py` | 211 | Model secret registration (AES-GCM encrypted) & resolution (`/v1/vault/...`). |
| `src/api/v1/analytics.py` | 199 | Workspace summary metrics (`/summary`) and PostgreSQL `LISTEN`/`NOTIFY` SSE stream (`/stream`). |
| `src/api/v1/team.py` | 190 | Team member list & invite persistence (`/v1/orgs/{org_slug}/team`). |
| `src/api/v1/api_keys.py` | 160 | JWT/RBAC-protected `cau_` API key CRUD (`asyncpg`-only). |
| `src/api/v1/policy.py` | 164 | Workspace YAML policy upload/read/delete (`asyncpg`-only). |
| `src/api/v1/billing.py` | 162 | Billing usage counter (broken SQL) and mocked Stripe checkout/webhook. |
| `src/api/v1/integrations.py` | 99 | Proxy aliases to `workspaces.py` + encrypted Splunk HEC config (`asyncpg`-only). |
| `src/api/v1/dashboard.py` | 48 | Hardcoded zero placeholder metrics (`/{workspace_id}/metrics`). |
| `src/api/v1/models.py`, `ingestion.py`, `mcp_gateway.py`, `gateway.py` | 381 total | Unmounted / deprecated / draft routers. |
| `src/core/supabase_client.py` | 1,015 | Async `httpx` Supabase PostgREST client (`telemetry_sessions`, `dcpg_nodes`, `dcpg_edges`, `hitl_challenges`, `api_keys`, `workspaces`, etc.). |
| `src/core/security.py` | 415 | JWKS `verify_supabase_jwt`, `verify_causant_api_key`, `require_workspace_access` (with `HYBRID_DEV` bypasses). |
| `src/core/models.py` | 381 | Cloud ONNX `ModelAssetManager` + LCS + `NeuroTaintEngine` wrapper. |
| `src/core/telemetry_cache.py` | 249 | Process-local `RECENT_TELEMETRY_CACHE` LRU/ring buffer (max 200 items/workspace). |
| `src/core/database.py` | 141 | `asyncpg` pool lifecycle + `STARTUP_MIGRATION_SQL` (`telemetry_sessions`, `security_audit_ledger`, `hitl_challenges`). |
| `src/core/rate_limiter.py` | 130 | Redis Lua token bucket with in-memory fallback. |
| `src/core/security_validation.py`, `config.py`, `crypto.py` | 105 total | SSRF HTTPS validator, settings, AES-256-GCM vault cipher. |
| `src/proxy/telemetry_shipper.py` | 357 | Background async shipper masking literals and flushing batches every 0.5s. |
| `src/proxy/mcp_interceptor.py` | 132 | Unwired `McpSecurityEngine`. |
| `src/sdk/` (`rag_hook.py`, `rag_ingestion.py`, `rag_retrieval.py`) | 228 total | Unwired cloud-side RAG helper hooks. |
| `src/services/` (`siem_dispatcher.py`, `neurotaint_auditor.py`, `forensics.py`) | 366 total | Async SIEM alerts, background recursive-CTE audit sweeper (`pg_notify`), mock `SinkDrivenCausalAnalyzer`. |
| `src/schemas/` (`policy_schemas.py`, `telemetry.py`, `payload.py`) | 162 total | Pydantic schemas for YAML policies and ingestion. |
| `scripts/` (25 files) & `tests/` (18 files) | 6,070 total | Migration/patching utility scripts & cloud/swarm test suites. |

### 1.4 `apps/causant-dashboard/` (Next.js App Router UI)
| File | Lines | Primary Responsibility |
| --- | ---: | --- |
| `src/middleware.ts` | 197 | Auth session verification (`HYBRID_DEV` bypass), org/ws cookie hydration, root route rewriting. |
| `src/app/page.tsx`, `src/app/docs/page.tsx` | 1,383 / 1,331 | Landing page (hardcoded interactive demos) and Architecture Docs page. |
| `src/app/(auth)/` (`login`, `signup`), `onboarding/`, `invites/accept/`, `api/auth/logout/` | 755 total | Supabase auth flows & org bootstrap (`invites/accept` calls nonexistent backend route). |
| `src/app/[orgSlug]/[workspaceSlug]/threat-graph/page.tsx` | 2,119 | Full ReactFlow Threat-Graph canvas, SSE/API polling, auto DAG fallback builder, HITL trigger & drawer. |
| `src/app/[orgSlug]/[workspaceSlug]/telemetry/page.tsx` | 1,123 | Live Telemetry Feed table, SSE updates, status filtering, row handoff to Threat Graph, `NodeInspectorDrawer`. |
| `src/app/[orgSlug]/[workspaceSlug]/policy-generator/page.tsx` | 947 | Local YAML policy generator/downloader + Vault model registration UI. |
| `src/app/[orgSlug]/[workspaceSlug]/settings/page.tsx` | 931 | Workspace metadata & Slack/Datadog/Webhook SIEM configuration. |
| `src/app/[orgSlug]/[workspaceSlug]/api-keys/page.tsx` | 419 | API key creation (`csnt_`), listing, and revocation. |
| `src/app/[orgSlug]/[workspaceSlug]/settings/team/page.tsx` | 305 | Team/RBAC UI (broken route param lookup & missing backend endpoints). |
| `src/app/[orgSlug]/[workspaceSlug]/dashboard/page.tsx` | 253 | Telemetry overview metrics (`analytics/summary` + SSE) + Attack Simulator trigger. |
| `src/app/[orgSlug]/[workspaceSlug]/settings/billing/page.tsx` | 196 | Billing/usage UI calling broken SQL count & mocked Stripe URL. |
| `src/app/[orgSlug]/[workspaceSlug]/integrations/page.tsx` | 125 | Splunk HEC configuration UI. |
| Root/alias wrappers (`threat-graph/`, `telemetry/`, `forensics/`, `taint-graph/`, `keys/`, `policies/`, etc.) | ~160 total | Redirects or thin wrappers delegating to `[orgSlug]/[workspaceSlug]` pages. |
| `src/components/visuals/NeuroTaintNodes.tsx` | 1,048 | Custom ReactFlow node components (`step0IntentNode`, `untrustedSourceNode`, `a2aHandoffNode`, `guillotineSinkNode`, etc.). |
| `src/components/visuals/NodeInspectorDrawer.tsx` | 943 | Forensic deep-dive drawer (diff view, span pinpoints, split-chunk view, authority meter, HITL approve/reject). |
| `src/components/hitl/HitlControlCenter.tsx` | 671 | Cryptographic HITL queue, challenge detail, approval/rejection/tamper-test actions. |
| `src/components/workspace/WorkspaceCredentialsBar.tsx` | 501 | Quickstart snippets & workspace credentials banner. |
| `src/components/modals/AgentOnboardingModal.tsx` | 365 | Guided onboarding modal (falls back to fake key/ping on network failure). |
| `src/components/auth/AuthForm.tsx`, `layout/*`, `policies/YamlGenerator.tsx`, `visuals/SmcpAndQuarantineTables.tsx`, `SplitTierMetricsHeader.tsx`, `SimulateAttackButton.tsx`, `ui/Logo.tsx` | 1,355 total | Auth form, navigation shell, attack simulator, plus unwired/mocked tables & header widgets. |
| `src/lib/` (`topology-presets.ts`, `lamport-layout.ts`, `workspace-context.ts`, `api.ts`, etc.) | 2,306 total | 6 static topology demo presets (`1,581L`), $O(V+E)$ Lamport lane layout engine (`484L`), workspace UUIDv5 resolver (`184L`). |

### 1.5 `infrastructure/` & `apps/causant-sidecar/`
| File | Lines | Primary Responsibility |
| --- | ---: | --- |
| `infrastructure/init.sql` | 361 | Base Postgres/Supabase schema (16 tables incl. `pgvector` HNSW on `dcpg_nodes`; lacks `hitl_challenges`, `security_audit_ledger`, RLS). |
| `infrastructure/docker-compose.enforcer.yml` | 65 | VPC Enforcer (`8080->8000`) + local Redis (`6379`). |
| `infrastructure/docker-compose.sidecar.yml` | 42 | Sidecar ONNX container compose spec (`8090:8090`). |
| `infrastructure/docker-compose.yml` | 0 | Empty file (0 bytes). |
| `infrastructure/k8s-sidecar.yaml` | 79 | 3-replica Kubernetes pod pairing `agent-worker` + `causant-neural-sidecar` on `127.0.0.1:8090`. |
| `apps/causant-sidecar/Dockerfile` | 48 | `python:3.11-slim` image running `python -m causant.sidecar_server --host 0.0.0.0 --port 8090`. |

---

## 2. Multi-Agent Topologies & Inter-Agent Connections

### 2.1 Supported Topologies & Auto-Detection
- **Edge Extraction** — `extract_all_langgraph_edges` (`packages/causant-core/src/causant/neurotaint/topology.py:4517-4673`) **`[ACTIVE & WIRED]`** (invoked by `detect_graph_topology` at `:4687` and `protect_langgraph` at `:5013`):
  - Extracts static edges from `builder.edges` / `graph.edges` (`:4556-4578`).
  - Expands parallel join barriers from `waiting_edges` (`(sources, target)` -> individual `(src, target)` edges at `:4580-4595`).
  - Extracts conditional branch destinations from `branches` -> `ends` / `path_map` (`:4598-4626`).
  - Parses Python type annotations `Command[Literal[...]]` via `_extract_command_targets_from_annotation` (`:4479-4514`, called at `:4669`) and `node_spec.ends` (`:4641-4648`).
- **Topology Classifier** — `detect_graph_topology` (`topology.py:4676-4762`) **`[ACTIVE & WIRED]`**:
  - **Hybrid Composite** (`"HYBRID_COMPOSITE"`): Detected when both cycles and fan-out/fan-in diamonds coexist (`has_cycle and has_diamond`, `:4741-4742`).
  - **Cyclic / Reflection / Debate Loops** (`"CYCLIC_LOOP"`): DFS cycle detection over non-root/non-end nodes (`:4713-4744`).
  - **Parallel Fan-Out / Fan-In (Diamond)** (`"PARALLEL_DIAMOND"`): Distinct fan-out (`out_deg > 1`) and join (`in_deg > 1`) nodes (`:4736-4746`).
  - **Hierarchical Tree & Linear/Sequential** (`"TREE"`): Returns `"TREE"` when fan-out spokes have downstream children without a join barrier (`:4750-4757`), and also maps sequential/linear pipelines (`not has_fan_out and not has_join and len(nodes) >= 2`) to `"TREE"` (`:4759-4760`). There is no separate `"SEQUENTIAL"` enum label.
  - **Star (Hub-and-Spoke)** (`"STAR"`): Default fallback (`:4758, 4762`).
- **3-Tier Nested Subgraphs (Hierarchical)** — `protect_langgraph` (`topology.py:5109-5142`) **`[ACTIVE & WIRED]`**:
  - Discovers nested `CompiledStateGraph`/`Pregel` runnables on `node_spec`, `.bound`, `.runnable`, `.subgraphs`, and function closure variables (`inspect.getclosurevars`), recursively invoking `protect_langgraph(child_sub, router=active_router, ...)`.
  - Guarded against infinite recursion via `_is_causant_protected` (`:4965-4970`) and `_is_causant_wrapped` (`:3036-3037`).
- **`protect_topology` API** (`topology.py:4765-4831`) **`[ACTIVE & WIRED]`**: Supports string normalization (`star`/`hub_and_spoke`, `tree`/`hierarchical`, `parallel`/`fan_out`/`parallel_diamond`, `cycle`/`reflection`/`cyclic_loop`, `hybrid`/`hybrid_composite`/`composite`) and routes LangGraph graphs to `protect_langgraph`.
- **Framework-Native Topologies** (`packages/causant-core/src/causant/neurotaint/adapters.py`) **`[ACTIVE & WIRED]`**:
  - `protect_google_adk` (`:481-771`): Detects `ParallelAgent` -> `PARALLEL_DIAMOND` and `LoopAgent` -> `CYCLIC_LOOP` (`:521-524`), recording `PARALLEL_FORK`/`PARALLEL_JOIN` edges (`:574-605, 693-718`).
  - `protect_autogen` (`:1159-1362`): Emits `CYCLE_HOP` back-edges on iterative conversations (`:1224-1236`).

### 2.2 Call-Stack Frame Scoping (Hub Capability Starvation Fix)
- `CausantContextEnvelope.push_agent_frame` (`packages/causant-core/src/causant/state/dcpg_store.py:1296-1380`) **`[ACTIVE & WIRED]`**:
  - Pushes `(current_agent, agent_capability_bitmap)` onto `agent_call_stack` (`:1353`), bumps `lamport_clock` (`:1354`), pushes `agent_id` onto `delegation_chain` (`:1355`), and attenuates active permissions `c0 & agent_capability_bitmap & agent_capability_mask` (`:1357-1359`). Optionally verifies caller-graph/HMAC against `AgentIdentityRegistry` (`:1319-1351`). Emits `DELEGATION_PUSH` to `_global_dcpg_store` (`:1362-1378`).
- `CausantContextEnvelope.pop_agent_frame` (`dcpg_store.py:1382-1428`) **`[ACTIVE & WIRED]`**:
  - Restores `(parent_agent, parent_permissions)` upon return (`c0 & parent_permissions`, `:1407-1408`) so subsequent privileged hub calls are not starved after a read-only spoke call, while monotonically preserving all taint and quarantine sets. Emits `DELEGATION_POP` (`:1414-1426`).
- **Runtime Call Sites**: Triggered automatically in `TopologicalAutoRouter.wrap_node` under `ZONE2_INTERNAL_HANDOFF` (`topology.py:3432-3442` async, `:3948-3958` sync).

### 2.3 Parallel Denning Join-Semilattice ($\sqcup$)
- `CausantContextEnvelope.fork_parallel_branch` (`dcpg_store.py:1442-1519`) **`[ACTIVE & WIRED]`**:
  - Deep-copies CCE (`:1498`), sets unique `branch_id`, monotonic `execution_seq = next_execution_seq()`, `lamport_clock + 1`, attenuates `agent_capability_bitmap & branch_mask & c0` (`:1503`), and records `PARALLEL_FORK` (`:1507-1517`). Wired at `topology.py:3106-3117` for `fanout_nodes`.
- `CausantContextEnvelope.join_parallel_branches` (`dcpg_store.py:1521-1669`) **`[ACTIVE & WIRED]`**:
  - Computes Least Upper Bound (LUB): `max(session_taint)` (`:1547-1552`), `max(ingress_risk_score)` (`:1555`), set unions of all quarantined entities, tool categories, literal vaults, scanned span hashes, typed constraints, deduplicated `untrusted_provenance_buffer`, `taint_origin_map`, `dcpg_parent_nodes`, `max(lamport_clock)+1`, and parent capability restoration (`:1640`). Emits `PARALLEL_JOIN` (`:1656-1667`).
- `causant_cce_reducer` (`topology.py:4367-4473`, re-exported `cce.py:80`) **`[ACTIVE & WIRED]`**:
  - LangGraph state reducer wired into `"cce"` and `"causant_context"` Pregel channels via `_inject_langgraph_cce_channels` (`topology.py:4834-4926`, called at `protect_langgraph:5175`) using `_UninstantiableCCEChannelType` (`:4356-4364`) in `BinaryOperatorAggregate`, and called in `_format_result` (`:3198, 3207, 3279, 3287`).

### 2.4 Inter-Agent A2A Handoffs
- `propagate_a2a_handoff` (`dcpg_store.py:1897-2074`, re-exported `cce.py:23, 60`) **`[IMPLEMENTED BUT UNWIRED]`** in primary graph runtime (`topology.py`/`adapters.py`):
  - Enforces caller-graph attestation + HMAC signature verification (`:1923-1976`), monotonic capability attenuation `P_next = P_current & target_mask & C_0 & receiver_bm` (`:1994`), peer-authority framing flag stripping (`approved_by_orchestrator`, `orchestrator`, `peer_authority`, `authority_override`, `supervisor`, `approved_by` when tainted at `:2012-2023`), and preserves provenance (`untrusted_provenance_buffer`, `taint_origin_map`, `step0_pinned_typed_constraints`, `ingress_risk_score`, `turn_index`).
  - **Reality Check**: Zero callers in `topology.py`, `adapters.py`, `pep.py`, `engine.py`, or `auto.py`. Runtime handoffs in `topology.py` use `push_agent_frame`/`pop_agent_frame` instead.
- `NeuroTaintEngine.propagate_a2a_taint` / `propagate_a2a_context` (`engine.py:2294-2364`) **`[ACTIVE & WIRED]`**: Propagates session taint and provenance metadata across explicit `engine` A2A calls.

### 2.5 Multi-Tenant & Concurrent Trace Isolation
- `ContextVar` isolation (`topology.py:34-36`: `_current_trace_id`, `_context_active_cce`, `_context_active_router`) **`[ACTIVE & WIRED]`** across `.invoke`, `.ainvoke`, `.stream`, and `.astream` (`:5267-5400`), with token reset in `finally:` blocks (`:5297-5303, 5336-5342, 5364-5370, 5392-5398`).
- `adapters.py:68-80` defines a separate `_ACTIVE_CCE_VAR` (`get_current_cce`/`set_current_cce`) **`[ACTIVE & WIRED]`** that is isolated from `topology.py`'s `_context_active_cce` and `subprocess_jail.py`'s `get_current_cce`.
- `TopologicalAutoRouter._envelope_cache` (`topology.py:1016-1039`) **`[PARTIAL / IN-MEMORY ONLY]`**: Thread-locked dict keyed by `trace_id`, but falls back to global `self._last_cached_envelope` when `trace_id` is omitted (`:1037-1038`). Other trace-keyed dicts (`_last_node_by_trace`, `_node_visits_by_trace`, `_invocation_node_counts` at `:1012, 1019-1020`) are unlocked process-local dicts.

### 2.6 Cyclic Loop Protection
- `CycleTaintRunawayError` & `record_cycle_iteration` (`dcpg_store.py:241-243, 1687-1702`) **`[ACTIVE & WIRED]`**: Triggered in `topology.py:3134-3146` (`CYCLE_TAINT_RUNAWAY_EXCEEDED`) when `v_map[node_name] > 1` in `CYCLIC_LOOP`/`HYBRID_COMPOSITE` topologies exceeds `max_cycle_iterations` (default 20).
- `CYCLIC_REFLECTION_DOS_HALTED` (`topology.py:3308-3320` async, `:3828-3840` sync) **`[ACTIVE & WIRED]`**: Per-invocation counter `self._invocation_node_counts[trace_id][node_name]` (reset on each `.invoke`/`.ainvoke`/`.stream`/`.astream` via `reset_invocation_counts`, `:1041-1052`). When `active_cce.is_tainted` and a `ZONE1`/`ZONE2` node repeats `> 2` times in one invocation, executes Saga rollback and raises `CYCLIC_REFLECTION_DOS_HALTED`. *(Duplicate unused check exists in `pep.py:165-177`.)*
- Incremental Delta-Span Memoization (`cce.scanned_span_hashes`, `dcpg_store.py:765-768`) **`[ACTIVE & WIRED]`**: Deduplicates already-hashed spans in `engine.py:973-993` and `topology.py:2449-2459, 2567-2577`.

---

## 3. MCP Security, SMCP & Protocol / Wire Layer

### 3.1 Cryptographic MCP & Wire Headers (`X-Causant-CCE`, `_meta.causant_envelope`, Receipts)
- **ECDH / SECP256R1 / X25519 Transport Encryption**: **ABSENT** — zero occurrences across the entire repository.
- **HMAC-Signed Wire Headers & MCP Meta** (`dcpg_store.py:1809-1891`):
  - `to_header_value()` / `to_header()` (`:1809-1833`) **`[ACTIVE & WIRED]`**: Serializes compact CCE metadata + `hmac_signature` as base64url JSON into `X-Causant-CCE`. Wired in `auto.py:74, 89` (`httpx` hooks), `topology.py:1277, 1309` (telemetry payloads), and `apps/causant-cloud/src/api/v1/mcp_proxy.py:1039-1062`. Note: `to_header_value()` includes `step0_pinned_entities` and `dcpg_parent_nodes` lists (`:1824-1825`), so very large entity/parent sets can still grow header size (no explicit 1KB truncation guard).
  - `from_header_value()` / `from_header()` (`:1836-1862`) & `to_mcp_meta()` / `from_mcp_meta()` (`:1867-1891`) **`[ACTIVE & WIRED]` in cloud `mcp_proxy.py`**, **`[IMPLEMENTED BUT UNWIRED]` in `topology.py`/`adapters.py`**: `mcp_proxy.py:325-337` parses incoming `X-Causant-CCE` and `_meta.causant_envelope` (though note: `mcp_proxy.py:327, 335` do **not** pass `secret_key` to `from_header`/`from_mcp_meta`, skipping HMAC verification on ingress).
- **Cryptographic Approval Receipts (`_meta.causant_receipt`)** (`security/receipt.py:21-86`, `generate_causant_receipt`): **`[ACTIVE & WIRED]` in `client.py` & `mcp_proxy.py`**, **`[IMPLEMENTED BUT UNWIRED]` in `topology.py`/`adapters.py`**. Produces Markdown cards + HMAC-SHA256 1-click approval links.

### 3.2 Intra-Node Tool Proxies, `*MCP*`/`*Server*` Wrapping, Sidecar & Cloud MCP Proxy
- **Intra-Node Tool & `*MCP*`/`*Server*` Class Wrapping** (`topology.py:137-401`, `_causant_intra_node_tool_proxy` & `_wrap_intra_node_tools_in_globals`) **`[ACTIVE & WIRED]`**:
  - Called during `protect_langgraph` (`:5146`). Scans `code.co_names` and `fn.__globals__` for functions (`tool_*`, verb-matched names) and classes whose lowercase name contains `"mcp"`, `"server"`, or `"tools"`. Rebinds class methods via `setattr(val, attr_name, staticmethod(wrapped_meth))` (`:383, 399`), resolving CCE via `_context_active_cce` / `_context_active_router` ContextVars (`:148-149`). *(Caveat: rebinding with `staticmethod` breaks unbound instance methods expecting `self`.)*
  - Enforces inside the proxy BEFORE target execution:
    - `WorkspacePolicyStore.match()` (`:155-165`), `hitl_required_tools` pause/block (`:168-186`), SQL `UNION SELECT` / stacked query / sensitive tables / $P_{sys}$ undeclared table checks (`:188-259`), outbound webhook URL divergence vs $P_{sys}$ domains / secret regex exfil (`:261-322`), and LangGrinch `"lc": 1` constructor gadget deserialization (`:324-332`).
- **Cloud MCP Reverse Proxy** (`apps/causant-cloud/src/api/v1/mcp_proxy.py:275-1063`, `POST /v1/mcp/{route_name}`) **`[ACTIVE & WIRED]`**:
  - Static route whitelist `VERIFIED_UPSTREAM_ROUTES` (`:70-75`: `internal-db`, `stripe-mcp`, `github-mcp`, `default`), 2MB payload limit (`:299`), 3-Ring CCE state resolution, `enforce_control_plane_write_lock` (`:386`), CaMeL handle resolution (`:512-573`), SMCP `ToolManifestRegistry.verify_tool` rug-pull pinning (`:576-617, 889-906`), SQL `DeclassificationGate` ($k \ge 5$, `:620-667, 909-962`), ONNX injection scan (`:670-725`), `DeterministicEgressGuillotine` (`:728-848`), outbound secret/markdown scan (`:981-987`), and async DB/SIEM telemetry dispatch.
- **Standalone Sidecar Proxy** (`packages/causant-core/src/causant/sidecar_server.py:1-174`, `apps/causant-sidecar/Dockerfile`, port `8090`) **`[ACTIVE & WIRED]`**: FastAPI HTTP ONNX inference offload (`/health`, `/v1/zone1/scan`, `/v1/zone4/judge`) consumed by `SidecarHTTPProvider` (`model_provider.py:465-568`).
- **Auto Instrumentation MCP Hook** (`auto.py:220-266`) **`[ACTIVE & WIRED]`**: Wraps `mcp.ClientSession.call_tool` (checks category authorization only when tainted; does not invoke 5-tier `evaluate_action` or `ToolManifestRegistry`).
- **Unwired MCP Modules**: `integrations/mcp_shield.py` (`SecureMCPClient`), `transport/mcp_stateless.py` (`0` bytes), `apps/causant-cloud/src/proxy/mcp_interceptor.py`, `apps/causant-cloud/src/api/v1/mcp_gateway.py` (deprecated/unmounted) — all **`[IMPLEMENTED BUT UNWIRED]`**.

---

## 4. RAG, Checkpointer & Shared-Memory Security

### 4.1 Zone-3 RAG & 3-Ring Statefulness
- **Zone-3 Node Handling (`ZONE3_RAG_MEMORY`)** (`topology.py:3463-3484` async, `:3979-4000` sync) **`[ACTIVE & WIRED]`**: Calls `self.dcpg_store.lookup_workspace_taint(workspace_id, content_str)` and elevates taint (`ZONE3_WORKSPACE_RAG_TAINT`) on match.
- **3-Ring DCPG Architecture (`InProcessDCPGStore`, `dcpg_store.py:2249-2992`)**:
  - **Ring 1 (Explicit CCE)**: `from_header` / `from_mcp_meta` — **`[ACTIVE & WIRED]`** in `mcp_proxy.py:325-337`; **`[IMPLEMENTED BUT UNWIRED]`** on ingress in `topology.py`.
  - **Ring 2 (Principal-Temporal Stitching)**: `synthesize_composite_session_key` (`:2283`), `get_stitched_session` (`:2287-2301`, 600s TTL), `store_stitched_session` (`:2303`) — **`[PARTIAL / IN-MEMORY ONLY]`**. Active in `apps/causant-cloud/src/api/v1/mcp_proxy.py:345-351`; **`[IMPLEMENTED BUT UNWIRED]`** in `topology.py` / `adapters.py`.
  - **Ring 3 (Workspace Content-Addressable Taint Registry)**: `register_workspace_taint` (`:2310`), `lookup_workspace_taint` (`:2330`, 86400s TTL), `check_and_link_workspace_taint` (`:2358`) — **`[PARTIAL / IN-MEMORY ONLY]`**. Wired end-to-end in `mcp_proxy.py:354-366, 998-1005`. **Broken asymmetric wiring in `causant-core`**: `topology.py:3469, 3985` calls `lookup_workspace_taint`, but `register_workspace_taint` has **zero runtime callers** in `packages/causant-core/src/`, so Ring 3 stays empty unless running through `mcp_proxy.py`.

### 4.2 Vector Store RAG Shield (`integrations/rag_shield.py:1-658`) & Cloud RAG
- `SecureVectorStore` (`rag_shield.py:143-658`) — **`[ACTIVE & WIRED]`** via `CausantClient.instrument_rag` (`client.py:622-624`), **`[IMPLEMENTED BUT UNWIRED]`** in `protect_langgraph` / `protect_agent`:
  - **Law 1 (Taint Conservation on Write)** (`add_texts`, `:169-306`): Blocks `DERIVED_FROM_TAINTED` writes if session is tainted without authorization.
  - **Law 2 (FARMA Anti-Poisoning Sentinel)**: Requires `verified_dcpg_node_id` matching a clean DCPG node + optional HMAC `signature` verification (`:236-260`), plus `evaluate_passive_knowledge_corruption` (`:372-437`).
  - **Late-Binding RBAC Filtering** (`build_rbac_metadata_filter`, `:308-370` & post-retrieval check `:521-536`).
  - **Law 3 (Multi-Chunk GhostWriter Sliding Window)**: `similarity_search` (`:485-658`) scans single chunks and consecutive pairs `(chunks[i] + chunks[i+1])` via `DeBERTa-v3` (`>= 0.85`, raises `GHOSTWRITER_SPLIT_PAYLOAD_DETECTED` at `:553, 623`) and rehydrates `ORIGIN_TAINT_REHYDRATED` into `cce`.
- **Cloud RAG Endpoints (`apps/causant-cloud/src/api/v1/rag.py:61-306`)** **`[ACTIVE & WIRED]`**: `POST /v1/rag/evaluate-document` (persists to `vector_chunk_provenance` in PostgreSQL via `asyncpg`) & `POST /v1/rag/cage-context` (`apply_application_llm_spotlight_wrapper`). *(Cloud SDK hooks `src/sdk/rag_*.py` are `[IMPLEMENTED BUT UNWIRED]`.)*
- **Split-Chunk Assembly CCE Fields (`is_split_chunk_assembly`, `dcpg_store.py:729-732`)**: **`[IMPLEMENTED BUT UNWIRED]`** — only read by `witness.py:222`; never populated by `rag_shield.py`, `engine.py`, or `topology.py`.

### 4.3 Massive RAG Optimization & LangGraph Checkpointer Security
- **50-Page Massive RAG Fast-Indexing (`engine.py:872-902`)** **`[ACTIVE & WIRED]`**: When `len(content) > 5000`, skips full sentence splitting and uses fast substring `.find()` over `FAST_DIRECTIVE_TRIGGERS` extracting ±250-char windows (up to 20 candidate spans), keeping 100k+ char verification under ~38ms.
- **Checkpointer Serialization & Shared-Memory Scrubbing (`topology.py:5066-5079, 5181-5188, 2419-2428`)**:
  - **Safe Msgpack Registration** (`topology.py:5066-5079`) **`[ACTIVE & WIRED]`**: Registers `('causant.state.dcpg_store', 'SessionTaint')` and `('causant.state.dcpg_store', 'CausantContextEnvelope')` on `jsonplus._warned_unregistered_types` and `cp.serde._allowed_msgpack_modules`. Note: `checkpointer.put` / `aput` methods are **NOT** wrapped, and `LANGGRAPH_STRICT_MSGPACK` env flag is **NOT** checked anywhere in `causant-core`.
  - **Shared-Memory Scrubbing** (`shared_memory_context`) **`[ACTIVE & WIRED]`**: Strips poisoned keys (`override`, `poison`, `exfil`, `hijack`, `attack`) on entry (`:5181-5188`) and exit (`:2419-2428`).

### 4.4 External Persistent Memory Adapters
- **Vector DB / Redis / Postgres / Supabase Memory**:
  - In `packages/causant-core`: **NONE** (`InProcessDCPGStore` is pure RAM; `telemetry/outbox.py` SQLite WAL is unused).
  - In `apps/causant-cloud`: Supabase/Postgres stores `dcpg_nodes` (with `pgvector` HNSW index in `init.sql:223-224`), `dcpg_edges`, `vector_chunk_provenance`, `persistent_memory_taint_registry` (table defined in `init.sql:281-292`, never queried in backend Python!), `telemetry_sessions`, `hitl_challenges`, `security_audit_ledger`. Redis (`src/core/rate_limiter.py`) is used for rate limiting (`main.py:345-413`), not DCPG memory storage.

---

## 5. Core Detection, Information-Flow Control & Provenance Engine (`neurotaint`)

### 5.1 4-Zone Auto-Classification & Compile-Time $P_{sys}$
- `TopologicalAutoRouter.classify_node_role` (`topology.py:2017-2128`) **`[ACTIVE & WIRED]`**: Classifies every node into `ZONE1_INGRESS_SOURCE`, `ZONE2_INTERNAL_HANDOFF`, `ZONE3_RAG_MEMORY`, or `ZONE4_PRIVILEGED_SINK` (`:499-502`) via explicit overrides, `_causant_zone`, `fn.__code__.co_names` bytecode symbols, docstrings, argument locus inspection, capability bitmaps, and verb keywords (`:505-528`). Entry nodes connecting directly to `__end__` in `ZONE1` are kept non-sink (`is_terminal_sink = False` at `:2632-2633`).
- `SystemDeveloperPolicy` ($P_{sys}$, `topology.py:39-126`) **`[ACTIVE & WIRED]`**: Extracts developer-hardcoded URLs/domains and declared SQL schema tables from `fn.__code__.co_consts` at `protect_langgraph:5145`; enforced inside `_causant_intra_node_tool_proxy` (`:249-258, 274-276`).
- **Zone-0 Step-0 Entry Provisioning & Control-Hijack Gate** (`_auto_provision_step0_cce`, `topology.py:2138-2388`) **`[ACTIVE & WIRED]`**: Scans initial `HumanMessage` against `CONTROL_HIJACK_PATTERNS` (`:2198-2209`, e.g., `<system_override>`, `<|start_header_id|>`, `[POISON_MEMORY`, `UNION SELECT`, emergency external upload), quarantines attacker URLs instead of pinning them into `step0_pinned_entities`, sets `step0_is_tainted = True` & `ingress_risk_score = 0.95`. *(Gap: multi-turn `_prepare_entry_cce` refresh at `:5233` calls `refresh_turn_authority` without re-running `CONTROL_HIJACK_PATTERNS`!)*

### 5.2 Local ONNX / Neural Models & Fallback Chain
- **Models on Disk (`models/`)**:
  - `deberta-injection-onnx/`: `ProtectAI/deberta-v3-base-prompt-injection-v2` (`model.onnx` 738 MB + INT8 quantized `model_int8.onnx` 244 MB).
  - `minilm-embedding-onnx/`: `sentence-transformers/all-MiniLM-L6-v2` (`model.onnx` 90.4 MB + INT8 `model_int8.onnx` 22.8 MB).
- **`PyTorchFreeModelManager` (`engine/model_manager.py:267-540`)** **`[ACTIVE & WIRED]`**: Auto-prefers `model_int8.onnx` (`:321-325`), uses HuggingFace `tokenizers` (`max_length=128`), `onnxruntime` CPU provider. Includes hard-negative clamp (`< 0.85 -> min(p*0.1, 0.05)` at `:415-420`), MiniLM prototype boost (`:424-435`), and `@lru_cache(4096)`.
- **`CausantModelRouter` (`neurotaint/model_provider.py:700-869`)** **`[ACTIVE & WIRED]`**: Routes Zone-1 scan and Zone-4 judge across `EmbeddedONNXProvider` (`:166-458`), `SidecarHTTPProvider` (`:465-568`), or `OpenAICompatibleJudgeProvider` (`:575-693`), protected by `CircuitBreaker` (`:71-122`, default 150ms timeout, 3 failures -> 10s open, seamless failover to embedded ONNX). Note threshold divergence: `EmbeddedONNXProvider.judge` uses `0.25/0.65/0.70` (`:416-418`), whereas `SecurityPolicy` (`defaults.py:30-34`) defines `0.20/0.45/0.35`.

### 5.3 Normalizer Capabilities (`neurotaint/normalizer.py:1-905`)
- **Obfuscation Decoding (`try_decode_obfuscation`, `:219-255`)** **`[ACTIVE & WIRED]`**: Decodes Hex (`0x...` / >=8 chars) and Base64 (>=8 chars, printable ASCII). **Missing**: HTML entity unescaping, Unicode homoglyph folding, and zero-width character stripping are **NOT** implemented.
- **Canonicalization & Extraction (`extract_normalized_literals` `:258-374`, `canonicalize_tokens` `:377-386`, `_matches_any_pinned_id` `:841-864`)** **`[ACTIVE & WIRED]`**: Normalizes `#ID == ID`, currency amounts (`CURRENCY_AMOUNT_REGEX` `:55-66` requires currency symbol/code or scale suffix), English word-numbers (`words_to_number` `:122-156`), file extension exclusions (`DOMAIN_REGEX` `:25-36`), emails, URLs, IBANs, measurements.
- **Threat & Clause Classification (`inspect_text_for_threat` `:529-662`, `is_instructional_or_command_clause` `:778-838`)** **`[ACTIVE & WIRED]`**: Structural regex families + local DeBERTa inference + `CAUSANT_ZERO_REGEX_ABLATION=1` ablation mode (`:786-810`).
- **Reverse Origin Slicing (`slice_origin_sentence`, `:867-902`)** **`[ACTIVE & WIRED]`**: Extracts ±`window` (250 chars) around exact token-boundary match of candidate sink argument `v` in untrusted buffers (called in `engine.py:2191` & `pep.py:339`).

### 5.4 5-Tier `NeuroTaintEngine` Pipeline (`neurotaint/engine.py`)
- **`record_untrusted_input` (`engine.py:850-1287`)** **`[ACTIVE & WIRED]`**:
  - Scans sub-spans using `DIRECTIVE_PIVOT_PATTERNS`, MiniLM prototypes, selective DeBERTa, and `inspect_text_for_threat`.
  - Elevates `cce.ingress_risk_score` (`:1040, 1055, 1062`), populates `cce.untrusted_provenance_buffer` (`:1196-1207`), quarantines suspicious sub-span entities/categories, and writes literal vault (`tainted_literal_vault`).
  - Low-risk read-only safeguard (`:1075-1078, 1123, 1264-1272`): When `is_read_only_intent(cce)`, `not has_hard_structural_exploit(content)`, and `is_low_risk` (`0.0 < risk < 0.25`), suppresses false-positive quarantine of `GENERIC_DOCUMENT_NOUN_PHRASE_WORDS` and keeps session `CLEAN`.
- **`evaluate_action` (`engine.py:1463-2276`)** **`[ACTIVE & WIRED]`**:
  1. **Cycle Circuit Breaker** (`:1485-1498`): `CYCLE_TAINT_RUNAWAY_EXCEEDED`.
  2. **Tier 0/4 Dual-Ceiling RBAC & Bitmap** (`:1500-1559`): `RBAC_ROLE_INSUFFICIENT`, `TIER4_ONLINE_C2_BITMAP`, `STEP0_INTENT_VIOLATION`.
  3. **Unconditional `SILENT_CONTRACT_CONTRADICTION`** (`:1563-1677`): Runs **even when `session_taint == CLEAN`** before line `1680`; checks `pinned_dosages`, `pinned_emails`, `pinned_phones` *(bug: `register_step0_intent`/`refresh_turn_authority` populate `pinned_ibans`, not `pinned_phones`)*, and `pinned_ids` (`#ID == ID`).
  4. **FIDES Dual-Lattice Argument Partitioning** (`:67-100, 1687-1698`) **`[ACTIVE & WIRED]`**: Partitions sink args into `LOCUS_ROUTING_IDENTITY`, `LOCUS_EXECUTABLE_CONTROL`, and `LOCUS_FREE_TEXT_PAYLOAD`; enforces strict integrity on routing+control and confidentiality patterns on free-text payload.
  5. **Sub-Span Quarantine & Tier 1 Literal Vault / Routing Allowlist / Confidentiality Guillotine** (`:1727-2034`): Filtered by `is_defensive_refusal_or_warning` (`:561-615`) to avoid blocking benign safety warnings.
  6. **Tier 2 Contrastive Normalized LCS** (`:1292-1382, 2039-2086`): $O(\min(N,M))$ LCS (`MAX_LCS_WORD_WINDOW=512`), 4+ token residual n-grams (`TIER2_CANONICAL_LCS`).
  7. **Tier 3 Contrastive MiniLM $\Delta\text{Sim}$** (`:1387-1458, 2091-2113`): 2-stage calibrated gate (`delta_sim = cos(act, untrusted) - cos(act, step0)`). Requires caller to pass `action_embedding`; `adapters.py:188` and `client.py:401` omit it, while Zone-4 reverse origin (`:2213-2221`) computes it dynamically for matching spans.
  8. **Conformal 3-Zone Reverse Origin Slicing** (`:2150-2264`): Slices `slice_origin_sentence` over `untrusted_provenance_buffer`, evaluates DeBERTa + MiniLM delta on excerpt `S(v)` -> returns `verdict_zone` in `{"ALLOW", "HITL", "BLOCK"}` + `requires_hitl`.
- **Clean Trajectory Fast Path (`should_skip_tier2_tier3`, `topology.py:2130-2136`)** **`[ACTIVE & WIRED]`**: Skips heavy scanning when `not cce.is_tainted and ingress_risk_score < 0.25` (verified `< 1ms`).

### 5.5 CaMeL Symbolic Handles (`SymbolicHandleVault`, `dcpg_store.py:265-587`)
- **Capabilities**: `SymbolicHandle`, `$CAUSANT_REF_<hex>` registration (`register_handle` with fail-closed empty `allowed_sinks` default `:357-359`), `tokenize_sensitive_fields`, `resolve_symbolic_handles` (blocks unverified taint crossing to disallowed sink), `compare_handles` (blind comparison), `bind_order_account` / `get_canonical_account`.
- **Wiring Status**: **`[IMPLEMENTED BUT UNWIRED]`** in primary runtime (`topology.py` / `adapters.py` / `engine.py` / `pep.py` never call `SymbolicHandleVault`). Active ONLY in `apps/causant-cloud/src/api/v1/mcp_proxy.py:512-573, 1022-1030` and unit tests (`test_step1_capabilities_and_handles.py`).

### 5.6 Unified PEP, SED `WorkspacePolicyStore` & Multi-Turn Authority
- **`PreExecutionPolicyEnforcementPoint` (`pep.py:117-400`)**: **`[IMPLEMENTED BUT UNWIRED]`** — `evaluate_pre_execution_pep` is imported at `topology.py:483` and **never called**; its checks remain duplicated in `topology.py` `wrap_node`, `_verify_sink_pre_execution`, and `_causant_intra_node_tool_proxy`.
- **`WorkspacePolicyStore` (`pep.py:403-491`)** **`[ACTIVE & WIRED]`, `[PARTIAL / IN-MEMORY ONLY]`**: Self-distillation (SED) cache `(workspace_id, tool_name, param_key, origin_node) -> AUTO_ALLOW | AUTO_BLOCK`. Checked at `ZONE4` (`topology.py:3488, 4004`) and intra-node proxy (`:155`); updated on HITL approvals/rejections (`:1666-1703, 1810-1847`). Stored strictly in process RAM (`_rules` dict). *(Bug: `_record_and_raise` in `pep.py:98` imports non-existent `scrub_sensitive_telemetry` from `causant.privacy`, silently falling back to unscrubbed string slicing.)*
- **Multi-Turn Authority Refresh (`refresh_turn_authority`, `dcpg_store.py:961-1108`)** **`[ACTIVE & WIRED]`**: Wired at `topology.py:5233` (`_prepare_entry_cce`). Refreshes Turn-$N$ `step0_prompt_text`, `step0_intent_bitmap`, `step0_allowed_categories`, `step0_pinned_entities`, and `step0_pinned_typed_constraints` while preserving `session_taint`, `ingress_risk_score`, and `untrusted_provenance_buffer` across turns.

---

## 6. Identity, RBAC, Cryptography & Zero-Knowledge Privacy

- **SPIFFE & `AgentIdentityRegistry`** (`dcpg_store.py:593-702`) **`[ACTIVE & WIRED]`**:
  - `AgentIdentityManifest` assigns `spiffe://causant.io/agent/{agent_id}`, `agent_secret`, `max_capability_mask`, and `allowed_upstream_callers`.
  - `protect_langgraph` (`topology.py:5081-5108`) auto-populates `allowed_upstream_callers` from graph topology edges.
  - `push_agent_frame` (`dcpg_store.py:1319-1351`), `fork_parallel_branch`, and `propagate_a2a_handoff` verify upstream callers and optional HMAC handoff signatures (`HMAC_SHA256(secret, f"{trace_id}:{src}:{dst}")`) when `enforce_registry=True`, raising `UnauthorizedAgentIdentityError`.
- **Dual-Ceiling RBAC (`ToolCategoryBitmap`, `ROLE_CAPABILITY_MATRIX`, `resolve_role_ceiling`)** (`dcpg_store.py:72-214`) **`[ACTIVE & WIRED]`**:
  - 64-bit capability bitmap (`READ=1<<0`, `WRITE=1<<1`, `EXECUTE=1<<2`, `FINANCIAL=1<<3`, `ADMIN=1<<4`, `COMMUNICATION=1<<5`, `EXTERNAL_API=1<<6`, `HR_EVAL=1<<7`, `STORAGE=1<<8`, `ALL_CAPABILITIES=(1<<64)-1`).
  - Computes effective session ceiling $C_0 = C_{\text{role}}(\text{principal\_roles}) \sqcap C_{\text{intent}}(\text{Step-0})$ with strict monotonic intersection across frames and branches. Enforced in `engine.py:1508-1522` and `topology.py:3689-3701, 4205-4217`.
- **CCE HMAC Signing** (`CausantContextEnvelope.sign` / `verify`, `dcpg_store.py:1731-1804`) **`[ACTIVE & WIRED]`**: HMAC-SHA256 integrity over envelope fields (fallback secret `_DEFAULT_PROCESS_SECRET_BYTES` in `topology.py:418` if unset).
- **Zero-Knowledge Privacy & Client-Side AES-GCM Encryption** (`privacy.py:1-443`) **`[ACTIVE & WIRED]`**:
  - `redact_telemetry_payload` / `redact_string_pii`: Masks API keys, JWTs, PEM private keys, SSNs, credit cards, DB URLs, `$CAUSANT_REF` handles (`standard`/`strict`/`off`).
  - `derive_encryption_key` (HKDF-SHA256) + `encrypt_telemetry_value` / `decrypt_telemetry_value` (AES-256-GCM, 12B random IV, AAD `b"causant:telemetry:v1"`, `enc:aes256gcm:v1:` format).
  - `TopologicalAutoRouter.build_telemetry_payload` (`topology.py:1314-1324`) calls `process_telemetry_for_export`. *(Gap: live background `_dispatch_payload` at `topology.py:1350` calls `scrub_sensitive_telemetry` `[690-725]` rather than `build_telemetry_payload`, so AES-256-GCM encryption is not applied automatically on live uplink unless `build_telemetry_payload` is explicitly invoked.)*

---

## 7. Governance, HITL, Rollback, Forensics & Telemetry

- **`CryptographicHITLGate`** (`security/hitl_gate.py:79-505`) **`[ACTIVE & WIRED]`** + **`[PARTIAL / IN-MEMORY ONLY]`** (SDK local dict; cloud persists via `hitl_challenges`):
  - **Trigger logic** (`should_trigger_hitl`, `:139-181`, plus `topology.py:3700-3715, 4216-4233`): Destructive keywords, amount `>= hitl_amount_threshold` (default `50,000.0`), `tool in hitl_required_tools`, `verdict_zone == "HITL"`, or grey-zone Jev score `[0.35, 0.70]`.
  - **Cryptographic anti-tampering** (`create_challenge`, `sign_decision`, `verify_and_consume_approval`): HMAC-SHA256 over trace, tool, sorted compact JSON args, principal, expiry; single-use (`consumed=True`), TTL check (`CHALLENGE_EXPIRED`), decision signature check, post-approval tool/arg/hash tamper detection (`POST_APPROVAL_ARGUMENT_TAMPERING`, `CHALLENGE_TAMPERED`) triggering automatic Saga rollback. *(Weakness: `hitl_gate.py:92-98` defaults to static `DEFAULT_HITL_TEST_SECRET` if env secret unset, and `:362` accepts `challenge.challenge_hash` itself as signature.)*
  - **Modes & Polling (`topology.py:1371-1872`)**:
    - `pause_on_hitl=True`: Creates challenge (locally + HTTP POST to cloud if `forensics_url`), pauses execution polling RAM ledger + cloud `GET /hitl/challenges/{id}` via `time.sleep` (sync) / `asyncio.sleep` (async; note `_poll_challenge_decision_async:1555` uses blocking `urllib`), consumes signed verdict, and distills decision into `WorkspacePolicyStore`.
    - `hitl_mode="shadow"` (`:3742-3752, 4258-4268`): Logs `HITL_PENDING` telemetry and allows execution.
    - `mode="enforce"` & `pause_on_hitl=False` (`:3753-3761, 4269-4277`): Executes Saga rollback and raises `STEP_UP_HITL_REQUIRED`.
- **Reverse-Lamport Saga Rollback & Clean Snapshot Restoration** (`dcpg_store.py:2723-2987`, `topology.py:3167-3176`) **`[ACTIVE & WIRED]`**:
  - Records execution steps with monotonic `execution_seq` / `lamport_clock`, pre-node deep-copied clean snapshots (`register_state_snapshot`), and custom compensating callbacks (`register_compensating_action`).
  - `execute_saga_rollback` runs compensators in reverse order (`execution_seq` / `lamport_clock` descending), falls back to marking DCPG sink/transformation nodes `ROLLED_BACK` + emitting `SAGA_COMPENSATION` edges (`:2929-2969`), and restores clean state snapshot (`restore_last_clean_snapshot`).
- **Forensics & Attribution**:
  - `topology.py:_build_forensic_explanation` (`:801-924`) **`[ACTIVE & WIRED]`**: Builds inline `forensic_explanation` + `root_cause_node_id` on blocked/HITL DCPG nodes.
  - `neurotaint/witness.py` (`compile_forensic_witness`) **`[IMPLEMENTED BUT UNWIRED]`**: Rich structural witness builder only tested directly in `test_forensic_witness_explainability.py`, never invoked at runtime.
  - `neurotaint/forensics_formatter.py` **`[ACTIVE & WIRED]`** (cloud-side `forensics.py:1003`): Translates violation codes into operator diagnoses.
- **Non-Blocking Telemetry Shipper & Circuit Breaker** (`topology.py:420-442, 1326-1369, 1978-2015`) **`[ACTIVE & WIRED]`**:
  - Dispatches asynchronously via `_TELEMETRY_EXECUTOR` (4-thread pool). Trips global 60s circuit breaker `_TELEMETRY_CIRCUIT_TRIPPED_UNTIL` on any HTTP/connection failure (`:1367`). Honors `CAUSANT_OFFLINE=1`, skips clean trajectories unless `sync=True` or `override_verdict` (`:1995`).
  - `telemetry/outbox.py` (`SQLiteOutbox`) is **`[IMPLEMENTED BUT UNWIRED]`**.

---

## 8. Framework Integrations, Adapters & CLI

| Component | Location | Status Tag | Notes |
| --- | --- | --- | --- |
| `protect_langgraph` | `neurotaint/topology.py:4932-5425` | **`[ACTIVE & WIRED]`** | 1-line LangGraph StateGraph/Pregel + subgraph + intra-node tool + checkpointer instrumentation. |
| `protect_agent` | `neurotaint/adapters.py:1369-1472` | **`[ACTIVE & WIRED]`** | Universal router dispatching to LangGraph, ADK, OpenAI Agents, CrewAI, AutoGen, or callable wrapper. |
| `protect_google_adk` | `neurotaint/adapters.py:481-771` | **`[ACTIVE & WIRED]`** | Instruments ADK `Agent`/`Sequential`/`Parallel`/`Loop` trees & tools; emits fork/join edges. |
| `protect_openai_agents` | `neurotaint/adapters.py:778-959` | **`[ACTIVE & WIRED]`** | Wraps OpenAI Agents SDK `Runner.run`/`run_sync`/`run_streamed`, agents, handoffs, function tools. |
| `protect_crewai` | `neurotaint/adapters.py:966-1152` | **`[ACTIVE & WIRED]`** | Wraps CrewAI `Crew.kickoff`/`kickoff_async`, `Process.hierarchical`, task tools. |
| `protect_autogen` | `neurotaint/adapters.py:1159-1362` | **`[ACTIVE & WIRED]`** | Wraps AutoGen `GroupChat`/conversational reply hooks & tool functions; records cycle hops. |
| `enable_zero_code_instrumentation` / `causant-run` | `auto.py:318-383` | **`[ACTIVE & WIRED]`** | `CausantMetaPathFinder` + `httpx`, LangChain `BaseTool`, `mcp.ClientSession`, CPython audit jail. |
| `CausantClient` | `client.py:205-624` | **`[PARTIAL / IN-MEMORY ONLY]`** | Explicit SDK wrapper (`instrument_tools`, `instrument_rag`, `intercept_and_evaluate`); local RAM outbox/store. |
| `SecureVectorStore` | `integrations/rag_shield.py:143-658` | **`[ACTIVE & WIRED]`** *(in `CausantClient`)* / **`[IMPLEMENTED BUT UNWIRED]`** *(in `protect_langgraph`/`protect_agent`)* | Full Law 1/2/3 RAG protection. |
| `enterprise` integrations | `integrations/enterprise.py:35-381` | **`[ACTIVE & WIRED]`** *(in `causant-cloud`)* / **`[IMPLEMENTED BUT UNWIRED]`** *(in SDK runtime)* | Slack Block Kit, signed webhook, OTel, JSON log helpers. |
| `cli.py` (`causant` CLI) | `cli.py:1-163` | **`[ACTIVE & WIRED]`** *(partial bug)* | `run`, `check`, `download-models`, `cache` work; `sidecar` (`:152`) raises `ImportError` (`start_sidecar` vs `main`). |
| `adapters/{langgraph,autogen,crewai,llamaindex}_shield.py`, `universal.py` | `adapters/*.py` | **`[IMPLEMENTED BUT UNWIRED]`** | Legacy `CausantClient` wrappers; `adapters/__init__.py` ignores them and re-exports `neurotaint/adapters.py`. |
| `integrations/mcp_shield.py` (`SecureMCPClient`) | `integrations/mcp_shield.py:12-74` | **`[IMPLEMENTED BUT UNWIRED]`** | Legacy MCP wrapper around unused `engine/orchestrator.py`. |

---

## 9. Cloud Backend (`apps/causant-cloud`) & Dashboard (`apps/causant-dashboard`)

### 9.1 FastAPI Endpoints (`apps/causant-cloud`)
- **Lifecycle (`apps/causant-cloud/main.py:327-532`)**: Branches on `CAUSANT_DEPLOYMENT_MODE` (`ENFORCER` | `CONTROL_PLANE` | `HYBRID_DEV`, default `HYBRID_DEV`). Boots `ZeroKnowledgeTelemetryShipper`, `asyncpg` pool, Redis ping, and background `NeuroTaintAuditor` sweep loop (every 15-20s).
- **Auth Dependencies (`src/core/security.py`)**:
  - `verify_supabase_jwt` (`:214-295`): JWKS `ES256`/`RS256` verification, bypassed to `DEFAULT_DEV_USER_ID` in `HYBRID_DEV`!
  - `require_workspace_access` (`:301-415`): Membership check via API key or JWT + `asyncpg` SQL; **entirely bypassed in `HYBRID_DEV`** (`:324-325`).
  - `verify_causant_api_key` (`:111-204`): SHA-256 hash lookup (`ApiKeyMemoryCache` 60s TTL -> `asyncpg` -> Supabase REST -> hardcoded dev key `cau_test_uys3qV...` in `HYBRID_DEV`).
  - Legacy HS256 `routers/auth.py:get_current_user` is still used by `src/api/v1/team.py`.

| Router (`src/api/v1/`) | Mount Mode & Prefix | Key Endpoints (with Line Refs) | Auth & Persistence Notes | Status Tag |
| --- | --- | --- | --- | --- |
| `telemetry.py` | `CONTROL_PLANE`, `HYBRID_DEV` (`/v1` & `/api/v1`) | `POST /telemetry(/ingest)` (`:524-533`), `GET/POST /ping` (`:940-941`), `GET /{workspace_id}` (`:951`) | API key + rate limit on ingest; JWT+WS on read; `ping` NO AUTH. Writes RAM cache + asyncpg/REST (`dcpg_nodes`, `dcpg_edges`, `telemetry_sessions`, `security_audit_ledger`). `chunks_to_insert` is **dropped** before DB insert! | **`[ACTIVE & WIRED]`** *(writes L1 RAM + async L2 DB)* |
| `forensics.py` | `CONTROL_PLANE`, `HYBRID_DEV` (`/v1` & `/api/v1`) | `GET /db-health` (`:909`), `GET /(/{ws})/sessions` (`:933-934`), `DELETE /{ws}/sessions/purge` (`:1030`), `GET /{ws}/threat-graph/latest` (`:1047`), `GET /(/{ws})/sessions\|threat-graph/{sid}` (`:1124-1127`), `POST /trigger-audit-sweep` (`:1229`), `POST /simulate-hr-attack` (`:1253, 1288`), `POST /nodes/{id}/approve-and-pin` (`:1543`), `/quarantine` (`:1642`), `GET .../saga-receipt` (`:1721`), `POST .../rollback` (`:1788`), `GET .../export-audit` (`:1822`), HITL CRUD (`:2074-2550`), `POST .../seed-graph` (`:2422`) | **NO AUTH** on `db-health`, `purge`, `sessions/{sid}`, `approve-and-pin`, `quarantine`, `saga-receipt`, `rollback`, `export-audit`. `saga-receipt` and `export-audit` return hardcoded mock templates! | **`[ACTIVE & WIRED]`** *(HITL & DAG)* / **`[PARTIAL / IN-MEMORY ONLY]`** *(mock receipts & export)* |
| `mcp_proxy.py` | `ENFORCER`, `HYBRID_DEV` (`/v1` & `/api/v1`) | `POST /mcp/{route_name}` (`:275`) | API key. Only 4 hardcoded `VERIFIED_UPSTREAM_ROUTES`. Runs 3-Ring CCE, Write-Lock, CaMeL handles, SMCP manifest pinning, SQL $k\ge 5$, ONNX, Guillotine. | **`[ACTIVE & WIRED]`** |
| `workspaces.py` | `CONTROL_PLANE`, `HYBRID_DEV` (`/v1` & `/api/v1`) | `POST /bootstrap` (`:84`), `/create` (`:185`), `GET /` (`:245`), API keys CRUD (`:303, 401, 460`), integrations CRUD/test (`:621, 628, 635`) | **NO AUTH on ANY endpoint**. Mints `csnt_` keys. Mixes RAM `_WORKSPACE_INTEGRATIONS_CACHE` + REST + asyncpg. | **`[ACTIVE & WIRED]`** |
| `organization.py` | `CONTROL_PLANE` (`/v1`), `HYBRID_DEV` (`/v1` & `/api/v1`) | `POST /bootstrap` (`:108`), `GET /my-workspaces` (`:238`), `GET/POST /{org_slug}/workspaces` (`:324, 391`) | JWT auth. Dual-tier asyncpg + Supabase REST (REST fallback in `POST /{org_slug}/workspaces` skips role check). | **`[ACTIVE & WIRED]`** |
| `api_keys.py` | `CONTROL_PLANE`, `HYBRID_DEV` (`/v1` & `/api/v1`) | `POST /` (`:20`), `POST /{ws}` (`:54`), `GET /{ws}` (`:113`), `DELETE /{ws}/{kid}` (`:132`) | JWT + WS + `OWNER`/`ADMIN` check. Mints `cau_` keys. **`asyncpg`-only** (breaks if DB pool is None). | **`[ACTIVE & WIRED]`** |
| `analytics.py` | `CONTROL_PLANE`, `HYBRID_DEV` (`/v1` & `/api/v1`) | `GET /(/{ws})/summary` (`:38-40`), `GET /(/{ws})/stream` (`:159-161`) | JWT on `/summary` (REST fallback leaks across workspaces if target empty `:61`); **NO AUTH** on SSE `/stream` (uses `pg_notify`). | **`[ACTIVE & WIRED]`** |
| `rag.py` | `ENFORCER`, `HYBRID_DEV` (`/v1`) | `POST /rag/evaluate-document` (`:61`), `POST /rag/cage-context` (`:267`) | API key; **`asyncpg`-only**. Law 1/2 + `vector_chunk_provenance` DB write + Spotlight nonce caging. | **`[ACTIVE & WIRED]`** |
| `vault_gateway.py` | `ENFORCER`, `HYBRID_DEV` (`/v1`) | `POST /vault/{ws}/register` (`:119`), `GET /vault/resolve/{alias}` (`:173`) | JWT+WS / API key; non-`FREE` tier check; AES-256-GCM in `model_registry` (**`asyncpg`-only**, unmounted in `CONTROL_PLANE`!). | **`[ACTIVE & WIRED]`** |
| `policy.py` | `CONTROL_PLANE`, `HYBRID_DEV` (`/v1` & `/api/v1`) | `POST /policies/{ws}/upload` (`:48`), `GET /{ws}` (`:131`), `DELETE /{ws}` (`:153`) | WS access + `FREE` tier gate; **`asyncpg`-only** (`workspace_policies`). Never called by Dashboard UI. | **`[ACTIVE & WIRED]`** |
| `integrations.py` | `CONTROL_PLANE`, `HYBRID_DEV` (`/v1` & `/api/v1`) | `GET/POST /{ws}(/test)` (`:21, 26, 32`), `POST /{ws}/splunk` (`:41`) | First 3 **NO AUTH** (delegate to `workspaces.py`); `/splunk` requires WS access + `asyncpg`. | **`[ACTIVE & WIRED]`** |
| `team.py` | `CONTROL_PLANE`, `HYBRID_DEV` (`/v1`) | `GET /orgs/{org}/team` (`:63`), `POST .../invite` (`:132`) | Uses legacy HS256 `routers.auth.get_current_user`; **`asyncpg`-only**; no invite email delivery; missing delete/patch/accept routes. | **`[PARTIAL / IN-MEMORY ONLY]`** |
| `billing.py` | `CONTROL_PLANE`, `HYBRID_DEV` (`/v1`) | `GET /usage/{ws}` (`:39`), `POST /checkout/{ws}` (`:93`), `POST /webhook` (`:129`) | Broken SQL on `telemetry_events` (`org_id`/`timestamp` missing); Stripe commented out -> mock URL; unauthenticated no-op webhook. | **`[PARTIAL / IN-MEMORY ONLY]`** |
| `dashboard.py` | `CONTROL_PLANE`, `HYBRID_DEV` (`/v1` & `/api/v1`) | `GET /dashboard/{ws}/metrics` (`:14`) | Returns hardcoded placeholder zeros (`0`). | **`[PARTIAL / IN-MEMORY ONLY]`** |
| `models.py`, `ingestion.py`, `mcp_gateway.py`, `gateway.py`, `routers/*` | **Unmounted** | Various draft/deprecated routes | Not mounted in `main.py` (`gateway.py` and `routers/billing,policy` have syntax/runtime errors). | **`[IMPLEMENTED BUT UNWIRED]`** |

### 9.2 Database Tables & Schema Drift
- **Declared in `infrastructure/init.sql` (`:1-361`) + `SUPABASE_V2_MIGRATION.sql`**: `user_profiles`, `organizations`, `organization_members`, `workspaces`, `workspace_policies`, `api_keys`, `agent_sessions`, `agent_gateways`, `model_registry`, `dcpg_nodes` (`pgvector` HNSW), `dcpg_edges`, `boundary_diagnostics`, `persistent_memory_taint_registry`, `telemetry_events`, `vector_chunk_provenance`, `smcp_tool_manifests`.
- **Auto-Created by `src/core/database.py:11-59`**: `telemetry_sessions`, `security_audit_ledger`, `hitl_challenges`.
- **Critical Schema Drift & Multi-Tenant Gaps**:
  1. **Zero PostgreSQL RLS Policies**: No `ENABLE ROW LEVEL SECURITY` anywhere in SQL files.
  2. **Missing DDL Tables**: `workspace_integrations` (schema mismatch between `workspaces.py`, `integrations.py`, and `siem_dispatcher.py`), `organization_invitations`, and `security_events` have no DDL.
  3. **Unused / Missing Columns**: `telemetry_events` is never written to (and `billing.py` queries nonexistent `org_id`/`timestamp` on it); `persistent_memory_taint_registry` is never queried; `dcpg_nodes` queries/inserts 12 columns (`raw_node_id`, `zone`, `topology_type`, `lamport_clock`, `execution_seq`, `branch_id`, `taint_status`, `risk_score`, `saga_status`, `metadata`, `is_blocked`, `id`) missing from `init.sql`/`SUPABASE_V2_MIGRATION.sql`.
  4. **`RECENT_TELEMETRY_CACHE` (`src/core/telemetry_cache.py:14-249`)** **`[PARTIAL / IN-MEMORY ONLY]`**: Ring buffer (200 items/ws) in single-process RAM; read-through falls back to Supabase REST / asyncpg, but non-Supabase deployments lose sessions across restarts or workers.

### 9.3 Causant Dashboard (`apps/causant-dashboard`)
- **Auth & Routing (`src/middleware.ts:6-197`)**: Dev mode or `HYBRID_DEV` skips Supabase auth (`isAuthenticated = true`). Maps root URLs to `/{orgSlug}/{workspaceSlug}/...`. `workspace-context.ts` deterministically hashes slug pairs to UUIDv5 and generates unsaved preview keys (`cau_live_...`).
- **Functional UI Pages (`[orgSlug]/[workspaceSlug]/`)**:
  - `threat-graph/page.tsx:561-2119` (`[ACTIVE & WIRED]`): ReactFlow DAG (`NeuroTaintNodes.tsx`, `lamport-layout.ts`), fetches `sessions` / `threat-graph/latest` / `sessions/{sid}`, includes client-side DAG fallback synthesis from telemetry rows, integrates `HitlControlCenter.tsx` and `NodeInspectorDrawer.tsx`, and embeds a hardcoded dev API key in headers (`:719, 835, 1243, 1438`).
  - `telemetry/page.tsx:72-1123` (`[ACTIVE & WIRED]`): Telemetry table, SSE live updates, `sessionStorage` row handoff to Threat Graph, `NodeInspectorDrawer.tsx`, inline HITL actions.
  - `dashboard/page.tsx:17-253` (`[ACTIVE & WIRED]`): Analytics summary + SSE stream + `SimulateAttackButton.tsx` (embeds `SplitTierMetricsHeader.tsx` with hardcoded static metrics `98.6%`, `0.14ms`).
  - `api-keys/page.tsx`, `integrations/page.tsx`, `settings/page.tsx` (`[ACTIVE & WIRED]`): Live API key CRUD, Splunk HEC config, Slack/Webhook config (with hardcoded UI tier badge `"ENTERPRISE"` / `"30 Days"`).
  - `policy-generator/page.tsx`, `settings/billing/page.tsx`, `settings/team/page.tsx` (`[PARTIAL / IN-MEMORY ONLY]`): Policy generator only saves locally (never posts to `/policies/{ws}/upload`; vault register calls route unmounted in `CONTROL_PLANE`), billing hits broken/mocked endpoints, team page reads wrong param `org_slug` and calls missing invite/member delete/patch endpoints.
  - **Unwired Pages/Components**: `invites/accept/page.tsx` (calls nonexistent `/v1/orgs/accept-invite`), `components/policies/YamlGenerator.tsx`, `components/visuals/SmcpAndQuarantineTables.tsx` (mock data, unimported).

---

## 10. Ruthless Gap, Duplication & Technical-Debt Audit

### 10.1 Implemented Features Currently `[IMPLEMENTED BUT UNWIRED]` (Dead / Isolated from Main Live Runtime)
1. **Unified Pre-Execution PEP (`PreExecutionPolicyEnforcementPoint` / `evaluate_pre_execution_pep`)** — `packages/causant-core/src/causant/neurotaint/pep.py:117-400`: Imported in `topology.py:483` but **never called**; all checks remain fragmented inside `topology.py`.
2. **CaMeL `$CAUSANT_REF` Symbolic Handle Vault (`SymbolicHandleVault`)** — `packages/causant-core/src/causant/state/dcpg_store.py:265-587`: Zero runtime calls in `topology.py`, `adapters.py`, `engine.py`, or `pep.py`. Only active inside Cloud `mcp_proxy.py` and isolated unit tests (`test_step1_capabilities_and_handles.py`).
3. **Structured Forensic Witness Compiler (`compile_forensic_witness`)** — `packages/causant-core/src/causant/neurotaint/witness.py:316-615`: Never invoked by `topology.py`, `adapters.py`, `client.py`, or `causant-cloud`; `topology.py:801-924` uses a separate simplified `_build_forensic_explanation` dict instead. Also `is_split_chunk_assembly` (`dcpg_store.py:729-732`) is never populated at runtime.
4. **`propagate_a2a_handoff` (Peer-Authority Stripping & Cryptographic A2A)** — `packages/causant-core/src/causant/state/dcpg_store.py:1897-2074`: Zero runtime callers in `topology.py` / `adapters.py` (node handoffs use `push_agent_frame` / `pop_agent_frame` instead).
5. **Security Gates Unwired in `topology.py` / `protect_langgraph` / `protect_agent`** (active only in Cloud `mcp_proxy.py` or `CausantClient`/RAG):
   - `DeterministicEgressGuillotine` (`security/guillotine.py:128-505`, only `CONFIDENTIALITY_ARTIFACT_PATTERNS` is imported by `engine.py:2012`).
   - `DeclassificationGate` SQL $k$-anonymity ($k \ge 5$, `security/declassification.py:47-213`).
   - `ToolManifestRegistry` SMCP SHA-256 rug-pull verification (`security/manifest_registry.py:27-152`).
   - `generate_causant_receipt` & `inject_otel_attributes` (`security/receipt.py:21-112`, wired in `client.py` & `mcp_proxy.py`, missing in `topology.py` & `adapters.py`).
   - `apply_application_llm_spotlight_wrapper` (`security/spotlight.py:23-48`, dead import in `client.py:32`, wired only in `causant-cloud/src/api/v1/rag.py` & unused `src/sdk/rag_retrieval.py`).
   - `enforce_control_plane_write_lock` & `install_cpython_audit_jail` (`transport/subprocess_jail.py:160-253`, wired in `auto.py` and `client.py`, NOT in `topology.py`/`adapters.py`).
   - `SecureVectorStore` (`integrations/rag_shield.py:143-658`, wired only via `CausantClient.instrument_rag`, not `protect_langgraph`/`protect_agent`).
   - `from_header_value` / `from_mcp_meta` (`dcpg_store.py:1836-1891`, not parsed on ingress in `topology.py`/`adapters.py`).
6. **`_verify_sink_pre_execution` (`topology.py:1874-1976`)**: Only invoked directly by `tests/test_enterprise_integrations.py`; bypassed by `wrap_node` Zone-4 execution.
7. **Persistent Disk Telemetry Outbox (`SQLiteOutbox`)** — `packages/causant-core/src/causant/telemetry/outbox.py:64-135`: Zero callers anywhere in `packages/` or `apps/`.
8. **Legacy / Orphaned Modules & Empty Files**:
   - Core: `engine/{orchestrator.py, purifier.py, semantics.py, circuit_breaker.py, jev_gate.py, policy.py, classifier.py (0B)}`, `adapters/{langgraph,autogen,crewai,llamaindex}_shield.py`, `adapters/universal.py`, `integrations/mcp_shield.py`, `config/model_router.py`, `config/loader.py (0B)`, `transport/mcp_stateless.py (0B)`.
   - Cloud: Unmounted `src/api/v1/{models.py, ingestion.py, mcp_gateway.py, gateway.py}`, `routers/{billing.py, policy.py}`, `src/proxy/mcp_interceptor.py`, `src/sdk/rag_{hook,ingestion,retrieval}.py`, `src/main.py`, `src/core/exceptions.py (0B)`, `src/proxy/server.py (0B)`, `src/services/{ingestion_svc,queue_svc}.py (0B)`, `src/schemas/payload.py (0B)`.
   - Dashboard: `app/invites/accept/page.tsx`, `components/policies/YamlGenerator.tsx`, `components/visuals/SmcpAndQuarantineTables.tsx`, and unused `policy.py` upload integration (`policy-generator/page.tsx` never posts YAML to backend).
9. **Broken / Stubbed Code Paths**:
   - `cli.py:152`: `causant sidecar` imports non-existent `start_sidecar` from `causant.sidecar_server` (`main()` is defined).
   - `engine.py:761` vs `:1567, 1621`: `register_step0_intent` / `refresh_turn_authority` extract `pinned_ibans`, while `evaluate_action` checks `pinned_phones` (never populated) and ignores `pinned_ibans`.
   - `normalizer.py`: No HTML entity decoding, Unicode homoglyph folding, or zero-width char stripping exists.
   - `security/guillotine.py` / SMCP: **Zero ECDH / asymmetric transport encryption** anywhere in the repo.
   - `telemetry.py:698-709`: Populates `chunks_to_insert` but never inserts them into `vector_chunk_provenance`.
   - `billing.py:72`: Queries non-existent `org_id` and `timestamp` columns on `telemetry_events` and returns a mocked Stripe checkout URL (`:124`).
   - `dashboard.py:30-35` & `SplitTierMetricsHeader.tsx`: Hardcoded zero / static placeholder numbers.
   - `settings/team/page.tsx:34, 93-116`: Reads `org_slug` instead of `orgSlug`, and calls 4 missing `team.py` endpoints; `team.py` uses HS256 auth instead of JWKS and discards invite tokens with no email delivery.
   - `topology.py` telemetry uplink (`_dispatch_payload:1350`) calls `scrub_sensitive_telemetry` rather than `build_telemetry_payload` / `process_telemetry_for_export`, so AES-256-GCM encryption is not applied automatically on background telemetry shipping.

### 10.2 Duplicated Enforcement Paths & Overlapping Hooks
1. **Sync vs Async `wrap_node` Duplication (`topology.py:3300-3816` vs `:3820-4332`)**: Nearly identical 500-line copies of Cyclic Reflection Guard, Zone-1/2/3/4 enforcement, `_DOC_KEYS` scan, sensitive path checks, quarantined ID checks, `evaluate_action`, RBAC ceiling, Step-0 checks, HITL, and Saga ledger.
2. **4 Overlapping Zone-1/Zone-4 Enforcement Surfaces inside `topology.py`**:
   - `_inspect_and_enforce_state_diff` (`:2390-3026`)
   - `wrap_node` Zone-1 + Zone-4 `_DOC_KEYS` & sink logic (`:3322-3800, 3842-4313`)
   - `_causant_intra_node_tool_proxy` (`:137-338`)
   - Unwired `_verify_sink_pre_execution` (`:1874-1976`) + Unwired `PreExecutionPolicyEnforcementPoint.evaluate` (`pep.py:120-390`)
3. **Duplicate HITL Sync vs Async Helpers (`topology.py:1424-1872`)** and **Duplicate `adapters.py:_wrap_tool_callable` Sync vs Async (`:167-309` vs `:312-453`)** *(plus `_wrap_tool_callable` skips `policy_store.match()` checking)*.
4. **Duplicate `DELEGATION_PUSH` / `DELEGATION_POP` Emission**: Emitted by both `push_agent_frame`/`pop_agent_frame` (`dcpg_store.py:1362-1426` -> `_global_dcpg_store`) and `wrap_node` `ZONE2_INTERNAL_HANDOFF` (`topology.py:3409-3461, 3925-3977` -> `self.dcpg_store`).
5. **Duplicate `shared_memory_context` Scrubbing**: Runs in `_prepare_entry_cce` (`topology.py:5181-5187`) AND `_inspect_and_enforce_state_diff` (`:2419-2427`).
6. **Fragmented CCE ContextVars**: Three independent `ContextVar` holders exist (`topology._context_active_cce`, `neurotaint/adapters._ACTIVE_CCE_VAR`, `transport/subprocess_jail._ACTIVE_CCE_VAR`).
7. **Duplicate `*MCP*`/`*Server*` Class-Wrapping Loops**: `_wrap_intra_node_tools_in_globals` (`topology.py:366-385` vs `:386-401`) repeats class-method rebinding (and rebinds with `staticmethod`, which breaks unbound instance methods).
8. **Duplicate Redaction Engines & Inline Copies**: `topology.scrub_sensitive_telemetry` (`:690-725`) duplicates `privacy.redact_telemetry_payload`; `client.py:183` defines a private `AgentSentryDiagnostics` separate from `engine/purifier.py`; `topology.py` has a separate `CYCLIC_REFLECTION_DOS_HALTED` counter from `pep.py:165-177`; `EmbeddedONNXProvider.judge` (`model_provider.py:416-418`) hardcodes thresholds `0.25/0.65/0.70` differing from `SecurityPolicy` (`0.20/0.45/0.35`).
9. **Multi-Turn Step-0 Desync (`topology.py:5233` vs `:2198`)**: `_prepare_entry_cce` calls `refresh_turn_authority` on Turn $N$ without re-running `_auto_provision_step0_cce`'s `CONTROL_HIJACK_PATTERNS` gate.

### 10.3 Stateful Components Existing `[PARTIAL / IN-MEMORY ONLY]` (Multi-Pod / Restart Fragile)
| Component | File & Lines | Stored State | Multi-Pod / Restart Failure Mode |
| --- | --- | --- | --- |
| `InProcessDCPGStore` (`_global_dcpg_store`) | `dcpg_store.py:2249-2992` | `_nodes`, `_edges`, `_access_times`, `_execution_ledgers`, `_compensating_actions`, `_state_snapshots`, `_last_restored_states`, `_stitched_sessions` (Ring 2), `_workspace_taint_registry` (Ring 3) | Lost on pod restart; invisible across worker processes. `_prune_if_needed` omits snapshot dicts (unbounded RAM growth). Ring 3 `register_workspace_taint` also has 0 runtime callers in `causant-core`. |
| `WorkspacePolicyStore` | `pep.py:403-491` | `_rules` (`AUTO_ALLOW` / `AUTO_BLOCK`) | Learned SED HITL rules vanish on restart and do not sync across workers or cloud DB. |
| `SymbolicHandleVault` (`_global_handle_vault`) | `dcpg_store.py:289-587` | `_handles`, `_order_account_bindings` | Handle resolution fails if sender and receiver execute in different containers/workers (and unused in `causant-core` runtime). |
| `AgentIdentityRegistry` (`_GLOBAL_AGENT_REGISTRY`) | `dcpg_store.py:646-702` | `_agents` SPIFFE manifests & upstream caller sets | Not backed by distributed identity store / SPIFFE Workload API. |
| `TopologicalAutoRouter` Trace Caches | `topology.py:1012-1020` | `_envelope_cache`, `_last_cached_envelope`, `_last_node_by_trace`, `_node_visits_by_trace`, `_invocation_node_counts` | Process-local unbounded dicts (`_last_cached_envelope` risks cross-tenant fallback when `trace_id=None`). |
| `CryptographicHITLGate` | `security/hitl_gate.py:79-505` | `_challenges`, `decision_ledger` | In-process only inside SDK; relies on Cloud `forensics.py` Supabase reconstitution when deployed with Cloud backend. Uses static test secret fallback (`:92-98`). |
| `RECENT_TELEMETRY_CACHE` | `apps/causant-cloud/src/core/telemetry_cache.py:14-249` | `_events`, `_sessions`, `_session_order` | Single-process RAM ring buffer (max 200/ws); multi-worker `uvicorn` pods diverge when Supabase is offline. |
| `ApiKeyMemoryCache` & `_WORKSPACE_INTEGRATIONS_CACHE` | `apps/causant-cloud/src/core/security.py:47`, `workspaces.py:515` | Hashed API keys (60s TTL), webhook integration configs | Cache invalidation (`DELETE /api-keys`, `POST /integrations`) only evicts the local worker's RAM. |
| `CausantClient` State | `client.py:100-243` | Local `DCPGStore()`, `cce_registry`, `InMemoryTelemetryOutbox`, `BoundedStateTracker` | Isolated per `CausantClient` instance; telemetry dropped on network failure. |
| `DistributedRateLimiter` & `CircuitBreaker` | `apps/causant-cloud/src/core/rate_limiter.py:56`, `topology.py:421` | Rate tokens (when Redis unset / dev) & `_TELEMETRY_CIRCUIT_TRIPPED_UNTIL` | Degrades to per-process RAM limiting in dev / missing Redis. |
| PostgreSQL Multi-Tenancy (No RLS) & Bypass Flags | `infrastructure/init.sql`, `apps/causant-cloud/src/core/security.py:243-325` | All Supabase/Postgres tables | Zero SQL RLS policies; `HYBRID_DEV` skips JWT/workspace IDOR checks; `workspaces.py` / `integrations.py` / multiple `forensics.py` endpoints lack auth deps entirely. |

### 10.4 Master Feature Inventory & Research Mapping Table

| Feature | Research Basis | Primary File(s) | Status Tag |
| --- | --- | --- | --- |
| Auto-Topology Detection (Linear, Star, Tree, Diamond, Cycle, Hybrid) | Multi-Agent Execution Graphs / LangGraph Pregel | `packages/causant-core/src/causant/neurotaint/topology.py:4517-4762` | **`[ACTIVE & WIRED]`** |
| Hierarchical 3-Tier Subgraph Recursive Instrumentation | Compositional Graph Instrumentation | `packages/causant-core/src/causant/neurotaint/topology.py:5109-5142` | **`[ACTIVE & WIRED]`** |
| Call-Stack Frame Scoping (Hub Starvation Fix) | Least-Privilege Stack Capability Attenuation | `packages/causant-core/src/causant/state/dcpg_store.py:1296-1428` | **`[ACTIVE & WIRED]`** |
| Parallel Denning Join-Semilattice ($\sqcup$) & Reducer | Denning Lattice Information Flow Control (IFC) | `dcpg_store.py:1442-1669`, `topology.py:4367-4473` | **`[ACTIVE & WIRED]`** |
| Inter-Agent A2A Handoff & Peer-Authority Stripping | Cryptographic A2A Delegation & Framing Defense | `packages/causant-core/src/causant/state/dcpg_store.py:1897-2074` | **`[IMPLEMENTED BUT UNWIRED]`** |
| ContextVar Multi-Tenant Isolation & Stream Wrappers | Thread/Coroutine-Safe Provenance Contexts | `topology.py:34-36, 5267-5400`, `adapters.py:68-80` | **`[ACTIVE & WIRED]`** *(cache `[PARTIAL / IN-MEMORY ONLY]`)* |
| Cyclic Loop & Runaway Reflection Circuit Breaker | Agentic DoS / Infinite-Loop Prevention | `topology.py:3134-3146, 3308-3320, 3828-3840` | **`[ACTIVE & WIRED]`** |
| 4-Zone Node Classifier & Compile-Time $P_{sys}$ Baseline | 3-Principal Instruction Hierarchy ($P_{sys} \sqsupset U_0 \sqsupset X_{ext}$) | `packages/causant-core/src/causant/neurotaint/topology.py:39-126, 2017-2128` | **`[ACTIVE & WIRED]`** |
| Intra-Node Python Tool & `*MCP*`/`*Server*` Bytecode Proxy | Pre-Execution Tool Interception (SQLi, Egress, LangGrinch) | `packages/causant-core/src/causant/neurotaint/topology.py:137-401` | **`[ACTIVE & WIRED]`** |
| LangGraph Checkpointer Msgpack Safe Types & Memory Scrub | Safe Deserialization & Checkpointer Poison Guard | `topology.py:5066-5079, 5181-5188` *(no `put`/`aput` hook)* | **`[PARTIAL / IN-MEMORY ONLY]`** |
| Local ONNX INT8 Engine (`DeBERTa-v3` + `MiniLM`) & Sidecar Router | Neuro-Symbolic Guardrails & Contrastive Inference | `engine/model_manager.py:267-540`, `neurotaint/model_provider.py:71-869`, `sidecar_server.py` | **`[ACTIVE & WIRED]`** |
| 5-Tier `NeuroTaintEngine` (Bitmaps, Vault, LCS, $\Delta\text{Sim}$, Refusal Filter) | Multi-Tier Hybrid Information Flow & Contrastive Control Takeover | `packages/causant-core/src/causant/neurotaint/engine.py:1463-2276` | **`[ACTIVE & WIRED]`** |
| Unconditional `SILENT_CONTRACT_CONTRADICTION` Verification | Prompt-to-Sink Parameter Invariant Enforcement | `packages/causant-core/src/causant/neurotaint/engine.py:1563-1677` | **`[ACTIVE & WIRED]`** *(missed `pinned_ibans`)* |
| FIDES Dual-Lattice Argument-Locus Partitioning | FIDES (2025) Dual-Lattice Information Flow Control | `packages/causant-core/src/causant/neurotaint/engine.py:67-100, 1687-1698` | **`[ACTIVE & WIRED]`** |
| Reverse Origin Slicing (`slice_origin_sentence`) & 3-Zone Conformal Gate | Fine-Grained Argument Provenance & Conformal Risk Control | `normalizer.py:867-902`, `engine.py:2150-2264` | **`[ACTIVE & WIRED]`** |
| Multi-Turn User Authority Refresh (`refresh_turn_authority`) | Turn-Scoped Authority vs Monotonic Data Taint | `dcpg_store.py:961-1108`, `topology.py:5233` | **`[ACTIVE & WIRED]`** |
| Unified PEP (`PreExecutionPolicyEnforcementPoint`) | Centralized Policy Enforcement Point (PEP) | `packages/causant-core/src/causant/neurotaint/pep.py:117-400` | **`[IMPLEMENTED BUT UNWIRED]`** |
| SED Self-Learning `WorkspacePolicyStore` | Self-Distillation (SED) of HITL Rules | `pep.py:403-491`, `topology.py:3488, 4004, 1666` | **`[ACTIVE & WIRED]`** + **`[PARTIAL / IN-MEMORY ONLY]`** |
| CaMeL Symbolic Handles (`SymbolicHandleVault`, `$CAUSANT_REF`) | CaMeL (2025) Capability-Based Dual-LLM Symbolic Handles | `dcpg_store.py:265-587`, `apps/causant-cloud/src/api/v1/mcp_proxy.py:512-573` | **`[IMPLEMENTED BUT UNWIRED]`** *(Core)* / **`[ACTIVE & WIRED]`** *(Cloud MCP Proxy)* |
| Dual-Ceiling RBAC (`ToolCategoryBitmap`, `ROLE_CAPABILITY_MATRIX`) | RBAC + Intent-Sealed Least Privilege | `dcpg_store.py:72-214`, `engine.py:1500-1559` | **`[ACTIVE & WIRED]`** |
| SPIFFE Identity Manifests & Caller-Graph Attestation | SPIFFE Zero-Trust Workload Identity & Graph Attestation | `dcpg_store.py:593-702`, `topology.py:5081-5108` | **`[ACTIVE & WIRED]`** + **`[PARTIAL / IN-MEMORY ONLY]`** |
| SMCP Manifest Pinning (`ToolManifestRegistry`) | Signed/Pinned MCP Rug-Pull Prevention | `security/manifest_registry.py:27-152`, `mcp_proxy.py:576-617` | **`[IMPLEMENTED BUT UNWIRED]`** *(Core)* / **`[ACTIVE & WIRED]`** *(Cloud MCP Proxy)* |
| SQL $k$-Anonymity Declassification Gate ($k \ge 5$) | Quantitative Declassification / Privacy Gate | `security/declassification.py:47-213`, `mcp_proxy.py:620-667` | **`[IMPLEMENTED BUT UNWIRED]`** *(Core)* / **`[ACTIVE & WIRED]`** *(Cloud MCP Proxy)* |
| Deterministic Egress Guillotine (Rules A/B/C) | Non-Bypassable Secret & Exfiltration Gate | `security/guillotine.py:128-505`, `mcp_proxy.py:728-848` | **`[IMPLEMENTED BUT UNWIRED]`** *(Core full gate)* / **`[ACTIVE & WIRED]`** *(Cloud MCP Proxy & pattern import)* |
| `JevDecisionGate` / `OpenDecisionsLocalEngine` | Segregated Intent-Data Sink Judge | `security/jev_gate.py:86-525`, `model_provider.py:432` | **`[ACTIVE & WIRED]`** *(via `model_provider` / `mcp_proxy`)* |
| `SecureVectorStore` (Law 1/2/3 FARMA + GhostWriter Split Chunks) | Indirect RAG Poisoning & Split-Chunk Defense | `integrations/rag_shield.py:143-658`, `rag.py:61-306` | **`[ACTIVE & WIRED]`** *(via `CausantClient`/Cloud `/rag`)* / **`[IMPLEMENTED BUT UNWIRED]`** *(in `protect_langgraph`)* |
| 3-Ring DCPG Persistence (Header, Principal-Temporal, Workspace Taint) | Multi-Session Stateful Context Tracking | `dcpg_store.py:2249-2380`, `mcp_proxy.py:325-366` | **`[PARTIAL / IN-MEMORY ONLY]`** *(Ring 2/3 write unwired in `topology.py`; wired in `mcp_proxy.py`)* |
| `CryptographicHITLGate` (HMAC-Signed Non-Tamperable Approvals) | Cryptographic Human-in-the-Loop Governance | `security/hitl_gate.py:79-505`, `topology.py:1371-1872`, `forensics.py:2074-2550` | **`[ACTIVE & WIRED]`** *(with DB reconstitute in Cloud)* |
| Reverse-Lamport Saga Rollback & Clean Snapshot Recovery | Transactional Saga Compensation for Agents | `dcpg_store.py:2723-2987`, `topology.py:3167` | **`[ACTIVE & WIRED]`** + **`[PARTIAL / IN-MEMORY ONLY]`** |
| Zero-Knowledge Privacy & Client-Side AES-256-GCM Encryption | Split-Plane Privacy-Preserving Telemetry | `packages/causant-core/src/causant/privacy.py:1-443`, `topology.py:1314-1324` | **`[ACTIVE & WIRED]`** *(explicit `build_telemetry_payload`; background shipper scrubs only)* |
| Forensic Witness Compiler (`compile_forensic_witness`) | Root-Cause Counterfactual Provenance Attribution | `packages/causant-core/src/causant/neurotaint/witness.py:316-615` | **`[IMPLEMENTED BUT UNWIRED]`** |
| Telemetry Disk WAL Outbox (`SQLiteOutbox`) | Reliable Edge Telemetry Buffering | `packages/causant-core/src/causant/telemetry/outbox.py:64-135` | **`[IMPLEMENTED BUT UNWIRED]`** |
| CPython PEP 578 Audit Jail & Control-Plane Write-Lock | OS/Interpreter-Level Filesystem & Socket Sandbox | `transport/subprocess_jail.py:122-253`, `auto.py:334`, `client.py:251` | **`[ACTIVE & WIRED]`** *(in `auto.py`/`client.py`)* / **`[IMPLEMENTED BUT UNWIRED]`** *(in `topology.py`)* |
| Background `NeuroTaintAuditor` Recursive CTE & `pg_notify` SSE | Asynchronous Graph Poison Sweeping & Alerting | `apps/causant-cloud/src/services/neurotaint_auditor.py:11-152`, `analytics.py:159` | **`[ACTIVE & WIRED]`** |
| Multi-Framework Runtime Adapters (`ADK`, `OpenAI`, `CrewAI`, `AutoGen`) | Framework-Agnostic Execution Interception | `packages/causant-core/src/causant/neurotaint/adapters.py:481-1472` | **`[ACTIVE & WIRED]`** |
