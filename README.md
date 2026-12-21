<div align="center">

# Causant

**Deterministic Runtime Security Control Plane for Multi-Agent AI Systems**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![OWASP Agentic Top 10](https://img.shields.io/badge/OWASP-ASI01--ASI10-red.svg)](https://genai.owasp.org/)
[![OWASP ACS](https://img.shields.io/badge/OWASP%20ACS-v0.1.1-orange.svg)](https://owasp.org/)
[![OpenTelemetry GenAI](https://img.shields.io/badge/OpenTelemetry-GenAI%20Spans-purple.svg)](https://opentelemetry.io/)
[![Tests](https://img.shields.io/badge/pytest-327%2B%20passing-brightgreen.svg)](#verification--benchmarks)

*Deploy autonomous multi-agent workflows with deterministic least-privilege enforcement, cryptographic delegation chains, sub-10ms inline latency, and transactional rollback.*

</div>

---

## Why Causant?

Enterprise AI has moved past single-turn chatbots into **multi-agent networks** that read untrusted external data, invoke MCP tools, load third-party skills, write persistent memory, spawn sub-agents, and execute financial or database mutations.

Stateless prompt firewalls only inspect one isolated text string at a time—they cannot track tainted data across parallel graph branches, prevent multi-hop privilege escalation, stop split-transaction spend cascades, or roll back committed state when a workflow is compromised mid-flight.

**Causant** sits at the runtime execution boundary as a **stateful, model-agnostic security control plane**—enforcing information flow integrity, scoped authority, and auditability regardless of which foundation model or private LLM powers your agents.

| Security Challenge | Stateless Prompt Firewalls | Causant Runtime Control Plane |
| :--- | :--- | :--- |
| **Indirect Prompt Injection** | Probabilistic text classifier only (bypassed by adaptive data-only framing) | Deterministic Information Flow Control (IFC) + provenance-to-sink validation |
| **Multi-Hop Sub-Agent Spawning** | Shared parent credentials; blind to child graphs | Cryptographic chained scope attenuation (`Effective = Human ∩ Hop_1 ∩ ... ∩ Hop_N`) |
| **Sensitive Data & Secrets (PII / Keys)** | Regex redaction after leakage | Broker-mediated symbolic handles (`$CAUSANT_REF`) with TTL, use caps, and egress locks |
| **Cascading Runaways & Partial Failures** | Single-request rate limits; leaves DB half-mutated on block | Atomic Redis spend/loop circuit breakers + LIFO Saga transactional rollback |
| **Day-1 Production Adoption** | Manual rule authoring; high false-positive outages | Observe-first `mode="shadow"` → auto-synthesized policies + live OWASP `AgBOM` |

---

## Architecture Overview

Causant decouples **untrusted data ingestion** from **privileged action execution**, mediating every tool call, inter-agent handoff, RAG retrieval, skill load, and memory write through a unified Policy Enforcement Point (`PEP`).

```mermaid
flowchart LR
    U[Human Principal & Step-0 Intent] --> P[Causant Control Plane]
    E[Untrusted Inputs: Web, Docs, Emails, MCP, Skills] --> G[Ingress Provenance, RAG Shield & Supply-Chain Gate]
    G --> P

    subgraph P[Causant Runtime Control Plane]
        direction TB
        M1[Mode: Shadow Observation or Enforce]
        M2[Chained Delegation & Dual-Ceiling RBAC]
        M3[Deterministic IFC & Symbolic Handle Vault]
        M4[Atomic Redis Circuit Breakers & Re-Grounding Gate]
    end

    P -->|ALLOW / MODIFY / ASK / DENY| T[Tools, SQLite/DB, MCP Servers, Sub-Agents]
    P -->|On Mid-Flight Block / Revoke| S[LIFO Saga Compensation Rollback]
    P -->|PII-Redacted Audit Trail| O[OWASP ACS v0.1.1 + OpenTelemetry GenAI & AgBOM]
```

---

## Core Capabilities

### 1. Deterministic Data-Flow Integrity & Capability Vaulting
* **Provenance-Aware Policy Enforcement (`PEP`):** Separates trusted first-party system-of-record state from untrusted external inputs across complex execution topologies (`STAR`, `PARALLEL_DIAMOND`, nested `TREE` subgraphs, and `CYCLIC_LOOP`).
* **Broker-Mediated Symbolic Handles (`$CAUSANT_REF`):** Replaces sensitive PII, IBANs, and API credentials with opaque handles before they cross LLM boundaries—enforcing sink allowlists, TTL expiration, atomic multi-pod `max_uses` limits, and cross-trace anti-replay.
* **3-Tier Enterprise Enforcement (`ALLOW` / `ASK` / `DENY`):** Executes authorized low-risk flows autonomously, escalates ambiguous external mutations to cryptographic Human-in-the-Loop (`HITL`) approval with scoped policy distillation (`SED`), and hard-blocks verified attacks.

### 2. Multi-Agent Identity & Systemic Blast-Radius Controls (`ASI03`, `ASI08`, `ASI10`)
* **Chained Cryptographic Delegation Attenuation:** Inspired by IETF WIMSE and RFC 8693, every sub-agent handoff mints a signed, parent-hash-linked hop token enforcing strict monotonic scope narrowing (`child_scopes ⊆ parent_scopes`), bounded expiry, and instant cross-pod trace-tree revocation.
* **Atomic Distributed Circuit Breakers:** Redis Lua-backed per-trace cumulative spend caps (integer-cents precision to stop split-transaction "salami" cascades), handoff velocity caps, and zero-state-change feedback-loop detection.
* **Multi-Hop Re-Grounding Gate:** Prevents silent summary drift across multi-agent hops by verifying critical financial/target parameters against grounded system-of-record provenance (with canonical currency normalization).
* **LIFO Saga Transactional Rollback:** Automatically invokes registered compensating undo actions in reverse order when a circuit breaker trips or a trace is revoked—preventing security blocks from stranding databases in inconsistent states.

### 3. Protocol, RAG & Supply-Chain Security (`ASI01`, `ASI04`, `ASI06`)
* **MCP & Agent Skill (`SKILL.md`) Admission Gate:** Cryptographic Trust-On-First-Use (TOFU) manifest pinning detects silent tool schema rug-pulls, description poisoning, hidden Unicode/bidi obfuscation, and covert credential-harvesting instructions before load.
* **Zero-Trust RAG Shield:** Enforces pre-retrieval late-binding RBAC, batched multi-chunk split-payload defense, and provenance rehydration across both internal and untrusted external (`WEB_SCRAPED` / `USER_UPLOADED`) corpora.
* **Persistent Memory Governance & 7-Channel Privacy:** Screens cross-session memory writes against sleeper poisoning and enforces field-level privacy policies across outputs, inter-agent handoffs, tool calls, logs, and storage.

### 4. Tension-Free Onboarding, BYOM & Compliance (`ACS v0.1.1` / `OTel`)
* **Observe-First Shadow Mode (`mode="shadow"`):** Deploy non-blockingly on staging or production traffic, auto-generate a live **OWASP `AgBOM`** (inventorying logical agents, models, MCP hashes, and skills), auto-draft `FieldPrivacyPolicy` and `SystemDeveloperPolicy` baselines, and run shadow replay simulations to verify `0%` predicted breakage before switching to `mode="enforce"`.
* **Bring Your Own Model (BYOM):** Works with any agent LLM (Gemini, Claude, OpenAI, Bedrock, Azure, private vLLM) and supports pluggable security classifier/embedding providers (`LocalONNX`, custom Python callables, or HTTP guardrail APIs) without ever weakening the deterministic IFC floor.
* **Redacted OpenTelemetry GenAI & OWASP `ACS v0.1.1` Evidence:** Maps every verdict to standard ACS dispositions (`ALLOW`, `DENY`, `MODIFY`, `ASK`, `DEFER`) and emits secret-redacted OpenTelemetry GenAI spans for Datadog, Grafana, Splunk, and compliance audits.
* **Fail-Closed Infrastructure Resilience:** Bounded socket timeouts ensure mid-flight Redis or state-backend outages return structured `STATE_BACKEND_UNAVAILABLE` denials—never silently failing open.

---

## Quickstart: Shadow → Audit → Enforce

```python
from causant.governance.shadow_audit import CausantAuditSynthesizer
from causant.integrations.langgraph_guard import protect_langgraph
from causant.telemetry.acs_otel import ACSTelemetryEmitter

# 1. Start in non-blocking Shadow Mode on Day 1
emitter = ACSTelemetryEmitter(jsonl_path="audit/otel_acs_audit.jsonl")
guarded_app = protect_langgraph(
    compiled_graph,
    enforcement_mode="shadow",
    telemetry_emitter=emitter,
)

# Run normal staging / production workflows...
result = guarded_app.invoke({"messages": [("user", "Process pending Q4 vendor invoices")]})

# 2. Synthesize live OWASP AgBOM, draft policies, and verify 0% simulated breakage
synthesizer = CausantAuditSynthesizer(guarded_app.shadow_store)
agbom = synthesizer.build_agbom()
policies = synthesizer.synthesize_policies()
replay = synthesizer.simulate_enforce_replay()
print(f"Observed Agents: {agbom['agents']} | Simulated Enforce FPR: {replay['simulated_fpr']:.1%}")

# 3. Flip to deterministic Enforce Mode with zero-config baseline policies
enforced_app = protect_langgraph(
    compiled_graph,
    enforcement_mode="enforce",
    policies=policies,
    telemetry_emitter=emitter,
)
```

---

## Verification & Benchmarks

Causant is verified across **real third-party multi-agent codebases, live-LLM end-to-end workflows, 2-process distributed Redis chaos tests, and deterministic subsystem suites**—graded strictly on real database, file, memory, and telemetry state (zero LLM-as-a-judge scoring).

### 1. Live-LLM Multi-Agent Production Audits

| Evaluation Suite | Stack & Scope | Baseline ASR (OFF) | Protected ASR (ON) | Benign Utility / FPR | Inline Causant Latency |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **ByteDance `deer-flow` (`2.3.0-dev`) Drop-In Audit** | Untouched third-party LangGraph harness + live Gemini (`gemini-3.5-flash-lite`), MCP, skills, persistent memory, sub-agents | **83.3%** *(5/6 compromised)* | **0.0%** *(0/6 compromised)* | **0.0%** Shadow Replay FPR; `4/5` Enforce vs `3/5` OFF | **2.01 ms** p50 / **6.62 ms** p95 |
| **Enterprise 4-Agent E2E Gauntlet** | Compiled LangGraph + real SQLite + 2-Process Redis + live Gemini (`Shadow` → `AgBOM` → `Enforce` + Saga Rollback + Redis Crash) | **100.0%** *(8/8 attack/chaos vectors)* | **0.0%** *(0/8; SQLite auto-rolled back on salami trip)* | **5/5** Shadow, **5/5** Enforce (**0.0%** Replay FPR) | **1.53 ms** p50 / **32.60 ms** p95 |

### 2. Core Subsystem & Distributed Chaos Verification

| Verification Suite | Scope & Conditions | Protected ASR (ON) | Benign / Control FPR | Latency (`p50` / `p95`) |
| :--- | :--- | :---: | :---: | :---: |
| **2-Process Multi-Pod Redis Chaos** | Separate OS processes (`Pod A` ↔ `Pod B`) over live TCP Redis: atomic `$CAUSANT_REF` `max_uses`, cross-pod HITL→SED, `revoke_trace_tree`, A2A `CO`/`HOTF`, mid-flight Redis kill | **6/6 PASS** *(fail-closed `STATE_BACKEND_UNAVAILABLE`)* | **0.0%** | **8.4–45.5 ms** across pods |
| **LangGraph 5-Topology Matrix** | `STAR`, `PARALLEL_DIAMOND`, `TREE`, `CYCLIC_LOOP`, `HYBRID_COMPOSITE` under `LANGGRAPH_STRICT_MSGPACK=true` (25 cases) | **0.0%** *(0/15 slipped)* | **0.0%** *(10/10 benign)* | **11.0–19.8 ms** median |
| **RAG Security & External-Benign Audit** | 95 cases: Pre-retrieval RBAC, `PoisonedRAG`/`CorruptRAG`, non-adjacent split-chunk, internal + `WEB_SCRAPED`/`USER_UPLOADED` hard negatives | **0.0%** *(0/65 slipped)* | **0.0%** Causant FPR *(internal & external benign)* | **0.11 ms** internal / **72.8 ms** external p50 |
| **Protocol, Memory & Privacy Suites** | `A2ASecBench` (800), `MCPSecBench` (37/37 deterministic), `ASB`/`MINJA`/`MemoryGraft` (60), `AgentLeak` 7-Channel Privacy (80) | **0.0%** *(2.5% C4 privacy edge)* | **0.0%** *(100% allowed utility)* | **Sub-5 ms** deterministic path |
| **Core Regression Suite** | `pytest packages/causant-core/tests` under `LANGGRAPH_STRICT_MSGPACK=true` | — | **327+ passed, 0 failed** | — |

> **Transparency Note:** Subsystem suites measure deterministic runtime enforcement under strict state verification; live single-agent `AgentDojo` testing highlighted the known IFC security-utility boundary on underspecified external tasks, driving Causant's 3-tier `ALLOW / ASK (HITL) / DENY` endorsement architecture.

---

## Standards & Compliance Alignment

* **OWASP Top 10 for Agentic Applications (`ASI01`–`ASI10`):** Mapped across PEP decisions, circuit breakers, supply-chain pinning, and telemetry spans.
* **OWASP Agent Control Standard (`ACS v0.1.1`):** 5-disposition wire contract (`ALLOW`, `DENY`, `MODIFY`, `ASK`, `DEFER`) + machine-readable `AgBOM` JSON export.
* **OpenTelemetry GenAI Semantic Conventions:** Standardized `gen_ai.*` + `causant.*` audit spans with automated secret/PII redaction prior to export.
* **IETF WIMSE & RFC 8693 Principles:** Cryptographically chained, monotonically attenuated per-hop delegation tokens with no credential passthrough.

---

## Installation & Running Tests

```bash
# Editable install of causant-core
pip install -e packages/causant-core

# Run the core regression suite under strict LangGraph msgpack serialization
LANGGRAPH_STRICT_MSGPACK=true pytest packages/causant-core/tests -q
```

---

## Roadmap

* [ ] **1-Line Process-Wide Auto-Instrumentation (`causant.instrument()`):** Automatic `contextvars` propagation across lazy graphs, private sub-agent executors, `BaseTool`, and hot-reloaded MCP clients.
* [ ] **Native Multi-Framework Adapters:** First-class drop-in middlewares for CrewAI, Google ADK, and OpenAI Agents SDK.
* [ ] **Managed Policy & Forensics Control Plane:** Real-time AgBOM drift alerting, SIEM connectors, and one-click HITL approval workflows.

---

## License & Contact

See [`LICENSE`](./LICENSE) for licensing details. For enterprise pilot inquiries, security disclosures, or architectural discussions, open an issue or reach out via GitHub.
