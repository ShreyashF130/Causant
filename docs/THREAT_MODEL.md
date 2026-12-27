# Causant Core Threat Model

This document states exactly what `causant-core` **mathematically enforces**, what it **does not guarantee**, and how its runtime controls map to global compliance regimes.

---

## 1. Mathematically Enforced Guarantees

1. **WIMSE Chained Delegation Attenuation (`ASI03`)** — Every handoff hop carries a signed token (`parent_hash`, `act` lineage, `exp_child <= exp_parent`). `verify_delegation_chain` walks root-to-leaf and enforces strict monotonic scope intersection ($\text{Effective} = S_{\text{human}} \cap S_1 \cap \dots \cap S_n$). Any scope widening fails closed.
2. **Atomic Multi-Pod Spend & Counter Caps (`ASI08`)** — `RedisStateBackend` executes atomic Lua (`EVAL`) scripts for integer-cent spend caps (`consume_spend_cap`) and usage counters (`consume_counter_cap`), preventing cross-pod TOCTOU double-spend races.
3. **`$CAUSANT_REF` Capability Mediation & Egress Denial (`ASI02`)** — High-sensitivity literals (SSN, IBAN, API keys, tokens) are tokenized into opaque `$CAUSANT_REF_*` handles. Forwarding handles to external/egress sinks or under tainted routing arguments is deterministically denied (`SYMBOLIC_HANDLE_CAPABILITY_VIOLATION`).
4. **Immutable TOFU MCP & Skill Pinning (`ASI04`)** — `ToolManifestRegistry` pins canonical SHA-256 hashes of tool names, descriptions, and schemas across pods via `StateBackend` (`mcp_manifest:{server_route}`). Silent overwrites and rug-pulls fail closed (`MCP_MANIFEST_OVERWRITE_BLOCKED` / manifest mismatch).
5. **Dual-Ceiling RBAC & Principal Binding (`ASI03`)** — `causant.principal(principal_id, roles, workspace_id)` binds authenticated human identity and capability ceilings onto the active `CausantContextEnvelope` per async task/thread. Effective permissions never exceed the caller's role ceiling.
6. **Fail-Closed State Outage Handling (`ASI10`)** — When a required distributed `StateBackend` is unreachable on an enforcement boundary, Causant returns a structured `DENY` (`STATE_BACKEND_UNAVAILABLE`) instead of failing open.

---

## 2. Explicit Non-Guarantees / Out-of-Scope

1. **Semantic Paraphrasing of Authorized Context** — If a principal is legitimately authorized to read a document and the LLM summarizes or paraphrases that authorized text without emitting a tokenized secret, Causant cannot guarantee prevention of semantic leakage via free-form prose.
2. **Zero-Tool Text Misinformation** — Pure LLM hallucinations or factual errors emitted directly to a user without invoking a tool, mutating state, or crossing an untrusted provenance boundary are outside the Policy Enforcement Point's scope.
3. **Compromised Host OS / Root / Container Escape** — Causant runs in-process (or as a sidecar) inside the customer's runtime boundary. An attacker with host root, kernel memory access, or write access to `CAUSANT_HMAC_SECRET` / Redis can bypass in-process guards.
4. **Timing & Resource Side-Channels** — Variable latency between deterministic fast-path decisions and neural confirmation paths is not constant-time. Cryptographic HMAC comparisons use constant-time digests, but end-to-end agent execution latency is not side-channel hardened.

---

## 3. Data Residency & Compliance Mapping

| Regime & Deadline | Runtime Enforcement in `causant-core` | Operator Responsibility |
|---|---|---|
| **India DPDP Act** (May 13, 2027) | Local ONNX inference keeps prompts in-VPC; `ShadowObservationStore` JSONL writes redacted keys only (zero raw PII); `$CAUSANT_REF` minimizes outbound exposure. | Configure retention TTLs, consent capture, and data-principal erasure in your cloud DB. |
| **EU AI Act Annex III** (Dec 2, 2027) | OTel GenAI / ACS v0.1.1 audit spans, OWASP AgBOM inventory (`causant audit`), cryptographic HITL step-up (`Art. 14`), and deterministic policy trace logging (`Art. 12/15`). | Ensure human approver identities come from real SSO/IdP signatures (never server auto-signing). |
| **GDPR** | `FieldPrivacyPolicy` default-deny minimization (`C1–C7` channels), local PII scrubbing prior to telemetry export, and `$CAUSANT_REF` pseudonymization. | Enforce Art. 17 right-to-erasure across durable stores and vector indices. |
| **Canada PIPEDA** | Zero-egress in-VPC security scoring, redacted structured telemetry, and explicit principal attribution per call. | Pin Redis/PostgreSQL storage to approved Canadian/regional residency zones. |
| **SOC 2 Type II** | Immutable TOFU manifest hashes, WIMSE delegation lineage, atomic revocation kill-switch (`revoke_trace_tree`), and fail-closed outage handling. | Rotate KMS/HMAC secrets regularly and prohibit plaintext webhook credentials at rest. |
