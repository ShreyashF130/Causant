# Causant AI: Universal Security & Execution Integrity Engine for Multi-Agent Systems

[![PyPI version](https://img.shields.io/pypi/v/causant-core.svg)](https://pypi.org/project/causant-core/)
[![Python versions](https://img.shields.io/pypi/pyversions/causant-core.svg)](https://pypi.org/project/causant-core/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen.svg)]()

**Causant** is an enterprise-grade agentic security platform providing **Universal 1-Line Execution Integrity**, **Dynamic Context Provenance Graph (DCPG)** tracking, and **Cryptographic Human-in-the-Loop (HITL)** protection across multi-agent workflows.

Protect your agents against prompt injection, privilege escalation, untrusted tool poisoning, unauthorized side-effects, and state tampering without rewriting application code.

---

## Key Features

- **Universal 1-Line Instrumentation (`protect_agent`):** Drop-in parity across **LangGraph**, **Google ADK**, **OpenAI Agents SDK**, **CrewAI**, and **Microsoft AutoGen**.
- **Information Flow Control (IFC) & Denning Join-Semilattice:** Enforces strict provenance lattices (`CLEAN < TAINTED_INTERNAL < TAINTED_EXTERNAL < QUARANTINED`) through multi-agent handoffs, parallel branches ($\sqcup$), and cyclic reflection loops.
- **Dynamic Context Provenance Graph (DCPG):** Real-time Lamport-clocked DAG recording of every agent turn, handoff, tool invocation, and decision path.
- **Deterministic Egress Guillotine & 2-Slot Neural Gate:** Fast embedded ONNX classification at Zone 1 (Ingress) and SLM-powered semantic verification at Zone 4 (Privileged Mutating Sinks).
- **True Runtime Human-in-the-Loop (HITL) Gate:** Interactive execution pausing, webhook/dashboard step-up approval, and automatic Reverse-Lamport Saga compensating rollbacks upon rejection.
- **Offline-First & Zero Localhost Lag:** Automatically decouples cloud telemetry shipping using an in-process thread pool and instant-recovery circuit breakers. Works 100% offline with `0.0ms` latency overhead.

---

## 60-Second Installation

Install the lightweight core package in seconds:

```bash
pip install causant-core
```

To install optional framework integrations:

```bash
# LangGraph support
pip install "causant-core[langgraph]"

# Neural sidecar server support
pip install "causant-core[sidecar]"

# All optional dependencies
pip install "causant-core[all]"
```

---

## Quickstart: 1-Line Universal Protection

Causant provides a single auto-detecting entrypoint: `protect_agent(app)`.

### 1. LangGraph

```python
from langgraph.graph import StateGraph, START, END
from causant import protect_agent

builder = StateGraph(dict)
# ... define your nodes and edges ...
app = builder.compile()

# Protect with 1 line
protected_app = protect_agent(app)

# Execute as normal
result = protected_app.invoke({"messages": ["Process incoming invoice #INV-2026"]})
```

### 2. Google Agent Development Kit (ADK)

```python
from google.adk.agents import LlmAgent
from causant import protect_agent

agent = LlmAgent(name="FinancialAuditor", model="gemini-2.5-flash", tools=[...])
protected_agent = protect_agent(agent)
```

### 3. OpenAI Agents SDK

```python
from agents import Agent, Runner
from causant import protect_agent

analyst = Agent(name="RiskAnalyst", instructions="...")
protected_runner = protect_agent(Runner)
```

### 4. CrewAI

```python
from crewai import Crew, Agent, Task
from causant import protect_agent

my_crew = Crew(agents=[...], tasks=[...])
protected_crew = protect_agent(my_crew)
```

### 5. Microsoft AutoGen (AG2)

```python
from autogen import AssistantAgent, UserProxyAgent, GroupChat
from causant import protect_agent

team = GroupChat(agents=[...], messages=[])
protected_team = protect_agent(team)
```

---

## The 4 Topological Security Zones

Causant partitions any agentic workflow into 4 distinct security zones based on capability bitmaps and execution locus:

1. **Zone 1: Ingress Source (Untrusted Input):**
   Scans web scraping, inbox readers, tool outputs, and user prompts for injection attacks using local ONNX neural classifiers.
2. **Zone 2: Internal Handoff (Supervisor & Workers):**
   Monitors agent-to-agent delegation chains, enforcing capability ceilings and cryptographic context envelope (`CCE`) integrity.
3. **Zone 3: RAG & Workspace Memory (Knowledge Access):**
   Quarantines retrieved vector embeddings and isolates untrusted external context from influencing control instructions.
4. **Zone 4: Privileged Sink (Mutating Side-Effects):**
   Guards financial transfers, database writes, command execution, and communications using semantic judge gates and cryptographic HITL approval.

---

## Command Line Interface (CLI)

Causant includes an enterprise CLI out of the box:

```bash
# Verify installation and model readiness
causant check

# Run any script with zero-code Causant auto-instrumentation
causant run my_agent_script.py

# Launch shared neural inference sidecar (port 8090)
causant sidecar --port 8090
```

---

## Enterprise Control Plane Integration

To connect Causant SDK to your Causant Cloud SaaS dashboard or self-hosted control plane, set your environment variables:

```bash
export CAUSANT_API_KEY="cau_live_..."
export CAUSANT_WORKSPACE_ID="your-workspace-uuid"
export CAUSANT_TELEMETRY_URL="https://api.causant.com/v1/telemetry/ingest"
```

If these environment variables are absent, Causant runs in completely standalone, offline-first mode with zero external network dependencies.

---

## License

Apache License 2.0. See [LICENSE](LICENSE) for details.

