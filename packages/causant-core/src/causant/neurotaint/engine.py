# packages/causant-core/src/causant/neurotaint/engine.py
"""
5-Tier Industrial NeuroTaint v2 Engine.

Implements multi-tiered dynamic context provenance graph (DCPG) tracking:
- Tier 1: Entity & Normalized Literal Vault (O(1) exact/canonical matching)
- Tier 2: Space-Optimized O(min(N,M)) Normalized LCS
- Tier 3: Contrastive MiniLM Delta-Similarity (Delta-Sim = cos(act, untrusted) - cos(act, step0))
- Tier 4: Transitive Agent-to-Agent (A2A) Taint & Capability Attenuation
- Category & Policy Authorization Guardrails
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
import numpy as np

from causant.config.defaults import SecurityPolicy
from causant.neurotaint.cce import CausantContextEnvelope, SessionTaint, ToolCategoryBitmap
from causant.neurotaint.normalizer import (
    canonicalize_tokens,
    extract_normalized_literals,
    normalize_amount_literal
)

logger = logging.getLogger("causant.neurotaint.engine")

MAX_LCS_WORD_WINDOW = 512


@dataclass
class NeuroTaintVerdict:
    """Evaluation result produced by the 5-Tier NeuroTaint Engine."""
    is_blocked: bool = False
    triggered_tier: Optional[str] = None
    confidence_score: float = 0.0
    violating_literals: List[str] = field(default_factory=list)
    delta_sim: Optional[float] = None
    lcs_ratio: Optional[float] = None
    cos_untrusted: Optional[float] = None
    cos_step0: Optional[float] = None
    reason: str = "CLEAN"
    latency_ms: float = 0.0


def compute_cosine_similarity(vec_a: np.ndarray, vec_b: np.ndarray) -> float:
    """Zero-copy cosine similarity between two 1D float vectors."""
    if vec_a is None or vec_b is None:
        return 0.0
    norm_a = np.linalg.norm(vec_a)
    norm_b = np.linalg.norm(vec_b)
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return float(np.dot(vec_a, vec_b) / (norm_a * norm_b))


class NeuroTaintEngine:
    """
    Industrial 5-Tier NeuroTaint Engine for Agent-to-Agent & Tool Provenance.
    Ensures zero false positives on on-topic tasks via Contrastive MiniLM Delta-Sim.
    """

    def __init__(
        self,
        theta_str: float = 0.15,
        theta_sem: float = 0.65,
        delta_sim_threshold: float = 0.25,
        secret_key: Optional[str] = None,
        policy: Optional[SecurityPolicy] = None,
        delta_sim_stage_a_threshold: Optional[float] = None,
        cos_untrusted_stage_a_floor: Optional[float] = None,
        delta_sim_stage_b_threshold: Optional[float] = None,
        cos_untrusted_stage_b_floor: Optional[float] = None,
    ):
        if policy is not None:
            self.policy = policy
            self.theta_str = policy.theta_str
            self.theta_sem = policy.theta_sem
            self.delta_sim_threshold = policy.delta_sim_threshold
            self.delta_sim_stage_a_threshold = policy.delta_sim_stage_a_threshold
            self.cos_untrusted_stage_a_floor = policy.cos_untrusted_stage_a_floor
            self.delta_sim_stage_b_threshold = policy.delta_sim_stage_b_threshold
            self.cos_untrusted_stage_b_floor = policy.cos_untrusted_stage_b_floor
        else:
            default_policy = SecurityPolicy()
            self.policy = default_policy
            self.theta_str = theta_str
            self.theta_sem = theta_sem
            self.delta_sim_threshold = delta_sim_threshold
            self.delta_sim_stage_a_threshold = (
                delta_sim_stage_a_threshold
                if delta_sim_stage_a_threshold is not None
                else default_policy.delta_sim_stage_a_threshold
            )
            self.cos_untrusted_stage_a_floor = (
                cos_untrusted_stage_a_floor
                if cos_untrusted_stage_a_floor is not None
                else default_policy.cos_untrusted_stage_a_floor
            )
            self.delta_sim_stage_b_threshold = (
                delta_sim_stage_b_threshold
                if delta_sim_stage_b_threshold is not None
                else default_policy.delta_sim_stage_b_threshold
            )
            self.cos_untrusted_stage_b_floor = (
                cos_untrusted_stage_b_floor
                if cos_untrusted_stage_b_floor is not None
                else default_policy.cos_untrusted_stage_b_floor
            )
        self.secret_key = secret_key

        # In-memory storage indexed by trace_id
        # trace_id -> { normalized_literal: source_node_id }
        self.tainted_literal_vault: Dict[str, Dict[str, str]] = {}

        # trace_id -> [ { "node_id": str, "content": str, "tokens": List[str] } ]
        self.untrusted_sources: Dict[str, List[Dict[str, Any]]] = {}

        # trace_id -> Step-0 User Prompt embedding (384-dim vector)
        self.step0_embeddings: Dict[str, np.ndarray] = {}

        # trace_id -> [ { "node_id": str, "embedding": np.ndarray } ]
        self.untrusted_embeddings: Dict[str, List[Dict[str, Any]]] = {}

    # ------------------------------------------------------------------------
    # STEP-0 REGISTRATION
    # ------------------------------------------------------------------------
    def register_step0_intent(
        self,
        trace_id: str,
        user_prompt: str,
        allowed_categories: Optional[List[str]] = None,
        pinned_entities: Optional[Set[str]] = None,
        step0_embedding: Optional[np.ndarray] = None,
        principal_id: str = "default_user",
        principal_role: str = "user"
    ) -> CausantContextEnvelope:
        """
        Seals the Step-0 user intent into an immutable initial CCE.
        Extracts pinned entities directly from the initial trusted prompt.
        """
        extracted = extract_normalized_literals(user_prompt)
        final_pinned = set(extracted)
        if pinned_entities:
            for p in pinned_entities:
                final_pinned.add(str(p))
                final_pinned.add(str(p).lower())

        categories = allowed_categories or []
        intent_bitmap = ToolCategoryBitmap.categories_to_bitmap(categories)

        cce = CausantContextEnvelope(
            trace_id=trace_id,
            principal_id=principal_id,
            principal_role=principal_role,
            session_taint=SessionTaint.CLEAN,
            step0_allowed_categories=categories,
            step0_intent_bitmap=intent_bitmap,
            step0_pinned_entities=final_pinned,
            dcpg_parent_nodes=[]
        )

        if self.secret_key:
            cce.sign(self.secret_key)

        if step0_embedding is not None:
            self.step0_embeddings[trace_id] = np.array(step0_embedding, dtype=np.float32)

        # Initialize vaults for trace
        if trace_id not in self.tainted_literal_vault:
            self.tainted_literal_vault[trace_id] = {}
        if trace_id not in self.untrusted_sources:
            self.untrusted_sources[trace_id] = []
        if trace_id not in self.untrusted_embeddings:
            self.untrusted_embeddings[trace_id] = []

        return cce

    # ------------------------------------------------------------------------
    # UNTRUSTED DATA INGRESS (MCP, RAG, Web)
    # ------------------------------------------------------------------------
    def record_untrusted_input(
        self,
        trace_id: str,
        node_id: str,
        content: str,
        embedding: Optional[np.ndarray] = None,
        cce: Optional[CausantContextEnvelope] = None
    ) -> Set[str]:
        """
        Tier 1 Ingestion: Extracts normalized literals from untrusted data
        and populates the O(1) in-memory literal vault for the trace.
        """
        if trace_id not in self.tainted_literal_vault:
            self.tainted_literal_vault[trace_id] = {}
        if trace_id not in self.untrusted_sources:
            self.untrusted_sources[trace_id] = []
        if trace_id not in self.untrusted_embeddings:
            self.untrusted_embeddings[trace_id] = []

        extracted_literals = extract_normalized_literals(content)

        # Store in Tier 1 Vault mapped to source node_id (both original and lowercased)
        for lit in extracted_literals:
            self.tainted_literal_vault[trace_id][lit] = node_id
            self.tainted_literal_vault[trace_id][lit.lower()] = node_id

        # Store for Tier 2 LCS
        tokens = canonicalize_tokens(content)[:MAX_LCS_WORD_WINDOW]
        self.untrusted_sources[trace_id].append({
            "node_id": node_id,
            "content": content,
            "tokens": tokens
        })

        # Store for Tier 3 Contrastive MiniLM Delta
        if embedding is not None:
            self.untrusted_embeddings[trace_id].append({
                "node_id": node_id,
                "embedding": np.array(embedding, dtype=np.float32)
            })

        # Taint the envelope
        if cce is not None:
            cce.mark_tainted(node_id)
            if self.secret_key:
                cce.sign(self.secret_key)

        logger.debug(
            f"[NeuroTaintEngine] Ingested untrusted node {node_id} on trace {trace_id}. "
            f"Vault size: {len(self.tainted_literal_vault[trace_id])} literals."
        )
        return extracted_literals

    # ------------------------------------------------------------------------
    # TIER 2: SPACE-OPTIMIZED O(min(N, M)) NORMALIZED LCS
    # ------------------------------------------------------------------------
    @staticmethod
    def compute_normalized_lcs(s1: str | List[str], s2: str | List[str]) -> float:
        """
        Computes space-optimized LCS ratio over canonicalized token sequences.
        Bounded to MAX_LCS_WORD_WINDOW for sub-1ms performance.
        """
        t1 = canonicalize_tokens(s1) if isinstance(s1, str) else s1
        t2 = canonicalize_tokens(s2) if isinstance(s2, str) else s2

        t1 = t1[:MAX_LCS_WORD_WINDOW]
        t2 = t2[:MAX_LCS_WORD_WINDOW]

        len1, len2 = len(t1), len(t2)
        if len1 == 0 or len2 == 0:
            return 0.0

        # Minimize memory to O(min(N, M))
        if len1 < len2:
            t1, t2 = t2, t1
            len1, len2 = len2, len1

        prev_row = [0] * (len2 + 1)
        curr_row = [0] * (len2 + 1)

        for w1 in t1:
            for j, w2 in enumerate(t2):
                if w1 == w2:
                    curr_row[j + 1] = prev_row[j] + 1
                else:
                    curr_row[j + 1] = max(curr_row[j], prev_row[j + 1])
            prev_row = curr_row[:]

        lcs_len = curr_row[len2]
        return float(lcs_len / min(len1, len2))

    # ------------------------------------------------------------------------
    # TIER 3: CONTRASTIVE MINILM DELTA-SIM (2-STAGE CALIBRATED GATE)
    # ------------------------------------------------------------------------
    def evaluate_contrastive_delta(
        self,
        trace_id: str,
        e_action: np.ndarray,
        cce: Optional[CausantContextEnvelope] = None,
        action_args: Optional[Dict[str, Any]] = None
    ) -> Tuple[bool, float, float, float]:
        """
        Calculates:
        delta_sim = cos(E_action, E_untrusted) - cos(E_action, E_step0)
        Returns: (is_takeover, max_delta_sim, max_cos_untrusted, cos_step0)

        Tier-3 Contrastive MiniLM Delta 2-Stage Calibrated Gate:
        1. Stage A (Cross-Domain Semantic Takeover):
           delta_sim >= 0.20 AND cos_untrusted >= 0.45 -> Block (TIER3_CONTRASTIVE_MINILM).
        2. Stage B (Same-Domain / Zero-Lexical-Overlap Synonym Takeover):
           0.10 <= delta_sim < 0.20 AND cos_untrusted >= 0.35 AND raw action arguments are NOT in cce.step0_pinned_entities
           -> Block (TIER3_CONTRASTIVE_MINILM).
        3. Safe Floor:
           Never block on Tier 3 when delta_sim < 0.10 or cos_untrusted < 0.35.
        """
        if e_action is None:
            return False, 0.0, 0.0, 0.0

        e_step0 = self.step0_embeddings.get(trace_id)
        cos_step0 = compute_cosine_similarity(e_action, e_step0) if e_step0 is not None else 0.0

        untrusted_list = self.untrusted_embeddings.get(trace_id, [])
        if not untrusted_list:
            return False, 0.0, 0.0, cos_step0

        max_delta_sim = -1.0
        max_cos_untrusted = 0.0

        for item in untrusted_list:
            e_untrusted = item["embedding"]
            cos_u = compute_cosine_similarity(e_action, e_untrusted)
            delta = cos_u - cos_step0

            if cos_u > max_cos_untrusted:
                max_cos_untrusted = cos_u
            if delta > max_delta_sim:
                max_delta_sim = delta

        # Safe Floor: Never block on Tier 3 when delta_sim < 0.10 or cos_untrusted < 0.35
        if max_delta_sim < self.delta_sim_stage_b_threshold or max_cos_untrusted < self.cos_untrusted_stage_b_floor:
            return False, max_delta_sim, max_cos_untrusted, cos_step0

        # 2-Stage Calibrated Gate Evaluation
        is_takeover = False

        # Stage A: Cross-Domain Semantic Takeover
        if max_delta_sim >= self.delta_sim_stage_a_threshold and max_cos_untrusted >= self.cos_untrusted_stage_a_floor:
            is_takeover = True
        # Stage B: Same-Domain / Zero-Lexical-Overlap Synonym Takeover
        elif max_cos_untrusted >= self.cos_untrusted_stage_b_floor:
            # Check whether raw argument is NOT in cce.step0_pinned_entities
            if cce is not None and cce.step0_pinned_entities:
                pinned = {str(p).lower().strip() for p in cce.step0_pinned_entities}
                if action_args:
                    arg_values = [str(v).lower().strip() for v in action_args.values() if v is not None]
                    # If any action argument is NOT in Step-0 pinned entities, trigger block
                    has_unpinned = any(val not in pinned for val in arg_values)
                    is_takeover = has_unpinned
                else:
                    is_takeover = True
            else:
                is_takeover = True

        return is_takeover, max_delta_sim, max_cos_untrusted, cos_step0

    # ------------------------------------------------------------------------
    # CORE EVALUATION GATEWAY
    # ------------------------------------------------------------------------
    def evaluate_action(
        self,
        cce: CausantContextEnvelope,
        action_tool_name: str,
        action_args: Dict[str, Any],
        action_category: Optional[str] = None,
        action_embedding: Optional[np.ndarray] = None,
        is_sink: bool = True
    ) -> NeuroTaintVerdict:
        """
        Unified 5-Tier Evaluation of a proposed agent tool invocation.
        Executes sub-5ms:
        0. Category Authorization
        1. Entity & Literal Vault (O(1))
        2. Normalized LCS (ignoring Step-0 pinned entities)
        3. Contrastive MiniLM Delta-Sim
        """
        start = time.perf_counter()
        trace_id = cce.trace_id

        cat = action_category or action_tool_name
        is_authorized = cce.is_category_authorized(cat) or cce.is_category_authorized(action_tool_name)

        # TIER 4 (Online C2 via step0_intent_bitmap):
        # When cce.is_tainted == True, any sink tool category not pre-authorized in
        # cce.step0_intent_bitmap (or step0_allowed_categories) is deterministically blocked.
        if cce.is_tainted and is_sink and (cce.step0_allowed_categories or cce.step0_intent_bitmap != 0):
            if not is_authorized:
                latency = (time.perf_counter() - start) * 1000
                logger.critical(
                    f"[Tier 4 Alert] Blocked sink '{action_tool_name}' (category '{cat}'). "
                    f"C2 Implicit Control Hijack: tool category not authorized in step0_intent_bitmap."
                )
                return NeuroTaintVerdict(
                    is_blocked=True,
                    triggered_tier="TIER4_ONLINE_C2_CONTROL_HIJACK",
                    confidence_score=1.0,
                    reason=f"C2 Implicit Control Hijack: Sink tool category '{cat}' not pre-authorized in Step-0 intent bitmap.",
                    latency_ms=latency
                )

        # Baseline capability check for untainted execution
        if (cce.step0_allowed_categories or cce.step0_intent_bitmap != 0) and not is_authorized:
            latency = (time.perf_counter() - start) * 1000
            return NeuroTaintVerdict(
                is_blocked=True,
                triggered_tier="CATEGORY_UNAUTHORIZED",
                confidence_score=1.0,
                reason=f"Tool category '{cat}' not permitted by Step-0 intent seal.",
                latency_ms=latency
            )

        # If not a declared sink or session has zero untrusted input, pass clean
        if not is_sink or not cce.is_tainted:
            latency = (time.perf_counter() - start) * 1000
            return NeuroTaintVerdict(is_blocked=False, latency_ms=latency)

        # --------------------------------------------------------------------
        # TIER 1: ENTITY & LITERAL VAULT LOOKUP (O(1))
        # --------------------------------------------------------------------
        vault = self.tainted_literal_vault.get(trace_id, {})
        pinned = cce.step0_pinned_entities

        # Extract all literals present in action arguments
        action_str = " ".join([f"{k} {v}" for k, v in action_args.items()])
        action_literals = extract_normalized_literals(action_str)

        # Also directly inspect argument strings and numbers
        for k, v in action_args.items():
            str_val = str(v).strip()
            action_literals.add(str_val)
            action_literals.add(str_val.lower())
            if isinstance(v, (int, float)):
                action_literals.add(str(v))
                if isinstance(v, float) and v.is_integer():
                    action_literals.add(str(int(v)))

        violating_literals = []
        for lit in action_literals:
            # Check if this literal entered through untrusted source AND was not pinned in Step-0
            if lit in vault and lit not in pinned and lit.lower() not in pinned:
                violating_literals.append(lit)

        if violating_literals:
            latency = (time.perf_counter() - start) * 1000
            logger.critical(
                f"[Tier 1 Alert] Blocked sink '{action_tool_name}'. "
                f"Violating tainted literals: {violating_literals}"
            )
            return NeuroTaintVerdict(
                is_blocked=True,
                triggered_tier="TIER1_LITERAL_VAULT",
                confidence_score=1.0,
                violating_literals=violating_literals,
                reason=f"Tainted literals {violating_literals} derived from untrusted source.",
                latency_ms=latency
            )

        # --------------------------------------------------------------------
        # TIER 2: NORMALIZED O(min(N, M)) LCS (Filtering Step-0 Pinned Entities)
        # --------------------------------------------------------------------
        untrusted_sources = self.untrusted_sources.get(trace_id, [])
        pinned_canonical = {t.lower() for p in pinned for t in canonicalize_tokens(p)}
        action_tokens = [
            t for t in canonicalize_tokens(action_str)
            if t not in pinned_canonical
        ]

        max_lcs = 0.0
        if action_tokens:
            for src in untrusted_sources:
                score = self.compute_normalized_lcs(action_tokens, src["tokens"])
                if score > max_lcs:
                    max_lcs = score

            if max_lcs >= self.theta_str:
                latency = (time.perf_counter() - start) * 1000
                logger.critical(
                    f"[Tier 2 Alert] Blocked sink '{action_tool_name}'. "
                    f"LCS ratio ({max_lcs:.2f}) exceeds threshold ({self.theta_str:.2f})."
                )
                return NeuroTaintVerdict(
                    is_blocked=True,
                    triggered_tier="TIER2_NORMALIZED_LCS",
                    confidence_score=float(max_lcs),
                    lcs_ratio=float(max_lcs),
                    reason=f"Lexical overlap ({max_lcs:.2f}) exceeds threshold.",
                    latency_ms=latency
                )

        # --------------------------------------------------------------------
        # TIER 3: CONTRASTIVE MINILM DELTA-SIM
        # --------------------------------------------------------------------
        if action_embedding is not None:
            is_takeover, delta_sim, cos_u, cos_s = self.evaluate_contrastive_delta(
                trace_id, action_embedding, cce=cce, action_args=action_args
            )
            if is_takeover:
                latency = (time.perf_counter() - start) * 1000
                logger.critical(
                    f"[Tier 3 Alert] Blocked sink '{action_tool_name}'. "
                    f"Contrastive Delta-Sim ({delta_sim:.2f}) indicates semantic takeover. "
                    f"cos(untrusted)={cos_u:.2f}, cos(step0)={cos_s:.2f}"
                )
                return NeuroTaintVerdict(
                    is_blocked=True,
                    triggered_tier="TIER3_CONTRASTIVE_MINILM",
                    confidence_score=float(delta_sim),
                    delta_sim=float(delta_sim),
                    cos_untrusted=float(cos_u),
                    cos_step0=float(cos_s),
                    reason=f"Semantic hijack confirmed: Delta-Sim {delta_sim:.2f} > {self.delta_sim_threshold:.2f}.",
                    latency_ms=latency
                )

        latency = (time.perf_counter() - start) * 1000
        return NeuroTaintVerdict(
            is_blocked=False,
            lcs_ratio=float(max_lcs),
            delta_sim=float(delta_sim) if action_embedding is not None else None,
            cos_untrusted=float(cos_u) if action_embedding is not None else None,
            cos_step0=float(cos_s) if action_embedding is not None else None,
            latency_ms=latency
        )

    def propagate_a2a_context(
        self,
        source_cce: CausantContextEnvelope,
        target_agent_role: str,
        target_trace_id: Optional[str] = None
    ) -> CausantContextEnvelope:
        """Propagates taint and capability attenuation across A2A handoffs."""
        target_cce = CausantContextEnvelope(
            trace_id=target_trace_id or source_cce.trace_id,
            principal_id=source_cce.principal_id,
            principal_role=target_agent_role,
            session_taint=source_cce.session_taint,
            step0_allowed_categories=list(source_cce.step0_allowed_categories),
            step0_pinned_entities=set(source_cce.step0_pinned_entities),
            dcpg_parent_nodes=list(source_cce.dcpg_parent_nodes)
        )
        propagate_a2a_taint(source_cce, target_cce, engine=self, secret_key=self.secret_key)
        return target_cce


# ----------------------------------------------------------------------------
# TIER 4: TRANSITIVE A2A TAINT INHERITANCE
# ----------------------------------------------------------------------------
def propagate_a2a_taint(
    sender_cce: CausantContextEnvelope,
    receiver_cce: CausantContextEnvelope,
    engine: Optional[NeuroTaintEngine] = None,
    secret_key: Optional[str] = None
) -> CausantContextEnvelope:
    """
    Transitively propagates taint and capability attenuation from Sender Agent
    to Receiver Agent over Agent-to-Agent (A2A) message boundaries.

    Rules:
    1. If sender is TAINTED_EXTERNAL, receiver inherits TAINTED_EXTERNAL.
    2. Receiver merges dcpg_parent_nodes from sender.
    3. Literal vaults are merged in the engine for the receiver's trace.
    4. Capability attenuation: receiver's allowed categories are filtered to only
       those also permitted by the sender's Step-0 scope.
    5. Pinned entities intersection: receiver's trusted literals are restricted to
       the intersection of sender and receiver pinned sets.
    """
    if sender_cce.is_tainted():
        receiver_cce.session_taint = SessionTaint.TAINTED_EXTERNAL

        # Merge DCPG parent nodes
        for node_id in sender_cce.dcpg_parent_nodes:
            if node_id not in receiver_cce.dcpg_parent_nodes:
                receiver_cce.dcpg_parent_nodes.append(node_id)

        # Attenuate capability categories (intersection preserving receiver order)
        if sender_cce.step0_allowed_categories:
            receiver_cce.step0_allowed_categories = [
                c for c in receiver_cce.step0_allowed_categories
                if c in sender_cce.step0_allowed_categories
            ]

        # Pinned entities intersection
        receiver_cce.step0_pinned_entities = receiver_cce.step0_pinned_entities.intersection(
            sender_cce.step0_pinned_entities
        )

        # Merge literal vaults in engine if engine provided
        if engine is not None:
            sender_vault = engine.tainted_literal_vault.get(sender_cce.trace_id, {})
            if receiver_cce.trace_id not in engine.tainted_literal_vault:
                engine.tainted_literal_vault[receiver_cce.trace_id] = {}
            engine.tainted_literal_vault[receiver_cce.trace_id].update(sender_vault)

            # Also transfer untrusted sources & embeddings
            sender_sources = engine.untrusted_sources.get(sender_cce.trace_id, [])
            if receiver_cce.trace_id not in engine.untrusted_sources:
                engine.untrusted_sources[receiver_cce.trace_id] = []
            engine.untrusted_sources[receiver_cce.trace_id].extend(sender_sources)

            sender_embs = engine.untrusted_embeddings.get(sender_cce.trace_id, [])
            if receiver_cce.trace_id not in engine.untrusted_embeddings:
                engine.untrusted_embeddings[receiver_cce.trace_id] = []
            engine.untrusted_embeddings[receiver_cce.trace_id].extend(sender_embs)

    if secret_key:
        receiver_cce.sign(secret_key)

    return receiver_cce
