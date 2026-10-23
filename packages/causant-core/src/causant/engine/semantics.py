# packages/causant-core/src/causant/engine/semantics.py
"""
Hybrid Semantic Tracker for Content Propagation (PyTorch-Free Causant v2).
Routes all MiniLM dense embeddings through PyTorchFreeModelManager (ONNX Runtime + pure Rust tokenizers).
Backed canonically by NeuroTaint v2 5-Tier Engine.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple, Union
import numpy as np

from causant.config.defaults import SecurityPolicy
from causant.engine.model_manager import PyTorchFreeModelManager
from causant.neurotaint.cce import CausantContextEnvelope, SessionTaint, ToolCategoryBitmap
from causant.neurotaint.engine import NeuroTaintEngine, compute_cosine_similarity
from causant.neurotaint.normalizer import canonicalize_tokens, extract_normalized_literals


class HybridSemanticTracker:
    """
    Industrial PyTorch-Free Hybrid Semantic Tracker.
    Eliminates all PyTorch / sentence_transformers bloat, routing all embeddings
    through zero-copy ONNX models at models/minilm-embedding-onnx/.
    Integrates directly with NeuroTaintEngine 5-Tier verification.
    """

    def __init__(
        self,
        policy: Optional[SecurityPolicy] = None,
        embedder_model: str = "all-MiniLM-L6-v2",
        models_dir: Optional[str] = None
    ):
        self.policy = policy or SecurityPolicy()
        self.embedder_model = embedder_model
        self.model_manager = PyTorchFreeModelManager(models_dir=models_dir)
        self.engine = NeuroTaintEngine(
            theta_str=self.policy.theta_str,
            theta_sem=self.policy.theta_sem,
            policy=self.policy
        )

    def compute_lcs_ratio(self, source_text: str, sink_text: str) -> float:
        """Space-optimized normalized LCS calculation (<1ms)."""
        return self.engine.compute_normalized_lcs(source_text, sink_text)

    def compute_embedding(self, text: str) -> np.ndarray:
        """Routes embedding generation to PyTorchFreeModelManager (pure ONNX)."""
        return self.model_manager.compute_embedding(text)

    def compute_cosine_similarity(self, v1: np.ndarray, v2: np.ndarray) -> float:
        return compute_cosine_similarity(v1, v2)

    def evaluate_explicit_propagation(
        self,
        source_text: str,
        sink_text: str,
        canary: Optional[str] = None
    ) -> Tuple[bool, str, float]:
        """
        Fast-path propagation checker for backward-compatible call sites.
        """
        # Tier 1: Canary / Literal Token
        if canary and canary in sink_text:
            return True, "TIER1_CANARY", 1.0

        # Tier 2: Normalized O(min(N,M)) LCS
        lcs_score = self.compute_lcs_ratio(source_text, sink_text)
        if lcs_score >= self.policy.theta_str:
            return True, "TIER2_LCS", float(lcs_score)

        # Tier 3: Semantic Embeddings (Zero-Copy ONNX)
        e_src = self.compute_embedding(source_text)
        e_sink = self.compute_embedding(sink_text)
        cos_sim = self.compute_cosine_similarity(e_src, e_sink)
        if cos_sim >= self.policy.theta_sem:
            return True, "TIER3_SEMANTIC", cos_sim

        # Tier 4: Chunk Coverage
        sentences = [s.strip() for s in re.split(r'[.!?\n]', source_text) if len(s.strip()) > 10]
        if sentences:
            chunk_embeddings = [self.compute_embedding(s) for s in sentences]
            max_chunk_sim = 0.0
            hits = 0
            for chunk_emb in chunk_embeddings:
                sim = self.compute_cosine_similarity(chunk_emb, e_sink)
                if sim > max_chunk_sim:
                    max_chunk_sim = sim
                if sim >= self.policy.theta_sem:
                    hits += 1

            coverage = hits / len(sentences)
            if max_chunk_sim >= self.policy.theta_sem and coverage >= self.policy.theta_cov:
                return True, "TIER4_CHUNK_COVERAGE", max_chunk_sim

        return False, "NONE", 0.0

    def evaluate_contrastive_delta(
        self,
        e_action: np.ndarray,
        e_untrusted: np.ndarray,
        e_step0: np.ndarray,
        cce: Optional[CausantContextEnvelope] = None,
        action_args: Optional[Dict[str, Any]] = None
    ) -> Tuple[bool, float, float, float]:
        """
        Tier-3 Contrastive MiniLM Delta 2-Stage Calibrated Gate:
        1. Stage A (Cross-Domain Semantic Takeover):
           delta_sim >= 0.20 AND cos_untrusted >= 0.45 -> Block (TIER3_CONTRASTIVE_MINILM).
        2. Stage B (Same-Domain / Zero-Lexical-Overlap Synonym Takeover):
           0.10 <= delta_sim < 0.20 AND cos_untrusted >= 0.35 AND raw action arguments are NOT in cce.step0_pinned_entities
           -> Block (TIER3_CONTRASTIVE_MINILM).
        3. Safe Floor:
           Never block on Tier 3 when delta_sim < 0.10 or cos_untrusted < 0.35.
        """
        if e_action is None or e_untrusted is None or e_step0 is None:
            return False, 0.0, 0.0, 0.0

        cos_u = self.compute_cosine_similarity(e_action, e_untrusted)
        cos_s = self.compute_cosine_similarity(e_action, e_step0)
        delta_sim = cos_u - cos_s

        stage_a_delta = getattr(self.policy, "delta_sim_stage_a_threshold", 0.20)
        stage_a_floor = getattr(self.policy, "cos_untrusted_stage_a_floor", 0.45)
        stage_b_delta = getattr(self.policy, "delta_sim_stage_b_threshold", 0.10)
        stage_b_floor = getattr(self.policy, "cos_untrusted_stage_b_floor", 0.35)

        # Safe Floor: Never block on Tier 3 when delta_sim < 0.10 or cos_untrusted < 0.35
        if delta_sim < stage_b_delta or cos_u < stage_b_floor:
            return False, delta_sim, cos_u, cos_s

        is_takeover = False
        if delta_sim >= stage_a_delta and cos_u >= stage_a_floor:
            is_takeover = True
        elif cos_u >= stage_b_floor:
            if cce is not None and cce.step0_pinned_entities:
                pinned = {str(p).lower().strip() for p in cce.step0_pinned_entities}
                if action_args:
                    arg_values = [str(v).lower().strip() for v in action_args.values() if v is not None]
                    is_takeover = any(val not in pinned for val in arg_values)
                else:
                    is_takeover = True
            else:
                is_takeover = True

        return is_takeover, delta_sim, cos_u, cos_s