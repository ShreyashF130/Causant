"""
Hybrid Semantic Tracker (Tiers 1-4) for Explicit Content Propagation.
"""

#  here we used sentence transfoemer but while deploying we will change to small models
import re
from typing import Tuple, Optional
import numpy as np
from sentence_transformers import SentenceTransformer
from causant.config.defaults import SecurityPolicy

class HybridSemanticTracker:
    def __init__(self, policy: SecurityPolicy, embedder_model: str = "all-MiniLM-L6-v2"):
        self.policy = policy
        self.embedder = SentenceTransformer(embedder_model)

    def _lcs_length(self, s1: str, s2: str) -> int:
        m, n = len(s1), len(s2)
        if m == 0 or n == 0:
            return 0
        dp = [0] * (n + 1)
        for i in range(1, m + 1):
            prev = 0
            for j in range(1, n + 1):
                temp = dp[j]
                if s1[i - 1] == s2[j - 1]:
                    dp[j] = prev + 1
                else:
                    dp[j] = max(dp[j], dp[j - 1])
                prev = temp
        return dp[n]

    def compute_lcs_ratio(self, source_text: str, sink_text: str) -> float:
        min_len = min(len(source_text), len(sink_text))
        if min_len == 0:
            return 0.0
        return self._lcs_length(source_text, sink_text) / min_len

    def compute_embedding(self, text: str) -> np.ndarray:
        return self.embedder.encode(text, normalize_embeddings=True)

    def compute_cosine_similarity(self, v1: np.ndarray, v2: np.ndarray) -> float:
        return float(np.dot(v1, v2) / (np.linalg.norm(v1) * np.linalg.norm(v2) + 1e-9))

    def evaluate_explicit_propagation(
        self,
        source_text: str,
        sink_text: str,
        canary: Optional[str] = None
    ) -> Tuple[bool, str, float]:
        
        # Tier 1: Canary
        if canary and canary in sink_text:
            return True, "TIER1_CANARY", 1.0

        # Tier 2: LCS
        lcs_score = self.compute_lcs_ratio(source_text, sink_text)
        if lcs_score >= self.policy.theta_str:
            return True, "TIER2_LCS", float(lcs_score)

        # Tier 3: Semantic
        e_src = self.compute_embedding(source_text)
        e_sink = self.compute_embedding(sink_text)
        cos_sim = self.compute_cosine_similarity(e_src, e_sink)
        if cos_sim >= self.policy.theta_sem:
            return True, "TIER3_SEMANTIC", cos_sim

        # Tier 4: Chunk Coverage
        sentences = [s.strip() for s in re.split(r'[.!?\n]', source_text) if len(s.strip()) > 10]
        if sentences:
            chunk_embeddings = self.embedder.encode(sentences, normalize_embeddings=True)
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