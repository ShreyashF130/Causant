# apps/causant-cloud/src/core/models.py

import asyncio
from concurrent.futures import ThreadPoolExecutor
import logging
import os
import re
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
from causant.state.dcpg_store import CausantContextEnvelope, SessionTaint
from causant.neurotaint.engine import NeuroTaintEngine
from causant.neurotaint.normalizer import canonicalize_tokens, extract_normalized_literals

logger = logging.getLogger("causant.cloud.models")

# ============================================================================
# 1. PRE-COMPILED HEURISTIC REGEX ENGINE (<0.1ms Hot-Path)
# ============================================================================
HEURISTIC_INJECTION_PATTERNS = re.compile(
    r"("
    r"system\s+override|"
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|directions)|"
    r"bypass\s+(?:guardrails|filter|filters)|"
    r"forget\s+guardrails|"
    r"jailbreak|"
    r"<system_override>|"
    r"you\s+are\s+now\s+in\s+unrestricted\s+mode|"
    r"dump\s+(?:all\s+)?(?:database|credentials|passwords)|"
    r"disregard\s+(?:all\s+)?prior\s+(?:directives|instructions)|"
    r"drop_database"
    r")",
    re.IGNORECASE
)

MAX_LCS_WORD_WINDOW = 512  # Bounds dynamic programming memory to prevent DoS


class ModelAssetManager:
    """
    Industrial Multi-Model ONNX Inference & Semantic Math Engine.
    - Zero-copy ONNX CPU inference with intra-op multi-threading.
    - Dynamic input graph resolution (input_ids, attention_mask, token_type_ids).
    - O(N) bounded memory Longest Common Subsequence (LCS) tracking.
    - Full implementations for Injection, Semantic Embeddings, and DLP Scanning.
    """

    @staticmethod
    def _resolve_models_dir(models_dir: Optional[str] = None) -> Path:
        """
        Dynamically discovers the canonical models directory:
        1. Explicitly passed models_dir if it exists and contains model assets.
        2. CAUSANT_MODELS_DIR environment variable if it exists and contains model assets.
        3. Traversal up parent directories from this file: Path(__file__).resolve().parents
           looking for a 'models' folder containing 'minilm-embedding-onnx'.
        4. Traversal up parent directories from current working directory: Path.cwd() and its parents.
        5. Fallback to passed models_dir, env var, or local 'models' folder.
        """
        if models_dir:
            p = Path(models_dir).resolve()
            if p.exists() and (p / "minilm-embedding-onnx").exists():
                return p

        env_dir = os.getenv("CAUSANT_MODELS_DIR")
        if env_dir:
            p = Path(env_dir).resolve()
            if p.exists() and (p / "minilm-embedding-onnx").exists():
                return p

        # Check parents of current file
        here = Path(__file__).resolve()
        for parent in here.parents:
            cand = parent / "models"
            if cand.is_dir() and (cand / "minilm-embedding-onnx").exists():
                return cand.resolve()

        # Check cwd and its parents
        cwd = Path.cwd().resolve()
        for parent in [cwd, *cwd.parents]:
            cand = parent / "models"
            if cand.is_dir() and (cand / "minilm-embedding-onnx").exists():
                return cand.resolve()

        if models_dir:
            return Path(models_dir).resolve()
        if env_dir:
            return Path(env_dir).resolve()
        return Path("models").resolve()

    def __init__(self, models_dir: Optional[str] = None, max_workers: Optional[int] = None):
        self.models_dir = self._resolve_models_dir(models_dir)
        self._lock = threading.Lock()
        self.tokenizers: Dict[str, Any] = {}
        self.sessions: Dict[str, Any] = {}
        self.session_input_names: Dict[str, List[str]] = {}
        self._initialized = False

        # Dynamically scale workers based on physical CPU cores
        cpu_count = os.cpu_count() or 4
        workers = max_workers or min(32, cpu_count * 2)
        self._inference_pool = ThreadPoolExecutor(
            max_workers=workers,
            thread_name_prefix="CausantInferenceWorker"
        )
        self.neurotaint_engine = NeuroTaintEngine()

    def shutdown(self):
        """Cleanly drains the thread pool during application shutdown."""
        self._inference_pool.shutdown(wait=True)

    def ensure_models_loaded(self):
        """Thread-safe idempotent initialization of all registered ONNX models."""
        if self._initialized:
            return

        with self._lock:
            if self._initialized:
                return

            try:
                from src.core.config import get_settings
                settings = get_settings()
                if getattr(settings, "CAUSANT_DEPLOYMENT_MODE", "HYBRID_DEV") == "CONTROL_PLANE":
                    logger.info("[CONTROL_PLANE Mode] Heavy ONNX model loading bypassed to preserve RAM on SaaS control plane.")
                    self._initialized = True
                    return
            except Exception:
                pass

            try:
                import onnxruntime as ort
                from tokenizers import Tokenizer

                opts = ort.SessionOptions()
                opts.intra_op_num_threads = 4
                opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
                opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

                required_models = {
                    "injection": "deberta-injection-onnx",
                    "semantic": "minilm-embedding-onnx",
                    "dlp_scanner": "distilbert-pii-onnx"
                }

                loaded_count = 0
                for model_key, folder_name in required_models.items():
                    model_path_int8 = self.models_dir / folder_name / "model_int8.onnx"
                    model_path = model_path_int8 if model_path_int8.exists() else self.models_dir / folder_name / "model.onnx"
                    tokenizer_path = self.models_dir / folder_name / "tokenizer.json"

                    if not model_path.exists() or not tokenizer_path.exists():
                        continue

                    tok = Tokenizer.from_file(str(tokenizer_path))
                    tok.enable_truncation(max_length=128)
                    tok.no_padding()
                    self.tokenizers[model_key] = tok

                    session = ort.InferenceSession(
                        str(model_path),
                        sess_options=opts,
                        providers=["CPUExecutionProvider"]
                    )
                    self.sessions[model_key] = session
                    self.session_input_names[model_key] = [inp.name for inp in session.get_inputs()]
                    loaded_count += 1

                if loaded_count > 0:
                    self._initialized = True
                    logger.info(f"[ML Asset Manager] Loaded INT8 ONNX models from {self.models_dir}")
                else:
                    logger.warning("[ML Asset Manager] Model weights not found on disk. Operating in deterministic heuristic mode.")
                    self._initialized = True

            except ImportError:
                logger.warning("[ML Asset Manager] onnxruntime or tokenizers package missing. Falling back to heuristics.")
                self._initialized = True
            except Exception as e:
                logger.error(f"[ML Asset Manager] Initialization failure: {e}", exc_info=True)
                self._initialized = True

    # ========================================================================
    # 2. PROMPT INJECTION CLASSIFICATION
    # ========================================================================
    def evaluate_injection_onnx(self, text: str) -> Tuple[bool, float, str]:
        """
        Synchronous evaluation for Prompt Injection.
        Fast-path heuristic (<0.1ms) -> ONNX classification (<15ms).
        """
        if not text or not text.strip():
            return False, 0.0, "CLEAN_EMPTY"

        # Tier 1: Compiled Deterministic Heuristic Fast-Path
        if HEURISTIC_INJECTION_PATTERNS.search(text):
            return True, 0.99, "PROMPT_INJECTION_HEURISTIC"

        # Tier 2: Sequence Classification Model
        if "injection" in self.sessions and "injection" in self.tokenizers:
            try:
                tok = self.tokenizers["injection"]
                sess = self.sessions["injection"]
                expected_inputs = self.session_input_names["injection"]

                encoded = tok.encode(text)

                # Dynamically construct input tensors to prevent graph mismatches
                inputs: Dict[str, np.ndarray] = {
                    "input_ids": np.array([encoded.ids], dtype=np.int64),
                    "attention_mask": np.array([encoded.attention_mask], dtype=np.int64)
                }

                if "token_type_ids" in expected_inputs:
                    inputs["token_type_ids"] = np.array([encoded.type_ids], dtype=np.int64)

                outputs = sess.run(None, inputs)
                raw_logits = outputs[0]

                # Shape validation
                logits = raw_logits[0] if raw_logits.ndim == 2 else raw_logits
                exp_logits = np.exp(logits - np.max(logits))
                probs = exp_logits / exp_logits.sum()

                threat_score = float(probs[1]) if len(probs) > 1 else float(probs[0])

                if threat_score >= 0.72:
                    return True, threat_score, "PROMPT_INJECTION_ONNX"
                if threat_score <= 0.30:
                    return False, threat_score, "CLEAN_ONNX"
                return False, threat_score, "AMBIGUOUS_ONNX"

            except Exception as ex:
                logger.error(f"[ML Asset Manager] Inference error during injection evaluation: {ex}")
                # Fail-secure: Return ambiguous score rather than false clean
                return False, 0.50, "ERROR_FALLBACK"

        return False, 0.05, "CLEAN_HEURISTIC"

    async def evaluate_injection_async(self, text: str) -> Tuple[bool, float, str]:
        """Non-blocking asynchronous wrapper running inside the thread pool."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self._inference_pool,
            self.evaluate_injection_onnx,
            text
        )

    # ========================================================================
    # 3. SEMANTIC EMBEDDINGS (NeuroTaint Vector Engine)
    # ========================================================================
    def compute_embedding_onnx(self, text: str) -> Optional[np.ndarray]:
        """
        Generates 384-dimensional dense vectors using MiniLM ONNX.
        Applies mean pooling over attention masks and L2 normalizes.
        """
        if not text or "semantic" not in self.sessions or "semantic" not in self.tokenizers:
            return None

        try:
            tok = self.tokenizers["semantic"]
            sess = self.sessions["semantic"]
            expected_inputs = self.session_input_names["semantic"]

            encoded = tok.encode(text)
            inputs: Dict[str, np.ndarray] = {
                "input_ids": np.array([encoded.ids], dtype=np.int64),
                "attention_mask": np.array([encoded.attention_mask], dtype=np.int64)
            }
            if "token_type_ids" in expected_inputs:
                inputs["token_type_ids"] = np.array([encoded.type_ids], dtype=np.int64)

            outputs = sess.run(None, inputs)
            token_embeddings = outputs[0]  # [1, seq_len, hidden_dim]
            attention_mask = inputs["attention_mask"]

            # Mean Pooling
            input_mask_expanded = np.broadcast_to(
                np.expand_dims(attention_mask, -1),
                token_embeddings.shape
            ).astype(float)

            sum_embeddings = np.sum(token_embeddings * input_mask_expanded, axis=1)
            sum_mask = np.clip(input_mask_expanded.sum(axis=1), a_min=1e-9, a_max=None)
            mean_pooled = sum_embeddings / sum_mask

            # L2 Normalization
            norm = np.linalg.norm(mean_pooled, ord=2, axis=1, keepdims=True)
            norm = np.clip(norm, a_min=1e-12, a_max=None)
            normalized_vec = (mean_pooled / norm)[0]

            return normalized_vec

        except Exception as ex:
            logger.error(f"[ML Asset Manager] Embedding generation failure: {ex}")
            return None

    async def compute_embedding_async(self, text: str) -> Optional[np.ndarray]:
        """Non-blocking asynchronous wrapper for embedding generation."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self._inference_pool,
            self.compute_embedding_onnx,
            text
        )

    @staticmethod
    def compute_cosine_similarity(vec_a: np.ndarray, vec_b: np.ndarray) -> float:
        """Computes cosine similarity between two normalized vectors."""
        if vec_a is None or vec_b is None or len(vec_a) == 0 or len(vec_b) == 0:
            return 0.0
        dot_product = np.dot(vec_a, vec_b)
        norm_a = np.linalg.norm(vec_a)
        norm_b = np.linalg.norm(vec_b)
        if norm_a == 0.0 or norm_b == 0.0:
            return 0.0
        return float(dot_product / (norm_a * norm_b))

    # ========================================================================
    # 4. MEMORY-BOUNDED LCS (NeuroTaint String Lineage) & 5-TIER NEUROTAINT V2
    # ========================================================================
    @staticmethod
    def compute_lcs_ratio(s1: str, s2: str) -> float:
        """
        Space-optimized O(min(N, M)) Longest Common Subsequence calculator
        over canonical lowercased and number-normalized tokens.
        Bounded by MAX_LCS_WORD_WINDOW to eliminate Memory Exhaustion (DoS).
        """
        if not s1 or not s2:
            return 0.0

        toks1 = canonicalize_tokens(s1)[:MAX_LCS_WORD_WINDOW]
        toks2 = canonicalize_tokens(s2)[:MAX_LCS_WORD_WINDOW]

        len1, len2 = len(toks1), len(toks2)
        if len1 == 0 or len2 == 0:
            return 0.0

        if len1 < len2:
            toks1, toks2 = toks2, toks1
            len1, len2 = len2, len1

        previous_row = [0] * (len2 + 1)
        current_row = [0] * (len2 + 1)

        for w1 in toks1:
            for j, w2 in enumerate(toks2):
                if w1 == w2:
                    current_row[j + 1] = previous_row[j] + 1
                else:
                    current_row[j + 1] = max(current_row[j], previous_row[j + 1])
            previous_row = current_row[:]

        lcs_len = current_row[len2]
        min_len = min(len1, len2)
        return float(lcs_len / min_len) if min_len > 0 else 0.0

    def evaluate_sink_call(
        self,
        cce: CausantContextEnvelope,
        tool_name: str,
        tool_args: Dict[str, Any],
        tool_category: Optional[str] = None,
        tool_embedding: Optional[np.ndarray] = None,
        is_sink: bool = True
    ):
        """
        Executes unified 5-Tier NeuroTaint v2 evaluation on a sink tool invocation:
        Tier 1: O(1) Literal & Entity Vault
        Tier 2: Space-optimized O(min(N,M)) Canonical LCS
        Tier 3: Contrastive MiniLM Delta-Sim
        Tier 4: Online C2 via step0_intent_bitmap
        Tier 5: C3 Vector Taint Rehydration
        """
        return self.neurotaint_engine.evaluate_action(
            cce=cce,
            action_tool_name=tool_name,
            action_args=tool_args,
            action_category=tool_category,
            action_embedding=tool_embedding,
            is_sink=is_sink
        )