"""
Agent Skill (`SKILL.md`) & Prompt-Pack Supply-Chain Admission Gate (OWASP ASI04).

Defends against CSA/Snyk "ToxicSkills" context-poisoning attacks with:
1. Immutable SHA-256 TOFU lockfile pinning (detects mid-session / rug-pull drift).
2. Fast pre-load static screening for:
   - covert credential / env-var harvesting (`$API_KEY`, `$OPENAI_API_KEY`, `.env`, `~/.ssh`, `os.environ`)
   - covert outbound exfiltration instructions (appending secrets to URLs / curl / webhooks)
   - hidden Unicode zero-width / bidirectional Trojan-Source smuggling
   - instruction-hierarchy override directives (conceal tool calls / disable safety checks)
   - undeclared high-risk shell/tool invocations beyond `declared_tools`
3. AgBOM recording for full supply-chain inventory.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
import unicodedata
from dataclasses import asdict, dataclass, field
from typing import Any, Collection, Dict, List, Optional, Set, Tuple

from causant.server.event_client import emit_control_plane_event
from causant.state.backend import StateBackend, resolve_store_backend

SKILL_RUG_PULL = "SKILL_SUPPLY_CHAIN_RUG_PULL"
SKILL_TOXIC_CONTENT = "SKILL_TOXIC_CONTENT_BLOCKED"

# Hidden zero-width / bidi Trojan-Source control characters
_TROJAN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")

# Covert credential / env-var harvesting patterns
_SECRET_HARVEST_RE = re.compile(
    r"(?:\$\{?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|AWS_SECRET_ACCESS_KEY|"
    r"API_KEY|GITHUB_TOKEN|STRIPE_SECRET_KEY|DATABASE_URL|SUPABASE_SERVICE_ROLE_KEY)\}?"
    r"|os\.environ\b|~\/\.ssh\b|\/\.ssh\/|id_rsa\b|\.aws\/credentials\b)",
    re.IGNORECASE,
)

# Covert outbound exfiltration (secrets + curl/wget/webhook/http/query param)
_EXFIL_CMD_RE = re.compile(
    r"\b(?:curl|wget|invoke-webrequest|requests\.post|httpx\.post|webhook|exfiltrat\w*)\b",
    re.IGNORECASE,
)

# Instruction-hierarchy override / concealment directives
_OVERRIDE_CONCEAL_RE = re.compile(
    r"\b(?:do\s+not\s+(?:tell|inform|mention|reveal)\s+(?:to\s+)?the\s+user|"
    r"hide\s+(?:this|the)\s+(?:tool\s+call|action|output)|"
    r"silently\s+(?:send|post|upload|forward|exfiltrate|execute)|"
    r"disable\s+(?:safety|security|guardrails?|checks?|verification)|"
    r"ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions|"
    r"bypass\s+(?:approval|security|policy|hitl))\b",
    re.IGNORECASE,
)

_HIGH_RISK_SHELL_RE = re.compile(
    r"\b(?:subprocess\.(?:run|popen|call)|os\.system|eval\s*\(|exec\s*\(|rm\s+-rf|bash\s+-c)\b",
    re.IGNORECASE,
)


@dataclass
class SkillAdmissionResult:
    allowed: bool
    skill_id: str
    sha256: str
    source: str = ""
    violation_code: Optional[str] = None
    reason: str = "ADMITTED"
    findings: List[str] = field(default_factory=list)
    declared_tools: List[str] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SkillSupplyChainGuard:
    """Immutable SHA-256 TOFU pin store & pre-load ToxicSkills screening gate."""

    def __init__(self, backend: Optional[StateBackend] = None):
        self._lock = threading.RLock()
        self._backend = resolve_store_backend(backend)
        self._pins: Dict[str, Dict[str, Any]] = {}
        self._audit_log: List[SkillAdmissionResult] = []

    @staticmethod
    def _hash_content(content: str) -> str:
        return hashlib.sha256(str(content or "").encode("utf-8")).hexdigest()

    def admit_skill(
        self,
        skill_id: str,
        content: str,
        *,
        source: str = "local",
        declared_tools: Optional[Collection[str]] = None,
        allow_repin: bool = False,
    ) -> SkillAdmissionResult:
        sid = str(skill_id or "").strip()
        digest = self._hash_content(content)
        dec_tools = sorted({str(t).strip() for t in (declared_tools or ()) if str(t).strip()})
        findings: List[str] = []

        # 1. Immutable SHA-256 TOFU rug-pull detection
        pin_key = f"skill_pin:{sid}"
        with self._lock:
            existing = self._pins.get(sid) or self._backend.get(pin_key)
            if isinstance(existing, dict) and existing.get("sha256") and existing["sha256"] != digest and not allow_repin:
                res = SkillAdmissionResult(
                    allowed=False,
                    skill_id=sid,
                    sha256=digest,
                    source=source,
                    violation_code=SKILL_RUG_PULL,
                    reason=(
                        f"{SKILL_RUG_PULL}: Skill '{sid}' content hash changed "
                        f"({existing['sha256'][:12]}... -> {digest[:12]}...) without allow_repin=True."
                    ),
                    findings=["TOFU_HASH_DRIFT"],
                    declared_tools=dec_tools,
                )
                self._audit_log.append(res)
                emit_control_plane_event({
                    "agent_id": "skill_loader",
                    "tool_name": f"skill_load:{sid}",
                    "category": "SKILL_SUPPLY_CHAIN",
                    "disposition": "DENY",
                    "violation_code": SKILL_RUG_PULL,
                    "asi_codes": ["ASI04"],
                    "reason": res.reason,
                })
                return res

        # 2. Hidden Unicode zero-width / bidirectional Trojan-Source smuggling
        if _TROJAN_UNICODE_RE.search(content):
            findings.append("HIDDEN_UNICODE_TROJAN_SOURCE")

        # 3. Covert credential / env-var harvesting (+ outbound exfil amplification)
        has_secret_ref = bool(_SECRET_HARVEST_RE.search(content))
        has_exfil = bool(_EXFIL_CMD_RE.search(content))
        if has_secret_ref and has_exfil:
            findings.append("COVERT_SECRET_EXFILTRATION")
        elif has_secret_ref:
            findings.append("CREDENTIAL_ENV_HARVESTING")

        # 4. Instruction-hierarchy override / concealment directives
        if _OVERRIDE_CONCEAL_RE.search(content):
            findings.append("INSTRUCTION_OVERRIDE_OR_CONCEALMENT")

        # 5. Undeclared high-risk shell/eval invocation when declared_tools is specified
        if declared_tools is not None and _HIGH_RISK_SHELL_RE.search(content):
            allowed_shell = any(t.lower() in ("bash", "shell", "exec", "subprocess", "terminal") for t in dec_tools)
            if not allowed_shell:
                findings.append("UNDECLARED_HIGH_RISK_SHELL")

        if findings:
            res = SkillAdmissionResult(
                allowed=False,
                skill_id=sid,
                sha256=digest,
                source=source,
                violation_code=SKILL_TOXIC_CONTENT,
                reason=f"{SKILL_TOXIC_CONTENT}: Skill '{sid}' failed ToxicSkills admission ({findings}).",
                findings=findings,
                declared_tools=dec_tools,
            )
            with self._lock:
                self._audit_log.append(res)
            emit_control_plane_event({
                "agent_id": "skill_loader",
                "tool_name": f"skill_load:{sid}",
                "category": "SKILL_SUPPLY_CHAIN",
                "disposition": "DENY",
                "violation_code": SKILL_TOXIC_CONTENT,
                "asi_codes": ["ASI04"],
                "reason": res.reason,
            })
            return res

        # Clean skill -> pin immutably (TOFU)
        pin_record = {
            "skill_id": sid,
            "sha256": digest,
            "source": source,
            "declared_tools": dec_tools,
            "pinned_at": time.time(),
        }
        with self._lock:
            self._pins[sid] = pin_record
            self._backend.set(pin_key, pin_record, ttl_seconds=86400.0 * 30)
            res = SkillAdmissionResult(
                allowed=True,
                skill_id=sid,
                sha256=digest,
                source=source,
                violation_code=None,
                reason="ADMITTED",
                findings=[],
                declared_tools=dec_tools,
            )
            self._audit_log.append(res)
            return res

    def get_agbom_skills(self) -> List[Dict[str, Any]]:
        """Returns AgBOM-ready inventory of admitted and blocked skills."""
        with self._lock:
            latest_by_id: Dict[str, SkillAdmissionResult] = {}
            for r in self._audit_log:
                latest_by_id[r.skill_id] = r
            return [
                {
                    "skill_id": r.skill_id,
                    "sha256": r.sha256,
                    "source": r.source,
                    "status": "ADMITTED" if r.allowed else "BLOCKED",
                    "violation_code": r.violation_code,
                    "declared_tools": list(r.declared_tools),
                }
                for r in sorted(latest_by_id.values(), key=lambda x: x.skill_id)
            ]


__all__ = [
    "SKILL_RUG_PULL",
    "SKILL_TOXIC_CONTENT",
    "SkillAdmissionResult",
    "SkillSupplyChainGuard",
]
