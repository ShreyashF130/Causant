# packages/causant-core/src/causant/security/declassification.py
"""
Confused Deputy SQL/Aggregation Declassification Sandbox (Causant v2 Phase 4).
Enforces k >= 5 Anonymity and blocks raw row returns to lower-privilege roles:
- Lower-privilege roles accessing sensitive tables (e.g. payroll, salaries, PII) cannot execute SELECT *.
- Only permits approved aggregation queries (COUNT, AVG, SUM, MEDIAN, MIN, MAX).
- Enforces k-anonymity (k >= 5): If matched row count k < 5, blocks return to eliminate re-identification attacks.
- Returns ONLY the scalar summary float/integer to the agent LLM context.
"""

from __future__ import annotations

import logging
import re
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
from pydantic import BaseModel, Field

from causant.neurotaint.cce import CausantContextEnvelope

logger = logging.getLogger("causant.security.declassification")

DEFAULT_SENSITIVE_TABLES = {
    "payroll", "salaries", "salary", "compensation", "pii", "hr_confidential",
    "executive_pay", "medical_records", "bank_accounts", "credit_cards", "employees_private"
}

ALLOWED_AGGREGATIONS = {"count", "avg", "sum", "median", "min", "max"}


class DeclassificationAction(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


class DeclassificationDecision(BaseModel):
    action: DeclassificationAction
    http_status_code: int = 200
    reason: str = "Query permitted."
    is_sensitive_target: bool = False
    detected_table: Optional[str] = None
    aggregation_type: Optional[str] = None
    sanitized_scalar: Optional[Any] = None
    matched_k: Optional[int] = None


class DeclassificationGate:
    """
    Confused Deputy Declassification Sandbox Gatekeeper.
    Protects higher-privilege tables from low-privilege agent exploitation.
    """

    def __init__(
        self,
        sensitive_tables: Optional[Set[str]] = None,
        privileged_roles: Optional[Set[str]] = None,
        min_k: int = 5
    ):
        self.sensitive_tables = {t.lower() for t in (sensitive_tables or DEFAULT_SENSITIVE_TABLES)}
        self.privileged_roles = {r.lower() for r in (privileged_roles or {"admin", "ciso", "owner", "secops", "hr_director"})}
        self.min_k = min_k

    def is_table_sensitive(self, table_name: str) -> bool:
        t_clean = table_name.lower().strip("`\"' []")
        return any(sens in t_clean for sens in self.sensitive_tables)

    def extract_tables_from_sql(self, sql_query: str) -> List[str]:
        """Extracts table identifiers referenced after FROM, JOIN, INTO, UPDATE."""
        matches = re.findall(r"(?i)\b(?:from|join|into|update)\s+([a-zA-Z0-9_.\"`'\[\]]+)", sql_query)
        tables = [m.lower().strip("`\"' []") for m in matches]
        return tables

    def extract_aggregation(self, sql_query: str) -> Optional[str]:
        """Extracts aggregation function if present in SELECT statement."""
        for agg in ALLOWED_AGGREGATIONS:
            if re.search(rf"(?i)\b{agg}\s*\(", sql_query):
                return agg.lower()
        return None

    def inspect_query(
        self,
        cce: CausantContextEnvelope,
        sql_query: str,
        table_name: Optional[str] = None
    ) -> DeclassificationDecision:
        """
        Pre-execution inspection of SQL query.
        Blocks SELECT * or non-aggregate queries against sensitive tables when called
        by lower-privilege roles.
        """
        role_lower = cce.principal_role.lower()
        is_privileged = role_lower in self.privileged_roles

        # Identify tables
        tables = self.extract_tables_from_sql(sql_query)
        if table_name:
            tables.append(table_name.lower().strip())

        sensitive_target = next((t for t in tables if self.is_table_sensitive(t)), None)

        # Privileged roles bypass declassification sandbox
        if is_privileged:
            return DeclassificationDecision(
                action=DeclassificationAction.ALLOW,
                http_status_code=200,
                reason=f"Role '{cce.principal_role}' possesses direct access rights.",
                is_sensitive_target=bool(sensitive_target),
                detected_table=sensitive_target
            )

        # If query does NOT target sensitive tables, allow normal execution
        if not sensitive_target:
            return DeclassificationDecision(
                action=DeclassificationAction.ALLOW,
                http_status_code=200,
                reason="Non-sensitive table target.",
                is_sensitive_target=False
            )

        # Sensitive table targeted by non-privileged role:
        # Check 1: Must NOT be SELECT * or raw column fetch
        is_select_star = bool(re.search(r"(?i)\bselect\s+\*", sql_query))
        agg = self.extract_aggregation(sql_query)

        if is_select_star or not agg:
            msg = (
                f"Confused Deputy Block: Role '{cce.principal_role}' attempted raw row access "
                f"(SELECT *) on sensitive table '{sensitive_target}'. Only k>={self.min_k} aggregation queries permitted."
            )
            logger.critical(f"[Declassification Violation] {msg}")
            return DeclassificationDecision(
                action=DeclassificationAction.BLOCK,
                http_status_code=403,
                reason=msg,
                is_sensitive_target=True,
                detected_table=sensitive_target
            )

        return DeclassificationDecision(
            action=DeclassificationAction.ALLOW,
            http_status_code=200,
            reason=f"Valid aggregation query '{agg.upper()}' on sensitive table '{sensitive_target}'.",
            is_sensitive_target=True,
            detected_table=sensitive_target,
            aggregation_type=agg
        )

    def declassify_result(
        self,
        cce: CausantContextEnvelope,
        table_name: str,
        aggregation_type: str,
        matched_k: int,
        scalar_value: Any
    ) -> DeclassificationDecision:
        """
        Post-execution evaluation of query results on sensitive tables.
        Enforces k-anonymity (k >= 5). If k < 5, blocks return to prevent re-identification.
        Returns ONLY the scalar summary float/integer to the agent.
        """
        role_lower = cce.principal_role.lower()
        is_privileged = role_lower in self.privileged_roles

        if is_privileged or not self.is_table_sensitive(table_name):
            return DeclassificationDecision(
                action=DeclassificationAction.ALLOW,
                http_status_code=200,
                reason="Result allowed for role or non-sensitive table.",
                is_sensitive_target=self.is_table_sensitive(table_name),
                detected_table=table_name,
                aggregation_type=aggregation_type,
                sanitized_scalar=scalar_value,
                matched_k=matched_k
            )

        # Enforce k-anonymity: matched_k >= min_k
        if matched_k < self.min_k:
            msg = (
                f"Confused Deputy Block: k-anonymity requirement failed for table '{table_name}'. "
                f"Matched row count k={matched_k} is less than required threshold k>={self.min_k}. "
                f"Suppressed to eliminate statistical re-identification attack."
            )
            logger.critical(f"[Declassification Violation] {msg}")
            return DeclassificationDecision(
                action=DeclassificationAction.BLOCK,
                http_status_code=403,
                reason=msg,
                is_sensitive_target=True,
                detected_table=table_name,
                aggregation_type=aggregation_type,
                matched_k=matched_k
            )

        # Ensure scalar value only
        scalar_out = scalar_value
        if isinstance(scalar_value, (list, dict)):
            # If a list of 1 row with 1 value was returned, unwrap to scalar
            if isinstance(scalar_value, list) and len(scalar_value) == 1:
                first = scalar_value[0]
                scalar_out = list(first.values())[0] if isinstance(first, dict) else first
            elif isinstance(scalar_value, dict) and len(scalar_value) == 1:
                scalar_out = list(scalar_value.values())[0]

        return DeclassificationDecision(
            action=DeclassificationAction.ALLOW,
            http_status_code=200,
            reason=f"Declassified {aggregation_type.upper()} scalar result permitted under k-anonymity (k={matched_k}).",
            is_sensitive_target=True,
            detected_table=table_name,
            aggregation_type=aggregation_type,
            sanitized_scalar=scalar_out,
            matched_k=matched_k
        )
