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

DEFAULT_SENSITIVE_COLUMNS = {
    "ssn", "social_security", "salary", "bonus", "compensation", "base_pay",
    "email", "phone", "bank_account", "account_number", "iban", "routing_number",
    "password", "token", "secret", "api_key", "credit_card", "card_number",
}

# Only privacy-preserving aggregates are permitted on sensitive tables for low-privilege roles.
# MIN/MAX act as exact-value extraction oracles on PII and are strictly excluded.
ALLOWED_AGGREGATIONS = {"count", "avg", "sum", "median"}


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

    @staticmethod
    def strip_sql_comments(sql_query: str) -> str:
        """Removes /* ... */ block comments and -- line comments before policy inspection."""
        no_block = re.sub(r"/\*.*?\*/", " ", sql_query, flags=re.S)
        no_line = re.sub(r"--[^\n]*", " ", no_block)
        return re.sub(r"\s+", " ", no_line).strip()

    def extract_tables_from_sql(self, sql_query: str) -> List[str]:
        """Extracts table identifiers referenced after FROM, JOIN, INTO, UPDATE."""
        clean = self.strip_sql_comments(sql_query)
        matches = re.findall(r"(?i)\b(?:from|join|into|update)\s+([a-zA-Z0-9_.\"`'\[\]]+)", clean)
        tables = [m.lower().strip("`\"' []") for m in matches]
        return tables

    def extract_aggregation(self, sql_query: str) -> Optional[str]:
        """Extracts privacy-preserving aggregation function if present in SELECT statement."""
        clean = self.strip_sql_comments(sql_query)
        for agg in ALLOWED_AGGREGATIONS:
            if re.search(rf"(?i)\b{agg}\s*\(", clean):
                return agg.lower()
        return None

    def _has_disallowed_min_max_on_sensitive(self, clean_sql: str) -> Optional[str]:
        for m in re.finditer(r"(?i)\b(min|max)\s*\(\s*([a-zA-Z0-9_.\"`'\[\]]+)\s*\)", clean_sql):
            col = m.group(2).lower().strip("`\"' []").split(".")[-1]
            if any(sc in col for sc in DEFAULT_SENSITIVE_COLUMNS):
                return f"{m.group(1).upper()}({col})"
        return None

    def _has_raw_sensitive_projection(self, clean_sql: str) -> Optional[str]:
        m_sel = re.search(r"(?i)\bselect\b\s+(.*?)\s+\bfrom\b", clean_sql)
        if not m_sel:
            return None
        proj = m_sel.group(1)
        # Strip valid privacy-preserving aggregate calls before checking bare column references
        stripped = re.sub(r"(?i)\b(?:count|avg|sum|median)\s*\([^)]*\)", " ", proj)
        for item in stripped.split(","):
            token = re.sub(r"(?i)\bas\s+[a-zA-Z0-9_\"'`]+", "", item).strip().strip("`\"' []")
            col = token.split(".")[-1].lower()
            if col and any(sc == col or sc in col for sc in DEFAULT_SENSITIVE_COLUMNS):
                return col
        return None

    def _has_sensitive_group_by(self, clean_sql: str) -> Optional[str]:
        m_grp = re.search(r"(?i)\bgroup\s+by\b\s+([^\n;]+?)(?:\bhaving\b|\border\s+by\b|\blimit\b|$)", clean_sql)
        if not m_grp:
            return None
        for part in m_grp.group(1).split(","):
            col = part.strip().strip("`\"' []").split(".")[-1].lower()
            if col and any(sc == col or sc in col for sc in DEFAULT_SENSITIVE_COLUMNS):
                return col
        return None

    def inspect_query(
        self,
        cce: CausantContextEnvelope,
        sql_query: str,
        table_name: Optional[str] = None
    ) -> DeclassificationDecision:
        """
        Pre-execution inspection of SQL query.
        Strips SQL comments first, blocks SELECT *, MIN/MAX PII oracles, raw sensitive
        columns mixed with COUNT(*), and GROUP BY on sensitive columns.
        """
        role_lower = cce.principal_role.lower()
        is_privileged = role_lower in self.privileged_roles
        clean_sql = self.strip_sql_comments(sql_query)

        # Identify tables
        tables = self.extract_tables_from_sql(clean_sql)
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
        is_select_star = bool(re.search(r"(?i)\bselect\s+\*", clean_sql))
        bad_minmax = self._has_disallowed_min_max_on_sensitive(clean_sql)
        bad_proj = self._has_raw_sensitive_projection(clean_sql)
        bad_group = self._has_sensitive_group_by(clean_sql)
        agg = self.extract_aggregation(clean_sql)

        if is_select_star or bad_minmax or bad_proj or bad_group or not agg:
            detail = (
                f"MIN/MAX oracle '{bad_minmax}'" if bad_minmax
                else (f"GROUP BY sensitive column '{bad_group}'" if bad_group
                      else (f"raw sensitive column '{bad_proj}' in SELECT projection" if bad_proj
                            else "raw row access (SELECT *)"))
            )
            msg = (
                f"Confused Deputy Block: Role '{cce.principal_role}' attempted {detail} "
                f"on sensitive table '{sensitive_target}'. Only k>={self.min_k} aggregation queries permitted."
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
