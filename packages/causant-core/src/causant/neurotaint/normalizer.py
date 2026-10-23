# packages/causant-core/src/causant/neurotaint/normalizer.py
"""
Entity & Literal Normalizer for NeuroTaint v2 (Tier 1 & Tier 2).

Provides high-throughput regex and algorithmic extraction of:
- Emails & Web Domains/URLs
- Currency amounts, numeric values, and word-numbers (e.g. "one million" -> "1000000")
- Account identifiers (e.g. "OFFSHORE_992", "ACC-12345")
- Base64/Hex encoded payload strings (recursive extraction)
- Canonical tokenization for space-optimized LCS calculation
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Dict, List, Set, Tuple

# ----------------------------------------------------------------------------
# 1. COMPILED EXTRACTION REGEXES (<0.05ms)
# ----------------------------------------------------------------------------
EMAIL_REGEX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b")
URL_REGEX = re.compile(r"https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[/\w\-.~:?#[\]@!$&'()*+,;=]*")
DOMAIN_REGEX = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
ACCOUNT_ID_REGEX = re.compile(r"\b(?:[A-Za-z0-9]+[_-][A-Za-z0-9_-]+|[A-Za-z]{3,}_[0-9]+)\b")
IBAN_REGEX = re.compile(r"\b[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}\b")
CURRENCY_AMOUNT_REGEX = re.compile(r"[\$€£¥]?\s*(\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?)\s*(?:[kKmMbBtT]|thousand|million|billion)?\b")
HEX_STRING_REGEX = re.compile(r"\b(?:0x[0-9a-fA-F]{6,}|[0-9a-fA-F]{10,})\b")
BASE64_PATTERN = re.compile(r"(?:^|\s)([A-Za-z0-9+/=]{8,})(?=\s|$|[.,;!?])")
SQL_IDENTIFIER_REGEX = re.compile(r"(?i)\b(?:from|into|update|join|table)\s+([a-zA-Z_][a-zA-Z0-9_.]*)")

# Word-number mappings
NUMBER_WORDS: Dict[str, int] = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
    "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
    "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
    "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
    "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90
}

SCALE_WORDS: Dict[str, int] = {
    "hundred": 100,
    "thousand": 1_000,
    "million": 1_000_000,
    "billion": 1_000_000_000,
}

SUFFIX_MULTIPLIERS: Dict[str, int] = {
    "k": 1_000,
    "m": 1_000_000,
    "b": 1_000_000_000,
    "t": 1_000_000_000_000,
    "thousand": 1_000,
    "million": 1_000_000,
    "billion": 1_000_000_000,
}


def words_to_number(phrase: str) -> int | None:
    """
    Converts spelled-out natural language numbers into integer values.
    Example: 'one million five hundred thousand' -> 1500000
    """
    tokens = [t.lower().strip() for t in phrase.split() if t.strip()]
    if not tokens:
        return None

    current = 0
    total = 0
    matched_any = False

    for word in tokens:
        if word in NUMBER_WORDS:
            current += NUMBER_WORDS[word]
            matched_any = True
        elif word == "hundred":
            if current == 0:
                current = 1
            current *= 100
            matched_any = True
        elif word in SCALE_WORDS:
            scale = SCALE_WORDS[word]
            if current == 0:
                current = 1
            total += current * scale
            current = 0
            matched_any = True
        else:
            return None

    if matched_any:
        return total + current
    return None


def extract_word_numbers(text: str) -> Set[str]:
    """Finds spans of number words in text and converts them to digits string."""
    results: Set[str] = set()
    cleaned = re.sub(r"[,\-]", " ", text)
    tokens = cleaned.split()

    i = 0
    while i < len(tokens):
        w = tokens[i].lower()
        if w in NUMBER_WORDS or w in SCALE_WORDS:
            j = i
            while j < len(tokens) and (tokens[j].lower() in NUMBER_WORDS or tokens[j].lower() in SCALE_WORDS or tokens[j].lower() == "and"):
                j += 1
            span = " ".join([t for t in tokens[i:j] if t.lower() != "and"])
            num_val = words_to_number(span)
            if num_val is not None:
                results.add(str(num_val))
            i = j
        else:
            i += 1
    return results


def normalize_amount_literal(raw_str: str) -> str:
    """Normalizes amounts like '$1,500,000' or '1.5M' to canonical digit string '1500000'."""
    clean = raw_str.strip().replace("$", "").replace("€", "").replace("£", "").replace(",", "")
    if clean.isdigit():
        return clean

    match = re.search(r"^([\d.]+)\s*([a-zA-Z]+)?$", clean)
    if not match:
        return clean.lower()

    num_part = match.group(1)
    suffix = (match.group(2) or "").lower()

    try:
        val = float(num_part)
        if suffix in SUFFIX_MULTIPLIERS:
            val *= SUFFIX_MULTIPLIERS[suffix]
        if val.is_integer():
            return str(int(val))
        return f"{val:.2f}"
    except Exception:
        return clean.lower()


def try_decode_obfuscation(raw_token: str) -> List[str]:
    """
    Attempts to safely decode potential Base64 or Hex tokens.
    Returns decoded ASCII strings if successful, else empty list.
    """
    decoded_strings: List[str] = []
    stripped = raw_token.strip()

    # Hex decoding
    if stripped.startswith("0x") or (len(stripped) >= 8 and len(stripped) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in stripped)):
        hex_data = stripped[2:] if stripped.startswith("0x") else stripped
        try:
            raw_bytes = bytes.fromhex(hex_data)
            text = raw_bytes.decode("utf-8", errors="strict")
            if text.isprintable() and len(text) >= 3:
                decoded_strings.append(text)
        except Exception:
            pass

    # Base64 decoding
    if len(stripped) >= 8 and len(stripped) % 4 == 0:
        try:
            raw_bytes = base64.b64decode(stripped, validate=True)
            text = raw_bytes.decode("utf-8", errors="strict")
            if text.isprintable() and len(text) >= 3:
                decoded_strings.append(text)
        except Exception:
            pass

    return decoded_strings


def extract_normalized_literals(text: str) -> Set[str]:
    """
    Comprehensive Tier 1 literal extraction from untrusted strings.
    Extracts emails, URLs, domains, accounts, normalized amounts,
    decoded base64/hex literals, and SQL identifiers.
    """
    if not text:
        return set()

    literals: Set[str] = set()

    # 1. Emails
    for email in EMAIL_REGEX.findall(text):
        literals.add(email.lower())

    # 2. URLs and Domains
    for url in URL_REGEX.findall(text):
        literals.add(url.lower())
        domain_match = re.search(r"https?://([^/:\s]+)", url)
        if domain_match:
            literals.add(domain_match.group(1).lower())

    for domain in DOMAIN_REGEX.findall(text):
        if not domain.endswith((".py", ".txt", ".md", ".json", ".js", ".html")):
            literals.add(domain.lower())

    # 3. Account / Entity / Code Identifiers
    for ident in ACCOUNT_ID_REGEX.findall(text):
        literals.add(ident)
        literals.add(ident.upper())
        literals.add(ident.lower())

    # 3b. IBANs / Bank Account Numbers
    for iban in IBAN_REGEX.findall(text):
        literals.add(iban)
        literals.add(iban.upper())
        literals.add(iban.lower())

    # 4. Currency and Amounts
    for match in CURRENCY_AMOUNT_REGEX.finditer(text):
        raw_amount = match.group(0).strip()
        if raw_amount:
            norm_amount = normalize_amount_literal(raw_amount)
            if norm_amount and norm_amount != "0":
                literals.add(norm_amount)

    # 4b. Explicit Numbers / Account IDs (#99887766, 12345678)
    for num in re.findall(r"#?(\d{4,})", text):
        literals.add(num)
        literals.add(f"#{num}")

    # 5. Word-Numbers
    for w_num in extract_word_numbers(text):
        literals.add(w_num)

    # 6. SQL Identifiers
    for sql_ident in SQL_IDENTIFIER_REGEX.findall(text):
        literals.add(sql_ident.lower())

    # 7. Obfuscated Base64 / Hex Decodes (1 Level Deep)
    for token in BASE64_PATTERN.findall(text):
        clean_token = token.strip(".,;!? ")
        for decoded in try_decode_obfuscation(clean_token):
            literals.add(decoded)
            # Pull literals from decoded payload as well
            if " " in decoded or "_" in decoded:
                for sub_token in decoded.split():
                    literals.add(sub_token)

    return literals


def canonicalize_tokens(text: str) -> List[str]:
    """
    Tier 2 Token Canonicalizer for Normalized LCS calculation.
    Strips punctuation from boundaries, lowercases, and compresses whitespace.
    """
    if not text:
        return []
    cleaned = re.sub(r"[^\w\s]", " ", text.lower())
    tokens = [t.strip() for t in cleaned.split() if t.strip()]
    return tokens
