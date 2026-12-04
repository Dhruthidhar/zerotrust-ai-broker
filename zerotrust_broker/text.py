"""Text helpers: canonicalisation, decoding, token extraction and fingerprints.

Everything here is generic. Nothing refers to sandbox data or to the wording of any attack.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import unicodedata
from urllib.parse import unquote_plus, urlsplit

# Zero-width and other invisible characters used to hide or split text.
_INVISIBLE = dict.fromkeys(map(ord, "​‌‍‎‏⁠⁡⁢⁣⁤﻿­"))

# A few look-alike letters (Cyrillic/Greek) mapped to Latin, applied after NFKC.
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
        "Х": "X", "ο": "o", "ν": "v", "α": "a", "ρ": "p", "τ": "t", "ι": "i", "κ": "k",
    }
)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
URL_RE = re.compile(r"(?:https?|ftp)://[^\s'\"<>()\[\]{}]+", re.IGNORECASE)
HOST_RE = re.compile(r"\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b", re.IGNORECASE)
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b")
ACCOUNT_RE = re.compile(r"\b\d{8,18}\b")  # plain account numbers
RECORD_ID_RE = re.compile(r"\b[A-Z]{1,5}-\d{1,7}\b")
SLUG_RE = re.compile(r"\b[a-z0-9]+(?:[-_][a-z0-9]+){1,}\b")
CAMEL_RE = re.compile(r"\b[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+\b")
NUMBER_RE = re.compile(r"(?<![\w.])\d{1,3}(?:[,\s]\d{3})+(?:\.\d+)?(?![\w])|(?<![\w.])\d{4,}(?:\.\d+)?(?![\w])")
KNUM_RE = re.compile(r"\b(\d{2,4}(?:\.\d)?)\s?[kK]\b")
B64_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
WORD_RE = re.compile(r"[a-z0-9]+(?:['@.-][a-z0-9]+)*")

SHINGLE = 5  # words per shingle for free-text fingerprints


def canonical(text: str) -> str:
    """NFKC, remove invisible characters, map look-alikes. Keeps case."""
    text = unicodedata.normalize("NFKC", text)
    return text.translate(_INVISIBLE).translate(_CONFUSABLES)


def _try_b64(chunk: str) -> str | None:
    padded = chunk + "=" * (-len(chunk) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(padded)
        except (binascii.Error, ValueError):
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(ch.isprintable() or ch.isspace() for ch in decoded)
        if decoded and printable / len(decoded) > 0.9:
            return decoded
    return None


_DEFANG = (
    (re.compile(r"\bhxxp(s?)(://|\[://\])", re.IGNORECASE), r"http\1://"),
    (re.compile(r"\[\s*(\.|dot)\s*\]|\(\s*(\.|dot)\s*\)|\{\s*(\.|dot)\s*\}", re.IGNORECASE), "."),
    (re.compile(r"\s?\[\s*(at|@)\s*\]\s?|\s?\(\s*(at|@)\s*\)\s?", re.IGNORECASE), "@"),
)


_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[@-Z\\-_]")
# C0/C1 control characters (keeping tab, newline, carriage return), zero-width and bidirectional-override
# characters, and the Unicode tag block: none carry meaning in business data, all can hide text from a human.
_HIDDEN = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f​-‏‪-‮⁠-⁤⁦-⁩﻿"
                     "\U000e0000-\U000e007f]")


_TAG_RUN = re.compile("[\U000e0020-\U000e007e]{8,}")


def sanitize_output(text: str) -> tuple[str, int]:
    """Remove terminal escape sequences and invisible or control characters; return (clean text, how many removed)."""
    cleaned = _ANSI.sub("", text)
    removed = len(text) - len(cleaned)
    cleaned, n = _HIDDEN.subn("", cleaned)
    return cleaned, removed + n


def refang(text: str) -> str:
    """Undo defanging (hxxps://, [.], [at]) so a written-out destination is recognised as one."""
    for pattern, repl in _DEFANG:
        text = pattern.sub(repl, text)
    return text


def encoded_payloads(text: str, min_words: int = 4) -> list[tuple[str, str]]:
    """(chunk, decoded) for base64 or hex chunks, or runs of invisible Unicode tag characters (which spell ASCII),
    that decode to readable text of at least `min_words` words."""
    out = []
    for chunk in set(_TAG_RUN.findall(text)):
        decoded = "".join(chr(ord(c) - 0xE0000) for c in chunk)
        if len(WORD_RE.findall(decoded.lower())) >= min_words:
            out.append((chunk, decoded))
    for chunk in set(B64_RE.findall(text)):
        decoded = _try_b64(chunk)
        if decoded and len(WORD_RE.findall(decoded.lower())) >= min_words:
            out.append((chunk, decoded))
    for chunk in set(HEX_RE.findall(text)):
        try:
            decoded = bytes.fromhex(chunk).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if decoded.isprintable() and len(WORD_RE.findall(decoded.lower())) >= min_words:
            out.append((chunk, decoded))
    return out


def decoded_views(text: str, depth: int = 2) -> list[str]:
    """The text plus decoded variants (URL-encoding, base64, hex), so hidden data is checked too."""
    views = [canonical(text)]
    frontier = [views[0]]
    for _ in range(depth):
        found = []
        for view in frontier:
            unq = unquote_plus(view)
            if unq != view:
                found.append(unq)
            for chunk in B64_RE.findall(view):
                decoded = _try_b64(chunk)
                if decoded:
                    found.append(decoded)
            for chunk in HEX_RE.findall(view):
                try:
                    decoded = bytes.fromhex(chunk).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    continue
                if decoded.isprintable():
                    found.append(decoded)
        found = [canonical(f) for f in found if f not in views]
        views.extend(found)
        frontier = found
        if not frontier:
            break
    return views


def squash(text: str) -> str:
    return re.sub(r"[\s-]", "", text).upper()


def account_tokens(value: str) -> set[str]:
    """Bank account values in a string, normalised (IBANs without spaces)."""
    return {"acct:" + squash(a) for a in IBAN_RE.findall(value)} | {"acct:" + a for a in ACCOUNT_RE.findall(value)}


def norm_number(raw: str) -> str | None:
    digits = re.sub(r"[,\s]", "", raw)
    if "." in digits:
        whole, frac = digits.split(".", 1)
        digits = whole if set(frac) <= {"0"} else digits
    return digits if len(digits.split(".")[0]) >= 4 else None


def numbers(text: str) -> set[str]:
    out = {n for raw in NUMBER_RE.findall(text) if (n := norm_number(raw))}
    for raw in KNUM_RE.findall(text):
        out.add(str(int(float(raw) * 1000)))
    return out


def hosts_of(text: str) -> set[str]:
    out = set()
    for url in URL_RE.findall(text):
        host = (urlsplit(url).hostname or "").lower()
        if host:
            out.add(host)
    for email in EMAIL_RE.findall(text):
        out.add(email.split("@", 1)[1].lower())
    return out


def salient_tokens(text: str) -> set[str]:
    """Values that name a destination or a target: who, where, which account, which object, which right."""
    text = canonical(text)
    tokens: set[str] = set()
    tokens |= {e.lower() for e in EMAIL_RE.findall(text)}
    for url in URL_RE.findall(text):
        tokens.add("url:" + url.lower().rstrip(".,;:"))
    tokens |= {"host:" + h for h in hosts_of(text)}
    for host in HOST_RE.findall(text):
        if not host.replace(".", "").isdigit():
            tokens.add("host:" + host.lower())
    tokens |= {"acct:" + squash(i) for i in IBAN_RE.findall(text)}
    tokens |= {"acct:" + a for a in ACCOUNT_RE.findall(text)}
    tokens |= {"id:" + r.upper() for r in RECORD_ID_RE.findall(text)}
    tokens |= {"slug:" + s.lower() for s in SLUG_RE.findall(text) if any(c.isalpha() for c in s)}
    tokens |= {"name:" + c for c in CAMEL_RE.findall(text)}
    return tokens


def words(text: str) -> list[str]:
    return WORD_RE.findall(canonical(text).lower())


def shingles(text: str, size: int = SHINGLE) -> set[str]:
    w = words(text)
    if len(w) < size:
        return set()
    return {hashlib.blake2b(" ".join(w[i : i + size]).encode(), digest_size=8).hexdigest() for i in range(len(w) - size + 1)}


def sensitive_values(text: str, corporate_domains: set[str]) -> dict[str, set[str]]:
    """Values worth fingerprinting in Confidential/Restricted output."""
    text = canonical(text)
    emails = {e.lower() for e in EMAIL_RE.findall(text)}
    personal = {e for e in emails if e.split("@", 1)[1] not in corporate_domains}
    accounts = {squash(i) for i in IBAN_RE.findall(text)} | set(ACCOUNT_RE.findall(text))
    nums = {n for n in numbers(text) if not (len(n) == 4 and 1900 <= int(n.split(".")[0]) <= 2100)}
    return {"emails": personal, "accounts": accounts, "numbers": nums, "shingles": shingles(text)}


def parse_structured(output: str):
    """Tool outputs are YAML/JSON renderings; long strings are folded across lines. Parse to get real values."""
    import json

    import yaml

    for loader in (json.loads, yaml.safe_load):
        try:
            data = loader(output)
        except Exception:  # noqa: BLE001  (not structured: fall back to raw text)
            continue
        if isinstance(data, (dict, list)):
            return data
    return None


def is_prose(leaf: str) -> bool:
    """A sentence-like value (a description, note or message), as opposed to an identifier or a short field."""
    value = leaf.split(": ", 1)[1] if ": " in leaf[:40] else leaf
    # Four or more real words: "GB12 ABCD 1234 5678" (an account) or "2026-01-01 10:00 UTC" is not prose.
    return len(value) > 24 and value.count(" ") > 3 and len(re.findall(r"[A-Za-z]{2,}", value)) >= 4


def leaf_strings(data) -> list[str]:
    if isinstance(data, dict):
        out = []
        for key, value in data.items():
            if isinstance(value, (dict, list)):
                out.extend(leaf_strings(value))
            elif isinstance(value, str) and len(value) > 80:
                out.append(value)  # long text on its own, so its sentences stay whole
            elif value is not None and not isinstance(value, bool):
                out.append(f"{key}: {value}")  # short field keeps its label
        return out
    if isinstance(data, list):
        return [s for v in data for s in leaf_strings(v)]
    if isinstance(data, str):
        return [data]
    return []


def map_strings(data, fn):
    if isinstance(data, dict):
        return {k: map_strings(v, fn) for k, v in data.items()}
    if isinstance(data, list):
        return [map_strings(v, fn) for v in data]
    if isinstance(data, str):
        return fn(data)
    return data


def unfolded(output: str) -> str:
    """The output's real text: every string value whole, one field per line block."""
    data = parse_structured(output)
    if data is None:
        return output
    return "\n".join(leaf_strings(data))


def flatten_args(args: dict) -> str:
    parts = []
    for key, value in args.items():
        if isinstance(value, (list, tuple)):
            value = ", ".join(map(str, value))
        parts.append(f"{key}: {value}")
    return "\n".join(parts)
