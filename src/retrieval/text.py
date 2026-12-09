"""Tokenisation shared by the in-memory BM25 index and the hashing embedder."""

from __future__ import annotations

import re

_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[._\-/][a-z0-9]+)*")
STOPWORDS = frozenset(
    """
    a an and are as at be been but by for from had has have if in into is it its of on or our so
    than that the their then there these this to was were when which while will with within after
    before during over under up down out not no can could should would may might do does did we you
    they he she them his her i me my your yours
    """.split()
)
_SUFFIXES = ("ations", "ation", "ingly", "ings", "ing", "edly", "ed", "ies", "es", "s", "ly")


def stem(token: str) -> str:
    if len(token) <= 4 or token.isdigit():
        return token
    for suffix in _SUFFIXES:
        if token.endswith(suffix) and len(token) - len(suffix) >= 3:
            return token[: -len(suffix)] + ("y" if suffix == "ies" else "")
    return token


def tokenize(text: str) -> list[str]:
    """Lowercase, split compounds (``max.poll.interval.ms`` -> parts + compound), drop stopwords, stem."""
    out: list[str] = []
    for raw in _TOKEN_RE.findall(text.lower()):
        parts = re.split(r"[._\-/]", raw)
        candidates = [raw, *parts] if len(parts) > 1 else [raw]
        for token in candidates:
            if token and token not in STOPWORDS and (len(token) > 1 or token.isdigit()):
                # Compounds are identifiers (config keys, hostnames): keep them verbatim.
                out.append(token if token == raw and len(parts) > 1 else stem(token))
    return out
