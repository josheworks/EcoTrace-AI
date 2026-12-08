"""Hashing utilities for request deduplication."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Union


def hash_string(value: str) -> str:
    """Generate a SHA-256 hash of a string."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalize_prompt_for_hash(
    prompt: Union[str, List[Dict[str, Any]]],
    *,
    lowercase: bool = True,
    collapse_whitespace: bool = True,
) -> str:
    """Normalize a string or single-turn/multi-turn message list for fuzzy-exact hashing."""
    if isinstance(prompt, list):
        if (
            len(prompt) == 1
            and isinstance(prompt[0], dict)
            and prompt[0].get("role") == "user"
            and "content" in prompt[0]
        ):
            raw = str(prompt[0]["content"])
        else:
            raw = json.dumps(prompt, sort_keys=True, default=str)
    else:
        raw = str(prompt)
    if collapse_whitespace:
        raw = re.sub(r"\s+", " ", raw).strip()
    if lowercase:
        raw = raw.lower()
    return raw


def hash_request(
    prompt: Union[str, List[Dict[str, Any]]],
    model: Optional[str] = None,
    provider: Optional[str] = None,
    *,
    normalize: bool = False,
) -> str:
    """Generate a deterministic hash for a request."""
    effective_prompt: Any = (
        normalize_prompt_for_hash(prompt) if normalize else prompt
    )
    components: Dict[str, Any] = {"prompt": effective_prompt}
    if model is not None:
        components["model"] = model
    if provider is not None:
        components["provider"] = provider
    serialized = json.dumps(components, sort_keys=True, default=str)
    return hash_string(serialized)


def compute_prompt_hashes(
    prompt: Union[str, List[Dict[str, Any]]],
    model: Optional[str] = None,
    provider: Optional[str] = None,
) -> tuple[str, str]:
    """Return `(prompt_hash, normalized_prompt_hash)` for a prompt payload."""
    exact = hash_request(prompt=prompt, model=model, provider=provider, normalize=False)
    normalized = hash_request(prompt=prompt, model=model, provider=provider, normalize=True)
    return exact, normalized
