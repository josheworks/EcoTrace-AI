"""Semantic similarity analysis module.

Provides lightweight, dependency-safe semantic similarity detection for AI prompts
using cosine similarity over embeddings (or TF-IDF / n-gram vectorization fallback).
"""

from __future__ import annotations

import heapq
import math
import re
from abc import ABC, abstractmethod
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple

from ecotrace.storage.models import RequestEvent


def extract_prompt_text(event: RequestEvent) -> str:
    """Extract a clean, normalized string representation of an event prompt."""
    if not event or event.prompt is None:
        return ""

    if isinstance(event.prompt, str):
        return event.prompt.strip()

    if isinstance(event.prompt, list):
        parts = []
        for msg in event.prompt:
            if isinstance(msg, dict):
                content = msg.get("content", "")
                if isinstance(content, str):
                    parts.append(content)
                elif isinstance(content, list):
                    # Handle multimodal content blocks like [{"type": "text", "text": "..."}]
                    for sub in content:
                        if isinstance(sub, dict) and "text" in sub:
                            parts.append(str(sub["text"]))
            elif isinstance(msg, str):
                parts.append(msg)
        return " ".join(parts).strip()

    if isinstance(event.prompt, dict):
        return str(event.prompt.get("content", str(event.prompt))).strip()

    return str(event.prompt).strip()


@dataclass
class SimilarityResult:
    """Result of a single similarity comparison against a corpus.

    Attributes:
        similar_to: Request ID of the most similar event, if any.
        similarity_score: Similarity score normalized between 0.0 and 1.0.
        is_similar: True if score >= threshold.
        source_prompt: Prompt text of the query event.
        target_prompt: Prompt text of the matched event.
    """
    similar_to: Optional[str] = None
    similarity_score: float = 0.0
    is_similar: bool = False
    source_prompt: str = ""
    target_prompt: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "similar_to": self.similar_to,
            "similarity_score": round(self.similarity_score, 4),
            "is_similar": self.is_similar,
            "source_prompt": self.source_prompt,
            "target_prompt": self.target_prompt,
        }


@dataclass
class SimilarityPair:
    """Represents a semantically similar pair of requests.

    Attributes:
        source_request_id: ID of the later request.
        target_request_id: ID of the earlier candidate request.
        similarity_score: Cosine similarity score (0.0 to 1.0).
        is_similar: Whether threshold was met.
        source_prompt: Text of the source request.
        target_prompt: Text of the target request.
        potential_wasted_tokens: Tokens spent on the similar request.
    """
    source_request_id: str
    target_request_id: str
    similarity_score: float
    is_similar: bool = True
    source_prompt: str = ""
    target_prompt: str = ""
    potential_wasted_tokens: int = 0

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "source_request_id": self.source_request_id,
            "target_request_id": self.target_request_id,
            "similarity_score": round(self.similarity_score, 4),
            "is_similar": self.is_similar,
            "source_prompt": self.source_prompt[:100] if self.source_prompt else "",
            "target_prompt": self.target_prompt[:100] if self.target_prompt else "",
            "potential_wasted_tokens": self.potential_wasted_tokens,
        }


@dataclass
class SimilarityAnalysisResult:
    """Batch analysis result across a corpus of events.

    Notes:
        Semantic redundancy is treated as a potential signal, not as confirmed waste.
    """
    total_compared: int = 0
    similar_pair_count: int = 0
    similar_pairs: List[SimilarityPair] = field(default_factory=list)
    similar_request_ids: Set[str] = field(default_factory=set)
    potential_redundant_tokens: int = 0
    method_used: str = "built-in tfidf/n-gram"

    @property
    def potential_semantic_redundant_tokens(self) -> int:
        """Potential semantic redundancy signal, not confirmed token waste."""
        return self.potential_redundant_tokens

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "total_compared": self.total_compared,
            "similar_pair_count": self.similar_pair_count,
            "similar_pairs": [p.to_dict() for p in self.similar_pairs],
            "similar_request_ids": list(self.similar_request_ids),
            "potential_redundant_tokens": self.potential_redundant_tokens,
            "potential_semantic_redundant_tokens": self.potential_semantic_redundant_tokens,
            "method_used": self.method_used,
        }


@dataclass(frozen=True)
class PromptFeatures:
    """Precomputed lexical feature representation for fast indexed similarity."""

    text: str
    text_lower: str
    content_words: FrozenSet[str]
    token_counts: Counter
    norm: float
    index_keys: FrozenSet[str]


class SimilarityAnalyzer(ABC):
    """Abstract base class for semantic similarity analysis."""

    def __init__(
        self,
        threshold: float = 0.85,
        max_candidates: int = 60,
        window_seconds: Optional[float] = None,
        max_posting_per_token: int = 80,
    ) -> None:
        self.threshold = threshold
        self.max_candidates = max_candidates
        self.window_seconds = window_seconds
        self.max_posting_per_token = max_posting_per_token

    @abstractmethod
    def analyze(
        self, event: RequestEvent, corpus: List[RequestEvent]
    ) -> SimilarityResult:
        """Analyze similarity of a single event against a corpus."""
        ...

    def analyze_corpus(
        self,
        events: List[RequestEvent],
        exclude_ids: Optional[Set[str]] = None,
        *,
        max_candidates: Optional[int] = None,
        window_seconds: Optional[float] = None,
    ) -> SimilarityAnalysisResult:
        """Batch analyze a corpus using inverted token-index candidate prefiltering."""
        if not events:
            return SimilarityAnalysisResult()

        exclude = exclude_ids or set()
        candidates = [e for e in events if e.request_id not in exclude]
        if len(candidates) < 2:
            return SimilarityAnalysisResult(total_compared=0, method_used=getattr(self, "backend_name", "standard"))

        encoder = getattr(self, "_encoder", None)
        if encoder is not None:
            # Delegate to exact encoder-backed path when dense embeddings are loaded
            similar_pairs: List[SimilarityPair] = []
            similar_ids: Set[str] = set()
            total_compared = 0
            potential_tokens = 0
            for i in range(1, len(candidates)):
                current = candidates[i]
                history = candidates[:i]
                total_compared += len(history)
                res = self.analyze(current, history)
                if res.is_similar and res.similar_to:
                    similar_pairs.append(
                        SimilarityPair(
                            source_request_id=current.request_id,
                            target_request_id=res.similar_to,
                            similarity_score=res.similarity_score,
                            is_similar=True,
                            source_prompt=res.source_prompt,
                            target_prompt=res.target_prompt,
                            potential_wasted_tokens=current.total_tokens,
                        )
                    )
                    similar_ids.add(current.request_id)
                    potential_tokens += current.total_tokens
            return SimilarityAnalysisResult(
                total_compared=total_compared,
                similar_pair_count=len(similar_pairs),
                similar_pairs=similar_pairs,
                similar_request_ids=similar_ids,
                potential_redundant_tokens=potential_tokens,
                method_used=getattr(self, "backend_name", "standard"),
            )

        cand_limit = self.max_candidates if max_candidates is None else max_candidates
        win_sec = self.window_seconds if window_seconds is None else window_seconds
        max_post = max(10, self.max_posting_per_token)

        # Precompute lexical features once per candidate event
        texts = [extract_prompt_text(e) for e in candidates]
        feats = [BuiltInVectorSimilarity.extract_features(t) for t in texts]

        posting: Dict[str, List[int]] = defaultdict(list)
        exact_by_lower: Dict[str, int] = {}
        similar_pairs = []
        similar_ids = set()
        total_compared = 0
        potential_tokens = 0

        for i, cur_event in enumerate(candidates):
            cur_feat = feats[i]
            if not cur_feat.text:
                continue

            cur_ts = cur_event.timestamp
            best_score = 0.0
            best_idx: Optional[int] = None

            if cur_feat.text_lower in exact_by_lower:
                prev_idx = exact_by_lower[cur_feat.text_lower]
                if win_sec is None or abs((cur_ts - candidates[prev_idx].timestamp).total_seconds()) <= win_sec:
                    best_score = 1.0
                    best_idx = prev_idx
                    total_compared += 1

            if best_idx is None and cur_feat.index_keys:
                top_indices = BuiltInVectorSimilarity.select_candidate_indices(
                    cur_feat.index_keys,
                    posting,
                    max_candidates=cand_limit if cand_limit > 0 else 200,
                    per_key_cap=max_post,
                )
                for j in top_indices:
                    if win_sec is not None:
                        if abs((cur_ts - candidates[j].timestamp).total_seconds()) > win_sec:
                            continue
                    total_compared += 1
                    score = BuiltInVectorSimilarity.similarity_from_features(cur_feat, feats[j])
                    if score > best_score:
                        best_score = score
                        best_idx = j

            if best_idx is not None and best_score >= self.threshold:
                target = candidates[best_idx]
                similar_pairs.append(
                    SimilarityPair(
                        source_request_id=cur_event.request_id,
                        target_request_id=target.request_id,
                        similarity_score=round(best_score, 4),
                        is_similar=True,
                        source_prompt=cur_feat.text,
                        target_prompt=feats[best_idx].text,
                        potential_wasted_tokens=cur_event.total_tokens,
                    )
                )
                similar_ids.add(cur_event.request_id)
                potential_tokens += cur_event.total_tokens

            # Register representative index for future queries (cap duplicate prompt explosions)
            if cur_feat.text_lower not in exact_by_lower:
                exact_by_lower[cur_feat.text_lower] = i
                for key in cur_feat.index_keys:
                    plist = posting[key]
                    plist.append(i)
                    if len(plist) > max_post * 2:
                        posting[key] = plist[-max_post:]
            else:
                exact_by_lower[cur_feat.text_lower] = i

        return SimilarityAnalysisResult(
            total_compared=total_compared,
            similar_pair_count=len(similar_pairs),
            similar_pairs=similar_pairs,
            similar_request_ids=similar_ids,
            potential_redundant_tokens=potential_tokens,
            method_used=getattr(
                self,
                "backend_name",
                "lexical_tfidf_ngram_fallback (cosine similarity, non-embedding)",
            ),
        )


class BuiltInVectorSimilarity:
    """Lightweight TF-IDF + Content-Word & Bigram Cosine Vectorizer.

    Standard library vectorizer used when heavy ML libraries are not present.
    Calculates normalized similarity score between 0.0 and 1.0.
    """

    _STOP_WORDS = {
        "a", "an", "the", "is", "are", "was", "were", "be", "been", "being", "have", "has", "had",
        "do", "does", "did", "can", "could", "would", "should", "will", "shall", "may", "might",
        "in", "on", "at", "to", "for", "from", "of", "with", "by", "about", "against", "between",
        "into", "through", "during", "before", "after", "above", "below", "up", "down", "out",
        "you", "your", "yours", "me", "my", "mine", "he", "him", "his", "she", "her", "it", "its",
        "we", "us", "our", "they", "them", "their", "which", "who", "whom", "this", "that",
        "these", "those", "am", "or", "and", "if", "because", "as", "until", "while",
        "please", "tell", "give"
    }


    @staticmethod
    def _stem_word(word: str) -> str:
        """Simple suffix trimming for lightweight lexical normalization."""
        w = word.strip().lower()
        if len(w) <= 4:
            return w
        for suffix in ("ing", "ed", "ers", "es", "s"):
            if w.endswith(suffix) and len(w) > len(suffix) + 2:
                return w[: -len(suffix)]
        return w

    @classmethod
    def _content_words(cls, text: str) -> Set[str]:
        """Extract content words excluding common stopwords."""
        words = re.findall(r"\w+", text.lower())
        stems = {cls._stem_word(w) for w in words if w not in cls._STOP_WORDS and len(w) >= 2}
        return {w for w in stems if w}

    @classmethod
    def _tokenize(cls, text: str) -> List[str]:
        """Generate normalized word tokens, short stems, and bigrams."""
        words = re.findall(r"\w+", text.lower())
        norm_words = [cls._stem_word(w) for w in words if w not in cls._STOP_WORDS and len(w) >= 2]
        tokens: List[str] = list(norm_words)

        for w in norm_words:
            if len(w) >= 4:
                tokens.append(w[:4])

        for i in range(len(norm_words) - 1):
            if norm_words[i] and norm_words[i + 1]:
                tokens.append(f"{norm_words[i]}_{norm_words[i + 1]}")

        return tokens

    @classmethod
    def extract_features(cls, text: str) -> PromptFeatures:
        """Precompute content words, prefix index keys, and token norm once."""
        cleaned = text.strip()
        lowered = cleaned.lower()
        words = re.findall(r"\w+", lowered)
        norm_words = [
            cls._stem_word(w)
            for w in words
            if w not in cls._STOP_WORDS and len(w) >= 2
        ]
        norm_words = [w for w in norm_words if w]
        cw = frozenset(norm_words)

        tokens: List[str] = list(norm_words)
        prefixes: Set[str] = set()
        for w in norm_words:
            if len(w) >= 4:
                pref = w[:4]
                tokens.append(pref)
                prefixes.add(pref)

        for i in range(len(norm_words) - 1):
            tokens.append(f"{norm_words[i]}_{norm_words[i + 1]}")

        vec = Counter(tokens)
        norm = math.sqrt(sum(val * val for val in vec.values()))
        return PromptFeatures(
            text=cleaned,
            text_lower=lowered,
            content_words=cw,
            token_counts=vec,
            norm=norm,
            index_keys=cw | frozenset(prefixes),
        )

    @staticmethod
    def select_candidate_indices(
        index_keys: FrozenSet[str],
        posting: Dict[str, List[int]],
        *,
        max_candidates: int = 100,
        per_key_cap: int = 80,
        max_keys_per_query: int = 8,
    ) -> List[int]:
        """Select top candidate indices prioritized by rarest shared terms and recency."""
        lists = [posting[k] for k in index_keys if k in posting]
        if not lists:
            return []
        lists.sort(key=len)
        hits: Dict[int, int] = {}
        for plist in lists[:max_keys_per_query]:
            for j in plist[-per_key_cap:]:
                hits[j] = hits.get(j, 0) + 1
        if not hits:
            return []
        if len(hits) <= max_candidates:
            return sorted(hits, key=lambda idx: (hits[idx], idx), reverse=True)
        return heapq.nlargest(max_candidates, hits, key=lambda idx: (hits[idx], idx))

    @classmethod
    def similarity_from_features(cls, f1: PromptFeatures, f2: PromptFeatures) -> float:
        """Compute normalized lexical similarity directly from precomputed PromptFeatures."""
        if not f1.text or not f2.text:
            return 0.0
        if f1.text_lower == f2.text_lower:
            return 1.0

        cw1 = f1.content_words
        cw2 = f2.content_words
        if cw1 and cw2:
            shared = cw1 & cw2
            union_len = len(cw1) + len(cw2) - len(shared)
            content_overlap = len(shared) / union_len if union_len else 0.0
            min_len = len(cw1) if len(cw1) < len(cw2) else len(cw2)
            min_share = len(shared) / min_len if min_len else 0.0
        else:
            shared = frozenset()
            content_overlap = 0.0
            min_share = 0.0

        if f1.norm > 0.0 and f2.norm > 0.0:
            v1 = f1.token_counts
            v2 = f2.token_counts
            if len(v1) > len(v2):
                v1, v2 = v2, v1
            v2_get = v2.get
            numerator = 0
            for tok, cnt in v1.items():
                other = v2_get(tok)
                if other:
                    numerator += cnt * other
            cosine_score = (float(numerator) / (f1.norm * f2.norm)) if numerator else 0.0
        else:
            cosine_score = 0.0

        combined = (0.55 * min_share) + (0.25 * content_overlap) + (0.20 * cosine_score)
        if min_share >= 0.5 and len(shared) >= 2:
            combined = max(combined, 0.75)

        return max(0.0, min(1.0, combined))

    @classmethod
    def cosine_similarity(cls, text1: str, text2: str) -> float:
        """Calculate a normalized lexical similarity score between two prompt strings."""
        t1 = text1.strip()
        t2 = text2.strip()
        if not t1 or not t2:
            return 0.0
        if t1.lower() == t2.lower():
            return 1.0
        return cls.similarity_from_features(
            cls.extract_features(t1),
            cls.extract_features(t2),
        )






class EmbeddingSimilarityAnalyzer(SimilarityAnalyzer):
    """Similarity analyzer with optional dense embeddings or honest lexical fallback.

    Uses `sentence_transformers` if installed; otherwise uses
    `BuiltInVectorSimilarity` (lexical TF-IDF / n-gram cosine similarity fallback).
    """

    def __init__(
        self,
        threshold: float = 0.60,
        model_name: str = "all-MiniLM-L6-v2",
        *,
        max_candidates: int = 60,
        window_seconds: Optional[float] = None,
    ) -> None:

        super().__init__(
            threshold=threshold,
            max_candidates=max_candidates,
            window_seconds=window_seconds,
        )
        self.model_name = model_name
        self._encoder = None
        self.backend_name = "lexical_tfidf_ngram_fallback (cosine similarity, non-embedding)"

        # Try loading optional sentence_transformers dependency
        try:
            from sentence_transformers import SentenceTransformer  # type: ignore
            self._encoder = SentenceTransformer(model_name)
            self.backend_name = f"sentence-transformers ({model_name})"
        except ImportError:
            self._encoder = None
            self.backend_name = "lexical_tfidf_ngram_fallback (cosine similarity, non-embedding)"

    def analyze(
        self, event: RequestEvent, corpus: List[RequestEvent]
    ) -> SimilarityResult:
        """Analyze similarity of an event against a corpus.

        Args:
            event: The query RequestEvent.
            corpus: Candidate RequestEvent corpus.

        Returns:
            SimilarityResult object.
        """
        source_text = extract_prompt_text(event)
        if not source_text or not corpus:
            return SimilarityResult(source_prompt=source_text)

        best_score = 0.0
        best_match_id: Optional[str] = None
        best_target_prompt = ""

        # Filter out self-comparison
        valid_corpus = [e for e in corpus if e.request_id != event.request_id]

        if not valid_corpus:
            return SimilarityResult(source_prompt=source_text)

        # If sentence-transformers is available
        if self._encoder is not None:
            try:
                corpus_texts = [extract_prompt_text(e) for e in valid_corpus]
                embeddings = self._encoder.encode([source_text] + corpus_texts)
                query_vec = embeddings[0]
                corpus_vecs = embeddings[1:]

                import numpy as np  # type: ignore
                norm_query = np.linalg.norm(query_vec)
                for idx, c_vec in enumerate(corpus_vecs):
                    norm_c = np.linalg.norm(c_vec)
                    if norm_query > 0 and norm_c > 0:
                        sim = float(np.dot(query_vec, c_vec) / (norm_query * norm_c))
                        if sim > best_score:
                            best_score = sim
                            best_match_id = valid_corpus[idx].request_id
                            best_target_prompt = corpus_texts[idx]
            except Exception:
                # Fallback to built-in vectorizer on runtime error
                self._encoder = None

        # Fallback to built-in vectorizer if sentence-transformers is unavailable or errored
        if self._encoder is None:
            src_feat = BuiltInVectorSimilarity.extract_features(source_text)
            for target_event in valid_corpus:
                target_text = extract_prompt_text(target_event)
                cand_feat = BuiltInVectorSimilarity.extract_features(target_text)
                if not (src_feat.index_keys & cand_feat.index_keys) and src_feat.text_lower != cand_feat.text_lower:
                    continue
                sim = BuiltInVectorSimilarity.similarity_from_features(src_feat, cand_feat)
                if sim > best_score:
                    best_score = sim
                    best_match_id = target_event.request_id
                    best_target_prompt = target_text

        is_similar = best_score >= self.threshold

        return SimilarityResult(
            similar_to=best_match_id if is_similar else None,
            similarity_score=round(best_score, 4),
            is_similar=is_similar,
            source_prompt=source_text,
            target_prompt=best_target_prompt if is_similar else "",
        )


class BasicSimilarityAnalyzer(SimilarityAnalyzer):
    """Simple baseline similarity analyzer relying on string & token overlap.

    Useful for lightweight tests or deterministic baseline benchmarking.
    """

    def analyze(
        self, event: RequestEvent, corpus: List[RequestEvent]
    ) -> SimilarityResult:
        """Analyze similarity using string and token overlap."""
        source_text = extract_prompt_text(event)
        if not source_text or not corpus:
            return SimilarityResult(source_prompt=source_text)

        best_score = 0.0
        best_match_id: Optional[str] = None
        best_target_prompt = ""

        src_feat = BuiltInVectorSimilarity.extract_features(source_text)
        for candidate in corpus:
            if candidate.request_id == event.request_id:
                continue
            cand_text = extract_prompt_text(candidate)
            cand_feat = BuiltInVectorSimilarity.extract_features(cand_text)
            if not (src_feat.index_keys & cand_feat.index_keys) and src_feat.text_lower != cand_feat.text_lower:
                continue
            score = BuiltInVectorSimilarity.similarity_from_features(src_feat, cand_feat)

            if score > best_score:
                best_score = score
                best_match_id = candidate.request_id
                best_target_prompt = cand_text

        is_similar = best_score >= self.threshold

        return SimilarityResult(
            similar_to=best_match_id if is_similar else None,
            similarity_score=round(best_score, 4),
            is_similar=is_similar,
            source_prompt=source_text,
            target_prompt=best_target_prompt if is_similar else "",
        )
