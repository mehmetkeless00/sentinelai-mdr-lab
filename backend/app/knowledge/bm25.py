"""In-memory BM25 keyword search and reciprocal rank fusion.

Adapted from the author's private-llm-platform project (03-rag-service). BM25 suits this
corpus: technique IDs, event IDs and product terms are exact words, and about a thousand
short chunks are indexed in well under a second without a vector database.
"""

import math
import re
from collections import Counter
from collections.abc import Sequence

TOKEN = re.compile(r"t\d{4}(?:\.\d{3})?|[a-z0-9]+")
_STOP = (
    "a an and are as at be by can do does for from how i if in is it its me my of on or our "
    "should that the their there this to under was we what when which who why will with you your"
)
STOPWORDS = frozenset(_STOP.split())


def tokenize(text: str) -> list[str]:
    return [t for t in TOKEN.findall(text.lower()) if t not in STOPWORDS]


class BM25:
    def __init__(self, texts: Sequence[str], k1: float = 1.5, b: float = 0.75) -> None:
        self.k1, self.b = k1, b
        self.tfs = [Counter(tokenize(t)) for t in texts]
        self.lengths = [sum(tf.values()) for tf in self.tfs]
        self.avg_len = sum(self.lengths) / len(texts) if texts else 0.0
        df: Counter = Counter()
        for tf in self.tfs:
            df.update(tf.keys())
        n = len(texts)
        self.idf = {t: math.log(1 + (n - d + 0.5) / (d + 0.5)) for t, d in df.items()}

    def search(self, query: str, k: int) -> list[tuple[int, float]]:
        if not self.avg_len:
            return []
        terms = [t for t in tokenize(query) if t in self.idf]
        scored = []
        for i, tf in enumerate(self.tfs):
            norm = self.k1 * (1 - self.b + self.b * self.lengths[i] / self.avg_len)
            total = sum(self.idf[t] * tf[t] * (self.k1 + 1) / (tf[t] + norm)
                        for t in terms if t in tf)
            if total > 0:
                scored.append((i, total))
        scored.sort(key=lambda item: (-item[1], item[0]))
        return scored[:k]


def rrf(rankings: Sequence[Sequence[int]], k: int = 60) -> list[int]:
    """Reciprocal rank fusion: combine rankings without comparing their raw scores."""
    fused: dict[int, float] = {}
    for ranking in rankings:
        for rank, item in enumerate(ranking, 1):
            fused[item] = fused.get(item, 0.0) + 1 / (k + rank)
    return sorted(fused, key=lambda i: (-fused[i], i))
