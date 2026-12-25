"""Knowledge base: load documents, split them by section, retrieve with citations."""

import hashlib
import json
import math
import re
import threading
from dataclasses import dataclass
from pathlib import Path

import httpx
import structlog
import yaml
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.knowledge.bm25 import BM25, rrf
from app.models import DetectionRule, KbChunk, KbDocument, MitreTechnique

log = structlog.get_logger("knowledge")
MAX_WORDS = 220
OVERLAP = 40


@dataclass(frozen=True)
class Passage:
    chunk_id: str
    doc_id: str
    title: str
    section: str
    source: str
    url: str | None
    kind: str
    text: str
    score: float

    def citation(self) -> dict:
        return {"chunk_id": self.chunk_id, "title": self.title, "section": self.section,
                "source": self.source, "url": self.url, "kind": self.kind}


def split_sections(markdown: str) -> list[tuple[str, str]]:
    """Split on headings, so a citation can name the section it came from."""
    sections: list[tuple[str, list[str]]] = [("", [])]
    for line in markdown.splitlines():
        if m := re.match(r"^#{1,4}\s+(.*)$", line):
            sections.append((m[1].strip(), []))
        else:
            sections[-1][1].append(line)
    return [(title, body) for title, lines in sections if (body := "\n".join(lines).strip())]


def split_words(text: str, size: int = MAX_WORDS, overlap: int = OVERLAP) -> list[str]:
    words = text.split()
    if len(words) <= size:
        return [text.strip()] if words else []
    return [" ".join(words[i:i + size]) for i in range(0, max(len(words) - overlap, 1),
                                                       size - overlap)]


def read_document(path: Path) -> tuple[dict, str]:
    """Markdown with YAML front matter: title, source, url, licence, kind."""
    _, front, body = path.read_text().split("---\n", 2)
    return yaml.safe_load(front), body


def _put(db: Session, doc_id: str, meta: dict, chunks: list[tuple[str, str]]) -> bool:
    digest = hashlib.sha256(json.dumps([meta, chunks]).encode()).hexdigest()
    existing = db.get(KbDocument, doc_id)
    if existing is not None and existing.content_hash == digest:
        return False
    if existing is not None:
        db.delete(existing)
        db.flush()
    db.add(KbDocument(doc_id=doc_id, title=meta["title"], source=meta["source"],
                      url=meta.get("url"), licence=meta.get("licence", ""), kind=meta["kind"],
                      content_hash=digest))
    db.flush()
    db.add_all(KbChunk(chunk_id=f"{doc_id}#{i}", doc_id=doc_id, section=section, text=text)
               for i, (section, text) in enumerate(chunks))
    db.flush()
    return True


def sync_knowledge(db: Session) -> dict[str, int]:
    """Load markdown files, rule explanations and ATT&CK technique summaries."""
    seen: set[str] = set()
    changed = 0
    for path in sorted((get_settings().data_dir / "knowledge").glob("*.md")):
        meta, body = read_document(path)
        chunks = [(section, piece) for section, text in split_sections(body)
                  for piece in split_words(text)]
        seen.add(path.stem)
        changed += _put(db, path.stem, meta, chunks)
    for rule in db.scalars(select(DetectionRule)):
        d = rule.definition
        doc_id = f"rule-{rule.rule_id.lower()}"
        seen.add(doc_id)
        changed += _put(db, doc_id, {
            "title": f"{rule.rule_id} {rule.name}", "source": "SentinelAI detection rules",
            "kind": "rule", "licence": "Project content",
        }, [("Description", f"{rule.name}. {d['description']}"),
            ("Investigation guidance", " ".join(d["investigation_guidance"])),
            ("Possible false positives", " ".join(d["false_positives"]))])
    for t in db.scalars(select(MitreTechnique)):
        doc_id = f"attack-{t.technique_id.lower()}"
        seen.add(doc_id)
        changed += _put(db, doc_id, {
            "title": f"{t.technique_id} {t.name}", "url": t.url, "kind": "attack",
            "source": f"MITRE ATT&CK v{t.attack_version}",
            "licence": "© The MITRE Corporation, reproduced with permission",
        }, [("Summary", f"{t.technique_id} {t.name}. Tactics: {', '.join(t.tactics)}. "
                        f"{t.description}")])
    db.execute(delete(KbDocument).where(KbDocument.doc_id.not_in(seen)))
    if changed:
        index.invalidate()
    return {"documents": len(seen), "changed": changed}


def embed(texts: list[str]) -> list[list[float]]:
    s = get_settings()
    response = httpx.post(f"{s.ollama_url}/api/embed", timeout=s.llm_timeout_seconds,
                          json={"model": s.ollama_embed_model, "input": texts})
    response.raise_for_status()
    return response.json()["embeddings"]


def embed_missing(db: Session, batch: int = 32) -> int:
    """Fill embeddings for semantic search (optional, needs a running Ollama)."""
    rows = list(db.scalars(select(KbChunk).where(KbChunk.embedding.is_(None))))
    for i in range(0, len(rows), batch):
        part = rows[i:i + batch]
        for row, vector in zip(part, embed([r.text for r in part]), strict=True):
            row.embedding = vector
    index.invalidate()
    return len(rows)


def _cosine(a: list[float], b: list[float]) -> float:
    norm = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(x * x for x in b))
    return sum(x * y for x, y in zip(a, b, strict=True)) / norm if norm else 0.0


class KnowledgeIndex:
    """Lazy in-memory index, rebuilt when the stored corpus changes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._passages: list[Passage] = []
        self._vectors: list[list[float] | None] = []
        self._bm25: BM25 | None = None

    def invalidate(self) -> None:
        with self._lock:
            self._bm25 = None

    def _load(self, db: Session) -> BM25:
        with self._lock:
            if self._bm25 is None:
                rows = db.execute(select(KbChunk, KbDocument).join(
                    KbDocument, KbDocument.doc_id == KbChunk.doc_id).order_by(KbChunk.chunk_id))
                self._passages, self._vectors = [], []
                for c, d in rows:
                    self._passages.append(Passage(c.chunk_id, d.doc_id, d.title, c.section,
                                                  d.source, d.url, d.kind, c.text, 0.0))
                    self._vectors.append(c.embedding)
                self._bm25 = BM25([f"{p.title} {p.section} {p.text}" for p in self._passages])
            return self._bm25

    def search(self, db: Session, query: str, k: int = 5,
               kinds: set[str] | None = None) -> list[Passage]:
        ranked = self._load(db).search(query, 200)
        scores = dict(ranked)
        order = [i for i, _ in ranked]
        if get_settings().semantic_search and any(self._vectors):
            try:
                vector = embed([query])[0]
                similar = sorted(((i, _cosine(vector, v)) for i, v in enumerate(self._vectors)
                                  if v), key=lambda x: -x[1])[:50]
                order = rrf([order[:50], [i for i, _ in similar]])
            except (httpx.HTTPError, KeyError, ValueError) as exc:
                log.warning("semantic_search_unavailable", error=str(exc))
        out = []
        for i in order:
            p = self._passages[i]
            if kinds is None or p.kind in kinds:
                out.append(Passage(**{**p.__dict__, "score": round(scores.get(i, 0.0), 3)}))
            if len(out) == k:
                break
        return out


index = KnowledgeIndex()


def stats(db: Session) -> dict:
    kinds = {k: n for k, n in db.execute(select(KbDocument.kind, func.count())
                                         .group_by(KbDocument.kind))}
    return {"documents_by_kind": kinds,
            "chunks": db.scalar(select(func.count()).select_from(KbChunk)) or 0}
