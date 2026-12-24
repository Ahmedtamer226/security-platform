"""Pluggable backends for the RAG pipeline: embeddings, vector store, chat LLM.

Production (Docker): Ollama embeddings (`nomic-embed-text:v1.5`), ChromaDB persistent store,
Ollama chat (`qwen2.5:3b-instruct-q4_K_M`). All local; no external LLM API is ever called.

Development / tests without Ollama:
- HashingEmbedder: deterministic feature-hashing vectors (keyword overlap, not semantics).
  Every answer reports `retrieval_mode` so nobody mistakes it for semantic search.
- InMemoryVectorStore: same interface as Chroma, lives in process memory.
- LLM backend "disabled": no generation; the chatbot returns the retrieved clauses with a
  deterministic template (the standard's required fallback when the LLM is unavailable).
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

log = logging.getLogger("grc.llm")

# Ollama settings frozen in Shared Technical Standards §9.
OLLAMA_OPTIONS = {"num_ctx": 8192, "temperature": 0, "seed": 42, "num_predict": 1024}
OLLAMA_TIMEOUT_SEC = 120.0


class BackendUnavailable(RuntimeError):
    """The embedding or LLM backend could not be reached or returned garbage."""


# ------------------------------------------------------------------------ embeddings


class Embedder(Protocol):
    name: str

    def embed(self, texts: list[str]) -> list[list[float]]: ...


_TOKEN = re.compile(r"[a-z0-9]{2,}")


class HashingEmbedder:
    """Deterministic bag-of-words feature hashing, L2-normalised. Offline/test use only."""

    name = "hashing-512"

    def __init__(self, dimensions: int = 512) -> None:
        self.dimensions = dimensions

    def embed(self, texts: list[str]) -> list[list[float]]:
        vectors = []
        for text in texts:
            vector = [0.0] * self.dimensions
            for token in _TOKEN.findall(text.lower()):
                digest = hashlib.blake2b(token.encode(), digest_size=8).digest()
                index = int.from_bytes(digest[:4], "big") % self.dimensions
                sign = 1.0 if digest[4] & 1 else -1.0
                vector[index] += sign
            norm = math.sqrt(sum(v * v for v in vector)) or 1.0
            vectors.append([v / norm for v in vector])
        return vectors


class OllamaEmbedder:
    def __init__(self, base_url: str, model: str, client: Any | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.name = f"ollama:{model}"
        self._client = client

    def _http(self) -> Any:
        if self._client is None:
            import httpx  # imported lazily so pure tests don't need it

            self._client = httpx.Client(timeout=OLLAMA_TIMEOUT_SEC)
        return self._client

    def embed(self, texts: list[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for start in range(0, len(texts), 32):
            batch = texts[start : start + 32]
            try:
                response = self._http().post(
                    f"{self.base_url}/api/embed", json={"model": self.model, "input": batch}
                )
                response.raise_for_status()
                result = response.json()["embeddings"]
            except Exception as exc:  # network, HTTP or schema error
                raise BackendUnavailable(f"Ollama embeddings failed: {type(exc).__name__}") from exc
            if len(result) != len(batch):
                raise BackendUnavailable("Ollama returned the wrong number of embeddings")
            vectors.extend(result)
        return vectors


# ---------------------------------------------------------------------- vector store


@dataclass(frozen=True)
class StoredVector:
    chunk_id: str
    document_id: str
    vector: list[float]


@dataclass(frozen=True)
class Hit:
    chunk_id: str
    document_id: str
    score: float  # cosine similarity, higher is closer


class VectorStore(Protocol):
    name: str

    def add(self, items: list[StoredVector]) -> None: ...

    def query(self, vector: list[float], k: int, document_ids: list[str]) -> list[Hit]: ...

    def delete_document(self, document_id: str) -> None: ...


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=False))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


class InMemoryVectorStore:
    name = "memory"

    def __init__(self) -> None:
        self._items: dict[str, StoredVector] = {}

    def add(self, items: list[StoredVector]) -> None:
        for item in items:
            self._items[item.chunk_id] = item

    def query(self, vector: list[float], k: int, document_ids: list[str]) -> list[Hit]:
        allowed = set(document_ids)
        scored = [
            Hit(i.chunk_id, i.document_id, _cosine(vector, i.vector))
            for i in self._items.values()
            if i.document_id in allowed
        ]
        return sorted(scored, key=lambda h: -h.score)[:k]

    def delete_document(self, document_id: str) -> None:
        for chunk_id in [c for c, i in self._items.items() if i.document_id == document_id]:
            del self._items[chunk_id]


class ChromaVectorStore:
    """ChromaDB persistent collection using cosine distance."""

    name = "chroma"

    def __init__(self, path: Path, collection: str = "regulations") -> None:
        self._path = path
        self._name = collection
        self._handle: Any | None = None  # opened on first use so startup never fails

    @property
    def _collection(self) -> Any:
        if self._handle is None:
            try:
                import chromadb  # heavy import, only when Chroma is configured
                from chromadb.config import Settings as ChromaSettings

                self._path.mkdir(parents=True, exist_ok=True)
                client = chromadb.PersistentClient(
                    path=str(self._path),
                    # Chroma sends anonymous usage telemetry by default; the platform
                    # makes no external calls, so it is switched off.
                    settings=ChromaSettings(anonymized_telemetry=False, allow_reset=False),
                )
                self._handle = client.get_or_create_collection(
                    self._name, metadata={"hnsw:space": "cosine"}
                )
            except Exception as exc:  # noqa: BLE001 - any failure means "store unavailable"
                raise BackendUnavailable(f"vector store unavailable: {type(exc).__name__}") from exc
        return self._handle

    def add(self, items: list[StoredVector]) -> None:
        if items:
            self._collection.upsert(
                ids=[i.chunk_id for i in items],
                embeddings=[i.vector for i in items],
                metadatas=[{"document_id": i.document_id} for i in items],
            )

    def query(self, vector: list[float], k: int, document_ids: list[str]) -> list[Hit]:
        if not document_ids:
            return []
        # Authorization filter is applied INSIDE the vector search, before anything
        # reaches the LLM.
        result = self._collection.query(
            query_embeddings=[vector],
            n_results=k,
            where={"document_id": {"$in": document_ids}},
        )
        hits = []
        for chunk_id, meta, distance in zip(
            result["ids"][0], result["metadatas"][0], result["distances"][0], strict=True
        ):
            hits.append(Hit(chunk_id, meta["document_id"], 1.0 - float(distance)))
        return hits

    def delete_document(self, document_id: str) -> None:
        self._collection.delete(where={"document_id": document_id})


# ------------------------------------------------------------------------------ LLM


class ChatLLM(Protocol):
    name: str

    def generate_json(self, system: str, user: str, schema: dict, task: str) -> dict: ...


class OllamaChat:
    def __init__(self, base_url: str, model: str, client: Any | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.name = f"ollama:{model}"
        self._client = client

    def _http(self) -> Any:
        if self._client is None:
            import httpx

            self._client = httpx.Client(timeout=OLLAMA_TIMEOUT_SEC)
        return self._client

    def generate_json(self, system: str, user: str, schema: dict, task: str) -> dict:
        started = time.perf_counter()
        try:
            response = self._http().post(
                f"{self.base_url}/api/chat",
                json={
                    "model": self.model,
                    "stream": False,
                    "format": schema,  # structured output (Standards §9)
                    "options": OLLAMA_OPTIONS,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                },
            )
            response.raise_for_status()
            body = response.json()
            parsed = json.loads(body["message"]["content"])
        except Exception as exc:
            raise BackendUnavailable(f"Ollama chat failed: {type(exc).__name__}") from exc
        # Usage line (Standards §9): no prompt text, only counts and latency.
        log.info(
            "llm usage",
            extra={
                "event": "llm.usage",
                "audit": {
                    "service": "grc",
                    "task": task,
                    "model": self.model,
                    "prompt_tokens": body.get("prompt_eval_count"),
                    "completion_tokens": body.get("eval_count"),
                    "latency_ms": round((time.perf_counter() - started) * 1000),
                },
            },
        )
        if not isinstance(parsed, dict):
            raise BackendUnavailable("Ollama returned non-object JSON")
        return parsed


class DisabledLLM:
    """No generation. Callers fall back to deterministic templates."""

    name = "disabled"

    def generate_json(self, system: str, user: str, schema: dict, task: str) -> dict:
        raise BackendUnavailable("LLM backend is disabled")


@dataclass
class RagBackends:
    embedder: Embedder
    store: VectorStore
    llm: ChatLLM


def build_backends(settings: Any) -> RagBackends:
    if settings.embedder == "hashing":
        embedder: Embedder = HashingEmbedder()
    else:
        embedder = OllamaEmbedder(settings.ollama_base_url, settings.ollama_embed_model)
    if settings.vector_store == "memory":
        store: VectorStore = InMemoryVectorStore()
    else:
        store = ChromaVectorStore(Path(settings.chroma_dir))
    if settings.llm_backend == "disabled":
        llm: ChatLLM = DisabledLLM()
    else:
        llm = OllamaChat(settings.ollama_base_url, settings.ollama_chat_model)
    return RagBackends(embedder=embedder, store=store, llm=llm)
