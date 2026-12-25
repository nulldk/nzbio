"""SQLite WAL cache, singleflight deduplication, and outbound token-bucket limiter."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
import zlib
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, TypeVar
from urllib.parse import urlsplit

T = TypeVar("T")

CINEMETA_TTL_SECONDS = 7 * 24 * 3600
SEARCH_TTL_SECONDS = 28 * 3600
MAX_PREWARM_SEARCH_TTL_SECONDS = 14 * 24 * 3600
HANDLE_TTL_SECONDS = 72 * 3600
BLOB_TTL_SECONDS = 30 * 24 * 3600
GRAB_GUARD_TTL_SECONDS = 30 * 24 * 3600
HEALTH_ALIVE_TTL_SECONDS = 7 * 24 * 3600
HEALTH_DEAD_TTL_SECONDS = 365 * 24 * 3600
HEALTH_DEAD_RECENT_TTL_SECONDS = 2 * 3600
HEALTH_RECENT_AGE_SECONDS = 6 * 3600
MEDIA_INFO_TTL_SECONDS = 14 * 24 * 3600
ROLLING_QUOTA_WINDOW_SECONDS = 24 * 3600
SERVER_QUOTA_HEADER_TTL_SECONDS = 600.0
HEALTH_KEY_PREFIX = "v5:"


def health_provider_fingerprint(nntp_servers: tuple[str, ...]) -> str:
    """Short stable hash of configured NNTP host:port endpoints (never includes credentials)."""
    if not nntp_servers:
        return "none"
    endpoints: list[str] = []
    for raw in nntp_servers:
        parsed = urlsplit(raw.strip())
        host = (parsed.hostname or "").lower()
        port = parsed.port or (563 if parsed.scheme.lower() == "nntps" else 119)
        endpoints.append(f"{parsed.scheme.lower()}://{host}:{port}")
    return hashlib.sha256(",".join(endpoints).encode("utf-8")).hexdigest()[:8]


@dataclass(frozen=True)
class HandleRecord:
    handle: str
    nzb_id: str
    filename: str
    expires_at: float


class SingleFlight:
    """Coalesces concurrent calls sharing the same key into one execution."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._inflight: dict[str, _FlightCall] = {}

    def do(self, key: str, fn: Callable[[], T]) -> T:
        with self._lock:
            call = self._inflight.get(key)
            if call is None:
                call = _FlightCall()
                self._inflight[key] = call
                is_owner = True
            else:
                is_owner = False

        if not is_owner:
            call.event.wait()
            if call.error is not None:
                raise call.error
            return call.result  # type: ignore[return-value]

        try:
            call.result = fn()
            return call.result
        except BaseException as exc:
            call.error = exc
            raise
        finally:
            call.event.set()
            with self._lock:
                if self._inflight.get(key) is call:
                    del self._inflight[key]


class _FlightCall:
    __slots__ = ("event", "result", "error")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.result: Any = None
        self.error: BaseException | None = None


class RateLimiter:
    """Thread-safe token bucket limiter for outbound Newznab indexer requests."""

    def __init__(
        self,
        rate_per_second: float = 1.0,
        burst: int = 3,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        if rate_per_second <= 0 or burst < 1:
            raise ValueError("rate_per_second must be > 0 and burst >= 1")
        self._rate = float(rate_per_second)
        self._capacity = float(burst)
        self._tokens = float(burst)
        self._clock = clock
        self._sleeper = sleeper
        self._last_refill = clock()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        while True:
            with self._lock:
                now = self._clock()
                elapsed = max(0.0, now - self._last_refill)
                self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
                self._last_refill = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                wait_for = (1.0 - self._tokens) / self._rate
            self._sleeper(wait_for)


class CacheStore:
    """Thread-safe SQLite WAL cache for Cinemeta, Newznab searches, handles, and NZB blobs."""

    def __init__(
        self,
        db_path: Path,
        *,
        max_blob_bytes: int = 256 * 1024 * 1024,
        clock: Callable[[], float] = time.time,
        health_namespace: str = "",
    ) -> None:
        self._db_path = db_path
        self._blobs_dir = db_path.parent / "blobs"
        self._max_blob_bytes = max_blob_bytes
        self._clock = clock
        self._health_prefix = (
            f"{HEALTH_KEY_PREFIX}{health_namespace}:" if health_namespace else HEALTH_KEY_PREFIX
        )
        self._lock = threading.RLock()
        self._quota_lock = threading.Lock()
        self._usage_mem: dict[tuple[str, str], deque[float]] = {}
        self._cooldowns_mem: dict[tuple[str, str], tuple[float, str]] = {}
        self._server_quota_mem: dict[str, dict[str, Any]] = {}
        self._grab_guard_lock = threading.Lock()
        self._grab_guard_mem: dict[str, float] = {}
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._blobs_dir.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._total_blob_bytes = 0
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute("PRAGMA cache_size=-4000")
            self._conn.execute("PRAGMA mmap_size=0")
            self._conn.execute("PRAGMA temp_store=FILE")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cinemeta_cache (
                    cache_key TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS search_cache (
                    cache_key TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS nzb_handles (
                    handle TEXT PRIMARY KEY,
                    nzb_id TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_nzb_handles_nzb_id
                    ON nzb_handles (nzb_id, expires_at);
                CREATE TABLE IF NOT EXISTS nzb_blob_index (
                    nzb_id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    disk_bytes INTEGER NOT NULL,
                    expires_at REAL NOT NULL,
                    last_accessed_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_nzb_blob_index_lru
                    ON nzb_blob_index (last_accessed_at);
                CREATE INDEX IF NOT EXISTS idx_nzb_blob_index_exp
                    ON nzb_blob_index (expires_at);
                CREATE TABLE IF NOT EXISTS nzb_health (
                    nzb_id TEXT PRIMARY KEY,
                    server_indices_json TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_nzb_health_exp
                    ON nzb_health (expires_at);
                CREATE TABLE IF NOT EXISTS nzb_media_info (
                    nzb_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS indexer_usage (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    quota_key TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_indexer_usage_lookup
                    ON indexer_usage (quota_key, kind, ts);
                CREATE TABLE IF NOT EXISTS indexer_cooldowns (
                    quota_key TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    until_ts REAL NOT NULL,
                    reason TEXT NOT NULL,
                    PRIMARY KEY (quota_key, scope)
                );
                CREATE TABLE IF NOT EXISTS nzb_grab_guard (
                    grab_key TEXT PRIMARY KEY,
                    grabbed_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_nzb_grab_guard_exp
                    ON nzb_grab_guard (expires_at);
                """
            )
            # Reclaim disk space from legacy inline nzb_blobs table (pre-file-backed cache).
            legacy = self._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='nzb_blobs'"
            ).fetchone()
            if legacy is not None:
                self._conn.execute("DROP TABLE nzb_blobs")
                self._conn.commit()
                self._conn.execute("VACUUM")
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            # Purge legacy pre-v5 health rows and expired rows, while preserving permanent v5 dead
            # entries across restarts (v5 only stores definitive 430 / unstreamable rejections).
            now = self._clock()
            cutoff_24h = now - ROLLING_QUOTA_WINDOW_SECONDS
            self._conn.execute(
                "DELETE FROM nzb_health WHERE nzb_id NOT LIKE ? OR expires_at <= ?",
                (f"{HEALTH_KEY_PREFIX}%", now),
            )
            self._conn.execute(
                "DELETE FROM search_cache WHERE payload_json = '[]' OR cache_key LIKE 'search:%' OR cache_key LIKE 'search2:%'"
            )
            self._conn.execute("DELETE FROM indexer_usage WHERE ts <= ?", (cutoff_24h,))
            self._conn.execute("DELETE FROM indexer_cooldowns WHERE until_ts <= ?", (now,))
            self._conn.execute("DELETE FROM nzb_grab_guard WHERE expires_at <= ?", (now,))
            self._conn.commit()
            row = self._conn.execute(
                "SELECT COALESCE(SUM(size_bytes), 0) AS total FROM nzb_blob_index"
            ).fetchone()
            self._total_blob_bytes = int(row["total"]) if row is not None else 0
            # Hydrate in-memory quota/cooldown/grab-guard tables once at startup for O(1) hot checks.
            usage_rows = self._conn.execute(
                "SELECT quota_key, kind, ts FROM indexer_usage WHERE ts > ? ORDER BY ts ASC",
                (cutoff_24h,),
            ).fetchall()
            cd_rows = self._conn.execute(
                "SELECT quota_key, scope, until_ts, reason FROM indexer_cooldowns WHERE until_ts > ?",
                (now,),
            ).fetchall()
            with self._quota_lock:
                for urow in usage_rows:
                    key = (str(urow["quota_key"]), str(urow["kind"]))
                    self._usage_mem.setdefault(key, deque()).append(float(urow["ts"]))
                for crow in cd_rows:
                    key = (str(crow["quota_key"]), str(crow["scope"]))
                    self._cooldowns_mem[key] = (float(crow["until_ts"]), str(crow["reason"]))
            guard_rows = self._conn.execute(
                "SELECT grab_key, expires_at FROM nzb_grab_guard WHERE expires_at > ?",
                (now,),
            ).fetchall()
            with self._grab_guard_lock:
                for grow in guard_rows:
                    self._grab_guard_mem[str(grow["grab_key"])] = float(grow["expires_at"])

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_cinemeta(self, cache_key: str) -> dict[str, Any] | None:
        now = self._clock()
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json, expires_at FROM cinemeta_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if row is None:
                return None
            if float(row["expires_at"]) <= now:
                self._conn.execute("DELETE FROM cinemeta_cache WHERE cache_key = ?", (cache_key,))
                self._conn.commit()
                return None
            return json.loads(row["payload_json"])

    def set_cinemeta(
        self, cache_key: str, payload: dict[str, Any], ttl_seconds: int = CINEMETA_TTL_SECONDS
    ) -> None:
        expires_at = self._clock() + ttl_seconds
        encoded = json.dumps(payload, separators=(",", ":"))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO cinemeta_cache (cache_key, payload_json, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    expires_at = excluded.expires_at
                """,
                (cache_key, encoded, expires_at),
            )
            self._conn.commit()

    def get_search(self, cache_key: str) -> list[dict[str, Any]] | None:
        now = self._clock()
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json, expires_at FROM search_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if row is None:
                return None
            if float(row["expires_at"]) <= now:
                self._conn.execute("DELETE FROM search_cache WHERE cache_key = ?", (cache_key,))
                self._conn.commit()
                return None
            return json.loads(row["payload_json"])

    def get_search_many(self, cache_keys: list[str]) -> dict[str, list[dict[str, Any]]]:
        """Batch-load non-expired search cache entries in a single SQLite SELECT."""
        if not cache_keys:
            return {}
        now = self._clock()
        unique_keys = list(dict.fromkeys(cache_keys))
        found: dict[str, list[dict[str, Any]]] = {}
        with self._lock:
            placeholders = ",".join("?" for _ in unique_keys)
            rows = self._conn.execute(
                f"SELECT cache_key, payload_json, expires_at FROM search_cache WHERE cache_key IN ({placeholders})",
                unique_keys,
            ).fetchall()
            for row in rows:
                if float(row["expires_at"]) <= now:
                    continue
                found[str(row["cache_key"])] = json.loads(row["payload_json"])
        return found

    def set_search(
        self, cache_key: str, items: list[dict[str, Any]], ttl_seconds: int = SEARCH_TTL_SECONDS
    ) -> None:
        expires_at = self._clock() + ttl_seconds
        encoded = json.dumps(items, separators=(",", ":"))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO search_cache (cache_key, payload_json, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    expires_at = excluded.expires_at
                """,
                (cache_key, encoded, expires_at),
            )
            self._conn.commit()

    def issue_handle(
        self, nzb_id: str, filename: str, ttl_seconds: int = HANDLE_TTL_SECONDS
    ) -> str:
        now = self._clock()
        expires_at = now + ttl_seconds
        with self._lock:
            existing = self._conn.execute(
                """
                SELECT handle FROM nzb_handles
                WHERE nzb_id = ? AND expires_at > ?
                ORDER BY expires_at DESC LIMIT 1
                """,
                (nzb_id, now),
            ).fetchone()
            if existing is not None:
                handle = str(existing["handle"])
                self._conn.execute(
                    "UPDATE nzb_handles SET filename = ?, expires_at = ? WHERE handle = ?",
                    (filename, expires_at, handle),
                )
                self._conn.commit()
                return handle

            # 24 random bytes -> 32 URL-safe chars matching ^[A-Za-z0-9_-]{16,64}$
            handle = secrets.token_urlsafe(24)
            self._conn.execute(
                """
                INSERT INTO nzb_handles (handle, nzb_id, filename, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (handle, nzb_id, filename, now, expires_at),
            )
            self._conn.commit()
            return handle

    def issue_handles(
        self,
        items: list[tuple[str, str]],
        ttl_seconds: int = HANDLE_TTL_SECONDS,
    ) -> dict[str, str]:
        """Issue or refresh handles for multiple (nzb_id, filename) pairs in one SQLite commit."""
        if not items:
            return {}
        now = self._clock()
        expires_at = now + ttl_seconds
        result: dict[str, str] = {}
        with self._lock:
            for nzb_id, filename in items:
                if nzb_id in result:
                    continue
                existing = self._conn.execute(
                    """
                    SELECT handle FROM nzb_handles
                    WHERE nzb_id = ? AND expires_at > ?
                    ORDER BY expires_at DESC LIMIT 1
                    """,
                    (nzb_id, now),
                ).fetchone()
                if existing is not None:
                    handle = str(existing["handle"])
                    self._conn.execute(
                        "UPDATE nzb_handles SET filename = ?, expires_at = ? WHERE handle = ?",
                        (filename, expires_at, handle),
                    )
                    result[nzb_id] = handle
                else:
                    handle = secrets.token_urlsafe(24)
                    self._conn.execute(
                        """
                        INSERT INTO nzb_handles (handle, nzb_id, filename, created_at, expires_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (handle, nzb_id, filename, now, expires_at),
                    )
                    result[nzb_id] = handle
            self._conn.commit()
        return result

    def resolve_handle(self, handle: str) -> HandleRecord | None:
        now = self._clock()
        with self._lock:
            row = self._conn.execute(
                """
                SELECT handle, nzb_id, filename, expires_at
                FROM nzb_handles WHERE handle = ?
                """,
                (handle,),
            ).fetchone()
            if row is None:
                return None
            if float(row["expires_at"]) <= now:
                self._conn.execute("DELETE FROM nzb_handles WHERE handle = ?", (handle,))
                self._conn.commit()
                return None
            return HandleRecord(
                handle=str(row["handle"]),
                nzb_id=str(row["nzb_id"]),
                filename=str(row["filename"]),
                expires_at=float(row["expires_at"]),
            )

    def _blob_filename(self, nzb_id: str) -> str:
        digest = hashlib.sha256(nzb_id.encode("utf-8")).hexdigest()
        return f"{digest}.nzb.z"

    def _unlink_quiet(self, filename: str) -> None:
        try:
            (self._blobs_dir / filename).unlink()
        except OSError:
            pass

    def has_nzb_blob_many(self, nzb_ids: list[str]) -> set[str]:
        """Batch-check which nzb_ids already have a non-expired cached NZB blob (no disk reads)."""
        if not nzb_ids:
            return set()
        now = self._clock()
        unique_ids = list(dict.fromkeys(nzb_ids))
        found: set[str] = set()
        with self._lock:
            for start in range(0, len(unique_ids), 400):
                chunk = unique_ids[start : start + 400]
                placeholders = ",".join("?" for _ in chunk)
                rows = self._conn.execute(
                    f"SELECT nzb_id, expires_at FROM nzb_blob_index WHERE nzb_id IN ({placeholders})",
                    chunk,
                ).fetchall()
                for row in rows:
                    if float(row["expires_at"]) > now:
                        found.add(str(row["nzb_id"]))
        return found

    def get_nzb_blob_compat(self, storage_nzb_id: str, raw_nzb_id: str = "") -> bytes | None:
        """Read cached NZB blob by storage key, falling back to legacy un-namespaced raw_nzb_id."""
        blob = self.get_nzb_blob(storage_nzb_id)
        if blob is None and raw_nzb_id and raw_nzb_id != storage_nzb_id:
            blob = self.get_nzb_blob(raw_nzb_id)
        return blob

    def was_nzb_grabbed(self, indexer_fp: str, raw_nzb_id: str) -> bool:
        """O(1) in-memory check whether this (indexer, nzb_id) was already grabbed within the guard window."""
        key = f"{indexer_fp}:{raw_nzb_id}"
        now = self._clock()
        with self._grab_guard_lock:
            exp = self._grab_guard_mem.get(key)
            if exp is None:
                return False
            if exp <= now:
                del self._grab_guard_mem[key]
                return False
            return True

    def mark_nzb_grabbed(
        self,
        indexer_fp: str,
        raw_nzb_id: str,
        ttl_seconds: int = GRAB_GUARD_TTL_SECONDS,
    ) -> None:
        """Persist a 30-day anti-regrab record for (indexer, raw_nzb_id) independent of health namespace."""
        key = f"{indexer_fp}:{raw_nzb_id}"
        now = self._clock()
        expires_at = now + ttl_seconds
        with self._grab_guard_lock:
            self._grab_guard_mem[key] = expires_at
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO nzb_grab_guard (grab_key, grabbed_at, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(grab_key) DO UPDATE SET
                    grabbed_at = excluded.grabbed_at,
                    expires_at = MAX(nzb_grab_guard.expires_at, excluded.expires_at)
                """,
                (key, now, expires_at),
            )
            self._conn.commit()

    def get_nzb_blob(self, nzb_id: str) -> bytes | None:
        now = self._clock()
        with self._lock:
            row = self._conn.execute(
                "SELECT filename, expires_at FROM nzb_blob_index WHERE nzb_id = ?",
                (nzb_id,),
            ).fetchone()
            if row is None:
                return None
            filename = str(row["filename"])
            if float(row["expires_at"]) <= now:
                old = self._conn.execute(
                    "SELECT size_bytes FROM nzb_blob_index WHERE nzb_id = ?", (nzb_id,)
                ).fetchone()
                self._conn.execute("DELETE FROM nzb_blob_index WHERE nzb_id = ?", (nzb_id,))
                if old is not None:
                    self._total_blob_bytes = max(0, self._total_blob_bytes - int(old["size_bytes"]))
                self._conn.commit()
                self._unlink_quiet(filename)
                return None
            self._conn.execute(
                "UPDATE nzb_blob_index SET last_accessed_at = ? WHERE nzb_id = ?",
                (now, nzb_id),
            )
            self._conn.commit()

        blob_path = self._blobs_dir / filename
        try:
            compressed = blob_path.read_bytes()
            return zlib.decompress(compressed)
        except (OSError, zlib.error):
            with self._lock:
                old = self._conn.execute(
                    "SELECT size_bytes FROM nzb_blob_index WHERE nzb_id = ?", (nzb_id,)
                ).fetchone()
                self._conn.execute("DELETE FROM nzb_blob_index WHERE nzb_id = ?", (nzb_id,))
                if old is not None:
                    self._total_blob_bytes = max(0, self._total_blob_bytes - int(old["size_bytes"]))
                self._conn.commit()
            self._unlink_quiet(filename)
            return None

    def put_nzb_blob(
        self, nzb_id: str, content: bytes, ttl_seconds: int = BLOB_TTL_SECONDS
    ) -> None:
        now = self._clock()
        expires_at = now + ttl_seconds
        size_bytes = len(content)
        compressed = zlib.compress(content, level=1)
        disk_bytes = len(compressed)
        filename = self._blob_filename(nzb_id)
        final_path = self._blobs_dir / filename
        tmp_path = self._blobs_dir / f".{filename}.{secrets.token_hex(6)}.tmp"
        try:
            tmp_path.write_bytes(compressed)
            os.replace(tmp_path, final_path)
        except OSError:
            try:
                tmp_path.unlink()
            except OSError:
                pass
            raise

        to_unlink: list[str] = []
        with self._lock:
            expired = self._conn.execute(
                "SELECT nzb_id, filename, size_bytes FROM nzb_blob_index WHERE expires_at <= ?",
                (now,),
            ).fetchall()
            if expired:
                self._conn.execute("DELETE FROM nzb_blob_index WHERE expires_at <= ?", (now,))
                for row in expired:
                    self._total_blob_bytes = max(0, self._total_blob_bytes - int(row["size_bytes"]))
                    if str(row["filename"]) != filename:
                        to_unlink.append(str(row["filename"]))

            prev = self._conn.execute(
                "SELECT size_bytes FROM nzb_blob_index WHERE nzb_id = ?", (nzb_id,)
            ).fetchone()
            prev_size = int(prev["size_bytes"]) if prev is not None else 0

            self._conn.execute(
                """
                INSERT INTO nzb_blob_index (
                    nzb_id, filename, size_bytes, disk_bytes, expires_at, last_accessed_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(nzb_id) DO UPDATE SET
                    filename = excluded.filename,
                    size_bytes = excluded.size_bytes,
                    disk_bytes = excluded.disk_bytes,
                    expires_at = excluded.expires_at,
                    last_accessed_at = excluded.last_accessed_at
                """,
                (nzb_id, filename, size_bytes, disk_bytes, expires_at, now),
            )
            self._total_blob_bytes = max(0, self._total_blob_bytes - prev_size) + size_bytes
            to_unlink.extend(self._evict_blobs_lru_locked(keep_filename=filename))
            self._conn.commit()

        for old_file in to_unlink:
            self._unlink_quiet(old_file)

    def _evict_blobs_lru_locked(self, *, keep_filename: str = "") -> list[str]:
        if self._total_blob_bytes <= self._max_blob_bytes:
            return []
        rows = self._conn.execute(
            "SELECT nzb_id, filename, size_bytes FROM nzb_blob_index ORDER BY last_accessed_at ASC"
        ).fetchall()
        evicted_files: list[str] = []
        for row in rows:
            if self._total_blob_bytes <= self._max_blob_bytes:
                break
            self._conn.execute("DELETE FROM nzb_blob_index WHERE nzb_id = ?", (row["nzb_id"],))
            self._total_blob_bytes = max(0, self._total_blob_bytes - int(row["size_bytes"]))
            fname = str(row["filename"])
            if fname != keep_filename:
                evicted_files.append(fname)
        return evicted_files

    def total_blob_bytes(self) -> int:
        with self._lock:
            return self._total_blob_bytes

    def _resolve_health_prefix(self, health_namespace: str | None) -> str:
        if health_namespace is None:
            return self._health_prefix
        return f"{HEALTH_KEY_PREFIX}{health_namespace}:" if health_namespace else HEALTH_KEY_PREFIX

    def get_health_many(
        self, nzb_ids: list[str], *, health_namespace: str | None = None
    ) -> dict[str, list[int]]:
        """Batch-load non-expired health rows for many nzb_ids in one SQLite SELECT."""
        if not nzb_ids:
            return {}
        now = self._clock()
        prefix = self._resolve_health_prefix(health_namespace)
        unique_ids = list(dict.fromkeys(nzb_ids))
        key_to_id = {f"{prefix}{nid}": nid for nid in unique_ids}
        keys = list(key_to_id)
        found: dict[str, list[int]] = {}
        with self._lock:
            # Chunk at 400 to stay well under SQLite variable limits.
            for start in range(0, len(keys), 400):
                chunk = keys[start : start + 400]
                placeholders = ",".join("?" for _ in chunk)
                rows = self._conn.execute(
                    f"SELECT nzb_id, server_indices_json, expires_at FROM nzb_health WHERE nzb_id IN ({placeholders})",
                    chunk,
                ).fetchall()
                for row in rows:
                    if float(row["expires_at"]) <= now:
                        continue
                    nid = key_to_id.get(str(row["nzb_id"]))
                    if nid is not None:
                        found[nid] = [int(i) for i in json.loads(row["server_indices_json"])]
        return found

    def get_health(
        self, nzb_id: str, *, health_namespace: str | None = None
    ) -> list[int] | None:
        now = self._clock()
        key = f"{self._resolve_health_prefix(health_namespace)}{nzb_id}"
        with self._lock:
            row = self._conn.execute(
                "SELECT server_indices_json, expires_at FROM nzb_health WHERE nzb_id = ?",
                (key,),
            ).fetchone()
            if row is None:
                return None
            if float(row["expires_at"]) <= now:
                self._conn.execute("DELETE FROM nzb_health WHERE nzb_id = ?", (key,))
                self._conn.commit()
                return None
            return [int(i) for i in json.loads(row["server_indices_json"])]

    def set_health(
        self,
        nzb_id: str,
        server_indices: list[int],
        *,
        ttl_seconds: int | None = None,
        health_namespace: str | None = None,
    ) -> None:
        if ttl_seconds is not None:
            ttl = ttl_seconds
        else:
            ttl = HEALTH_ALIVE_TTL_SECONDS if server_indices else HEALTH_DEAD_TTL_SECONDS
        expires_at = self._clock() + ttl
        key = f"{self._resolve_health_prefix(health_namespace)}{nzb_id}"
        encoded = json.dumps(server_indices, separators=(",", ":"))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO nzb_health (nzb_id, server_indices_json, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(nzb_id) DO UPDATE SET
                    server_indices_json = excluded.server_indices_json,
                    expires_at = excluded.expires_at
                """,
                (key, encoded, expires_at),
            )
            self._conn.commit()

    def get_media_info(self, nzb_id: str) -> dict[str, Any] | None:
        now = self._clock()
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json, expires_at FROM nzb_media_info WHERE nzb_id = ?",
                (nzb_id,),
            ).fetchone()
            if row is None:
                return None
            if float(row["expires_at"]) <= now:
                self._conn.execute("DELETE FROM nzb_media_info WHERE nzb_id = ?", (nzb_id,))
                self._conn.commit()
                return None
            return json.loads(row["payload_json"])

    def set_media_info(
        self,
        nzb_id: str,
        payload: dict[str, Any],
        ttl_seconds: int = MEDIA_INFO_TTL_SECONDS,
    ) -> None:
        expires_at = self._clock() + ttl_seconds
        encoded = json.dumps(payload, separators=(",", ":"))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO nzb_media_info (nzb_id, payload_json, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(nzb_id) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    expires_at = excluded.expires_at
                """,
                (nzb_id, encoded, expires_at),
            )
            self._conn.commit()

    def _prune_usage_locked(self, key: tuple[str, str], now: float) -> deque[float]:
        dq = self._usage_mem.get(key)
        if dq is None:
            return deque()
        cutoff = now - ROLLING_QUOTA_WINDOW_SECONDS
        while dq and dq[0] <= cutoff:
            dq.popleft()
        return dq

    def can_use_indexer(
        self,
        quota_key: str,
        *,
        kind: str,
        daily_limit: int = 0,
    ) -> tuple[bool, str]:
        """O(1) in-memory check for indexer cooldowns, rolling 24h limits, and server-reported quotas."""
        now = self._clock()
        with self._quota_lock:
            for scope in ("auth", kind):
                cd = self._cooldowns_mem.get((quota_key, scope))
                if cd is not None:
                    until_ts, reason = cd
                    if until_ts > now:
                        return False, reason or f"{scope}_cooldown"
                    del self._cooldowns_mem[(quota_key, scope)]

            if daily_limit > 0:
                dq = self._prune_usage_locked((quota_key, kind), now)
                if len(dq) >= daily_limit:
                    return False, f"daily_{kind}_limit_reached"

            srv = self._server_quota_mem.get(quota_key)
            if srv is not None and (now - float(srv.get("updated_at", 0.0))) <= SERVER_QUOTA_HEADER_TTL_SECONDS:
                cur_val = srv.get(f"{kind}_current")
                lim_val = srv.get(f"{kind}_limit")
                if (
                    isinstance(cur_val, int)
                    and isinstance(lim_val, int)
                    and lim_val > 0
                    and cur_val >= lim_val
                ):
                    return False, f"server_{kind}_limit_reached"
        return True, ""

    def remaining_quota(
        self,
        quota_key: str,
        *,
        kind: str,
        daily_limit: int = 0,
    ) -> int | None:
        """Return remaining rolling 24h quota for an indexer (None if unlimited)."""
        now = self._clock()
        with self._quota_lock:
            rem: int | None = None
            if daily_limit > 0:
                dq = self._prune_usage_locked((quota_key, kind), now)
                rem = max(0, daily_limit - len(dq))
            srv = self._server_quota_mem.get(quota_key)
            if srv is not None and (now - float(srv.get("updated_at", 0.0))) <= SERVER_QUOTA_HEADER_TTL_SECONDS:
                cur_val = srv.get(f"{kind}_current")
                lim_val = srv.get(f"{kind}_limit")
                if isinstance(cur_val, int) and isinstance(lim_val, int) and lim_val > 0:
                    srv_rem = max(0, lim_val - cur_val)
                    rem = srv_rem if rem is None else min(rem, srv_rem)
            return rem

    def record_indexer_usage(
        self, quota_key: str, *, kind: str, count: int = 1, persist: bool = True
    ) -> int:
        """Record an outbound API hit or NZB grab in memory (and SQLite when limited/persisted)."""
        if count <= 0:
            return 0
        now = self._clock()
        with self._quota_lock:
            key = (quota_key, kind)
            dq = self._usage_mem.setdefault(key, deque())
            cutoff = now - ROLLING_QUOTA_WINDOW_SECONDS
            while dq and dq[0] <= cutoff:
                dq.popleft()
            for _ in range(count):
                dq.append(now)
            total = len(dq)
            srv = self._server_quota_mem.get(quota_key)
            if srv is not None and isinstance(srv.get(f"{kind}_current"), int):
                srv[f"{kind}_current"] = int(srv[f"{kind}_current"]) + count
        if persist:
            with self._lock:
                if count == 1:
                    self._conn.execute(
                        "INSERT INTO indexer_usage (quota_key, kind, ts) VALUES (?, ?, ?)",
                        (quota_key, kind, now),
                    )
                else:
                    self._conn.executemany(
                        "INSERT INTO indexer_usage (quota_key, kind, ts) VALUES (?, ?, ?)",
                        [(quota_key, kind, now)] * count,
                    )
                self._conn.commit()
        return total

    def update_indexer_server_quota(
        self,
        quota_key: str,
        *,
        api_current: int | None = None,
        api_limit: int | None = None,
        grab_current: int | None = None,
        grab_limit: int | None = None,
    ) -> None:
        """Sync live quota numbers reported by Newznab response headers."""
        if (
            api_current is None
            and api_limit is None
            and grab_current is None
            and grab_limit is None
        ):
            return
        now = self._clock()
        with self._quota_lock:
            entry = self._server_quota_mem.setdefault(quota_key, {})
            if api_current is not None and api_current >= 0:
                entry["api_current"] = api_current
            if api_limit is not None and api_limit >= 0:
                entry["api_limit"] = api_limit
            if grab_current is not None and grab_current >= 0:
                entry["grab_current"] = grab_current
            if grab_limit is not None and grab_limit >= 0:
                entry["grab_limit"] = grab_limit
            entry["updated_at"] = now

    def set_indexer_cooldown(
        self,
        quota_key: str,
        *,
        scope: str,
        duration_seconds: float,
        reason: str = "",
    ) -> None:
        now = self._clock()
        until_ts = now + max(1.0, float(duration_seconds))
        with self._quota_lock:
            existing = self._cooldowns_mem.get((quota_key, scope))
            if existing is not None and existing[0] >= until_ts:
                return
            self._cooldowns_mem[(quota_key, scope)] = (until_ts, reason)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO indexer_cooldowns (quota_key, scope, until_ts, reason)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(quota_key, scope) DO UPDATE SET
                    until_ts = MAX(indexer_cooldowns.until_ts, excluded.until_ts),
                    reason = excluded.reason
                """,
                (quota_key, scope, until_ts, reason),
            )
            self._conn.commit()

    def clear_indexer_cooldown(self, quota_key: str, *, scope: str | None = None) -> None:
        with self._quota_lock:
            if scope is None:
                for sc in ("api", "grab", "auth"):
                    self._cooldowns_mem.pop((quota_key, sc), None)
            else:
                self._cooldowns_mem.pop((quota_key, scope), None)
        with self._lock:
            if scope is None:
                self._conn.execute("DELETE FROM indexer_cooldowns WHERE quota_key = ?", (quota_key,))
            else:
                self._conn.execute(
                    "DELETE FROM indexer_cooldowns WHERE quota_key = ? AND scope = ?",
                    (quota_key, scope),
                )
            self._conn.commit()

    def get_indexer_quota_snapshot(self, quota_key: str) -> dict[str, Any]:
        now = self._clock()
        with self._quota_lock:
            api_used = len(self._prune_usage_locked((quota_key, "api"), now))
            grab_used = len(self._prune_usage_locked((quota_key, "grab"), now))
            cooldowns: dict[str, dict[str, Any]] = {}
            for scope in ("api", "grab", "auth"):
                cd = self._cooldowns_mem.get((quota_key, scope))
                if cd is not None and cd[0] > now:
                    cooldowns[scope] = {
                        "remaining_seconds": round(cd[0] - now, 1),
                        "reason": cd[1],
                    }
            srv = dict(self._server_quota_mem.get(quota_key) or {})
            return {
                "api_used_24h": api_used,
                "grab_used_24h": grab_used,
                "cooldowns": cooldowns,
                "server_quota": srv,
            }
