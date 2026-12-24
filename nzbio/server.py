"""HTTP server, configurable URL routing, authentication, and orchestration for NZBio."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import threading
import time
import urllib.parse
from collections import deque
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .cache import (
    HEALTH_DEAD_RECENT_TTL_SECONDS,
    HEALTH_DEAD_TTL_SECONDS,
    HEALTH_RECENT_AGE_SECONDS,
    MAX_PREWARM_SEARCH_TTL_SECONDS,
    SEARCH_TTL_SECONDS,
    CacheStore,
    RateLimiter,
    SingleFlight,
    health_provider_fingerprint,
)
from .clients import (
    CinemetaMeta,
    InvalidNzbError,
    PayloadTooLargeError,
    RedirectBlockedError,
    UpstreamClient,
    UpstreamError,
)
from .config import DEFAULT_PUBLIC_BASE_URL, AddonConfig
from .configure_ui import render_configure_html
from .health import check_nzb_servers_detailed, test_nntp_server
from .logging_utils import SecretRedactor, build_logger, log_event
from .media_probe import extract_first_payload_message_id, probe_nzb_media
from .preferences import (
    ConfigParseError,
    IndexerConfig,
    UserPreferences,
    parse_config_segment,
    validate_nntp_url,
    validate_public_host,
)
from .ranking import (
    HD_QUALITY_BUCKETS,
    QUALITY_BUCKET_ORDER,
    ReleaseItem,
    are_duplicate_releases,
    bucket_quotas_for_target,
    build_stream_object,
    classify_quality_bucket,
    group_into_quality_buckets,
    is_foreign_dub_release,
    is_latino_release,
    language_preference_score,
    rank_releases,
)

MOVIE_ID_RE = re.compile(r"^tt\d{6,10}$")
SERIES_ID_RE = re.compile(r"^tt\d{6,10}:\d{1,4}:\d{1,4}$")
HANDLE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")

_CLOUDFLARE_OR_PROXY_HEADERS = (
    "cf-connecting-ip",
    "cf-ray",
    "cf-visitor",
    "cf-ipcountry",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-real-ip",
    "forwarded",
)


class AddonApplication:
    """Stateful application core shared across HTTP worker threads."""

    def __init__(
        self,
        config: AddonConfig,
        *,
        cache: CacheStore | None = None,
        client: UpstreamClient | None = None,
        logger: logging.Logger | None = None,
        health_fn=None,
        media_probe_fn=None,
    ) -> None:
        self.config = config
        self._server_indexers = config.resolved_indexers()
        self._health_fn = health_fn
        self._media_probe_fn = media_probe_fn
        self.redactor = SecretRedactor(config.secrets_for_redaction())
        self.logger = logger or build_logger("nzbio", self.redactor)
        self.cache = cache or CacheStore(
            config.cache_dir / "cache.sqlite3",
            max_blob_bytes=config.max_cache_blob_bytes,
            health_namespace=health_provider_fingerprint(config.nntp_servers),
        )
        self.singleflight = SingleFlight()
        self.client = client or UpstreamClient(
            cinemeta_base_url=config.cinemeta_base_url,
            indexers=self._server_indexers,
            rate_limiter=RateLimiter(
                rate_per_second=config.rate_limit_per_second,
                burst=config.rate_limit_burst,
            ),
            timeout_seconds=config.request_timeout_seconds,
            max_nzb_bytes=config.max_nzb_bytes,
            require_public_hosts=(config.public_mode and not config.allow_private_indexers),
        )
        self._token_bytes = config.access_token.encode("utf-8") if config.access_token else b""
        self._prewarm_lock = threading.Lock()
        self._prewarm_inflight: set[str] = set()
        self._media_probe_inflight: set[str] = set()
        self._prewarm_recent: dict[str, float] = {}
        self._prewarm_ttl_seconds = 1800.0
        self._closed = False
        self._test_rate_limiter = RateLimiter(rate_per_second=2.0, burst=6)
        self._prewarm_executor = ThreadPoolExecutor(
            max_workers=2,
            thread_name_prefix="nzb-prewarm",
        )
        self._media_probe_executor = ThreadPoolExecutor(
            max_workers=4,
            thread_name_prefix="nzb-mprobe",
        )
        self._health_executor = ThreadPoolExecutor(
            max_workers=20,
            thread_name_prefix="nzb-health",
        )
        self._prewarm_health_executor = ThreadPoolExecutor(
            max_workers=20,
            thread_name_prefix="nzb-pw-health",
        )

    def verify_token(self, candidate: str) -> bool:
        if not self._token_bytes:
            return False
        return hmac.compare_digest(candidate.encode("utf-8"), self._token_bytes)

    def get_manifest(
        self,
        *,
        configured: bool = True,
        prefs: UserPreferences | None = None,
    ) -> dict[str, Any]:
        active_indexers = (prefs.indexers if prefs and prefs.indexers else self._server_indexers)
        name = self.config.addon_name
        if len(active_indexers) == 1 and name == "NZBio":
            idx_name = active_indexers[0].name
            if idx_name:
                name = f"{name} ({idx_name})" if self.config.public_mode else idx_name
        return {
            "id": self.config.addon_id,
            "version": "1.1.0",
            "name": name,
            "description": (
                "Fast native Usenet (Newznab + NNTP) addon for Stremio v5 & Nuvio with live "
                "health checks, MKV/MP4 track probing, and stratified quality selection"
            ),
            "resources": ["stream"],
            "types": ["movie", "series"],
            "idPrefixes": ["tt"],
            "catalogs": [],
            "behaviorHints": {
                "configurable": True,
                "configurationRequired": not configured,
            },
        }

    def _effective_indexers(self, prefs: UserPreferences) -> tuple[IndexerConfig, ...]:
        if prefs.indexers:
            return prefs.indexers
        return self._server_indexers

    def _effective_nntp_servers(self, prefs: UserPreferences) -> tuple[str, ...]:
        if prefs.nntp_servers:
            return prefs.nntp_servers
        return self.config.nntp_servers

    def _effective_health_check(
        self, prefs: UserPreferences, nntp_servers: tuple[str, ...], *, is_byok: bool
    ) -> bool:
        if not nntp_servers:
            return False
        if prefs.health_check is not None:
            return prefs.health_check
        return True if is_byok else self.config.health_check

    def _effective_include_servers(
        self, prefs: UserPreferences, nntp_servers: tuple[str, ...], *, is_byok: bool
    ) -> bool:
        if not nntp_servers:
            return False
        if prefs.include_servers is not None:
            return prefs.include_servers
        return True if is_byok else self.config.include_servers

    def _validate_dynamic_hosts(self, prefs: UserPreferences) -> None:
        """Block SSRF against private/loopback/metadata IPs for user-supplied URLs in public mode."""
        if self.config.allow_private_indexers:
            return
        for idx in prefs.indexers:
            parsed = urllib.parse.urlsplit(idx.base_url)
            if parsed.hostname:
                validate_public_host(parsed.hostname, allow_private=False)
        for srv in prefs.nntp_servers:
            parsed = urllib.parse.urlsplit(srv)
            if parsed.hostname:
                validate_public_host(parsed.hostname, allow_private=False)

    @staticmethod
    def _indexers_fingerprint(indexers: tuple[IndexerConfig, ...]) -> str:
        if len(indexers) == 1 and indexers[0].id == "default":
            return "default"
        raw = ",".join(sorted(idx.fingerprint() for idx in indexers))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]

    def _get_cinemeta_meta(self, media_type: str, imdb_id: str) -> CinemetaMeta | None:
        cache_key = f"cinemeta:{media_type}:{imdb_id}"
        cached = self.cache.get_cinemeta(cache_key)
        if cached is not None:
            return CinemetaMeta.from_dict(cached)

        def fetch() -> CinemetaMeta | None:
            rechecked = self.cache.get_cinemeta(cache_key)
            if rechecked is not None:
                return CinemetaMeta.from_dict(rechecked)
            meta = self.client.fetch_cinemeta(media_type, imdb_id)
            if meta is not None:
                self.cache.set_cinemeta(cache_key, meta.to_dict())
            return meta

        try:
            return self.singleflight.do(cache_key, fetch)
        except UpstreamError as exc:
            log_event(
                self.logger,
                logging.WARNING,
                "cinemeta_lookup_failed",
                media_type=media_type,
                imdb_id=imdb_id,
                error=str(exc),
            )
            return None

    def _download_nzb_with_indexers(
        self,
        storage_nzb_id: str,
        indexers: tuple[IndexerConfig, ...],
        *,
        require_public: bool,
    ) -> bytes:
        try:
            return self.client.download_nzb(
                storage_nzb_id,
                indexers=indexers,
                require_public=require_public,
            )
        except TypeError:
            # Backwards compatibility with custom fake clients in unit tests
            return self.client.download_nzb(storage_nzb_id)

    def _check_release_servers(
        self,
        storage_nzb_id: str,
        *,
        nntp_servers: tuple[str, ...],
        health_ns: str,
        indexers: tuple[IndexerConfig, ...],
        require_public: bool,
        pub_timestamp: int = 0,
        interactive: bool = True,
        cached_idx: list[int] | None = None,
    ) -> tuple[tuple[str, ...] | None, bytes | None]:
        """Return (working_nntp_servers, in_memory_nzb_blob)."""
        if cached_idx is None:
            cached_idx = self.cache.get_health(storage_nzb_id, health_namespace=health_ns)
        if cached_idx is not None:
            selected = tuple(
                nntp_servers[i] for i in cached_idx if 0 <= i < len(nntp_servers)
            )
            return (selected or None), None

        try:
            blob = self.cache.get_nzb_blob(storage_nzb_id)
            blob_from_cache = blob is not None
            if blob is None:
                blob = self.singleflight.do(
                    f"nzb_dl:{storage_nzb_id}",
                    lambda: (
                        self.cache.get_nzb_blob(storage_nzb_id)
                        or self._download_nzb_with_indexers(
                            storage_nzb_id, indexers, require_public=require_public
                        )
                    ),
                )
        except (UpstreamError, InvalidNzbError, PayloadTooLargeError, RedirectBlockedError):
            return None, None

        def _persist_health(final_indices: list[int], final_definitive: bool) -> None:
            if self._closed:
                return
            if final_indices:
                self.cache.set_health(storage_nzb_id, final_indices, health_namespace=health_ns)
                if not blob_from_cache:
                    try:
                        self.cache.put_nzb_blob(storage_nzb_id, blob)
                    except OSError:
                        pass
            elif final_definitive:
                is_recent = (
                    pub_timestamp > 0
                    and (time.time() - pub_timestamp) < HEALTH_RECENT_AGE_SECONDS
                )
                dead_ttl = (
                    HEALTH_DEAD_RECENT_TTL_SECONDS if is_recent else HEALTH_DEAD_TTL_SECONDS
                )
                self.cache.set_health(
                    storage_nzb_id, [], ttl_seconds=dead_ttl, health_namespace=health_ns
                )

        if self._health_fn is not None:
            indices = self._health_fn(blob, nntp_servers)
            definitive = True
        else:
            indices, definitive = check_nzb_servers_detailed(
                blob,
                nntp_servers,
                timeout=self.config.health_timeout_seconds,
                alive_grace_seconds=0.55,
                soft_dead_grace_seconds=(1.0 if interactive else None),
                on_complete=_persist_health,
            )
        if indices:
            self.cache.set_health(storage_nzb_id, indices, health_namespace=health_ns)
            selected = tuple(
                nntp_servers[i] for i in indices if 0 <= i < len(nntp_servers)
            )
            return (selected or None), (None if blob_from_cache else blob)
        if definitive:
            _persist_health([], True)
        return None, None

    def _probe_release_media(
        self,
        storage_nzb_id: str,
        nntp_servers: tuple[str, ...],
        *,
        health_ns: str,
        blob: bytes | None = None,
        first_mid: str | None = None,
    ) -> dict[str, Any] | None:
        cached = self.cache.get_media_info(storage_nzb_id)
        if cached is not None:
            return cached
        if self._media_probe_fn is not None:
            if blob is None:
                blob = self.cache.get_nzb_blob(storage_nzb_id)
            if blob is None:
                return None
            try:
                info = self._media_probe_fn(blob, nntp_servers)
            except Exception:
                return None
        else:
            if first_mid is None:
                if blob is None:
                    blob = self.cache.get_nzb_blob(storage_nzb_id)
                if blob is None:
                    return None
                first_mid = extract_first_payload_message_id(blob)
            if not first_mid:
                return None
            try:
                info = probe_nzb_media(
                    blob or b"",
                    nntp_servers,
                    timeout=max(6.0, self.config.health_timeout_seconds * 2.0),
                    first_mid=first_mid,
                )
            except Exception:
                return None
        if info is not None:
            self.cache.set_media_info(storage_nzb_id, info)
            if info.get("streamable") is False:
                self.cache.set_health(
                    storage_nzb_id,
                    [],
                    ttl_seconds=HEALTH_DEAD_TTL_SECONDS,
                    health_namespace=health_ns,
                )
        return info

    def _schedule_media_probe(
        self, targets: list[tuple[str, tuple[str, ...], str | None, str]]
    ) -> None:
        if self._closed or not targets:
            return
        to_run: list[tuple[str, tuple[str, ...], str | None, str]] = []
        with self._prewarm_lock:
            if self._closed:
                return
            for storage_id, servers, first_mid, health_ns in targets:
                if servers and storage_id not in self._media_probe_inflight:
                    self._media_probe_inflight.add(storage_id)
                    to_run.append((storage_id, servers, first_mid, health_ns))
        if not to_run:
            return

        for storage_id, servers, first_mid, health_ns in to_run:
            def _worker(
                nid: str = storage_id,
                srvs: tuple[str, ...] = servers,
                mid: str | None = first_mid,
                hns: str = health_ns,
            ) -> None:
                try:
                    if not self._closed:
                        self._probe_release_media(nid, srvs, health_ns=hns, first_mid=mid)
                finally:
                    with self._prewarm_lock:
                        self._media_probe_inflight.discard(nid)

            try:
                self._media_probe_executor.submit(_worker)
            except RuntimeError:
                with self._prewarm_lock:
                    self._media_probe_inflight.discard(storage_id)

    def _schedule_next_episode_prewarm(
        self,
        imdb_id: str,
        season: int,
        next_episode: int,
        *,
        prefs: UserPreferences,
        is_byok: bool,
    ) -> None:
        if (
            self._closed
            or not self.config.prewarm_next_episode
            or season < 0
            or next_episode < 1
        ):
            return
        indexers = self._effective_indexers(prefs)
        idx_fp = self._indexers_fingerprint(indexers)
        next_id = f"{imdb_id}:{season}:{next_episode}"
        if self.cache.get_search(f"rawsearch1:{idx_fp}:series:{next_id}") is not None:
            return
        inflight_key = f"{idx_fp}:{next_id}"
        now = time.monotonic()
        with self._prewarm_lock:
            if self._closed or inflight_key in self._prewarm_inflight:
                return
            last = self._prewarm_recent.get(inflight_key)
            if last is not None and (now - last) < self._prewarm_ttl_seconds:
                return
            if len(self._prewarm_recent) > 256:
                cutoff = now - self._prewarm_ttl_seconds
                self._prewarm_recent = {
                    k: v for k, v in self._prewarm_recent.items() if v >= cutoff
                }
            self._prewarm_inflight.add(inflight_key)
            try:
                self._prewarm_executor.submit(
                    self._run_prewarm, next_id, inflight_key, prefs, is_byok
                )
            except RuntimeError:
                self._prewarm_inflight.discard(inflight_key)

    def _run_prewarm(
        self,
        next_id: str,
        inflight_key: str,
        prefs: UserPreferences,
        is_byok: bool,
    ) -> None:
        started = time.monotonic()
        try:
            if self._closed:
                return
            body, _ = self.get_streams(
                "series",
                next_id,
                prewarm=False,
                prefs=prefs,
                is_byok=is_byok,
            )
            log_event(
                self.logger,
                logging.INFO,
                "prewarm_completed",
                media_type="series",
                item_id=next_id,
                results=len(body.get("streams", [])),
                duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            )
        except Exception as exc:
            if not self._closed:
                log_event(
                    self.logger,
                    logging.WARNING,
                    "prewarm_failed",
                    media_type="series",
                    item_id=next_id,
                    error=type(exc).__name__,
                )
        finally:
            with self._prewarm_lock:
                self._prewarm_inflight.discard(inflight_key)
                self._prewarm_recent[inflight_key] = time.monotonic()

    @staticmethod
    def _serialize_releases(items: list[ReleaseItem]) -> list[dict[str, Any]]:
        return [
            {
                "nzb_id": item.nzb_id,
                "title": item.title,
                "size_bytes": item.size_bytes,
                "grabs": item.grabs,
                "password": item.password,
                "thumbs_up": item.thumbs_up,
                "thumbs_down": item.thumbs_down,
                "pub_timestamp": item.pub_timestamp,
                "indexer_id": item.indexer_id,
                "indexer_name": item.indexer_name,
                "password_reject_min": item.password_reject_min,
            }
            for item in items
        ]

    @staticmethod
    def _deserialize_releases(rows: list[dict[str, Any]]) -> list[ReleaseItem]:
        return [
            ReleaseItem(
                nzb_id=str(item["nzb_id"]),
                title=str(item["title"]),
                size_bytes=int(item.get("size_bytes", 0)),
                grabs=int(item.get("grabs", 0)),
                password=int(item.get("password", 0)),
                thumbs_up=int(item.get("thumbs_up", 0)),
                thumbs_down=int(item.get("thumbs_down", 0)),
                pub_timestamp=int(item.get("pub_timestamp", 0)),
                indexer_id=str(item.get("indexer_id", "")),
                indexer_name=str(item.get("indexer_name", "")),
                password_reject_min=int(item.get("password_reject_min", 2)),
            )
            for item in rows
        ]

    def _select_alive_stratified(
        self,
        releases: list[ReleaseItem],
        *,
        media_type: str,
        target_alive: int,
        prewarm: bool,
        prefs: UserPreferences,
        nntp_servers: tuple[str, ...],
        health_ns: str,
        indexers: tuple[IndexerConfig, ...],
        require_public: bool,
        media_title: str = "",
        hd_rescue_fn: Any = None,
    ) -> tuple[
        list[tuple[ReleaseItem, tuple[str, ...], dict[str, Any] | None]],
        list[tuple[str, tuple[str, ...], str | None, str]],
    ]:
        use_buckets = prefs.sort == "balanced"
        quotas = (
            bucket_quotas_for_target(media_type, target_alive)
            if use_buckets
            else {b: target_alive for b in HD_QUALITY_BUCKETS}
        )
        grouped = (
            group_into_quality_buckets(releases, media_type, prefs=prefs)
            if use_buckets
            else {
                "4k_top": list(releases),
                "4k_light": [],
                "1080_remux": [],
                "1080_good": [],
                "1080_light": [],
                "fallback": [],
            }
        )
        known_health = self.cache.get_health_many(
            [r.storage_nzb_id for r in releases], health_namespace=health_ns
        )
        queues: dict[str, deque[tuple[int, ReleaseItem]]] = {
            b: deque(enumerate(grouped[b])) for b in QUALITY_BUCKET_ORDER
        }
        next_rank: dict[str, int] = {b: len(grouped[b]) for b in QUALITY_BUCKET_ORDER}
        deferred_dups: dict[str, deque[tuple[int, ReleaseItem]]] = {
            b: deque() for b in QUALITY_BUCKET_ORDER
        }
        alive_by_bucket: dict[
            str, list[tuple[int, ReleaseItem, tuple[str, ...], dict[str, Any] | None, str | None]]
        ] = {b: [] for b in QUALITY_BUCKET_ORDER}
        inflight_per_bucket: dict[str, int] = {b: 0 for b in QUALITY_BUCKET_ORDER}
        alive_items: list[ReleaseItem] = []
        inflight_items: dict[Future[Any], tuple[str, int, ReleaseItem]] = {}

        fallback_cap = min(6, target_alive)
        max_checks = self.config.health_max_candidates
        active_executor = self._health_executor if prewarm else self._prewarm_health_executor
        checked_count = 0
        dead_count = 0
        hd_rescue_started = False
        hd_rescue_future: Future[list[ReleaseItem]] | None = None
        target_reached_at: float | None = None

        exclude_latino = prefs.excludes_latino()
        exclude_foreign = prefs.excludes_foreign_dubs()
        allowed_langs = tuple(dict.fromkeys(("en",) + prefs.priority_languages))

        def _cur_max_inflight() -> int:
            return 20 if dead_count >= 3 else 16

        def _maybe_start_hd_rescue() -> None:
            nonlocal hd_rescue_started, hd_rescue_future
            if hd_rescue_fn is None or hd_rescue_started or self._closed:
                return
            alive_hd = sum(len(alive_by_bucket[b]) for b in HD_QUALITY_BUCKETS)
            if alive_hd >= 3:
                return
            queued_hd = sum(len(queues[b]) for b in HD_QUALITY_BUCKETS)
            inflight_hd = sum(inflight_per_bucket[b] for b in HD_QUALITY_BUCKETS)
            should_trigger = (alive_hd + queued_hd + inflight_hd < 3) or (
                queued_hd == 0 and (inflight_hd == 0 or dead_count >= 2)
            )
            if not should_trigger:
                return
            hd_rescue_started = True
            try:
                hd_rescue_future = self._prewarm_executor.submit(hd_rescue_fn)
            except RuntimeError:
                hd_rescue_future = None

        def _ingest_hd_rescue_result(extra_items: list[ReleaseItem]) -> None:
            if not extra_items:
                return
            extra_health = self.cache.get_health_many(
                [it.storage_nzb_id for it in extra_items], health_namespace=health_ns
            )
            known_health.update(extra_health)
            for extra in extra_items:
                b = classify_quality_bucket(extra, media_type) if use_buckets else "4k_top"
                rank = next_rank[b]
                next_rank[b] += 1
                queues[b].append((rank, extra))

        def _check_candidate(
            bucket: str, local_rank: int, it: ReleaseItem
        ) -> tuple[
            str, int, ReleaseItem, tuple[str, ...] | None, dict[str, Any] | None, str | None
        ]:
            if self._closed:
                return (bucket, local_rank, it, None, None, None)
            sid = it.storage_nzb_id
            cached_idx = known_health.get(sid)
            working, mem_blob = self._check_release_servers(
                sid,
                nntp_servers=nntp_servers,
                health_ns=health_ns,
                indexers=indexers,
                require_public=require_public,
                pub_timestamp=it.pub_timestamp,
                interactive=prewarm,
                cached_idx=cached_idx,
            )
            if not working:
                return (bucket, local_rank, it, None, None, None)
            first_mid = extract_first_payload_message_id(mem_blob) if mem_blob is not None else None
            info = self.cache.get_media_info(sid) if prefs.media_probe else None
            if prefs.media_probe and info is None and not prewarm:
                info = self._probe_release_media(
                    sid, working, health_ns=health_ns, blob=mem_blob, first_mid=first_mid
                )
            if info is not None and info.get("streamable") is False:
                return (bucket, local_rank, it, None, info, None)
            if info is not None and exclude_latino:
                if is_latino_release(it.title, info, media_title=media_title):
                    return (bucket, local_rank, it, None, info, None)
            if mem_blob is not None:
                try:
                    self.cache.put_nzb_blob(sid, mem_blob)
                except OSError:
                    pass
            return (bucket, local_rank, it, working, info, first_mid)

        def _total_alive() -> int:
            return len(alive_items)

        def _pop_next_for_bucket(bucket: str) -> tuple[int, ReleaseItem] | None:
            q = queues[bucket]
            while q:
                rank, it = q.popleft()
                if any(are_duplicate_releases(it, existing) for existing in alive_items):
                    continue
                cached_idx = known_health.get(it.storage_nzb_id)
                if cached_idx is not None and not cached_idx:
                    continue
                if any(
                    are_duplicate_releases(it, pending_item)
                    for _, _, pending_item in inflight_items.values()
                ):
                    deferred_dups[bucket].append((rank, it))
                    continue
                return (rank, it)
            return None

        def _pick_next_task() -> tuple[str, int, ReleaseItem] | None:
            if checked_count >= max_checks:
                return None

            speculative_mult = 1 if dead_count == 0 else min(4, 1 + dead_count)

            def _try_hd() -> tuple[str, int, ReleaseItem] | None:
                for b in HD_QUALITY_BUCKETS:
                    need = quotas[b] - len(alive_by_bucket[b])
                    if need <= 0:
                        continue
                    cap_for_b = (
                        need
                        if dead_count == 0
                        else max(need * speculative_mult, 4 if dead_count >= 2 else need + 1)
                    )
                    if inflight_per_bucket[b] < cap_for_b:
                        popped = _pop_next_for_bucket(b)
                        if popped is not None:
                            return (b, popped[0], popped[1])
                if dead_count == 0 and len(inflight_items) < _cur_max_inflight():
                    for b in HD_QUALITY_BUCKETS:
                        if 0 < quotas[b] <= 2 and len(alive_by_bucket[b]) < quotas[b]:
                            if inflight_per_bucket[b] < quotas[b] + 1:
                                popped = _pop_next_for_bucket(b)
                                if popped is not None:
                                    return (b, popped[0], popped[1])
                hd_needed = target_alive - _total_alive()
                if hd_needed > 0 and (dead_count > 0 or len(inflight_items) < hd_needed):
                    for b in HD_QUALITY_BUCKETS:
                        popped = _pop_next_for_bucket(b)
                        if popped is not None:
                            return (b, popped[0], popped[1])
                return None

            picked = _try_hd()
            if picked is not None:
                return picked

            _maybe_start_hd_rescue()

            hd_alive = sum(len(alive_by_bucket[b]) for b in HD_QUALITY_BUCKETS)
            hd_inflight = sum(inflight_per_bucket[b] for b in HD_QUALITY_BUCKETS)
            hd_queues_empty = not any(queues[b] for b in HD_QUALITY_BUCKETS)
            fb_alive = len(alive_by_bucket["fallback"])
            fb_inflight = inflight_per_bucket["fallback"]
            if hd_alive + fb_alive < fallback_cap:
                if dead_count == 0:
                    if hd_alive + hd_inflight + fb_alive + fb_inflight < fallback_cap:
                        popped = _pop_next_for_bucket("fallback")
                        if popped is not None:
                            return ("fallback", popped[0], popped[1])
                elif (hd_alive + hd_inflight < fallback_cap) or (
                    hd_queues_empty and dead_count >= 3 and hd_alive < fallback_cap
                ):
                    fb_need = fallback_cap - hd_alive - fb_alive
                    fb_cap = max(
                        fb_need * speculative_mult,
                        _cur_max_inflight() if dead_count >= 3 else 4,
                    )
                    if fb_inflight < fb_cap:
                        popped = _pop_next_for_bucket("fallback")
                        if popped is not None:
                            return ("fallback", popped[0], popped[1])
            return None

        def _has_better_inflight() -> bool:
            for b, rank, _ in inflight_items.values():
                if b == "fallback":
                    continue
                if len(alive_by_bucket[b]) < quotas[b]:
                    return True
                if quotas[b] > 0 and len(alive_by_bucket[b]) >= quotas[b]:
                    worst_accepted = sorted(r for r, _, _, _, _ in alive_by_bucket[b])[
                        quotas[b] - 1
                    ]
                    if rank < worst_accepted:
                        return True
            return False

        def _refill_window() -> None:
            nonlocal checked_count
            _maybe_start_hd_rescue()
            while len(inflight_items) < _cur_max_inflight() and not self._closed:
                nxt = _pick_next_task()
                if nxt is None:
                    break
                b, rank, it = nxt
                checked_count += 1
                fut = active_executor.submit(_check_candidate, b, rank, it)
                inflight_items[fut] = (b, rank, it)
                inflight_per_bucket[b] += 1

        started_health = time.monotonic()
        _refill_window()

        while (inflight_items or hd_rescue_future is not None) and not self._closed:
            now = time.monotonic()
            elapsed = now - started_health
            total_ok = _total_alive()
            if total_ok >= target_alive:
                if target_reached_at is None:
                    target_reached_at = now
                if not _has_better_inflight():
                    break
                if prewarm:
                    grace_deadline = min(target_reached_at + 0.85, started_health + 3.2)
                    if now >= grace_deadline:
                        break
                    wait_timeout: float | None = max(0.05, grace_deadline - now)
                else:
                    wait_timeout = 2.0
            elif prewarm:
                if total_ok >= 6 and elapsed >= 4.5:
                    break
                if total_ok >= 3 and elapsed >= 6.5:
                    break
                if total_ok >= 1 and elapsed >= 8.5:
                    break
                if total_ok >= 6:
                    wait_timeout = max(0.05, 4.5 - elapsed)
                elif total_ok >= 3:
                    wait_timeout = max(0.05, 6.5 - elapsed)
                elif total_ok >= 1:
                    wait_timeout = max(0.05, 8.5 - elapsed)
                else:
                    wait_timeout = None
            else:
                wait_timeout = None

            wait_set: set[Future[Any]] = set(inflight_items)
            if hd_rescue_future is not None:
                wait_set.add(hd_rescue_future)
            done, _ = wait(wait_set, timeout=wait_timeout, return_when=FIRST_COMPLETED)
            if not done:
                break

            for fut in done:
                if fut is hd_rescue_future:
                    hd_rescue_future = None
                    try:
                        extra_items = fut.result() or []
                    except Exception:
                        extra_items = []
                    _ingest_hd_rescue_result(extra_items)
                    continue

                b, rank, orig_item = inflight_items.pop(fut)
                inflight_per_bucket[b] = max(0, inflight_per_bucket[b] - 1)
                try:
                    _, _, item, working_servers, media_info, first_mid = fut.result()
                except Exception:
                    working_servers = None
                    media_info = None
                    first_mid = None
                    item = orig_item

                if working_servers:
                    if not any(are_duplicate_releases(item, ex) for ex in alive_items):
                        alive_by_bucket[b].append(
                            (rank, item, working_servers, media_info, first_mid)
                        )
                        alive_items.append(item)
                else:
                    dead_count += 1
                    if deferred_dups[b]:
                        restored: list[tuple[int, ReleaseItem]] = []
                        kept: deque[tuple[int, ReleaseItem]] = deque()
                        while deferred_dups[b]:
                            drank, ditem = deferred_dups[b].popleft()
                            if are_duplicate_releases(ditem, item):
                                restored.append((drank, ditem))
                            else:
                                kept.append((drank, ditem))
                        deferred_dups[b] = kept
                        for entry in reversed(restored):
                            queues[b].appendleft(entry)

            if _total_alive() >= target_alive and not _has_better_inflight():
                break
            _refill_window()

        for fut in inflight_items:
            fut.cancel()
        if hd_rescue_future is not None:
            hd_rescue_future.cancel()

        chosen_by_bucket: dict[
            str, list[tuple[int, ReleaseItem, tuple[str, ...], dict[str, Any] | None, str | None]]
        ] = {b: [] for b in QUALITY_BUCKET_ORDER}
        chosen_items: list[ReleaseItem] = []

        def _is_clean_lang(
            entry: tuple[int, ReleaseItem, tuple[str, ...], dict[str, Any] | None, str | None],
        ) -> bool:
            if not exclude_foreign:
                return True
            _, it, _, minfo, _ = entry
            return not is_foreign_dub_release(
                it.title,
                minfo,
                media_title=media_title,
                allowed_languages=allowed_langs,
                exclude_latino=exclude_latino,
            )

        def _try_add(
            b: str,
            entry: tuple[int, ReleaseItem, tuple[str, ...], dict[str, Any] | None, str | None],
        ) -> bool:
            _, it, _, _, _ = entry
            if any(are_duplicate_releases(it, ex) for ex in chosen_items):
                return False
            chosen_by_bucket[b].append(entry)
            chosen_items.append(it)
            return True

        leftover_hd_clean: dict[
            str, list[tuple[int, ReleaseItem, tuple[str, ...], dict[str, Any] | None, str | None]]
        ] = {b: [] for b in HD_QUALITY_BUCKETS}
        leftover_hd_foreign: dict[
            str, list[tuple[int, ReleaseItem, tuple[str, ...], dict[str, Any] | None, str | None]]
        ] = {b: [] for b in HD_QUALITY_BUCKETS}
        for b in HD_QUALITY_BUCKETS:
            ordered = sorted(alive_by_bucket[b], key=lambda x: x[0])
            for entry in ordered:
                if not _is_clean_lang(entry):
                    leftover_hd_foreign[b].append(entry)
                    continue
                if len(chosen_by_bucket[b]) < quotas[b] and len(chosen_items) < target_alive:
                    _try_add(b, entry)
                else:
                    leftover_hd_clean[b].append(entry)

        if len(chosen_items) < target_alive:
            for b in HD_QUALITY_BUCKETS:
                for entry in leftover_hd_clean[b]:
                    if len(chosen_items) >= target_alive:
                        break
                    _try_add(b, entry)

        if len(chosen_items) < fallback_cap:
            for entry in sorted(alive_by_bucket["fallback"], key=lambda x: x[0]):
                if len(chosen_items) >= fallback_cap:
                    break
                if _is_clean_lang(entry):
                    _try_add("fallback", entry)

        if exclude_foreign:
            def _has_allowed_audio(
                entry: tuple[
                    int, ReleaseItem, tuple[str, ...], dict[str, Any] | None, str | None
                ],
            ) -> bool:
                _, _, _, minfo, _ = entry
                if not minfo:
                    return True
                audio_langs = [str(c).lower() for c in (minfo.get("audio_langs") or [])]
                return (not audio_langs) or any(c in allowed_langs for c in audio_langs)

            def _vo_sub_pref(
                entry: tuple[
                    int, ReleaseItem, tuple[str, ...], dict[str, Any] | None, str | None
                ],
            ) -> tuple[int, int]:
                rank, _, _, minfo, _ = entry
                subs = [str(c).lower() for c in ((minfo or {}).get("sub_langs") or [])]
                pref = len(allowed_langs) + 1
                for i, code in enumerate(allowed_langs):
                    if code in subs:
                        pref = i
                        break
                return (pref, rank)

            has_allowed_chosen = any(
                _has_allowed_audio(e)
                for b in QUALITY_BUCKET_ORDER
                for e in chosen_by_bucket[b]
            )
            is_foreign_vo_title = not has_allowed_chosen
            foreign_rescue_cap = (
                min(6, target_alive) if is_foreign_vo_title else min(4, target_alive)
            )
            if len(chosen_items) < foreign_rescue_cap:
                for b in HD_QUALITY_BUCKETS:
                    pool_entries = (
                        sorted(leftover_hd_foreign[b], key=_vo_sub_pref)
                        if is_foreign_vo_title
                        else leftover_hd_foreign[b]
                    )
                    for entry in pool_entries:
                        if len(chosen_items) >= foreign_rescue_cap:
                            break
                        if is_foreign_vo_title or _has_allowed_audio(entry):
                            _try_add(b, entry)
                if len(chosen_items) < foreign_rescue_cap:
                    fb_foreign = [
                        e for e in alive_by_bucket["fallback"] if not _is_clean_lang(e)
                    ]
                    fb_ordered = (
                        sorted(fb_foreign, key=_vo_sub_pref)
                        if is_foreign_vo_title
                        else sorted(fb_foreign, key=lambda x: x[0])
                    )
                    for entry in fb_ordered:
                        if len(chosen_items) >= foreign_rescue_cap:
                            break
                        if is_foreign_vo_title or _has_allowed_audio(entry):
                            _try_add("fallback", entry)

        selected_entries: list[
            tuple[int, int, ReleaseItem, tuple[str, ...], dict[str, Any] | None, str | None]
        ] = []
        for b_idx, b in enumerate(QUALITY_BUCKET_ORDER):
            for rank, item, working_servers, media_info, first_mid in sorted(
                chosen_by_bucket[b], key=lambda x: x[0]
            ):
                selected_entries.append(
                    (b_idx, rank, item, working_servers, media_info, first_mid)
                )

        if prefs.lang_first and prefs.priority_languages:
            # Place priority languages first in exact selected order (using both
            # title tags and probed EBML/MP4 audio tracks), then remaining streams by quality.
            selected_entries.sort(
                key=lambda row: (
                    -language_preference_score(
                        row[2].title, prefs.priority_languages, media_info=row[4]
                    ),
                    row[0],
                    row[1],
                )
            )

        selected_rows: list[tuple[ReleaseItem, tuple[str, ...], dict[str, Any] | None]] = []
        pending_media_probes: list[tuple[str, tuple[str, ...], str | None, str]] = []
        for _, _, item, working_servers, media_info, first_mid in selected_entries:
            if prefs.media_probe and media_info is None and prewarm:
                pending_media_probes.append(
                    (item.storage_nzb_id, working_servers, first_mid, health_ns)
                )
            selected_rows.append((item, working_servers, media_info))
        return selected_rows, pending_media_probes

    def _fetch_raw_releases(
        self,
        media_type: str,
        raw_id: str,
        imdb_id: str,
        season: int,
        episode: int,
        *,
        indexers: tuple[IndexerConfig, ...],
        require_public: bool,
        search_ttl_seconds: int | None,
    ) -> tuple[list[ReleaseItem], bool]:
        idx_fp = self._indexers_fingerprint(indexers)
        search_key = f"rawsearch1:{idx_fp}:{media_type}:{raw_id}"
        cached_raw = self.cache.get_search(search_key)
        if cached_raw is not None:
            return self._deserialize_releases(cached_raw), True

        def fetch_search() -> list[ReleaseItem]:
            again = self.cache.get_search(search_key)
            if again is not None:
                return self._deserialize_releases(again)
            if media_type == "movie":
                by_imdb_fn = getattr(self.client, "search_movie_by_imdb", None)
                by_title_fn = getattr(self.client, "search_movie_by_title", None)
                if callable(by_imdb_fn) and callable(by_title_fn) and not self._closed:
                    meta_fut = self._prewarm_executor.submit(
                        self._get_cinemeta_meta, "movie", imdb_id
                    )
                    try:
                        found = by_imdb_fn(
                            imdb_id, indexers=indexers, require_public=require_public
                        )
                    except TypeError:
                        found = by_imdb_fn(imdb_id)
                    meta = meta_fut.result()
                    if not found and meta is not None and meta.title:
                        try:
                            found = by_title_fn(
                                meta, indexers=indexers, require_public=require_public
                            )
                        except TypeError:
                            found = by_title_fn(meta)
                else:
                    meta = self._get_cinemeta_meta("movie", imdb_id)
                    try:
                        found = self.client.search_movie(
                            imdb_id, meta, indexers=indexers, require_public=require_public
                        )
                    except TypeError:
                        found = self.client.search_movie(imdb_id, meta)
            else:
                meta = self._get_cinemeta_meta(media_type, imdb_id)
                try:
                    found = self.client.search_series(
                        season,
                        episode,
                        meta,
                        imdb_id=imdb_id,
                        indexers=indexers,
                        require_public=require_public,
                    )
                except TypeError:
                    found = self.client.search_series(season, episode, meta)

            ttl = (
                search_ttl_seconds
                if search_ttl_seconds is not None
                else SEARCH_TTL_SECONDS
            )
            self.cache.set_search(
                search_key,
                self._serialize_releases(found),
                ttl_seconds=ttl,
            )
            return found

        return self.singleflight.do(search_key, fetch_search), False

    def get_streams(
        self,
        media_type: str,
        raw_id: str,
        *,
        prewarm: bool = True,
        search_ttl_seconds: int | None = None,
        prefs: UserPreferences | None = None,
        is_byok: bool = False,
        nzb_base_prefix: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        active_prefs = prefs if prefs is not None else self.config.default_preferences
        indexers = self._effective_indexers(active_prefs)
        if not indexers:
            raise UpstreamError("no indexers configured")
        nntp_servers = self._effective_nntp_servers(active_prefs)
        require_public = is_byok and self.config.public_mode and not self.config.allow_private_indexers
        if require_public:
            try:
                self._validate_dynamic_hosts(active_prefs)
            except ConfigParseError as exc:
                raise UpstreamError(str(exc)) from exc

        if media_type == "movie":
            imdb_id = raw_id
            season = 0
            episode = 0
        else:
            imdb_id, season_s, episode_s = raw_id.split(":")
            season = int(season_s)
            episode = int(episode_s)

        raw_releases, cache_hit = self._fetch_raw_releases(
            media_type,
            raw_id,
            imdb_id,
            season,
            episode,
            indexers=indexers,
            require_public=require_public,
            search_ttl_seconds=search_ttl_seconds,
        )

        cached_meta = self.cache.get_cinemeta(f"cinemeta:{media_type}:{imdb_id}")
        media_title = (
            str(cached_meta.get("title") or "").strip() if isinstance(cached_meta, dict) else ""
        )
        releases = rank_releases(
            raw_releases,
            media_type,
            max_results=self.config.max_results,
            media_title=media_title,
            prefs=active_prefs,
        )

        default_idx_name = indexers[0].name if indexers else "NZB"
        url_prefix = (
            nzb_base_prefix.rstrip("/")
            if nzb_base_prefix
            else f"{self.config.public_base_url}/{self.config.access_token}"
        )

        include_servers = self._effective_include_servers(
            active_prefs, nntp_servers, is_byok=is_byok
        )
        do_health = self._effective_health_check(
            active_prefs, nntp_servers, is_byok=is_byok
        ) and (include_servers or is_byok)
        streams: list[dict[str, Any]] = []

        if do_health:
            health_ns = health_provider_fingerprint(nntp_servers)
            requested_limit = active_prefs.max_results
            if active_prefs.sort == "balanced":
                default_cap = 12 if media_type == "movie" else 11
                target_alive = min(
                    self.config.health_target_alive,
                    requested_limit if requested_limit != 12 else default_cap,
                )
            else:
                target_alive = min(20, max(1, requested_limit))

            idx_fp = self._indexers_fingerprint(indexers)
            search_key = f"rawsearch1:{idx_fp}:{media_type}:{raw_id}"
            hd_rescue_fn = None
            if media_type == "series":
                rescue_key = f"textrescue:{idx_fp}:{raw_id}"

                def _series_hd_rescue() -> list[ReleaseItem]:
                    if self.cache.get_cinemeta(rescue_key) is not None:
                        return []
                    meta = self._get_cinemeta_meta("series", imdb_id)
                    if meta is None or not meta.tvdb_id or not meta.title:
                        return []
                    ttl = (
                        search_ttl_seconds
                        if search_ttl_seconds is not None
                        else SEARCH_TTL_SECONDS
                    )
                    self.cache.set_cinemeta(rescue_key, {"done": 1}, ttl_seconds=ttl)
                    try:
                        text_fn = getattr(self.client, "search_series_text", None)
                        if not callable(text_fn):
                            return []
                        try:
                            extra = text_fn(
                                season,
                                episode,
                                meta,
                                indexers=indexers,
                                require_public=require_public,
                            )
                        except TypeError:
                            extra = text_fn(season, episode, meta)
                    except UpstreamError:
                        return []
                    existing_ids = {r.storage_nzb_id for r in raw_releases}
                    new_extra = [it for it in extra if it.storage_nzb_id not in existing_ids]
                    if not new_extra:
                        return []
                    merged_raw = raw_releases + new_extra
                    self.cache.set_search(
                        search_key,
                        self._serialize_releases(merged_raw),
                        ttl_seconds=ttl,
                    )
                    return rank_releases(
                        new_extra,
                        "series",
                        max_results=self.config.max_results,
                        media_title=media_title or meta.title,
                        prefs=active_prefs,
                    )

                hd_rescue_fn = _series_hd_rescue

            selected_rows, pending_media_probes = self._select_alive_stratified(
                releases,
                media_type=media_type,
                target_alive=target_alive,
                prewarm=prewarm,
                prefs=active_prefs,
                nntp_servers=nntp_servers,
                health_ns=health_ns,
                indexers=indexers,
                require_public=require_public,
                media_title=media_title,
                hd_rescue_fn=hd_rescue_fn,
            )

            handles = self.cache.issue_handles(
                [(it.storage_nzb_id, it.title) for it, _, _ in selected_rows]
            )
            for item, working_servers, media_info in selected_rows:
                handle = handles[item.storage_nzb_id]
                nzb_url = f"{url_prefix}/nzb/{handle}.nzb"
                streams.append(
                    build_stream_object(
                        item,
                        media_type=media_type,
                        nzb_url=nzb_url,
                        include_servers=include_servers,
                        nntp_servers=working_servers,
                        media_title=media_title,
                        imdb_id=imdb_id,
                        season=season,
                        episode=episode,
                        verified=True,
                        media_info=media_info,
                        prefs=active_prefs,
                        default_indexer_name=default_idx_name,
                    )
                )
            if pending_media_probes and prewarm:
                self._schedule_media_probe(pending_media_probes)
            if prewarm and media_type == "series" and streams:
                self._schedule_next_episode_prewarm(
                    imdb_id, season, episode + 1, prefs=active_prefs, is_byok=is_byok
                )
            return {"streams": streams}, cache_hit

        no_health_limit = (
            min(self.config.max_results, active_prefs.max_results)
            if active_prefs.max_results != 12 or is_byok
            else self.config.max_results
        )
        limited = releases[:no_health_limit]
        handles = self.cache.issue_handles([(it.storage_nzb_id, it.title) for it in limited])
        for item in limited:
            handle = handles[item.storage_nzb_id]
            nzb_url = f"{url_prefix}/nzb/{handle}.nzb"
            streams.append(
                build_stream_object(
                    item,
                    media_type=media_type,
                    nzb_url=nzb_url,
                    include_servers=include_servers,
                    nntp_servers=nntp_servers,
                    media_title=media_title,
                    imdb_id=imdb_id,
                    season=season,
                    episode=episode,
                    verified=False,
                    prefs=active_prefs,
                    default_indexer_name=default_idx_name,
                )
            )
        if prewarm and media_type == "series" and streams:
            self._schedule_next_episode_prewarm(
                imdb_id, season, episode + 1, prefs=active_prefs, is_byok=is_byok
            )
        return {"streams": streams}, cache_hit

    def get_nzb(
        self,
        handle: str,
        *,
        prefs: UserPreferences | None = None,
        is_byok: bool = False,
    ) -> tuple[bytes | None, bool]:
        record = self.cache.resolve_handle(handle)
        if record is None:
            return None, False

        cached_blob = self.cache.get_nzb_blob(record.nzb_id)
        if cached_blob is not None:
            return cached_blob, True

        active_prefs = prefs if prefs is not None else self.config.default_preferences
        indexers = self._effective_indexers(active_prefs)
        require_public = is_byok and self.config.public_mode and not self.config.allow_private_indexers
        if require_public:
            try:
                self._validate_dynamic_hosts(active_prefs)
            except ConfigParseError as exc:
                raise UpstreamError(str(exc)) from exc

        def fetch_blob() -> bytes:
            again = self.cache.get_nzb_blob(record.nzb_id)
            if again is not None:
                return again
            blob = self._download_nzb_with_indexers(
                record.nzb_id, indexers, require_public=require_public
            )
            self.cache.put_nzb_blob(record.nzb_id, blob)
            return blob

        blob = self.singleflight.do(f"nzb:{record.nzb_id}", fetch_blob)
        return blob, False

    def test_indexer_connection(self, raw_url: str, apikey: str, name: str = "") -> tuple[bool, str]:
        self._test_rate_limiter.acquire()
        try:
            idx = IndexerConfig.from_dict(
                {"url": raw_url, "apikey": apikey, "name": name},
                allow_http=self.config.allow_insecure_urls,
            )
            require_public = self.config.public_mode and not self.config.allow_private_indexers
            if require_public:
                parsed = urllib.parse.urlsplit(idx.base_url)
                if parsed.hostname:
                    validate_public_host(parsed.hostname, allow_private=False)
        except ConfigParseError as exc:
            return False, str(exc)
        return self.client.test_indexer(idx, require_public=require_public)

    def test_nntp_connection(self, raw_nntp: str) -> tuple[bool, str]:
        self._test_rate_limiter.acquire()
        try:
            validated = validate_nntp_url(raw_nntp)
            if self.config.public_mode and not self.config.allow_private_indexers:
                parsed = urllib.parse.urlsplit(validated)
                if parsed.hostname:
                    validate_public_host(parsed.hostname, allow_private=False)
        except ConfigParseError as exc:
            return False, str(exc)
        return test_nntp_server(validated, timeout=min(6.0, self.config.health_timeout_seconds))

    def close(self) -> None:
        with self._prewarm_lock:
            self._closed = True
        self._health_executor.shutdown(wait=True, cancel_futures=True)
        self._prewarm_health_executor.shutdown(wait=True, cancel_futures=True)
        self._media_probe_executor.shutdown(wait=True, cancel_futures=True)
        self._prewarm_executor.shutdown(wait=True, cancel_futures=True)
        close_client = getattr(self.client, "close", None)
        if callable(close_client):
            close_client()
        self.cache.close()


class _AddonHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        app: AddonApplication,
    ) -> None:
        self.app = app
        super().__init__(server_address, handler_cls)


def _decode_segment_strict(raw_segment: str) -> str | None:
    lowered = raw_segment.lower()
    if "%2f" in lowered or "%5c" in lowered or "%00" in lowered or "\\" in raw_segment:
        return None
    decoded = urllib.parse.unquote(raw_segment)
    if "/" in decoded or "\\" in decoded or "\x00" in decoded or ".." in decoded:
        return None
    return decoded


class AddonRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _AddonHTTPServer

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(30.0)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _request_public_base_url(self, app: AddonApplication) -> str:
        if not app.config.public_mode or app.config.public_base_url != DEFAULT_PUBLIC_BASE_URL:
            return app.config.public_base_url
        host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "").strip()
        if host and "/" not in host and " " not in host:
            proto = (self.headers.get("X-Forwarded-Proto") or "http").strip().lower()
            if proto not in ("http", "https"):
                proto = "http"
            return f"{proto}://{host}"
        return app.config.public_base_url

    def _send_empty(self, status: int, *, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        head_only: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        if not head_only:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                return

    def _send_configure_page(
        self,
        app: AddonApplication,
        *,
        private_mode: bool,
        token_prefix: str,
        prefs: UserPreferences,
        head_only: bool,
    ) -> None:
        html_str = render_configure_html(
            addon_name=app.config.addon_name,
            public_base_url=self._request_public_base_url(app),
            private_mode=private_mode,
            token_prefix=token_prefix,
            initial_prefs=prefs,
            server_has_nntp=bool(app.config.nntp_servers),
            server_health_default=app.config.health_check,
            server_include_servers_default=app.config.include_servers,
            server_indexers_names=tuple(idx.name for idx in app._server_indexers),
        )
        self._send_bytes(
            HTTPStatus.OK,
            "text/html; charset=utf-8",
            html_str.encode("utf-8"),
            head_only=head_only,
        )

    def _dispatch_addon_subpath(
        self,
        app: AddonApplication,
        subparts: list[str],
        *,
        prefs: UserPreferences,
        is_byok: bool,
        nzb_base_prefix: str,
        token_prefix: str,
        head_only: bool,
        extra: dict[str, Any],
    ) -> tuple[str, HTTPStatus]:
        if subparts == ["configure"]:
            self._send_configure_page(
                app,
                private_mode=not is_byok,
                token_prefix=token_prefix,
                prefs=prefs,
                head_only=head_only,
            )
            return "configure", HTTPStatus.OK

        if subparts == ["manifest.json"]:
            has_idx = bool(app._effective_indexers(prefs))
            manifest = app.get_manifest(configured=has_idx, prefs=prefs)
            body = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
            self._send_bytes(
                HTTPStatus.OK,
                "application/json; charset=utf-8",
                body,
                head_only=head_only,
            )
            return "manifest", HTTPStatus.OK

        if (
            len(subparts) == 3
            and subparts[0] == "stream"
            and subparts[1] in ("movie", "series")
            and subparts[2].endswith(".json")
        ):
            media_type = subparts[1]
            decoded_id = _decode_segment_strict(subparts[2][:-5])
            if decoded_id is None:
                self._send_empty(HTTPStatus.NOT_FOUND)
                return "stream", HTTPStatus.NOT_FOUND
            if media_type == "movie" and not MOVIE_ID_RE.fullmatch(decoded_id):
                self._send_empty(HTTPStatus.NOT_FOUND)
                return "stream", HTTPStatus.NOT_FOUND
            if media_type == "series" and not SERIES_ID_RE.fullmatch(decoded_id):
                self._send_empty(HTTPStatus.NOT_FOUND)
                return "stream", HTTPStatus.NOT_FOUND

            extra["media_type"] = media_type
            extra["item_id"] = decoded_id
            is_prewarm = (self.headers.get("X-NZB-Prewarm") or "").strip().lower() in (
                "1",
                "true",
                "yes",
            )
            prewarm_ttl: int | None = None
            if is_prewarm:
                extra["prewarm_request"] = True
                raw_ttl = (self.headers.get("X-NZB-Prewarm-Ttl") or "").strip()
                if raw_ttl:
                    try:
                        parsed_ttl = int(raw_ttl)
                    except ValueError:
                        parsed_ttl = SEARCH_TTL_SECONDS
                    prewarm_ttl = max(
                        SEARCH_TTL_SECONDS,
                        min(MAX_PREWARM_SEARCH_TTL_SECONDS, parsed_ttl),
                    )
            try:
                payload, cache_hit = app.get_streams(
                    media_type,
                    decoded_id,
                    prewarm=not is_prewarm,
                    search_ttl_seconds=prewarm_ttl,
                    prefs=prefs,
                    is_byok=is_byok,
                    nzb_base_prefix=nzb_base_prefix,
                )
            except UpstreamError as exc:
                extra["error"] = str(exc)
                self._send_empty(HTTPStatus.BAD_GATEWAY)
                return "stream", HTTPStatus.BAD_GATEWAY

            extra["cache_hit"] = cache_hit
            extra["results"] = len(payload.get("streams", []))
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self._send_bytes(
                HTTPStatus.OK,
                "application/json; charset=utf-8",
                body,
                head_only=head_only,
                extra_headers={"X-NZB-Cache": "hit" if cache_hit else "miss"},
            )
            return "stream", HTTPStatus.OK

        if len(subparts) == 2 and subparts[0] == "nzb" and subparts[1].endswith(".nzb"):
            handle = subparts[1][:-4]
            if not HANDLE_RE.fullmatch(handle):
                self._send_empty(HTTPStatus.NOT_FOUND)
                return "nzb", HTTPStatus.NOT_FOUND
            try:
                blob, cache_hit = app.get_nzb(handle, prefs=prefs, is_byok=is_byok)
            except (RedirectBlockedError, PayloadTooLargeError, InvalidNzbError, UpstreamError) as exc:
                extra["error"] = str(exc)
                self._send_empty(HTTPStatus.BAD_GATEWAY)
                return "nzb", HTTPStatus.BAD_GATEWAY

            if blob is None:
                self._send_empty(HTTPStatus.NOT_FOUND)
                return "nzb", HTTPStatus.NOT_FOUND

            extra["cache_hit"] = cache_hit
            extra["bytes"] = len(blob)
            self._send_bytes(
                HTTPStatus.OK,
                "application/x-nzb; charset=utf-8",
                blob,
                head_only=head_only,
            )
            return "nzb", HTTPStatus.OK

        self._send_empty(HTTPStatus.NOT_FOUND)
        return "not_found", HTTPStatus.NOT_FOUND

    def _handle_request(self, *, head_only: bool) -> None:
        started = time.monotonic()
        app = self.server.app
        route_label = "unauthenticated"
        status_code = HTTPStatus.NOT_FOUND
        extra: dict[str, Any] = {}

        try:
            path = urllib.parse.urlsplit(self.path).path
            if not path.startswith("/"):
                self._send_empty(HTTPStatus.NOT_FOUND)
                return

            parts = path.split("/")
            # parts[0] == ""
            base_url = self._request_public_base_url(app)

            # 1. Private token-authenticated routes: /<token>/... and /<token>/<prefs>/...
            if len(parts) >= 3 and app.verify_token(parts[1]):
                token = parts[1]
                rest = parts[2:]
                if rest == [""]:
                    route_label = "redirect_configure"
                    status_code = HTTPStatus.FOUND
                    self._send_empty(
                        status_code, extra_headers={"Location": f"/{token}/configure"}
                    )
                    return

                # Check if rest starts directly with a known route or with a URL prefs segment
                if rest[0] in ("manifest.json", "configure", "stream", "nzb"):
                    prefs = app.config.default_preferences
                    subparts = rest
                    nzb_prefix = f"{base_url}/{token}"
                else:
                    if len(rest) < 2:
                        self._send_empty(HTTPStatus.NOT_FOUND)
                        return
                    raw_cfg = _decode_segment_strict(rest[0])
                    if raw_cfg is None:
                        self._send_empty(HTTPStatus.NOT_FOUND)
                        return
                    try:
                        prefs = parse_config_segment(
                            raw_cfg,
                            allow_credentials=False,
                            base_prefs=app.config.default_preferences,
                        )
                    except ConfigParseError:
                        route_label = "bad_config"
                        status_code = HTTPStatus.BAD_REQUEST
                        self._send_empty(status_code)
                        return
                    subparts = rest[1:]
                    nzb_prefix = f"{base_url}/{token}"

                route_label, status_code = self._dispatch_addon_subpath(
                    app,
                    subparts,
                    prefs=prefs,
                    is_byok=False,
                    nzb_base_prefix=nzb_prefix,
                    token_prefix=token,
                    head_only=head_only,
                    extra=extra,
                )
                return

            # 2. Public configurable BYOK mode (only when public_mode=True)
            if not app.config.public_mode:
                self._send_empty(HTTPStatus.NOT_FOUND)
                return

            if path in ("/", ""):
                route_label = "redirect_configure"
                status_code = HTTPStatus.FOUND
                self._send_empty(status_code, extra_headers={"Location": "/configure"})
                return

            if path == "/configure":
                route_label = "configure"
                status_code = HTTPStatus.OK
                self._send_configure_page(
                    app,
                    private_mode=False,
                    token_prefix="",
                    prefs=app.config.default_preferences,
                    head_only=head_only,
                )
                return

            if path == "/manifest.json":
                route_label = "manifest"
                status_code = HTTPStatus.OK
                has_server_idx = bool(app._server_indexers)
                manifest = app.get_manifest(configured=has_server_idx)
                body = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
                self._send_bytes(
                    status_code,
                    "application/json; charset=utf-8",
                    body,
                    head_only=head_only,
                )
                return

            # /<config>/manifest.json | /<config>/configure | /<config>/stream/... | /<config>/nzb/...
            if len(parts) >= 3 and parts[1]:
                raw_cfg = _decode_segment_strict(parts[1])
                if raw_cfg is None:
                    self._send_empty(HTTPStatus.NOT_FOUND)
                    return
                try:
                    prefs = parse_config_segment(
                        raw_cfg,
                        allow_credentials=True,
                        allow_insecure_urls=app.config.allow_insecure_urls,
                        base_prefs=app.config.default_preferences,
                    )
                except ConfigParseError:
                    route_label = "bad_config"
                    status_code = HTTPStatus.BAD_REQUEST
                    self._send_empty(status_code)
                    return

                subparts = parts[2:]
                nzb_prefix = f"{base_url}/{parts[1]}"
                route_label, status_code = self._dispatch_addon_subpath(
                    app,
                    subparts,
                    prefs=prefs,
                    is_byok=True,
                    nzb_base_prefix=nzb_prefix,
                    token_prefix="",
                    head_only=head_only,
                    extra=extra,
                )
                return

            route_label = "not_found"
            self._send_empty(HTTPStatus.NOT_FOUND)
        finally:
            duration_ms = round((time.monotonic() - started) * 1000.0, 2)
            log_event(
                app.logger,
                logging.INFO,
                "http_request",
                method="HEAD" if head_only else self.command,
                route=route_label,
                status=int(status_code),
                duration_ms=duration_ms,
                **extra,
            )

    def do_GET(self) -> None:  # noqa: N802
        self._handle_request(head_only=False)

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle_request(head_only=True)

    def do_POST(self) -> None:  # noqa: N802
        started = time.monotonic()
        app = self.server.app
        path = urllib.parse.urlsplit(self.path).path
        if not app.config.public_mode or path not in ("/api/test-indexer", "/api/test-nntp"):
            self._reject_method()
            return
        route_label = "test_indexer" if path == "/api/test-indexer" else "test_nntp"
        status_code = HTTPStatus.BAD_REQUEST
        try:
            raw_len = (self.headers.get("Content-Length") or "").strip()
            try:
                content_len = int(raw_len)
            except ValueError:
                content_len = -1
            if content_len <= 0 or content_len > 4096:
                self._send_bytes(
                    HTTPStatus.BAD_REQUEST,
                    "application/json; charset=utf-8",
                    b'{"ok":false,"message":"Invalid request payload"}',
                )
                return
            raw_body = self.rfile.read(content_len)
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_bytes(
                    HTTPStatus.BAD_REQUEST,
                    "application/json; charset=utf-8",
                    b'{"ok":false,"message":"Invalid JSON"}',
                )
                return
            if not isinstance(payload, dict):
                self._send_bytes(
                    HTTPStatus.BAD_REQUEST,
                    "application/json; charset=utf-8",
                    b'{"ok":false,"message":"Expected JSON object"}',
                )
                return

            if path == "/api/test-indexer":
                ok, msg = app.test_indexer_connection(
                    str(payload.get("url") or ""),
                    str(payload.get("apikey") or ""),
                    str(payload.get("name") or ""),
                )
            else:
                ok, msg = app.test_nntp_connection(str(payload.get("url") or ""))

            status_code = HTTPStatus.OK
            resp_body = json.dumps({"ok": ok, "message": msg}, separators=(",", ":")).encode("utf-8")
            self._send_bytes(status_code, "application/json; charset=utf-8", resp_body)
        finally:
            log_event(
                app.logger,
                logging.INFO,
                "http_request",
                method="POST",
                route=route_label,
                status=int(status_code),
                duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            )

    def _reject_method(self) -> None:
        self._send_empty(HTTPStatus.NOT_FOUND)
        log_event(
            self.server.app.logger,
            logging.INFO,
            "http_request",
            method=self.command,
            route="method_rejected",
            status=int(HTTPStatus.NOT_FOUND),
        )

    do_PUT = _reject_method
    do_DELETE = _reject_method
    do_PATCH = _reject_method
    do_OPTIONS = _reject_method


class HealthRequestHandler(BaseHTTPRequestHandler):
    """Internal-only healthcheck handler bound on a separate loopback port."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _has_proxy_header(self) -> bool:
        return any(self.headers.get(name) is not None for name in _CLOUDFLARE_OR_PROXY_HEADERS)

    def _serve(self, *, head_only: bool) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path != "/healthz" or self._has_proxy_header():
            self.send_response(HTTPStatus.NOT_FOUND)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b'{"status":"ok"}'
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if not head_only:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                return

    def do_GET(self) -> None:  # noqa: N802
        self._serve(head_only=False)

    def do_HEAD(self) -> None:  # noqa: N802
        self._serve(head_only=True)

    def _reject_method(self) -> None:
        self.send_response(HTTPStatus.NOT_FOUND)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_POST = _reject_method
    do_PUT = _reject_method
    do_DELETE = _reject_method
    do_PATCH = _reject_method
    do_OPTIONS = _reject_method


def create_http_server(
    app: AddonApplication,
    host: str | None = None,
    port: int | None = None,
) -> _AddonHTTPServer:
    bind_host = host if host is not None else app.config.bind_host
    bind_port = port if port is not None else app.config.bind_port
    return _AddonHTTPServer((bind_host, bind_port), AddonRequestHandler, app)


def create_health_server(
    host: str,
    port: int,
) -> ThreadingHTTPServer:
    class _HealthServer(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    return _HealthServer((host, port), HealthRequestHandler)


def serve_forever(app: AddonApplication) -> None:
    server = create_http_server(app)
    health_server: ThreadingHTTPServer | None = None
    health_thread: threading.Thread | None = None

    if app.config.health_port > 0:
        health_server = create_health_server(app.config.bind_host, app.config.health_port)
        health_thread = threading.Thread(
            target=health_server.serve_forever,
            name="nzb-addon-health",
            daemon=True,
        )
        health_thread.start()

    log_event(
        app.logger,
        logging.INFO,
        "server_started",
        bind_host=app.config.bind_host,
        bind_port=app.config.bind_port,
        health_port=app.config.health_port,
        public_mode=app.config.public_mode,
        indexers=len(app._server_indexers),
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
        if health_server is not None:
            health_server.shutdown()
            health_server.server_close()
        if health_thread is not None:
            health_thread.join(timeout=2.0)
        app.close()
