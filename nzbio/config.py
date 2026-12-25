"""Configuration loader and strict validation for nzbio."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .preferences import (
    IndexerConfig,
    UserPreferences,
    parse_config_segment,
    validate_nntp_url,
)

DEFAULT_PUBLIC_BASE_URL = "https://addon.example.test"
DEFAULT_NZBGEEK_BASE_URL = "https://api.nzbgeek.info"
DEFAULT_CINEMETA_BASE_URL = "https://v3-cinemeta.strem.io"
DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_BIND_PORT = 8390
DEFAULT_HEALTH_PORT = 0
DEFAULT_MAX_RESULTS = 120
DEFAULT_MAX_NZB_BYTES = 20 * 1024 * 1024
DEFAULT_MAX_CACHE_BLOB_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_ADDON_ID = "org.nzbio.addon"
DEFAULT_ADDON_NAME = "NZBio"

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_NNTP_SCHEME_RE = re.compile(r"^nntps?://", re.IGNORECASE)


def _validate_base_url(raw: str, field_name: str, allow_http: bool = False) -> str:
    value = raw.strip().rstrip("/")
    parsed = urlsplit(value)
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if parsed.scheme not in allowed_schemes or not parsed.netloc:
        raise ValueError(f"{field_name} must be a valid {'/'.join(allowed_schemes)} URL")
    if parsed.query or parsed.fragment:
        raise ValueError(f"{field_name} must not include query or fragment")
    return value


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class AddonConfig:
    access_token: str = ""
    nzbgeek_apikey: str = ""
    public_base_url: str = DEFAULT_PUBLIC_BASE_URL
    include_servers: bool = False
    nntp_servers: tuple[str, ...] = field(default_factory=tuple)
    nzbgeek_base_url: str = DEFAULT_NZBGEEK_BASE_URL
    cinemeta_base_url: str = DEFAULT_CINEMETA_BASE_URL
    bind_host: str = DEFAULT_BIND_HOST
    bind_port: int = DEFAULT_BIND_PORT
    health_port: int = DEFAULT_HEALTH_PORT
    cache_dir: Path = Path("/var/cache/nzbio")
    max_results: int = DEFAULT_MAX_RESULTS
    max_nzb_bytes: int = DEFAULT_MAX_NZB_BYTES
    max_cache_blob_bytes: int = DEFAULT_MAX_CACHE_BLOB_BYTES
    request_timeout_seconds: float = 12.0
    rate_limit_per_second: float = 2.5
    rate_limit_burst: int = 6
    health_check: bool = False
    health_max_candidates: int = 60
    health_target_alive: int = 12
    health_timeout_seconds: float = 6.0
    prewarm_next_episode: bool = True
    # Multi-indexer & Torrentio-style configurable mode settings
    indexers: tuple[IndexerConfig, ...] = field(default_factory=tuple)
    public_mode: bool = False
    allow_private_indexers: bool = False
    allow_insecure_urls: bool = False
    addon_id: str = DEFAULT_ADDON_ID
    addon_name: str = DEFAULT_ADDON_NAME
    default_preferences: UserPreferences = field(default_factory=UserPreferences)

    def resolved_indexers(self) -> tuple[IndexerConfig, ...]:
        """Return configured indexers, synthesising legacy NZBGeek config when indexers is empty."""
        if self.indexers:
            return self.indexers
        if self.nzbgeek_apikey:
            return (
                IndexerConfig(
                    id="default",
                    name="NZBGeek",
                    base_url=self.nzbgeek_base_url,
                    apikey=self.nzbgeek_apikey,
                    limit=500,
                    rate_limit_per_second=self.rate_limit_per_second,
                    rate_limit_burst=self.rate_limit_burst,
                    password_reject_min=2,
                ),
            )
        return ()

    def secrets_for_redaction(self) -> tuple[str, ...]:
        values: list[str] = []
        if self.access_token:
            values.append(self.access_token)
        if self.nzbgeek_apikey:
            values.append(self.nzbgeek_apikey)
        for idx in self.indexers:
            if idx.apikey:
                values.append(idx.apikey)
            if idx.proxy:
                values.append(idx.proxy)
                parsed_proxy = urlsplit(idx.proxy)
                if parsed_proxy.password:
                    values.append(parsed_proxy.password)
                if parsed_proxy.username:
                    values.append(parsed_proxy.username)
        for server in self.nntp_servers:
            values.append(server)
            parsed = urlsplit(server)
            if parsed.password:
                values.append(parsed.password)
            if parsed.username:
                values.append(parsed.username)
        return tuple(v for v in dict.fromkeys(values) if v)


def load_config(
    secret_file: str | Path | None = None,
    *,
    public_base_url: str | None = None,
    bind_host: str | None = None,
    bind_port: int | None = None,
    health_port: int | None = None,
    cache_dir: str | Path | None = None,
    allow_insecure_urls: bool = False,
    public_mode: bool | None = None,
    allow_private_indexers: bool | None = None,
) -> AddonConfig:
    raw: dict[str, object] = {}
    if secret_file:
        path = Path(secret_file)
        with path.open("r", encoding="utf-8") as fh:
            loaded = json.load(fh)
        if not isinstance(loaded, dict):
            raise ValueError("secret file must contain a JSON object")
        raw = loaded

    resolved_public_mode = (
        public_mode
        if public_mode is not None
        else bool(raw.get("public_mode", _env_bool("PUBLIC_MODE", not bool(secret_file))))
    )
    resolved_allow_private = (
        allow_private_indexers
        if allow_private_indexers is not None
        else bool(
            raw.get("allow_private_indexers", _env_bool("ALLOW_PRIVATE_INDEXERS", False))
        )
    )
    resolved_allow_insecure = allow_insecure_urls or bool(
        raw.get("allow_insecure_urls", _env_bool("ALLOW_INSECURE_URLS", False))
    )

    access_token = str(
        raw.get("access_token") or os.environ.get("ACCESS_TOKEN") or ""
    ).strip()
    if not resolved_public_mode:
        if not _TOKEN_RE.fullmatch(access_token):
            raise ValueError("access_token must be 32-128 URL-safe characters")
    elif access_token and not _TOKEN_RE.fullmatch(access_token):
        raise ValueError("access_token must be 32-128 URL-safe characters when provided")

    rate_limit_per_second = max(
        0.5,
        min(
            30.0,
            float(
                raw.get(
                    "rate_limit_per_second",
                    os.environ.get("RATE_LIMIT_PER_SECOND", 2.5),
                )
            ),
        ),
    )
    rate_limit_burst = max(
        1,
        min(
            100,
            int(raw.get("rate_limit_burst", os.environ.get("RATE_LIMIT_BURST", 6))),
        ),
    )

    resolved_nzbgeek = _validate_base_url(
        os.environ.get("NZBGEEK_BASE_URL")
        or str(raw.get("nzbgeek_base_url") or DEFAULT_NZBGEEK_BASE_URL),
        "nzbgeek_base_url",
        allow_http=resolved_allow_insecure,
    )
    nzbgeek_apikey = str(
        raw.get("nzbgeek_apikey") or os.environ.get("NZBGEEK_APIKEY") or ""
    ).strip()

    raw_indexers = raw.get("indexers")
    if raw_indexers is None and os.environ.get("INDEXERS_JSON"):
        raw_indexers = json.loads(os.environ["INDEXERS_JSON"])

    parsed_indexers: list[IndexerConfig] = []
    if raw_indexers is not None:
        if not isinstance(raw_indexers, list):
            raise ValueError("indexers must be a JSON array of objects")
        for i, entry in enumerate(raw_indexers):
            if not isinstance(entry, dict):
                raise ValueError("each indexers entry must be a JSON object")
            parsed_indexers.append(
                IndexerConfig.from_dict(
                    entry,
                    allow_http=resolved_allow_insecure,
                    legacy_default=(i == 0 and len(raw_indexers) == 1 and not nzbgeek_apikey),
                    allow_proxy=True,
                )
            )
    if nzbgeek_apikey:
        # Preserve legacy single-indexer key namespace ('default') so existing caches stay warm.
        legacy_idx = IndexerConfig(
            id="default",
            name="NZBGeek",
            base_url=resolved_nzbgeek,
            apikey=nzbgeek_apikey,
            limit=500,
            rate_limit_per_second=rate_limit_per_second,
            rate_limit_burst=rate_limit_burst,
            password_reject_min=2,
        )
        if not any(idx.api_endpoint.lower() == legacy_idx.api_endpoint.lower() for idx in parsed_indexers):
            parsed_indexers.insert(0, legacy_idx)

    if not resolved_public_mode and not parsed_indexers:
        raise ValueError("nzbgeek_apikey or indexers must be non-empty")

    include_servers = bool(
        raw.get("include_servers", _env_bool("INCLUDE_SERVERS", False))
    )
    health_check = bool(raw.get("health_check", _env_bool("HEALTH_CHECK", False)))
    health_max_candidates = max(60, int(raw.get("health_max_candidates", 60)))
    health_target_alive = max(12, min(16, int(raw.get("health_target_alive", 12))))
    prewarm_next_episode = bool(
        raw.get("prewarm_next_episode", _env_bool("PREWARM_NEXT_EPISODE", True))
    )

    raw_servers = raw.get("nntp_servers")
    if raw_servers is None and os.environ.get("NNTP_SERVERS"):
        raw_servers = [s.strip() for s in os.environ["NNTP_SERVERS"].split(",") if s.strip()]
    if raw_servers is None:
        raw_servers = []
    if not isinstance(raw_servers, list):
        raise ValueError("nntp_servers must be a JSON array of strings")
    servers: list[str] = []
    for entry in raw_servers:
        if not isinstance(entry, str) or not _NNTP_SCHEME_RE.match(entry.strip()):
            raise ValueError("each nntp_servers entry must start with nntp:// or nntps://")
        servers.append(validate_nntp_url(entry))

    resolved_public = _validate_base_url(
        public_base_url
        or os.environ.get("PUBLIC_BASE_URL")
        or str(raw.get("public_base_url") or DEFAULT_PUBLIC_BASE_URL),
        "public_base_url",
        allow_http=resolved_allow_insecure,
    )
    resolved_cinemeta = _validate_base_url(
        os.environ.get("CINEMETA_BASE_URL")
        or str(raw.get("cinemeta_base_url") or DEFAULT_CINEMETA_BASE_URL),
        "cinemeta_base_url",
        allow_http=resolved_allow_insecure,
    )

    resolved_host = bind_host or os.environ.get("BIND_HOST") or DEFAULT_BIND_HOST
    resolved_port = (
        bind_port if bind_port is not None else int(os.environ.get("BIND_PORT", DEFAULT_BIND_PORT))
    )
    resolved_health = (
        health_port
        if health_port is not None
        else int(os.environ.get("HEALTH_PORT", DEFAULT_HEALTH_PORT))
    )
    resolved_cache = Path(
        cache_dir or os.environ.get("CACHE_DIR") or "/var/cache/nzbio"
    )
    max_results = int(raw.get("max_results", DEFAULT_MAX_RESULTS))
    if max_results < 1 or max_results > 500:
        raise ValueError("max_results must be between 1 and 500")

    raw_blob_bytes = os.environ.get("MAX_CACHE_BLOB_BYTES")
    max_cache_blob_bytes = int(
        raw_blob_bytes
        if raw_blob_bytes is not None
        else raw.get("max_cache_blob_bytes", DEFAULT_MAX_CACHE_BLOB_BYTES)
    )
    if max_cache_blob_bytes < 1024 * 1024:
        raise ValueError("max_cache_blob_bytes must be at least 1 MiB")

    raw_default_prefs = str(
        raw.get("default_preferences") or os.environ.get("DEFAULT_PREFERENCES") or ""
    ).strip()
    default_prefs = (
        parse_config_segment(raw_default_prefs, allow_credentials=False)
        if raw_default_prefs
        else UserPreferences()
    )

    addon_id = str(raw.get("addon_id") or os.environ.get("ADDON_ID") or DEFAULT_ADDON_ID).strip()
    addon_name = str(
        raw.get("addon_name") or os.environ.get("ADDON_NAME") or DEFAULT_ADDON_NAME
    ).strip()

    return AddonConfig(
        access_token=access_token,
        nzbgeek_apikey=nzbgeek_apikey,
        public_base_url=resolved_public,
        include_servers=include_servers,
        nntp_servers=tuple(servers),
        nzbgeek_base_url=resolved_nzbgeek,
        cinemeta_base_url=resolved_cinemeta,
        bind_host=resolved_host,
        bind_port=resolved_port,
        health_port=resolved_health,
        cache_dir=resolved_cache,
        max_results=max_results,
        max_cache_blob_bytes=max_cache_blob_bytes,
        rate_limit_per_second=rate_limit_per_second,
        rate_limit_burst=rate_limit_burst,
        health_check=health_check,
        health_max_candidates=max(1, min(120, health_max_candidates)),
        health_target_alive=health_target_alive,
        prewarm_next_episode=prewarm_next_episode,
        indexers=tuple(parsed_indexers),
        public_mode=resolved_public_mode,
        allow_private_indexers=resolved_allow_private,
        allow_insecure_urls=resolved_allow_insecure,
        addon_id=addon_id or DEFAULT_ADDON_ID,
        addon_name=addon_name or DEFAULT_ADDON_NAME,
        default_preferences=default_prefs,
    )
