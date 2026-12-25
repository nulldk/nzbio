"""Torrentio-style user preferences, Newznab indexer presets, URL codec, and SSRF host validation."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import socket
import urllib.parse
from dataclasses import dataclass
from typing import Any

_NNTP_SCHEME_RE = re.compile(r"^nntps?://", re.IGNORECASE)
_SLUG_RE = re.compile(r"[^a-z0-9]+")

SORT_MODES: tuple[str, ...] = ("balanced", "quality_size", "size_desc", "size_asc")
DISPLAY_FORMATS: tuple[str, ...] = ("clean", "compact")
FLAG_STYLES: tuple[str, ...] = ("emoji", "iso")
VALID_HEALTH_MODES: tuple[str, ...] = ("auto", "full", "budget", "lazy")
VALID_FALLBACK_QUALITIES: tuple[str, ...] = ("4k", "remux", "hd")

VALID_EXCLUDE_QUALITIES: frozenset[str] = frozenset(
    {"4k", "1080p", "720p", "480p", "sd", "remux", "dv", "hdr", "3d", "cam"}
)
VALID_EXCLUDE_LANGUAGES: frozenset[str] = frozenset({"latino", "foreign"})
VALID_PRIORITY_LANGUAGES: tuple[str, ...] = (
    "en",
    "es",
    "la",
    "fr",
    "de",
    "it",
    "pt",
    "nl",
    "pl",
    "ru",
    "ja",
    "ko",
    "zh",
    "sv",
    "da",
    "no",
    "fi",
    "tr",
    "ar",
    "cs",
    "hu",
    "ro",
    "el",
    "in",
)

DEFAULT_EXCLUDE_QUALITIES: tuple[str, ...] = ("cam",)


class ConfigParseError(ValueError):
    """Raised when a URL configuration segment is malformed or fails security validation."""


@dataclass(frozen=True)
class IndexerPreset:
    key: str
    name: str
    base_url: str
    limit: int = 100
    rate_limit_per_second: float = 5.0
    rate_limit_burst: int = 12
    password_reject_min: int = 1
    priority: int = 0
    daily_api_limit: int = 0
    daily_grab_limit: int = 0
    health_mode: str = "auto"
    display_label: str = ""

    @property
    def label(self) -> str:
        return self.display_label or self.name


INDEXER_PRESETS: dict[str, IndexerPreset] = {
    "nzbgeek": IndexerPreset(
        key="nzbgeek",
        name="NZBGeek",
        base_url="https://api.nzbgeek.info",
        limit=500,
        rate_limit_per_second=2.5,
        rate_limit_burst=6,
        password_reject_min=2,
    ),
    "drunkenslug": IndexerPreset(
        key="drunkenslug",
        name="DrunkenSlug",
        display_label="DrunkenSlug (Paid / Unlimited)",
        base_url="https://drunkenslug.com",
        limit=100,
        rate_limit_per_second=4.0,
        rate_limit_burst=10,
        password_reject_min=1,
    ),
    "drunkenslug_free": IndexerPreset(
        key="drunkenslug_free",
        name="DrunkenSlug",
        display_label="DrunkenSlug (Free · 25 API / 5 Grabs)",
        base_url="https://drunkenslug.com",
        limit=100,
        rate_limit_per_second=2.0,
        rate_limit_burst=5,
        password_reject_min=1,
        priority=1,
        daily_api_limit=25,
        daily_grab_limit=5,
        health_mode="lazy",
    ),
    "ninjacentral_trial": IndexerPreset(
        key="ninjacentral_trial",
        name="NinjaCentral",
        display_label="NinjaCentral (Trial · 100 API / 20 Grabs)",
        base_url="https://ninjacentral.co.za",
        limit=100,
        rate_limit_per_second=3.0,
        rate_limit_burst=8,
        password_reject_min=1,
        priority=0,
        daily_api_limit=100,
        daily_grab_limit=20,
        health_mode="lazy",
    ),
    "ninjacentral_dan0": IndexerPreset(
        key="ninjacentral_dan0",
        name="NinjaCentral",
        display_label="NinjaCentral (DAN 0 · 2000 API / 450 Grabs)",
        base_url="https://ninjacentral.co.za",
        limit=100,
        rate_limit_per_second=5.0,
        rate_limit_burst=12,
        password_reject_min=1,
        priority=0,
        daily_api_limit=2000,
        daily_grab_limit=450,
        health_mode="budget",
    ),
    "ninjacentral_puremby": IndexerPreset(
        key="ninjacentral_puremby",
        name="NinjaCentral",
        display_label="NinjaCentral (PUREmby · 3000 API / 1000 Grabs)",
        base_url="https://ninjacentral.co.za",
        limit=100,
        rate_limit_per_second=6.0,
        rate_limit_burst=15,
        password_reject_min=1,
        priority=0,
        daily_api_limit=3000,
        daily_grab_limit=1000,
        health_mode="full",
    ),
    "ninjacentral": IndexerPreset(
        key="ninjacentral",
        name="NinjaCentral",
        display_label="NinjaCentral (Custom / Unlimited)",
        base_url="https://ninjacentral.co.za",
        limit=100,
        rate_limit_per_second=4.0,
        rate_limit_burst=10,
        password_reject_min=1,
    ),
    "nzbfinder": IndexerPreset(
        key="nzbfinder",
        name="NZBfinder",
        base_url="https://nzbfinder.ws",
        limit=100,
        rate_limit_per_second=4.0,
        rate_limit_burst=10,
        password_reject_min=1,
    ),
    "nzbplanet": IndexerPreset(
        key="nzbplanet",
        name="NZBPlanet",
        base_url="https://api.nzbplanet.net",
        limit=100,
        rate_limit_per_second=4.0,
        rate_limit_burst=10,
        password_reject_min=1,
    ),
    "althub": IndexerPreset(
        key="althub",
        name="AltHUB",
        base_url="https://api.althub.co.za",
        limit=100,
        rate_limit_per_second=5.0,
        rate_limit_burst=12,
        password_reject_min=1,
    ),
    "tabularasa": IndexerPreset(
        key="tabularasa",
        name="Tabula Rasa",
        base_url="https://www.tabula-rasa.pw",
        limit=100,
        rate_limit_per_second=4.0,
        rate_limit_burst=10,
        password_reject_min=1,
    ),
    "prowlarr": IndexerPreset(
        key="prowlarr",
        name="Prowlarr",
        base_url="",
        limit=100,
        rate_limit_per_second=8.0,
        rate_limit_burst=16,
        password_reject_min=1,
    ),
    "nzbhydra2": IndexerPreset(
        key="nzbhydra2",
        name="NZBHydra2",
        base_url="",
        limit=100,
        rate_limit_per_second=8.0,
        rate_limit_burst=16,
        password_reject_min=1,
    ),
    "custom": IndexerPreset(
        key="custom",
        name="Newznab",
        display_label="Custom Newznab",
        base_url="",
        limit=100,
        rate_limit_per_second=5.0,
        rate_limit_burst=12,
        password_reject_min=1,
    ),
}


def detect_indexer_preset(base_url: str, name: str = "") -> IndexerPreset:
    low_url = base_url.lower()
    low_name = name.lower()
    if "nzbgeek" in low_url or "nzbgeek" in low_name:
        return INDEXER_PRESETS["nzbgeek"]
    if "drunkenslug" in low_url or "drunkenslug" in low_name:
        return INDEXER_PRESETS["drunkenslug"]
    if "nzbfinder" in low_url or "nzbfinder" in low_name:
        return INDEXER_PRESETS["nzbfinder"]
    if "nzbplanet" in low_url or "nzbplanet" in low_name:
        return INDEXER_PRESETS["nzbplanet"]
    if "althub" in low_url or "althub" in low_name:
        return INDEXER_PRESETS["althub"]
    if "tabula-rasa" in low_url or "tabularasa" in low_name:
        return INDEXER_PRESETS["tabularasa"]
    if "ninjacentral" in low_url or "ninjacentral" in low_name:
        return INDEXER_PRESETS["ninjacentral"]
    if "prowlarr" in low_name:
        return INDEXER_PRESETS["prowlarr"]
    if "hydra" in low_name:
        return INDEXER_PRESETS["nzbhydra2"]
    return INDEXER_PRESETS["custom"]


def normalize_indexer_url(raw: str, *, allow_http: bool = False) -> str:
    value = raw.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(value)
    allowed = ("https", "http") if allow_http else ("https",)
    if parsed.scheme.lower() not in allowed or not parsed.netloc or not parsed.hostname:
        raise ConfigParseError(f"indexer URL must be a valid {'/'.join(allowed)} URL")
    if parsed.query or parsed.fragment:
        raise ConfigParseError("indexer URL must not include query or fragment")
    if parsed.username or parsed.password:
        raise ConfigParseError("indexer URL must not embed credentials")
    return value


def normalize_proxy_url(raw: str) -> str:
    """Validate an optional per-indexer HTTP CONNECT proxy URL (server-side config only)."""
    value = raw.strip()
    if not value:
        return ""
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme.lower() != "http" or not parsed.hostname:
        raise ConfigParseError("indexer proxy must be a valid http://host:port URL")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ConfigParseError("indexer proxy must not include path, query, or fragment")
    try:
        port = parsed.port or 8080
    except ValueError as exc:
        raise ConfigParseError("indexer proxy port out of range") from exc
    if port < 1 or port > 65535:
        raise ConfigParseError("indexer proxy port out of range")
    return value.rstrip("/")


def validate_nntp_url(raw: str) -> str:
    value = raw.strip()
    if not _NNTP_SCHEME_RE.match(value):
        raise ConfigParseError("NNTP server must start with nntp:// or nntps://")
    parsed = urllib.parse.urlsplit(value)
    if not parsed.hostname:
        raise ConfigParseError("NNTP server must include a hostname")
    port = parsed.port or (563 if parsed.scheme.lower() == "nntps" else 119)
    if port < 1 or port > 65535:
        raise ConfigParseError("NNTP port out of range")
    return value


def validate_public_host(hostname: str, *, allow_private: bool = False) -> None:
    """Reject loopback, RFC1918, link-local, metadata, and non-global IPs to block SSRF."""
    host = hostname.strip().strip("[]").lower()
    if not host:
        raise ConfigParseError("empty hostname")
    if allow_private:
        return
    if host in ("localhost", "localhost.localdomain") or host.endswith(".localhost") or host.endswith(".local"):
        raise ConfigParseError(f"private/local hostname blocked: {host}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            raise ConfigParseError(f"non-public IP blocked: {host}")
        return
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ConfigParseError(f"cannot resolve host: {host}") from exc
    if not infos:
        raise ConfigParseError(f"host resolved to no addresses: {host}")
    for info in infos:
        addr_str = info[4][0]
        try:
            resolved = ipaddress.ip_address(addr_str)
        except ValueError as exc:
            raise ConfigParseError(f"invalid resolved address for {host}") from exc
        if not resolved.is_global:
            raise ConfigParseError(f"host resolves to non-public IP: {host}")


def make_indexer_id(base_url: str, name: str = "", *, legacy_default: bool = False) -> str:
    if legacy_default:
        return "default"
    parsed = urllib.parse.urlsplit(base_url.strip())
    host_slug = _SLUG_RE.sub("", (parsed.hostname or name or "idx").lower())[:12] or "idx"
    digest = hashlib.sha256(base_url.strip().lower().encode("utf-8")).hexdigest()[:8]
    return f"{host_slug}_{digest}"


def build_storage_nzb_id(nzb_id: str, indexer_id: str = "") -> str:
    """Namespace non-default indexer IDs while keeping legacy single-indexer keys cache-compatible."""
    if not indexer_id or indexer_id == "default":
        return nzb_id
    return f"{indexer_id}:{nzb_id}"


def split_storage_nzb_id(storage_id: str) -> tuple[str, str]:
    """Return (indexer_id, raw_nzb_id) from a stored key."""
    if ":" in storage_id:
        idx_id, raw_id = storage_id.split(":", 1)
        if idx_id and raw_id:
            return idx_id, raw_id
    return "default", storage_id


@dataclass(frozen=True)
class IndexerConfig:
    id: str
    name: str
    base_url: str
    apikey: str
    limit: int = 100
    rate_limit_per_second: float = 5.0
    rate_limit_burst: int = 12
    password_reject_min: int = 1
    priority: int = 0
    daily_api_limit: int = 0
    daily_grab_limit: int = 0
    health_mode: str = "auto"
    allow_prewarm: bool | None = None
    proxy: str = ""

    @property
    def api_endpoint(self) -> str:
        """Return full Newznab API endpoint (appending /api if not already ending in /api)."""
        parsed = urllib.parse.urlsplit(self.base_url.rstrip("/"))
        path = parsed.path.rstrip("/")
        if path.lower().endswith("/api"):
            return self.base_url.rstrip("/")
        return f"{self.base_url.rstrip('/')}/api"

    def fingerprint(self) -> str:
        """Stable non-secret identifier for caching raw search results per indexer endpoint."""
        return hashlib.sha256(self.api_endpoint.lower().encode("utf-8")).hexdigest()[:10]

    def quota_key(self) -> str:
        """Account-scoped non-secret key for rolling 24h usage and cooldowns."""
        raw = f"{self.api_endpoint.lower()}|{self.apikey}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    @property
    def is_limited(self) -> bool:
        return self.daily_api_limit > 0 or self.daily_grab_limit > 0

    @property
    def effective_health_mode(self) -> str:
        if self.health_mode in ("full", "budget", "lazy"):
            return self.health_mode
        if self.daily_grab_limit <= 0 or self.daily_grab_limit >= 500:
            return "full"
        if self.daily_grab_limit <= 25:
            return "lazy"
        return "budget"

    @property
    def health_grab_budget(self) -> int:
        """Max fresh NZB downloads allowed per stream query during health checks (0 = unlimited for full, 0 = none for lazy)."""
        mode = self.effective_health_mode
        if mode != "budget":
            return 0
        if self.daily_grab_limit > 0:
            return max(1, min(6, self.daily_grab_limit // 40))
        return 3

    @property
    def effective_allow_prewarm(self) -> bool:
        if self.allow_prewarm is not None:
            return self.allow_prewarm
        return self.priority == 0 and not self.is_limited

    @property
    def cost_rank(self) -> int:
        """Lower is cheaper to download from (0 = unlimited/full, 1 = moderate/budget, 2 = scarce/lazy)."""
        mode = self.effective_health_mode
        if mode == "lazy":
            return 2
        if mode == "budget" or self.is_limited:
            return 1
        return 0

    def to_compact_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "u": self.base_url,
            "k": self.apikey,
        }
        if self.name:
            out["n"] = self.name
        preset = detect_indexer_preset(self.base_url, self.name)
        if self.limit != preset.limit:
            out["l"] = self.limit
        if self.priority != 0:
            out["p"] = self.priority
        if self.daily_api_limit > 0:
            out["al"] = self.daily_api_limit
        if self.daily_grab_limit > 0:
            out["gl"] = self.daily_grab_limit
        if self.health_mode != "auto":
            out["hm"] = self.health_mode
        if self.allow_prewarm is not None:
            out["pw"] = 1 if self.allow_prewarm else 0
        return out

    @classmethod
    def from_dict(
        cls,
        raw: dict[str, Any],
        *,
        allow_http: bool = False,
        legacy_default: bool = False,
        allow_proxy: bool = False,
    ) -> IndexerConfig:
        raw_preset_key = str(raw.get("preset") or "").strip().lower()
        explicit_preset: IndexerPreset | None = None
        if raw_preset_key:
            explicit_preset = INDEXER_PRESETS.get(raw_preset_key)
            if explicit_preset is None:
                raise ConfigParseError(f"unknown indexer preset: {raw_preset_key}")

        raw_url = str(
            raw.get("url")
            or raw.get("base_url")
            or raw.get("u")
            or (explicit_preset.base_url if explicit_preset is not None else "")
        ).strip()
        raw_key = str(raw.get("apikey") or raw.get("api_key") or raw.get("k") or "").strip()
        raw_name = str(raw.get("name") or raw.get("n") or "").strip()
        if not raw_url:
            raise ConfigParseError("indexer url is required")
        if not raw_key:
            raise ConfigParseError("indexer apikey is required")
        url = normalize_indexer_url(raw_url, allow_http=allow_http)
        preset = explicit_preset if explicit_preset is not None else detect_indexer_preset(url, raw_name)
        name = raw_name or preset.name
        if not name or name == "Newznab":
            parsed = urllib.parse.urlsplit(url)
            name = raw_name or (parsed.hostname or "Newznab")
        raw_limit = raw.get("limit", raw.get("l", preset.limit))
        limit = max(10, min(500, int(raw_limit)))
        rate = max(0.5, min(30.0, float(raw.get("rate_limit_per_second", preset.rate_limit_per_second))))
        burst = max(1, min(100, int(raw.get("rate_limit_burst", preset.rate_limit_burst))))
        pw_min = max(1, min(2, int(raw.get("password_reject_min", preset.password_reject_min))))

        default_priority = explicit_preset.priority if explicit_preset is not None else 0
        default_api_lim = explicit_preset.daily_api_limit if explicit_preset is not None else 0
        default_grab_lim = explicit_preset.daily_grab_limit if explicit_preset is not None else 0
        default_hm = explicit_preset.health_mode if explicit_preset is not None else "auto"

        raw_priority = raw.get("priority", raw.get("tier", raw.get("p", default_priority)))
        try:
            priority = max(0, min(9, int(default_priority if raw_priority is None else raw_priority)))
        except (TypeError, ValueError) as exc:
            raise ConfigParseError("indexer priority must be an integer between 0 and 9") from exc

        raw_api_lim = raw.get("daily_api_limit", raw.get("api_limit", raw.get("al", default_api_lim)))
        try:
            daily_api_limit = max(
                0, min(1_000_000, int(default_api_lim if raw_api_lim is None else raw_api_lim))
            )
        except (TypeError, ValueError) as exc:
            raise ConfigParseError("daily_api_limit must be a non-negative integer") from exc

        raw_grab_lim = raw.get("daily_grab_limit", raw.get("grab_limit", raw.get("gl", default_grab_lim)))
        try:
            daily_grab_limit = max(
                0, min(1_000_000, int(default_grab_lim if raw_grab_lim is None else raw_grab_lim))
            )
        except (TypeError, ValueError) as exc:
            raise ConfigParseError("daily_grab_limit must be a non-negative integer") from exc

        raw_hm = str(raw.get("health_mode") or raw.get("hm") or default_hm).strip().lower()
        if raw_hm not in VALID_HEALTH_MODES:
            raise ConfigParseError(f"unsupported indexer health_mode: {raw_hm}")

        raw_pw = raw.get("allow_prewarm", raw.get("prewarm", raw.get("pw")))
        allow_prewarm: bool | None
        if raw_pw is None or raw_pw == "":
            allow_prewarm = None
        elif isinstance(raw_pw, bool):
            allow_prewarm = raw_pw
        else:
            allow_prewarm = _parse_bool_flag(str(raw_pw), "allow_prewarm")

        raw_proxy = str(raw.get("proxy") or "").strip()
        if raw_proxy and not allow_proxy:
            raise ConfigParseError("indexer proxy is only supported in server configuration")
        proxy = normalize_proxy_url(raw_proxy) if raw_proxy else ""

        idx_id = str(raw.get("id") or "").strip() or make_indexer_id(
            url, name, legacy_default=legacy_default
        )
        return cls(
            id=idx_id,
            name=name[:40],
            base_url=url,
            apikey=raw_key,
            limit=limit,
            rate_limit_per_second=rate,
            rate_limit_burst=burst,
            password_reject_min=pw_min,
            priority=priority,
            daily_api_limit=daily_api_limit,
            daily_grab_limit=daily_grab_limit,
            health_mode=raw_hm,
            allow_prewarm=allow_prewarm,
            proxy=proxy,
        )


def group_indexers_by_priority(
    indexers: tuple[IndexerConfig, ...],
) -> list[tuple[int, tuple[IndexerConfig, ...]]]:
    """Group indexers into ordered priority tiers (ascending priority; same tier runs in parallel)."""
    tiers: dict[int, list[IndexerConfig]] = {}
    for idx in indexers:
        tiers.setdefault(idx.priority, []).append(idx)
    return [(prio, tuple(tiers[prio])) for prio in sorted(tiers)]


@dataclass(frozen=True)
class UserPreferences:
    """Per-installation preferences configurable via Torrentio-style URL segments.

    All defaults are intentionally language-neutral (no Castellano promotion, no Latino exclusion).
    """

    sort: str = "balanced"
    priority_languages: tuple[str, ...] = ()
    lang_first: bool = False
    exclude_languages: tuple[str, ...] = ()
    exclude_qualities: tuple[str, ...] = DEFAULT_EXCLUDE_QUALITIES
    max_size_gb: float = 0.0
    max_results: int = 12
    display_format: str = "clean"
    flag_style: str = "emoji"
    health_check: bool | None = None
    media_probe: bool = True
    include_servers: bool | None = None
    fallback_quality: str = "4k"
    fallback_min_results: int = 2
    indexers: tuple[IndexerConfig, ...] = ()
    nntp_servers: tuple[str, ...] = ()

    def has_language_priority(self) -> bool:
        return bool(self.priority_languages)

    def excludes_latino(self) -> bool:
        return "latino" in self.exclude_languages

    def excludes_foreign_dubs(self) -> bool:
        return "foreign" in self.exclude_languages

    def max_size_bytes(self) -> int:
        if self.max_size_gb <= 0:
            return 0
        return int(self.max_size_gb * (1024**3))

    def secrets_for_redaction(self) -> tuple[str, ...]:
        values: list[str] = []
        for idx in self.indexers:
            if idx.apikey:
                values.append(idx.apikey)
        for server in self.nntp_servers:
            values.append(server)
            parsed = urllib.parse.urlsplit(server)
            if parsed.password:
                values.append(parsed.password)
            if parsed.username:
                values.append(parsed.username)
        return tuple(v for v in dict.fromkeys(values) if v)

    def ranking_fingerprint(self) -> str:
        payload = {
            "sort": self.sort,
            "lang": list(self.priority_languages),
            "lf": self.lang_first,
            "exl": list(self.exclude_languages),
            "exq": list(self.exclude_qualities),
            "max": round(self.max_size_gb, 2),
            "lim": self.max_results,
            "fmt": self.display_format,
            "flg": self.flag_style,
            "hc": self.health_check,
            "mp": self.media_probe,
            "is": self.include_servers,
            "fq": self.fallback_quality,
            "fm": self.fallback_min_results,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:10]


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(raw: str) -> bytes:
    cleaned = raw.strip()
    if not cleaned:
        raise ConfigParseError("empty base64 payload")
    pad = "=" * ((4 - (len(cleaned) % 4)) % 4)
    try:
        return base64.urlsafe_b64decode(cleaned + pad)
    except Exception as exc:
        raise ConfigParseError("invalid base64url payload") from exc


def _parse_bool_flag(raw: str, key: str) -> bool:
    low = raw.strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    raise ConfigParseError(f"invalid boolean value for {key}")


def encode_config_segment(
    prefs: UserPreferences,
    *,
    include_credentials: bool = False,
) -> str:
    """Encode preferences into a Torrentio-style pipe-delimited URL segment."""
    parts: list[str] = []
    if include_credentials and prefs.indexers:
        idx_blob = json.dumps(
            [idx.to_compact_dict() for idx in prefs.indexers],
            separators=(",", ":"),
        ).encode("utf-8")
        parts.append(f"idx={_b64url_encode(idx_blob)}")
    if include_credentials and prefs.nntp_servers:
        nntp_blob = json.dumps(list(prefs.nntp_servers), separators=(",", ":")).encode("utf-8")
        parts.append(f"nntp={_b64url_encode(nntp_blob)}")
    if prefs.sort != "balanced":
        parts.append(f"sort={prefs.sort}")
    if prefs.priority_languages:
        parts.append(f"lang={','.join(prefs.priority_languages)}")
    if prefs.lang_first and prefs.priority_languages:
        parts.append("langFirst=1")
    if prefs.exclude_languages:
        parts.append(f"excludeLang={','.join(prefs.exclude_languages)}")
    if prefs.exclude_qualities != DEFAULT_EXCLUDE_QUALITIES:
        if not prefs.exclude_qualities:
            parts.append("exclude=none")
        else:
            parts.append(f"exclude={','.join(prefs.exclude_qualities)}")
    if prefs.max_size_gb > 0:
        formatted = f"{prefs.max_size_gb:g}"
        parts.append(f"maxSize={formatted}")
    if prefs.max_results != 12:
        parts.append(f"limit={prefs.max_results}")
    if prefs.display_format != "clean":
        parts.append(f"format={prefs.display_format}")
    if prefs.flag_style != "emoji":
        parts.append(f"flags={prefs.flag_style}")
    if prefs.health_check is not None:
        parts.append(f"health={'1' if prefs.health_check else '0'}")
    if not prefs.media_probe:
        parts.append("probe=0")
    if prefs.include_servers is not None:
        parts.append(f"includeServers={'1' if prefs.include_servers else '0'}")
    if prefs.fallback_quality != "4k":
        parts.append(f"fallbackQuality={prefs.fallback_quality}")
    if prefs.fallback_min_results != 2:
        parts.append(f"fallbackMin={prefs.fallback_min_results}")
    return "|".join(parts)


def parse_config_segment(
    raw_segment: str,
    *,
    allow_credentials: bool = False,
    allow_insecure_urls: bool = False,
    base_prefs: UserPreferences | None = None,
) -> UserPreferences:
    """Parse a Torrentio-style pipe-delimited config segment (or base64url JSON fallback)."""
    base = base_prefs or UserPreferences()
    decoded_segment = urllib.parse.unquote(raw_segment).strip()
    if not decoded_segment:
        return base
    if len(decoded_segment) > 8192:
        raise ConfigParseError("configuration segment too large")

    # Support optional pure base64url JSON config (e.g. eyJ... or cfg=eyJ...)
    if decoded_segment.startswith("eyJ") and "=" not in decoded_segment and "|" not in decoded_segment:
        try:
            obj = json.loads(_b64url_decode(decoded_segment).decode("utf-8"))
        except Exception as exc:
            raise ConfigParseError("invalid JSON configuration") from exc
        if not isinstance(obj, dict):
            raise ConfigParseError("configuration JSON must be an object")
        return _prefs_from_mapping(
            obj,
            base=base,
            allow_credentials=allow_credentials,
            allow_insecure_urls=allow_insecure_urls,
        )

    kv: dict[str, str] = {}
    for token in decoded_segment.split("|"):
        token = token.strip()
        if not token:
            continue
        if "=" not in token:
            raise ConfigParseError(f"invalid configuration parameter: {token[:32]}")
        k, v = token.split("=", 1)
        key = k.strip()
        val = v.strip()
        if not key:
            raise ConfigParseError("empty configuration key")
        kv[key] = val

    if not kv:
        return base
    if "cfg" in kv and len(kv) == 1:
        try:
            obj = json.loads(_b64url_decode(kv["cfg"]).decode("utf-8"))
        except Exception as exc:
            raise ConfigParseError("invalid cfg payload") from exc
        if not isinstance(obj, dict):
            raise ConfigParseError("cfg payload must be a JSON object")
        return _prefs_from_mapping(
            obj,
            base=base,
            allow_credentials=allow_credentials,
            allow_insecure_urls=allow_insecure_urls,
        )

    return _prefs_from_kv(
        kv,
        base=base,
        allow_credentials=allow_credentials,
        allow_insecure_urls=allow_insecure_urls,
    )


def _prefs_from_mapping(
    obj: dict[str, Any],
    *,
    base: UserPreferences,
    allow_credentials: bool,
    allow_insecure_urls: bool,
) -> UserPreferences:
    kv: dict[str, str] = {}
    for key, val in obj.items():
        if key in ("idx", "indexers"):
            if allow_credentials and isinstance(val, list):
                kv["idx"] = _b64url_encode(json.dumps(val, separators=(",", ":")).encode("utf-8"))
            elif not allow_credentials:
                raise ConfigParseError("custom indexers are disabled in private mode")
        elif key in ("nntp", "nntp_servers"):
            if allow_credentials and isinstance(val, list):
                kv["nntp"] = _b64url_encode(json.dumps(val, separators=(",", ":")).encode("utf-8"))
            elif not allow_credentials:
                raise ConfigParseError("custom NNTP servers are disabled in private mode")
        elif isinstance(val, list):
            kv[key] = ",".join(str(x) for x in val)
        elif isinstance(val, bool):
            kv[key] = "1" if val else "0"
        elif val is not None:
            kv[key] = str(val)
    return _prefs_from_kv(
        kv,
        base=base,
        allow_credentials=allow_credentials,
        allow_insecure_urls=allow_insecure_urls,
    )


def _prefs_from_kv(
    kv: dict[str, str],
    *,
    base: UserPreferences,
    allow_credentials: bool,
    allow_insecure_urls: bool,
) -> UserPreferences:
    sort = base.sort
    priority_languages = base.priority_languages
    lang_first = base.lang_first
    exclude_languages = base.exclude_languages
    exclude_qualities = base.exclude_qualities
    max_size_gb = base.max_size_gb
    max_results = base.max_results
    display_format = base.display_format
    flag_style = base.flag_style
    health_check = base.health_check
    media_probe = base.media_probe
    include_servers = base.include_servers
    fallback_quality = base.fallback_quality
    fallback_min_results = base.fallback_min_results
    indexers = base.indexers
    nntp_servers = base.nntp_servers

    valid_lang_set = set(VALID_PRIORITY_LANGUAGES)

    for key, val in kv.items():
        low_key = key.lower()
        if low_key == "sort":
            v = val.lower()
            if v not in SORT_MODES:
                raise ConfigParseError(f"unsupported sort mode: {val}")
            sort = v
        elif low_key in ("lang", "langs", "prioritylang", "prioritylanguages"):
            if not val or val.lower() == "none":
                priority_languages = ()
            else:
                parsed_langs: list[str] = []
                for item in val.split(","):
                    code = item.strip().lower()
                    if not code:
                        continue
                    if code not in valid_lang_set:
                        raise ConfigParseError(f"unsupported language code: {code}")
                    if code not in parsed_langs:
                        parsed_langs.append(code)
                priority_languages = tuple(parsed_langs[:6])
        elif low_key in ("langfirst", "languagefirst", "prioritylangfirst"):
            lang_first = _parse_bool_flag(val, key)
        elif low_key in ("excludelang", "excludelangs", "excludelanguages"):
            if not val or val.lower() == "none":
                exclude_languages = ()
            else:
                parsed_exl: list[str] = []
                for item in val.split(","):
                    code = item.strip().lower()
                    if not code:
                        continue
                    if code == "foreign_dubs":
                        code = "foreign"
                    if code not in VALID_EXCLUDE_LANGUAGES:
                        raise ConfigParseError(f"unsupported excludeLang value: {code}")
                    if code not in parsed_exl:
                        parsed_exl.append(code)
                exclude_languages = tuple(parsed_exl)
        elif low_key in ("exclude", "qualityfilter", "excludequalities"):
            if not val or val.lower() == "none":
                exclude_qualities = ()
            else:
                parsed_exq: list[str] = []
                for item in val.split(","):
                    q = item.strip().lower()
                    if not q:
                        continue
                    if q in ("2160p", "uhd"):
                        q = "4k"
                    elif q in ("cam", "ts", "scr", "hdcam", "telesync"):
                        q = "cam"
                    if q not in VALID_EXCLUDE_QUALITIES:
                        raise ConfigParseError(f"unsupported quality exclusion: {q}")
                    if q not in parsed_exq:
                        parsed_exq.append(q)
                exclude_qualities = tuple(parsed_exq)
        elif low_key in ("maxsize", "maxsizegb", "sizefilter"):
            if not val or val == "0":
                max_size_gb = 0.0
            else:
                try:
                    gb = float(val)
                except ValueError as exc:
                    raise ConfigParseError("maxSize must be a number in GB") from exc
                if gb < 0 or gb > 500:
                    raise ConfigParseError("maxSize must be between 0 and 500 GB")
                max_size_gb = round(gb, 2)
        elif low_key in ("limit", "maxresults"):
            try:
                lim = int(val)
            except ValueError as exc:
                raise ConfigParseError("limit must be an integer") from exc
            if lim < 1 or lim > 20:
                raise ConfigParseError("limit must be between 1 and 20")
            max_results = lim
        elif low_key in ("format", "displayformat"):
            v = val.lower()
            if v not in DISPLAY_FORMATS:
                raise ConfigParseError(f"unsupported format: {val}")
            display_format = v
        elif low_key in ("flags", "flagstyle"):
            v = val.lower()
            if v not in FLAG_STYLES:
                raise ConfigParseError(f"unsupported flag style: {val}")
            flag_style = v
        elif low_key in ("health", "healthcheck"):
            health_check = _parse_bool_flag(val, key)
        elif low_key in ("probe", "mediaprobe"):
            media_probe = _parse_bool_flag(val, key)
        elif low_key in ("includeservers", "servers"):
            include_servers = _parse_bool_flag(val, key)
        elif low_key in ("fallbackquality", "fallback_quality", "minquality"):
            v = val.strip().lower()
            if v in ("2160p", "uhd"):
                v = "4k"
            elif v in ("1080p", "any"):
                v = "hd"
            if v not in VALID_FALLBACK_QUALITIES:
                raise ConfigParseError(f"unsupported fallbackQuality: {val}")
            fallback_quality = v
        elif low_key in ("fallbackmin", "fallback_min", "fallbackminresults", "fallback_min_results"):
            try:
                fmin = int(val)
            except ValueError as exc:
                raise ConfigParseError("fallbackMin must be an integer") from exc
            if fmin < 1 or fmin > 10:
                raise ConfigParseError("fallbackMin must be between 1 and 10")
            fallback_min_results = fmin
        elif low_key == "idx":
            if not allow_credentials:
                raise ConfigParseError("custom indexers are disabled in private mode")
            try:
                decoded_idx = json.loads(_b64url_decode(val).decode("utf-8"))
            except Exception as exc:
                raise ConfigParseError("invalid idx parameter") from exc
            if not isinstance(decoded_idx, list) or not decoded_idx:
                raise ConfigParseError("idx must be a non-empty list of indexers")
            if len(decoded_idx) > 8:
                raise ConfigParseError("at most 8 indexers are supported")
            parsed_idx: list[IndexerConfig] = []
            for entry in decoded_idx:
                if not isinstance(entry, dict):
                    raise ConfigParseError("each indexer entry must be an object")
                parsed_idx.append(
                    IndexerConfig.from_dict(entry, allow_http=allow_insecure_urls)
                )
            indexers = tuple(parsed_idx)
        elif low_key == "nntp":
            if not allow_credentials:
                raise ConfigParseError("custom NNTP servers are disabled in private mode")
            try:
                decoded_nntp = json.loads(_b64url_decode(val).decode("utf-8"))
            except Exception as exc:
                raise ConfigParseError("invalid nntp parameter") from exc
            if not isinstance(decoded_nntp, list):
                raise ConfigParseError("nntp must be a list of NNTP URLs")
            if len(decoded_nntp) > 6:
                raise ConfigParseError("at most 6 NNTP servers are supported")
            parsed_nntp: list[str] = []
            for entry in decoded_nntp:
                if not isinstance(entry, str):
                    raise ConfigParseError("each NNTP entry must be a string")
                parsed_nntp.append(validate_nntp_url(entry))
            nntp_servers = tuple(parsed_nntp)
        else:
            raise ConfigParseError(f"unknown configuration parameter: {key}")

    return UserPreferences(
        sort=sort,
        priority_languages=priority_languages,
        lang_first=lang_first,
        exclude_languages=exclude_languages,
        exclude_qualities=exclude_qualities,
        max_size_gb=max_size_gb,
        max_results=max_results,
        display_format=display_format,
        flag_style=flag_style,
        health_check=health_check,
        media_probe=media_probe,
        include_servers=include_servers,
        fallback_quality=fallback_quality,
        fallback_min_results=fallback_min_results,
        indexers=indexers,
        nntp_servers=nntp_servers,
    )
