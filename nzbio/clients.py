"""Direct-egress HTTP clients for Cinemeta and Newznab indexers with strict anti-SSRF guards."""

from __future__ import annotations

import base64
import email.utils
import http.client
import json
import queue
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from .cache import CacheStore, RateLimiter
from .preferences import (
    ConfigParseError,
    IndexerConfig,
    split_storage_nzb_id,
    validate_public_host,
)
from .ranking import ReleaseItem

NZB_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_YEAR_RE = re.compile(r"\b(19\d{2}|20\d{2})\b")
_TVDB_DIGITS_RE = re.compile(r"^\d{1,12}$")


class UpstreamError(Exception):
    """Raised when an upstream HTTP call fails or returns invalid data."""


class IndexerQuotaError(UpstreamError):
    """Raised when a Newznab indexer signals rate/daily quota exhaustion or account lockout."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "",
        scope: str = "api",
        cooldown_seconds: float = 900.0,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.scope = scope
        self.cooldown_seconds = cooldown_seconds


def _classify_newznab_error(
    code: str,
    description: str,
    *,
    default_scope: str = "api",
) -> IndexerQuotaError | None:
    """Return a typed IndexerQuotaError for Newznab quota/auth error codes, else None."""
    c = str(code or "").strip()
    desc_low = str(description or "").strip().lower()
    if c in ("100", "101", "102"):
        return IndexerQuotaError(
            f"newznab auth/account error {c}: {description or 'access denied'}",
            code=c,
            scope="auth",
            cooldown_seconds=6 * 3600.0,
        )
    if c == "501" or "download limit" in desc_low or "grab limit" in desc_low:
        return IndexerQuotaError(
            f"newznab grab limit reached ({c or '501'})",
            code=c or "501",
            scope="grab",
            cooldown_seconds=3600.0,
        )
    if c == "500" or "request limit" in desc_low or "api limit" in desc_low or "daily limit" in desc_low:
        scope = "grab" if default_scope == "grab" and "api" not in desc_low and "request" not in desc_low else "api"
        return IndexerQuotaError(
            f"newznab {scope} limit reached ({c or '500'})",
            code=c or "500",
            scope=scope,
            cooldown_seconds=3600.0,
        )
    if c == "429" or "too many requests" in desc_low or "rate limit" in desc_low:
        return IndexerQuotaError(
            f"newznab rate limited ({c or '429'})",
            code=c or "429",
            scope=default_scope,
            cooldown_seconds=900.0,
        )
    return None


def _parse_int_header(headers: dict[str, str], *names: str) -> int | None:
    for name in names:
        raw = headers.get(name.lower())
        if raw is None:
            continue
        try:
            val = int(raw.strip())
            if val >= 0:
                return val
        except ValueError:
            continue
    return None


def extract_quota_headers(headers: dict[str, str]) -> dict[str, int]:
    """Extract standard Newznab/NNTmux quota headers (X-API-Limit/Current, X-Grab-Limit/Current)."""
    lowered = {k.lower(): v for k, v in headers.items()}
    out: dict[str, int] = {}
    api_lim = _parse_int_header(lowered, "x-api-limit", "x-dnzb-apilimit", "x-ratelimit-limit")
    api_cur = _parse_int_header(lowered, "x-api-current", "x-dnzb-apicurrent")
    api_rem = _parse_int_header(lowered, "x-api-remaining", "x-ratelimit-remaining")
    if api_cur is None and api_lim is not None and api_rem is not None:
        api_cur = max(0, api_lim - api_rem)
    if api_lim is not None:
        out["api_limit"] = api_lim
    if api_cur is not None:
        out["api_current"] = api_cur

    grab_lim = _parse_int_header(lowered, "x-grab-limit", "x-dnzb-grablimit", "x-download-limit")
    grab_cur = _parse_int_header(lowered, "x-grab-current", "x-dnzb-grabcurrent", "x-download-current")
    grab_rem = _parse_int_header(lowered, "x-grab-remaining", "x-download-remaining")
    if grab_cur is None and grab_lim is not None and grab_rem is not None:
        grab_cur = max(0, grab_lim - grab_rem)
    if grab_lim is not None:
        out["grab_limit"] = grab_lim
    if grab_cur is not None:
        out["grab_current"] = grab_cur
    return out


def extract_quota_from_body(data: dict[str, Any]) -> dict[str, int]:
    """Extract live API/grab counters from NNTmux/Newznab JSON body (e.g. DrunkenSlug newznab:apilimits)."""
    raw_limits = data.get("newznab:apilimits") or data.get("apilimits")
    if raw_limits is None:
        channel = data.get("channel")
        if isinstance(channel, dict):
            raw_limits = channel.get("newznab:apilimits") or channel.get("apilimits")
    if not isinstance(raw_limits, dict):
        return {}
    inner = raw_limits.get("@attributes")
    source = inner if isinstance(inner, dict) else raw_limits
    lowered = {str(k).lstrip("_").lower(): str(v) for k, v in source.items() if v is not None}
    out: dict[str, int] = {}
    api_cur = _parse_int_header(lowered, "apicurrent", "apihits")
    api_lim = _parse_int_header(lowered, "apimax", "apilimit")
    grab_cur = _parse_int_header(lowered, "grabcurrent", "grabs")
    grab_lim = _parse_int_header(lowered, "grabmax", "grablimit")
    if api_cur is not None:
        out["api_current"] = api_cur
    if api_lim is not None and api_lim > 0:
        out["api_limit"] = api_lim
    if grab_cur is not None:
        out["grab_current"] = grab_cur
    if grab_lim is not None and grab_lim > 0:
        out["grab_limit"] = grab_lim
    return out


class RedirectBlockedError(UpstreamError):
    """Raised when an upstream attempts an HTTP redirect on a no-redirect fetch."""


class PayloadTooLargeError(UpstreamError):
    """Raised when an upstream payload exceeds the hard byte limit."""


class InvalidNzbError(UpstreamError):
    """Raised when a downloaded NZB payload fails XML/NZB signature validation."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise RedirectBlockedError(f"redirect {code} blocked")


@dataclass(frozen=True)
class CinemetaMeta:
    imdb_id: str
    title: str
    year: str
    tvdb_id: str

    def to_dict(self) -> dict[str, str]:
        return {
            "imdb_id": self.imdb_id,
            "title": self.title,
            "year": self.year,
            "tvdb_id": self.tvdb_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CinemetaMeta:
        return cls(
            imdb_id=str(data.get("imdb_id", "")),
            title=str(data.get("title", "")),
            year=str(data.get("year", "")),
            tvdb_id=str(data.get("tvdb_id", "")),
        )


def _is_valid_nzb_id(candidate: str) -> bool:
    if not candidate or ".." in candidate:
        return False
    return bool(NZB_ID_RE.fullmatch(candidate))


def validate_nzb_payload(payload: bytes) -> bytes:
    """Validates XML/NZB signature and rejects indexer <error> XML payloads."""
    stripped = payload.lstrip(b"\xef\xbb\xbf \t\r\n")
    head = stripped[:4096].lower()
    if not (head.startswith(b"<?xml") or head.startswith(b"<nzb")):
        raise InvalidNzbError("payload does not start with XML or <nzb signature")
    if b"<error" in head and (b"<nzb" not in head or head.index(b"<error") < head.index(b"<nzb")):
        try:
            root = ET.fromstring(stripped[:8192])
            if _local_tag(root.tag) == "error":
                quota_err = _classify_newznab_error(
                    root.attrib.get("code", ""),
                    root.attrib.get("description", ""),
                    default_scope="grab",
                )
                if quota_err is not None:
                    raise quota_err
        except ET.ParseError:
            pass
        raise InvalidNzbError("XML payload is an indexer error")
    if b"<nzb" not in head:
        raise InvalidNzbError("XML payload missing <nzb root element")
    return payload


def _read_bounded(response: Any, max_bytes: int) -> bytes:
    content_length = response.headers.get("Content-Length")
    if content_length is not None:
        try:
            declared = int(content_length.strip())
        except ValueError:
            declared = -1
        if declared > max_bytes:
            raise PayloadTooLargeError("declared Content-Length exceeds hard limit")

    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise PayloadTooLargeError("streaming payload exceeds hard limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _read_bounded_gzip(response: Any, max_bytes: int) -> bytes:
    """Decompress a gzip HTTP response stream with a hard bound against gzip bombs."""
    content_length = response.headers.get("Content-Length")
    if content_length is not None:
        try:
            declared = int(content_length.strip())
        except ValueError:
            declared = -1
        if declared > max_bytes:
            raise PayloadTooLargeError("declared Content-Length exceeds hard limit")

    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    chunks: list[bytes] = []
    compressed_total = 0
    decompressed_total = 0
    try:
        while True:
            raw_chunk = response.read(65536)
            if not raw_chunk:
                break
            compressed_total += len(raw_chunk)
            if compressed_total > max_bytes:
                raise PayloadTooLargeError("streaming compressed payload exceeds hard limit")
            remaining = max_bytes - decompressed_total
            out = decompressor.decompress(raw_chunk, remaining + 1)
            decompressed_total += len(out)
            if decompressed_total > max_bytes or decompressor.unconsumed_tail:
                raise PayloadTooLargeError("decompressed gzip payload exceeds hard limit")
            if out:
                chunks.append(out)
        remaining = max_bytes - decompressed_total
        tail = decompressor.flush(remaining + 1)
        decompressed_total += len(tail)
        if decompressed_total > max_bytes:
            raise PayloadTooLargeError("decompressed gzip payload exceeds hard limit")
        if tail:
            chunks.append(tail)
    except zlib.error as exc:
        raise UpstreamError("upstream returned invalid gzip payload") from exc
    return b"".join(chunks)


def _extract_attr_map(item: dict[str, Any]) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for attr_key in ("attr", "newznab:attr", "torznab:attr"):
        raw_attrs = item.get(attr_key)
        if isinstance(raw_attrs, dict):
            raw_attrs = [raw_attrs]
        if not isinstance(raw_attrs, list):
            continue
        for entry in raw_attrs:
            if not isinstance(entry, dict):
                continue
            inner = entry.get("@attributes")
            source = inner if isinstance(inner, dict) else entry
            name = source.get("name") if "name" in source else source.get("_name")
            value = source.get("value") if "value" in source else source.get("_value")
            if isinstance(name, str) and value is not None:
                attrs[name.lower()] = str(value)
    return attrs


def _extract_nzb_id_from_strings(
    link: str,
    guid: str,
    attr_guid: str,
) -> str:
    if link:
        parsed = urllib.parse.urlsplit(link)
        qs = urllib.parse.parse_qs(parsed.query)
        candidate = (qs.get("id") or [""])[0].strip()
        if _is_valid_nzb_id(candidate):
            return candidate

    if guid:
        raw = guid.strip()
        if "://" in raw:
            parsed = urllib.parse.urlsplit(raw)
            qs = urllib.parse.parse_qs(parsed.query)
            candidate = (qs.get("id") or [""])[0].strip()
            if not candidate:
                candidate = parsed.path.rstrip("/").rsplit("/", 1)[-1].strip()
        else:
            candidate = raw
        if _is_valid_nzb_id(candidate):
            return candidate

    if _is_valid_nzb_id(attr_guid.strip()):
        return attr_guid.strip()
    return ""


def _extract_nzb_id(item: dict[str, Any], attrs: dict[str, str]) -> str:
    link = item.get("link") if isinstance(item.get("link"), str) else ""
    raw_guid = item.get("guid")
    if isinstance(raw_guid, dict):
        raw_guid = raw_guid.get("text") or raw_guid.get("#text") or raw_guid.get("value")
    guid = raw_guid if isinstance(raw_guid, str) else ""
    return _extract_nzb_id_from_strings(link, guid, attrs.get("guid", ""))


def _extract_size(item: dict[str, Any], attrs: dict[str, str]) -> int:
    candidates: list[Any] = [attrs.get("size")]
    enclosure = item.get("enclosure")
    if isinstance(enclosure, dict):
        enc_attrs = enclosure.get("@attributes")
        if isinstance(enc_attrs, dict):
            candidates.append(enc_attrs.get("length"))
            candidates.append(enc_attrs.get("_length"))
        candidates.append(enclosure.get("length"))
        candidates.append(enclosure.get("_length"))
    candidates.append(item.get("size"))
    for candidate in candidates:
        if candidate is None:
            continue
        try:
            value = int(str(candidate).strip())
            if value > 0:
                return value
        except ValueError:
            continue
    return 0


def _parse_pub_timestamp(raw: Any) -> int:
    if not isinstance(raw, str) or not raw.strip():
        return 0
    try:
        parsed = email.utils.parsedate_to_datetime(raw.strip())
        return max(0, int(parsed.timestamp()))
    except (TypeError, ValueError, OverflowError):
        return 0


def _normalize_title_token(token: str) -> str:
    # Treat digit '0' and letter 'o' identically so 'Hawaii Five-0' matches 'Hawaii.Five-O'.
    return token.lower().replace("0", "o")


def matches_series_text_query(
    release_title: str,
    series_title: str,
    season: int,
    episode: int,
) -> bool:
    """Strictly verify a text-search TV result belongs to the requested show and episode."""
    ep_re = re.compile(
        rf"(?:^|[^a-z0-9])(?:s0?{season}[ ._-]?e0?{episode}|{season}x0?{episode})(?:$|[^0-9])",
        re.IGNORECASE,
    )
    if not ep_re.search(release_title):
        return False
    expected = [_normalize_title_token(w) for w in re.findall(r"[A-Za-z0-9]+", series_title)]
    if not expected:
        return False
    raw_actual = [w.lower() for w in re.findall(r"[A-Za-z0-9]+", release_title)]
    actual = [_normalize_title_token(w) for w in raw_actual]
    matched_len = 0
    if len(actual) >= len(expected) and actual[: len(expected)] == expected:
        matched_len = len(expected)
    elif (
        expected[0] == "the"
        and len(expected) > 1
        and len(actual) >= len(expected) - 1
        and actual[: len(expected) - 1] == expected[1:]
    ):
        matched_len = len(expected) - 1
    else:
        return False
    if matched_len >= len(raw_actual):
        return True
    nxt = raw_actual[matched_len]
    return bool(re.fullmatch(r"s\d+(?:e\d+)?|\d+x\d+|(?:19|20)\d{2}|us|uk|au", nxt))


def parse_newznab_items(
    data: dict[str, Any],
    *,
    indexer_id: str = "",
    indexer_name: str = "",
    password_reject_min: int = 2,
    indexer_priority: int = 0,
    indexer_cost: int = 0,
) -> list[ReleaseItem]:
    if "error" in data and "channel" not in data:
        raw_err = data.get("error")
        code = ""
        desc = ""
        if isinstance(raw_err, dict):
            inner = raw_err.get("@attributes") if isinstance(raw_err.get("@attributes"), dict) else raw_err
            code = str(inner.get("code") or "")
            desc = str(inner.get("description") or "")
        elif isinstance(raw_err, str):
            desc = raw_err
        quota_err = _classify_newznab_error(code, desc, default_scope="api")
        if quota_err is not None:
            raise quota_err
        raise UpstreamError(f"newznab indexer returned API error {code}".strip())
    if "@attributes" in data and "channel" not in data and "item" not in data:
        attrs_root = data.get("@attributes")
        if isinstance(attrs_root, dict) and attrs_root.get("code"):
            quota_err = _classify_newznab_error(
                str(attrs_root.get("code") or ""),
                str(attrs_root.get("description") or ""),
                default_scope="api",
            )
            if quota_err is not None:
                raise quota_err
            raise UpstreamError(f"newznab indexer returned API error {attrs_root.get('code')}")
    channel = data.get("channel")
    if isinstance(channel, dict):
        acct = channel.get("account")
        if isinstance(acct, dict):
            acct_attrs = acct.get("@attributes") if isinstance(acct.get("@attributes"), dict) else acct
            acct_status = str(acct_attrs.get("status") or "").strip()
            low_status = acct_status.lower()
            if acct_status and any(
                tok in low_status
                for tok in ("flagged", "suspended", "expired", "disabled", "banned", "inactive", "invalid")
            ):
                raise IndexerQuotaError(
                    f"newznab account error: {acct_status}",
                    code="101",
                    scope="auth",
                    cooldown_seconds=6 * 3600.0,
                )
        raw_items = channel.get("item")
    else:
        # Some indexers/aggregators place items at top-level 'item'
        raw_items = data.get("item")
    if raw_items is None:
        return []
    if isinstance(raw_items, dict):
        raw_items = [raw_items]
    if not isinstance(raw_items, list):
        return []

    results: list[ReleaseItem] = []
    for entry in raw_items:
        if not isinstance(entry, dict):
            continue
        title = str(entry.get("title") or "").strip()
        if not title:
            continue
        attrs = _extract_attr_map(entry)
        nzb_id = _extract_nzb_id(entry, attrs)
        if not nzb_id:
            continue
        size_bytes = _extract_size(entry, attrs)

        def _parse_int(key: str) -> int:
            try:
                return int(attrs.get(key, "0"))
            except ValueError:
                return 0

        results.append(
            ReleaseItem(
                nzb_id=nzb_id,
                title=title,
                size_bytes=size_bytes,
                grabs=_parse_int("grabs"),
                password=_parse_int("password"),
                thumbs_up=_parse_int("thumbsup"),
                thumbs_down=_parse_int("thumbsdown"),
                pub_timestamp=_parse_pub_timestamp(entry.get("pubDate")),
                indexer_id=indexer_id,
                indexer_name=indexer_name,
                password_reject_min=password_reject_min,
                indexer_priority=indexer_priority,
                indexer_cost=indexer_cost,
            )
        )
    return results


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    return tag.lower()


def parse_newznab_xml(
    raw_xml: bytes,
    *,
    indexer_id: str = "",
    indexer_name: str = "",
    password_reject_min: int = 2,
    indexer_priority: int = 0,
    indexer_cost: int = 0,
) -> list[ReleaseItem]:
    """Parse standard Newznab RSS/XML responses (fallback for indexers without JSON support)."""
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        raise UpstreamError("upstream returned invalid XML") from exc

    if _local_tag(root.tag) == "error":
        code = root.attrib.get("code", "")
        desc = root.attrib.get("description", "")
        quota_err = _classify_newznab_error(code, desc, default_scope="api")
        if quota_err is not None:
            raise quota_err
        raise UpstreamError(f"newznab XML error {code}".strip())

    for elem in root.iter():
        if _local_tag(elem.tag) == "account":
            acct_status = str(elem.attrib.get("status") or "").strip()
            low_status = acct_status.lower()
            if acct_status and any(
                tok in low_status
                for tok in ("flagged", "suspended", "expired", "disabled", "banned", "inactive", "invalid")
            ):
                raise IndexerQuotaError(
                    f"newznab account error: {acct_status}",
                    code="101",
                    scope="auth",
                    cooldown_seconds=6 * 3600.0,
                )

    results: list[ReleaseItem] = []
    for elem in root.iter():
        if _local_tag(elem.tag) != "item":
            continue
        title = ""
        link = ""
        guid = ""
        pub_date = ""
        enclosure_len = 0
        attrs: dict[str, str] = {}
        for child in elem:
            ctag = _local_tag(child.tag)
            if ctag == "title":
                title = (child.text or "").strip()
            elif ctag == "link":
                link = (child.text or "").strip()
            elif ctag == "guid":
                guid = (child.text or "").strip()
            elif ctag == "pubdate":
                pub_date = (child.text or "").strip()
            elif ctag == "enclosure":
                raw_len = child.attrib.get("length", "")
                try:
                    enclosure_len = int(raw_len)
                except ValueError:
                    enclosure_len = 0
            elif ctag == "attr":
                name = child.attrib.get("name")
                val = child.attrib.get("value")
                if name and val is not None:
                    attrs[name.lower()] = val
        if not title:
            continue
        nzb_id = _extract_nzb_id_from_strings(link, guid, attrs.get("guid", ""))
        if not nzb_id:
            continue
        size_bytes = 0
        for cand in (attrs.get("size"), enclosure_len):
            if cand:
                try:
                    v = int(str(cand).strip())
                    if v > 0:
                        size_bytes = v
                        break
                except ValueError:
                    continue

        def _pint(k: str) -> int:
            try:
                return int(attrs.get(k, "0"))
            except ValueError:
                return 0

        results.append(
            ReleaseItem(
                nzb_id=nzb_id,
                title=title,
                size_bytes=size_bytes,
                grabs=_pint("grabs"),
                password=_pint("password"),
                thumbs_up=_pint("thumbsup"),
                thumbs_down=_pint("thumbsdown"),
                pub_timestamp=_parse_pub_timestamp(pub_date),
                indexer_id=indexer_id,
                indexer_name=indexer_name,
                password_reject_min=password_reject_min,
                indexer_priority=indexer_priority,
                indexer_cost=indexer_cost,
            )
        )
    return results


class _HttpConnPool:
    """Thread-safe pool of HTTP/1.1 keep-alive connections (direct by default, optional per-indexer HTTP proxy)."""

    def __init__(
        self,
        *,
        timeout: float = 12.0,
        ssl_context: ssl.SSLContext | None = None,
        max_idle_per_origin: int = 20,
        max_idle_seconds: float = 50.0,
    ) -> None:
        self._timeout = timeout
        self._ssl_context = ssl_context if ssl_context is not None else ssl.create_default_context()
        self._max_idle = max_idle_per_origin
        self._max_idle_seconds = max_idle_seconds
        self._lock = threading.Lock()
        self._pools: dict[
            tuple[str, str, int, str], queue.LifoQueue[tuple[http.client.HTTPConnection, float]]
        ] = {}

    def _queue_for(
        self, origin: tuple[str, str, int, str]
    ) -> queue.LifoQueue[tuple[http.client.HTTPConnection, float]]:
        with self._lock:
            q = self._pools.get(origin)
            if q is None:
                q = queue.LifoQueue(maxsize=self._max_idle)
                self._pools[origin] = q
            return q

    def _checkout(
        self, q: queue.LifoQueue[tuple[http.client.HTTPConnection, float]]
    ) -> http.client.HTTPConnection | None:
        now = time.monotonic()
        while True:
            try:
                conn, last_used = q.get_nowait()
            except queue.Empty:
                return None
            if (now - last_used) > self._max_idle_seconds:
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            return conn

    @staticmethod
    def _proxy_auth_header(parsed_proxy: urllib.parse.SplitResult) -> dict[str, str]:
        if parsed_proxy.username is None and parsed_proxy.password is None:
            return {}
        user = urllib.parse.unquote(parsed_proxy.username or "")
        pwd = urllib.parse.unquote(parsed_proxy.password or "")
        token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
        return {"Proxy-Authorization": f"Basic {token}"}

    def _open(
        self, scheme: str, host: str, port: int, proxy_url: str = ""
    ) -> http.client.HTTPConnection:
        if proxy_url:
            parsed_proxy = urllib.parse.urlsplit(proxy_url)
            proxy_host = parsed_proxy.hostname
            proxy_port = parsed_proxy.port or 8080
            if not proxy_host:
                raise UpstreamError("invalid indexer proxy URL")
            if scheme == "https":
                conn = http.client.HTTPSConnection(
                    proxy_host, proxy_port, timeout=self._timeout, context=self._ssl_context
                )
                tunnel_headers = self._proxy_auth_header(parsed_proxy)
                conn.set_tunnel(host, port, headers=tunnel_headers or None)
                return conn
            if scheme == "http":
                return http.client.HTTPConnection(proxy_host, proxy_port, timeout=self._timeout)
            raise UpstreamError(f"unsupported URL scheme: {scheme}")
        if scheme == "https":
            return http.client.HTTPSConnection(
                host, port, timeout=self._timeout, context=self._ssl_context
            )
        if scheme == "http":
            return http.client.HTTPConnection(host, port, timeout=self._timeout)
        raise UpstreamError(f"unsupported URL scheme: {scheme}")

    def get_bytes(
        self,
        url: str,
        *,
        headers: dict[str, str],
        max_bytes: int,
        allow_redirects: bool,
        error_prefix: str = "upstream",
        max_redirects: int = 3,
        require_public_host: bool = False,
        proxy_url: str = "",
    ) -> bytes:
        payload, _ = self.get_bytes_with_headers(
            url,
            headers=headers,
            max_bytes=max_bytes,
            allow_redirects=allow_redirects,
            error_prefix=error_prefix,
            max_redirects=max_redirects,
            require_public_host=require_public_host,
            proxy_url=proxy_url,
        )
        return payload

    def get_bytes_with_headers(
        self,
        url: str,
        *,
        headers: dict[str, str],
        max_bytes: int,
        allow_redirects: bool,
        error_prefix: str = "upstream",
        max_redirects: int = 3,
        require_public_host: bool = False,
        quota_scope: str = "api",
        proxy_url: str = "",
        same_origin_redirects_only: bool = False,
    ) -> tuple[bytes, dict[str, str]]:
        current_url = url
        initial_parsed = urllib.parse.urlsplit(url)
        initial_origin = (
            initial_parsed.scheme.lower(),
            (initial_parsed.hostname or "").lower(),
            initial_parsed.port or (443 if initial_parsed.scheme.lower() == "https" else 80),
        )
        for _hop in range(max_redirects + 1):
            parsed = urllib.parse.urlsplit(current_url)
            scheme = parsed.scheme.lower()
            host = parsed.hostname
            if not host or scheme not in ("http", "https"):
                raise UpstreamError(f"{error_prefix} invalid URL")
            if require_public_host:
                try:
                    validate_public_host(host, allow_private=False)
                except ConfigParseError as exc:
                    raise UpstreamError(f"{error_prefix} blocked host") from exc
            port = parsed.port or (443 if scheme == "https" else 80)
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
            origin = (scheme, host, port, proxy_url)
            q = self._queue_for(origin)

            req_headers = dict(headers)
            req_headers["Connection"] = "keep-alive"
            request_target = path
            if proxy_url and scheme == "http":
                request_target = current_url
                req_headers.update(self._proxy_auth_header(urllib.parse.urlsplit(proxy_url)))

            redirect_target: str | None = None
            retried_429 = False
            for attempt in range(3):
                conn: http.client.HTTPConnection | None = None
                reused = False
                if attempt == 0:
                    conn = self._checkout(q)
                    reused = conn is not None
                if conn is None:
                    conn = self._open(scheme, host, port, proxy_url=proxy_url)
                try:
                    conn.request("GET", request_target, headers=req_headers)
                    resp = conn.getresponse()
                except (http.client.HTTPException, OSError, TimeoutError) as exc:
                    try:
                        conn.close()
                    except OSError:
                        pass
                    if reused:
                        continue
                    raise UpstreamError(f"{error_prefix} request failed") from exc

                status = resp.status
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                if 300 <= status < 400:
                    loc = resp.getheader("Location")
                    try:
                        conn.close()
                    except OSError:
                        pass
                    if not allow_redirects:
                        raise RedirectBlockedError(f"redirect {status} blocked")
                    if not loc:
                        raise UpstreamError(f"{error_prefix} HTTP {status}")
                    redirect_target = urllib.parse.urljoin(current_url, loc)
                    if same_origin_redirects_only:
                        target_parsed = urllib.parse.urlsplit(redirect_target)
                        target_origin = (
                            target_parsed.scheme.lower(),
                            (target_parsed.hostname or "").lower(),
                            target_parsed.port or (443 if target_parsed.scheme.lower() == "https" else 80),
                        )
                        if target_origin != initial_origin:
                            raise RedirectBlockedError(f"cross-origin redirect {status} blocked")
                    break

                if status == 429:
                    retry_after_raw = resp.getheader("Retry-After") or ""
                    try:
                        conn.close()
                    except OSError:
                        pass
                    parsed_retry: float | None = None
                    try:
                        parsed_retry = float(retry_after_raw.strip())
                    except ValueError:
                        parsed_retry = None
                    if not retried_429 and parsed_retry is not None and 0.0 < parsed_retry <= 2.0:
                        retried_429 = True
                        time.sleep(max(0.15, parsed_retry))
                        continue
                    cooldown = (
                        max(60.0, min(3600.0, parsed_retry))
                        if parsed_retry is not None and parsed_retry > 2.0
                        else 900.0
                    )
                    raise IndexerQuotaError(
                        f"{error_prefix} HTTP 429",
                        code="429",
                        scope=quota_scope,
                        cooldown_seconds=cooldown,
                    )

                if status in (401, 403):
                    try:
                        conn.close()
                    except OSError:
                        pass
                    raise IndexerQuotaError(
                        f"{error_prefix} HTTP {status}",
                        code=str(status),
                        scope="auth",
                        cooldown_seconds=6 * 3600.0,
                    )

                if status != 200:
                    try:
                        conn.close()
                    except OSError:
                        pass
                    raise UpstreamError(f"{error_prefix} HTTP {status}")

                try:
                    encoding = (resp.headers.get("Content-Encoding") or "").strip().lower()
                    if encoding == "gzip":
                        payload = _read_bounded_gzip(resp, max_bytes)
                    else:
                        payload = _read_bounded(resp, max_bytes)
                except (PayloadTooLargeError, UpstreamError):
                    try:
                        conn.close()
                    except OSError:
                        pass
                    raise
                except (http.client.HTTPException, OSError, TimeoutError) as exc:
                    try:
                        conn.close()
                    except OSError:
                        pass
                    if reused:
                        continue
                    raise UpstreamError(f"{error_prefix} request failed") from exc

                conn_hdr = (resp.headers.get("Connection") or "").strip().lower()
                if not resp.will_close and conn_hdr != "close":
                    try:
                        q.put_nowait((conn, time.monotonic()))
                    except queue.Full:
                        try:
                            conn.close()
                        except OSError:
                            pass
                else:
                    try:
                        conn.close()
                    except OSError:
                        pass
                return payload, resp_headers

            if redirect_target is None:
                raise UpstreamError(f"{error_prefix} request failed")
            current_url = redirect_target

        raise UpstreamError(f"{error_prefix} too many redirects")

    def close(self) -> None:
        with self._lock:
            queues = list(self._pools.values())
            self._pools.clear()
        for q in queues:
            while True:
                try:
                    conn, _ = q.get_nowait()
                    conn.close()
                except (queue.Empty, OSError):
                    break


class UpstreamClient:
    """Direct-egress HTTP/1.1 keep-alive client for Cinemeta and 1..N Newznab indexers."""

    def __init__(
        self,
        *,
        cinemeta_base_url: str,
        nzbgeek_base_url: str = "",
        nzbgeek_apikey: str = "",
        rate_limiter: RateLimiter | None = None,
        indexers: tuple[IndexerConfig, ...] = (),
        timeout_seconds: float = 12.0,
        max_nzb_bytes: int = 20 * 1024 * 1024,
        max_json_bytes: int = 8 * 1024 * 1024,
        ssl_context: ssl.SSLContext | None = None,
        require_public_hosts: bool = False,
        quota_store: CacheStore | None = None,
    ) -> None:
        self._cinemeta_base = cinemeta_base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._max_nzb_bytes = max_nzb_bytes
        self._max_json_bytes = max_json_bytes
        self._require_public_hosts = require_public_hosts
        self._quota_store = quota_store
        self._pool = _HttpConnPool(
            timeout=timeout_seconds,
            ssl_context=ssl_context,
            max_idle_per_origin=16,
        )
        self._search_executor = ThreadPoolExecutor(
            max_workers=8,
            thread_name_prefix="nzb-idx",
        )
        self._limiter_lock = threading.Lock()
        self._limiters: dict[str, RateLimiter] = {}

        if indexers:
            self._indexers = tuple(indexers)
            if rate_limiter is not None and len(self._indexers) == 1:
                self._limiters[self._indexers[0].id] = rate_limiter
        elif nzbgeek_base_url and nzbgeek_apikey:
            default_idx = IndexerConfig(
                id="default",
                name="NZBGeek",
                base_url=nzbgeek_base_url.rstrip("/"),
                apikey=nzbgeek_apikey,
                limit=500,
                password_reject_min=2,
            )
            self._indexers = (default_idx,)
            if rate_limiter is not None:
                self._limiters["default"] = rate_limiter
        else:
            self._indexers = ()

    @property
    def default_indexers(self) -> tuple[IndexerConfig, ...]:
        return self._indexers

    def _limiter_for(self, indexer: IndexerConfig) -> RateLimiter:
        with self._limiter_lock:
            limiter = self._limiters.get(indexer.id)
            if limiter is None:
                limiter = RateLimiter(
                    rate_per_second=indexer.rate_limit_per_second,
                    burst=indexer.rate_limit_burst,
                )
                self._limiters[indexer.id] = limiter
            return limiter

    def _resolve_indexer(
        self,
        indexer_id: str,
        indexers: tuple[IndexerConfig, ...] | None = None,
    ) -> IndexerConfig:
        pool = indexers if indexers is not None else self._indexers
        for idx in pool:
            if idx.id == indexer_id:
                return idx
        if len(pool) == 1 and indexer_id in ("", "default"):
            return pool[0]
        if pool and indexer_id == "default":
            return pool[0]
        raise UpstreamError(f"unknown indexer: {indexer_id}")

    def close(self) -> None:
        self._search_executor.shutdown(wait=False, cancel_futures=True)
        self._pool.close()

    def _sync_headers_to_quota(self, indexer: IndexerConfig, headers: dict[str, str]) -> dict[str, int]:
        parsed = extract_quota_headers(headers)
        if self._quota_store is not None and parsed:
            self._quota_store.update_indexer_server_quota(
                indexer.quota_key(),
                api_current=parsed.get("api_current"),
                api_limit=parsed.get("api_limit"),
                grab_current=parsed.get("grab_current"),
                grab_limit=parsed.get("grab_limit"),
            )
        rcode = headers.get("x-dnzb-rcode", "").strip()
        if rcode and rcode != "200":
            rtext = headers.get("x-dnzb-rtext", "").strip()
            qerr = _classify_newznab_error(rcode, rtext, default_scope="api")
            if qerr is not None:
                if self._quota_store is not None:
                    self._quota_store.set_indexer_cooldown(
                        indexer.quota_key(),
                        scope=qerr.scope,
                        duration_seconds=qerr.cooldown_seconds,
                        reason=f"header_{qerr.code}",
                    )
                raise qerr
        return parsed

    def _check_quota_or_raise(self, indexer: IndexerConfig, *, kind: str) -> None:
        if self._quota_store is None:
            return
        daily_lim = indexer.daily_api_limit if kind == "api" else indexer.daily_grab_limit
        allowed, reason = self._quota_store.can_use_indexer(
            indexer.quota_key(),
            kind=kind,
            daily_limit=daily_lim,
        )
        if not allowed:
            raise IndexerQuotaError(
                f"indexer {indexer.name} skipped ({reason})",
                code="local_quota",
                scope=kind,
                cooldown_seconds=0.0,
            )

    def _record_quota_error(self, indexer: IndexerConfig, err: IndexerQuotaError) -> None:
        if self._quota_store is not None and err.cooldown_seconds > 0:
            self._quota_store.set_indexer_cooldown(
                indexer.quota_key(),
                scope=err.scope,
                duration_seconds=err.cooldown_seconds,
                reason=err.code or err.scope,
            )

    def _get_json(self, url: str, *, allow_redirects: bool = True, require_public: bool = False) -> dict[str, Any]:
        raw = self._pool.get_bytes(
            url,
            headers={
                "Accept": "application/json",
                "Accept-Encoding": "gzip",
                "User-Agent": "NZBio/1.1",
            },
            max_bytes=self._max_json_bytes,
            allow_redirects=allow_redirects,
            error_prefix="upstream",
            require_public_host=require_public,
        )
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise UpstreamError("upstream returned invalid JSON") from exc
        if not isinstance(parsed, dict):
            raise UpstreamError("upstream JSON root must be an object")
        return parsed

    def fetch_cinemeta(self, media_type: str, imdb_id: str) -> CinemetaMeta | None:
        url = f"{self._cinemeta_base}/meta/{media_type}/{imdb_id}.json"
        data = self._get_json(url, allow_redirects=True, require_public=False)
        meta = data.get("meta")
        if not isinstance(meta, dict):
            return None
        title = str(meta.get("name") or "").strip()
        release_info = str(meta.get("releaseInfo") or meta.get("year") or "")
        year_match = _YEAR_RE.search(release_info)
        year = year_match.group(1) if year_match else ""
        raw_tvdb = meta.get("tvdb_id")
        if raw_tvdb is None:
            raw_tvdb = meta.get("tvdbId")
        tvdb_str = str(raw_tvdb).strip() if raw_tvdb is not None else ""
        if not _TVDB_DIGITS_RE.fullmatch(tvdb_str):
            tvdb_str = ""
        return CinemetaMeta(imdb_id=imdb_id, title=title, year=year, tvdb_id=tvdb_str)

    def _newznab_search_one(
        self,
        indexer: IndexerConfig,
        params: dict[str, str],
        *,
        require_public: bool | None = None,
        return_headers: bool = False,
        bypass_quota_check: bool = False,
    ) -> Any:
        limiter = self._limiter_for(indexer)
        enforce_public = self._require_public_hosts if require_public is None else require_public

        def _do(limit_val: int) -> tuple[list[ReleaseItem], dict[str, str]]:
            if not bypass_quota_check:
                self._check_quota_or_raise(indexer, kind="api")
            limiter.acquire()
            full_params = dict(params)
            full_params["extended"] = "1"
            full_params["limit"] = str(limit_val)
            full_params["o"] = "json"
            full_params["apikey"] = indexer.apikey
            url = f"{indexer.api_endpoint}?{urllib.parse.urlencode(full_params)}"
            try:
                raw, resp_headers = self._pool.get_bytes_with_headers(
                    url,
                    headers={
                        "Accept": "application/json, application/rss+xml, application/xml, text/xml",
                        "Accept-Encoding": "gzip",
                        "User-Agent": "NZBio/1.1",
                    },
                    max_bytes=self._max_json_bytes,
                    allow_redirects=False,
                    error_prefix="upstream",
                    require_public_host=enforce_public,
                    quota_scope="api",
                    proxy_url=indexer.proxy,
                )
            except IndexerQuotaError as exc:
                self._record_quota_error(indexer, exc)
                raise

            if self._quota_store is not None:
                self._quota_store.record_indexer_usage(
                    indexer.quota_key(),
                    kind="api",
                    persist=(indexer.daily_api_limit > 0),
                )
            self._sync_headers_to_quota(indexer, resp_headers)

            stripped = raw.lstrip(b"\xef\xbb\xbf \t\r\n")
            try:
                if stripped.startswith(b"<"):
                    items = parse_newznab_xml(
                        stripped,
                        indexer_id=indexer.id,
                        indexer_name=indexer.name,
                        password_reject_min=indexer.password_reject_min,
                        indexer_priority=indexer.priority,
                        indexer_cost=indexer.cost_rank,
                    )
                    return items, resp_headers
                try:
                    parsed = json.loads(stripped.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise UpstreamError("upstream returned invalid JSON") from exc
                if not isinstance(parsed, dict):
                    raise UpstreamError("upstream JSON root must be an object")
                body_quota = extract_quota_from_body(parsed)
                if self._quota_store is not None and body_quota:
                    self._quota_store.update_indexer_server_quota(
                        indexer.quota_key(),
                        api_current=body_quota.get("api_current"),
                        api_limit=body_quota.get("api_limit"),
                        grab_current=body_quota.get("grab_current"),
                        grab_limit=body_quota.get("grab_limit"),
                    )
                items = parse_newznab_items(
                    parsed,
                    indexer_id=indexer.id,
                    indexer_name=indexer.name,
                    password_reject_min=indexer.password_reject_min,
                    indexer_priority=indexer.priority,
                    indexer_cost=indexer.cost_rank,
                )
                return items, resp_headers
            except IndexerQuotaError as exc:
                self._record_quota_error(indexer, exc)
                raise

        try:
            items, hdrs = _do(indexer.limit)
        except IndexerQuotaError:
            raise
        except UpstreamError:
            if indexer.limit > 100:
                items, hdrs = _do(100)
            else:
                raise
        return (items, hdrs) if return_headers else items

    def _fanout_search(
        self,
        indexers: tuple[IndexerConfig, ...],
        fn_for_indexer: Any,
    ) -> list[ReleaseItem]:
        if not indexers:
            return []
        if len(indexers) == 1:
            return fn_for_indexer(indexers[0])
        merged: list[ReleaseItem] = []
        errors: list[Exception] = []
        futs = [self._search_executor.submit(fn_for_indexer, idx) for idx in indexers]
        for fut in futs:
            try:
                merged.extend(fut.result())
            except Exception as exc:
                errors.append(exc)
        if not merged and len(errors) == len(indexers):
            first = errors[0]
            if isinstance(first, UpstreamError):
                raise first
            raise UpstreamError(str(first)) from first
        return merged

    def search_movie_one_by_imdb(
        self,
        indexer: IndexerConfig,
        imdb_id: str,
        *,
        require_public: bool | None = None,
    ) -> list[ReleaseItem]:
        return self._newznab_search_one(
            indexer,
            {"t": "movie", "imdbid": imdb_id[2:]},
            require_public=require_public,
        )

    def search_movie_one_by_title(
        self,
        indexer: IndexerConfig,
        meta: CinemetaMeta | None,
        *,
        require_public: bool | None = None,
    ) -> list[ReleaseItem]:
        if meta is None or not meta.title:
            return []
        query = f"{meta.title} {meta.year}".strip()
        return self._newznab_search_one(
            indexer,
            {"t": "movie", "q": query},
            require_public=require_public,
        )

    def search_movie_by_imdb(
        self,
        imdb_id: str,
        *,
        indexers: tuple[IndexerConfig, ...] | None = None,
        require_public: bool | None = None,
    ) -> list[ReleaseItem]:
        active = indexers if indexers is not None else self._indexers
        return self._fanout_search(
            active,
            lambda idx: self._newznab_search_one(
                idx,
                {"t": "movie", "imdbid": imdb_id[2:]},
                require_public=require_public,
            ),
        )

    def search_movie_by_title(
        self,
        meta: CinemetaMeta | None,
        *,
        indexers: tuple[IndexerConfig, ...] | None = None,
        require_public: bool | None = None,
    ) -> list[ReleaseItem]:
        if meta is None or not meta.title:
            return []
        query = f"{meta.title} {meta.year}".strip()
        active = indexers if indexers is not None else self._indexers
        return self._fanout_search(
            active,
            lambda idx: self._newznab_search_one(
                idx,
                {"t": "movie", "q": query},
                require_public=require_public,
            ),
        )

    def search_movie(
        self,
        imdb_id: str,
        meta: CinemetaMeta | None,
        *,
        indexers: tuple[IndexerConfig, ...] | None = None,
        require_public: bool | None = None,
    ) -> list[ReleaseItem]:
        items = self.search_movie_by_imdb(
            imdb_id, indexers=indexers, require_public=require_public
        )
        if items or meta is None or not meta.title:
            return items
        return self.search_movie_by_title(meta, indexers=indexers, require_public=require_public)

    def _search_series_one(
        self,
        indexer: IndexerConfig,
        season: int,
        episode: int,
        meta: CinemetaMeta | None,
        *,
        imdb_id: str = "",
        require_public: bool | None = None,
    ) -> list[ReleaseItem]:
        items: list[ReleaseItem] = []
        low_url = indexer.base_url.lower()
        prefers_imdb_tv = "drunkenslug" in low_url or "ninjacentral" in low_url
        tight_api_cap = 0 < indexer.daily_api_limit <= 100
        hits_used = 0

        if prefers_imdb_tv and imdb_id and indexer.id != "default":
            # DrunkenSlug & NinjaCentral support direct tvsearch by imdbid (which is always available
            # from Stremio without relying on Cinemeta TVDB mappings) — saves hits on tight quotas.
            try:
                hits_used += 1
                items = self._newznab_search_one(
                    indexer,
                    {
                        "t": "tvsearch",
                        "imdbid": imdb_id[2:] if imdb_id.startswith("tt") else imdb_id,
                        "season": str(season),
                        "ep": str(episode),
                    },
                    require_public=require_public,
                )
            except IndexerQuotaError:
                return []
            except UpstreamError:
                items = []

        if not items and meta is not None and meta.tvdb_id:
            if not (tight_api_cap and hits_used >= 2):
                try:
                    hits_used += 1
                    items = self._newznab_search_one(
                        indexer,
                        {
                            "t": "tvsearch",
                            "tvdbid": meta.tvdb_id,
                            "season": str(season),
                            "ep": str(episode),
                        },
                        require_public=require_public,
                    )
                except IndexerQuotaError:
                    return []
                except UpstreamError:
                    items = []

        if not items and not prefers_imdb_tv and imdb_id and indexer.id != "default":
            # Avoid burning a 3-query chain on tightly-capped indexers; fall straight to text query.
            if not (tight_api_cap and hits_used >= 1):
                try:
                    hits_used += 1
                    items = self._newznab_search_one(
                        indexer,
                        {
                            "t": "tvsearch",
                            "imdbid": imdb_id[2:] if imdb_id.startswith("tt") else imdb_id,
                            "season": str(season),
                            "ep": str(episode),
                        },
                        require_public=require_public,
                    )
                except IndexerQuotaError:
                    return []
                except UpstreamError:
                    items = []

        if items or meta is None or not meta.title:
            return items
        if tight_api_cap and hits_used >= 2:
            return items
        query = f"{meta.title} S{season:02d}E{episode:02d}"
        try:
            return self._newznab_search_one(
                indexer,
                {"t": "tvsearch", "q": query},
                require_public=require_public,
            )
        except IndexerQuotaError:
            return []

    def search_series_one(
        self,
        indexer: IndexerConfig,
        season: int,
        episode: int,
        meta: CinemetaMeta | None,
        *,
        imdb_id: str = "",
        require_public: bool | None = None,
    ) -> list[ReleaseItem]:
        return self._search_series_one(
            indexer,
            season,
            episode,
            meta,
            imdb_id=imdb_id,
            require_public=require_public,
        )

    def search_series(
        self,
        season: int,
        episode: int,
        meta: CinemetaMeta | None,
        *,
        imdb_id: str = "",
        indexers: tuple[IndexerConfig, ...] | None = None,
        require_public: bool | None = None,
    ) -> list[ReleaseItem]:
        active = indexers if indexers is not None else self._indexers
        return self._fanout_search(
            active,
            lambda idx: self._search_series_one(
                idx,
                season,
                episode,
                meta,
                imdb_id=imdb_id,
                require_public=require_public,
            ),
        )

    def search_series_text(
        self,
        season: int,
        episode: int,
        meta: CinemetaMeta | None,
        *,
        indexers: tuple[IndexerConfig, ...] | None = None,
        require_public: bool | None = None,
    ) -> list[ReleaseItem]:
        """Anchored text-search rescue for series releases missing a tvdbid tag."""
        if meta is None or not meta.title:
            return []
        query = f"{meta.title} S{season:02d}E{episode:02d}"
        active = indexers if indexers is not None else self._indexers
        raw = self._fanout_search(
            active,
            lambda idx: self._newznab_search_one(
                idx,
                {"t": "tvsearch", "q": query},
                require_public=require_public,
            ),
        )
        return [
            item
            for item in raw
            if matches_series_text_query(item.title, meta.title, season, episode)
        ]

    def download_nzb(
        self,
        storage_nzb_id: str,
        *,
        indexers: tuple[IndexerConfig, ...] | None = None,
        require_public: bool | None = None,
    ) -> bytes:
        idx_id, raw_id = split_storage_nzb_id(storage_nzb_id)
        if not _is_valid_nzb_id(raw_id):
            raise InvalidNzbError("invalid nzb_id")
        indexer = self._resolve_indexer(idx_id, indexers=indexers)
        self._check_quota_or_raise(indexer, kind="grab")
        self._limiter_for(indexer).acquire()
        enforce_public = self._require_public_hosts if require_public is None else require_public
        query = urllib.parse.urlencode({"t": "get", "id": raw_id, "apikey": indexer.apikey})
        url = f"{indexer.api_endpoint}?{query}"
        try:
            payload, resp_headers = self._pool.get_bytes_with_headers(
                url,
                headers={
                    "Accept": "application/x-nzb, application/xml, text/xml",
                    "Accept-Encoding": "gzip",
                    "User-Agent": "NZBio/1.1",
                },
                max_bytes=self._max_nzb_bytes,
                allow_redirects=True,
                same_origin_redirects_only=True,
                max_redirects=2,
                error_prefix="nzb download",
                require_public_host=enforce_public,
                quota_scope="grab",
                proxy_url=indexer.proxy,
            )
        except IndexerQuotaError as exc:
            self._record_quota_error(indexer, exc)
            raise
        self._sync_headers_to_quota(indexer, resp_headers)
        try:
            validated = validate_nzb_payload(payload)
        except IndexerQuotaError as exc:
            self._record_quota_error(indexer, exc)
            raise
        if self._quota_store is not None:
            self._quota_store.record_indexer_usage(
                indexer.quota_key(),
                kind="grab",
                persist=(indexer.daily_grab_limit > 0),
            )
        return validated

    def test_indexer(
        self,
        indexer: IndexerConfig,
        *,
        require_public: bool = False,
    ) -> tuple[bool, str]:
        """Verify Newznab endpoint connectivity, API key validity, and report any detected quota headers."""
        try:
            items, resp_headers = self._newznab_search_one(
                IndexerConfig(
                    id=indexer.id,
                    name=indexer.name,
                    base_url=indexer.base_url,
                    apikey=indexer.apikey,
                    limit=1,
                    rate_limit_per_second=indexer.rate_limit_per_second,
                    rate_limit_burst=indexer.rate_limit_burst,
                    password_reject_min=indexer.password_reject_min,
                    priority=indexer.priority,
                    daily_api_limit=indexer.daily_api_limit,
                    daily_grab_limit=indexer.daily_grab_limit,
                    health_mode=indexer.health_mode,
                    allow_prewarm=indexer.allow_prewarm,
                    proxy=indexer.proxy,
                ),
                {"t": "movie", "imdbid": "0133093"},
                require_public=require_public,
                return_headers=True,
                bypass_quota_check=True,
            )
            if self._quota_store is not None:
                self._quota_store.clear_indexer_cooldown(indexer.quota_key())
            quota_hdrs = extract_quota_headers(resp_headers)
            parts = [f"{len(items)} sample result{'s' if len(items) != 1 else ''}"]
            if "api_limit" in quota_hdrs:
                cur = quota_hdrs.get("api_current")
                parts.append(
                    f"API {cur}/{quota_hdrs['api_limit']}" if cur is not None else f"API limit {quota_hdrs['api_limit']}"
                )
            if "grab_limit" in quota_hdrs:
                cur = quota_hdrs.get("grab_current")
                parts.append(
                    f"Grabs {cur}/{quota_hdrs['grab_limit']}" if cur is not None else f"Grab limit {quota_hdrs['grab_limit']}"
                )
            return True, f"Connected ({' · '.join(parts)})"
        except IndexerQuotaError as exc:
            if exc.scope == "auth":
                return False, "Invalid API key, expired trial, or account suspended"
            if exc.scope == "grab":
                return False, "Indexer daily download/grab limit reached"
            return False, "Indexer API rate/daily limit reached"
        except UpstreamError as exc:
            msg = str(exc)
            if "error" in msg.lower():
                return False, "Indexer rejected API key or query"
            if "HTTP 401" in msg or "HTTP 403" in msg:
                return False, "Invalid API key or access denied"
            if "blocked host" in msg.lower():
                return False, "Private/local host blocked (enable --allow-private-indexers)"
            return False, "Indexer request failed"
