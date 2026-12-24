"""Direct-egress HTTP clients for Cinemeta and Newznab indexers with strict anti-SSRF guards."""

from __future__ import annotations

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

from .cache import RateLimiter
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
    if b"<nzb" not in head:
        raise InvalidNzbError("XML payload missing <nzb root element")
    if b"<error" in head and head.index(b"<error") < head.index(b"<nzb"):
        raise InvalidNzbError("XML payload is an indexer error")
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
    raw_attrs = item.get("attr")
    if isinstance(raw_attrs, dict):
        raw_attrs = [raw_attrs]
    if not isinstance(raw_attrs, list):
        return attrs
    for entry in raw_attrs:
        if not isinstance(entry, dict):
            continue
        inner = entry.get("@attributes")
        source = inner if isinstance(inner, dict) else entry
        name = source.get("name")
        value = source.get("value")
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
        candidates.append(enclosure.get("length"))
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
) -> list[ReleaseItem]:
    if "error" in data and "channel" not in data:
        raise UpstreamError("newznab indexer returned API error")
    channel = data.get("channel")
    if not isinstance(channel, dict):
        # Some indexers/aggregators place items at top-level 'item'
        raw_items = data.get("item")
    else:
        raw_items = channel.get("item")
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
) -> list[ReleaseItem]:
    """Parse standard Newznab RSS/XML responses (fallback for indexers without JSON support)."""
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        raise UpstreamError("upstream returned invalid XML") from exc

    if _local_tag(root.tag) == "error":
        code = root.attrib.get("code", "")
        raise UpstreamError(f"newznab XML error {code}".strip())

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
            )
        )
    return results


class _HttpConnPool:
    """Thread-safe pool of direct-egress HTTP/1.1 keep-alive connections (never uses proxies)."""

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
            tuple[str, str, int], queue.LifoQueue[tuple[http.client.HTTPConnection, float]]
        ] = {}

    def _queue_for(
        self, origin: tuple[str, str, int]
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

    def _open(self, scheme: str, host: str, port: int) -> http.client.HTTPConnection:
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
    ) -> bytes:
        current_url = url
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
            origin = (scheme, host, port)
            q = self._queue_for(origin)

            req_headers = dict(headers)
            req_headers["Connection"] = "keep-alive"

            redirect_target: str | None = None
            retried_429 = False
            for attempt in range(3):
                conn: http.client.HTTPConnection | None = None
                reused = False
                if attempt == 0:
                    conn = self._checkout(q)
                    reused = conn is not None
                if conn is None:
                    conn = self._open(scheme, host, port)
                try:
                    conn.request("GET", path, headers=req_headers)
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
                    break

                if status == 429 and not retried_429:
                    retry_after_raw = resp.getheader("Retry-After") or ""
                    try:
                        conn.close()
                    except OSError:
                        pass
                    retried_429 = True
                    try:
                        wait_s = max(0.2, min(2.0, float(retry_after_raw.strip())))
                    except ValueError:
                        wait_s = 0.75
                    time.sleep(wait_s)
                    continue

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
                return payload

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
    ) -> None:
        self._cinemeta_base = cinemeta_base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._max_nzb_bytes = max_nzb_bytes
        self._max_json_bytes = max_json_bytes
        self._require_public_hosts = require_public_hosts
        self._pool = _HttpConnPool(
            timeout=timeout_seconds,
            ssl_context=ssl_context,
            max_idle_per_origin=16,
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
        self._pool.close()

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
    ) -> list[ReleaseItem]:
        limiter = self._limiter_for(indexer)
        enforce_public = self._require_public_hosts if require_public is None else require_public

        def _do(limit_val: int) -> list[ReleaseItem]:
            limiter.acquire()
            full_params = dict(params)
            full_params["extended"] = "1"
            full_params["limit"] = str(limit_val)
            full_params["o"] = "json"
            full_params["apikey"] = indexer.apikey
            url = f"{indexer.api_endpoint}?{urllib.parse.urlencode(full_params)}"
            raw = self._pool.get_bytes(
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
            )
            stripped = raw.lstrip(b"\xef\xbb\xbf \t\r\n")
            if stripped.startswith(b"<"):
                return parse_newznab_xml(
                    stripped,
                    indexer_id=indexer.id,
                    indexer_name=indexer.name,
                    password_reject_min=indexer.password_reject_min,
                )
            try:
                parsed = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise UpstreamError("upstream returned invalid JSON") from exc
            if not isinstance(parsed, dict):
                raise UpstreamError("upstream JSON root must be an object")
            return parse_newznab_items(
                parsed,
                indexer_id=indexer.id,
                indexer_name=indexer.name,
                password_reject_min=indexer.password_reject_min,
            )

        try:
            return _do(indexer.limit)
        except UpstreamError:
            if indexer.limit > 100:
                return _do(100)
            raise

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
        with ThreadPoolExecutor(max_workers=min(len(indexers), 6), thread_name_prefix="nzb-idx") as pool:
            futs = [pool.submit(fn_for_indexer, idx) for idx in indexers]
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
        if meta is not None and meta.tvdb_id:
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
        if not items and imdb_id and indexer.id != "default":
            # Many Newznab indexers (e.g. DrunkenSlug, NZBfinder, Prowlarr) also match tvsearch by imdbid.
            try:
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
            except UpstreamError:
                items = []
        if items or meta is None or not meta.title:
            return items
        query = f"{meta.title} S{season:02d}E{episode:02d}"
        return self._newznab_search_one(
            indexer,
            {"t": "tvsearch", "q": query},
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
        self._limiter_for(indexer).acquire()
        enforce_public = self._require_public_hosts if require_public is None else require_public
        query = urllib.parse.urlencode({"t": "get", "id": raw_id, "apikey": indexer.apikey})
        url = f"{indexer.api_endpoint}?{query}"
        payload = self._pool.get_bytes(
            url,
            headers={
                "Accept": "application/x-nzb, application/xml, text/xml",
                "Accept-Encoding": "gzip",
                "User-Agent": "NZBio/1.1",
            },
            max_bytes=self._max_nzb_bytes,
            allow_redirects=False,
            error_prefix="nzb download",
            require_public_host=enforce_public,
        )
        return validate_nzb_payload(payload)

    def test_indexer(
        self,
        indexer: IndexerConfig,
        *,
        require_public: bool = False,
    ) -> tuple[bool, str]:
        """Verify Newznab endpoint connectivity and API key validity using a minimal query."""
        try:
            items = self._newznab_search_one(
                IndexerConfig(
                    id=indexer.id,
                    name=indexer.name,
                    base_url=indexer.base_url,
                    apikey=indexer.apikey,
                    limit=1,
                    rate_limit_per_second=indexer.rate_limit_per_second,
                    rate_limit_burst=indexer.rate_limit_burst,
                    password_reject_min=indexer.password_reject_min,
                ),
                {"t": "movie", "imdbid": "0133093"},
                require_public=require_public,
            )
            return True, f"Connected ({len(items)} sample result{'s' if len(items) != 1 else ''})"
        except UpstreamError as exc:
            msg = str(exc)
            if "error" in msg.lower():
                return False, "Indexer rejected API key or query"
            if "HTTP 401" in msg or "HTTP 403" in msg:
                return False, "Invalid API key or access denied"
            if "blocked host" in msg.lower():
                return False, "Private/local host blocked (enable --allow-private-indexers)"
            return False, "Indexer request failed"
