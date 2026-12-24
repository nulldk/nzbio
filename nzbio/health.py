"""Lightweight NNTP STAT health checker with persistent TLS connections."""

from __future__ import annotations

import html
import queue
import re
import socket
import ssl
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Callable

_MAX_SAMPLES = 3
_FAST_SLICE_THRESHOLD = 256 * 1024
_FILE_START_RE = re.compile(rb"<(?:[A-Za-z0-9_.-]+:)?file\b[^>]*>", re.IGNORECASE)
_FILE_END_RE = re.compile(rb"</(?:[A-Za-z0-9_.-]+:)?file>", re.IGNORECASE)
_SUBJECT_ATTR_RE = re.compile(rb'\bsubject\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', re.IGNORECASE)
_SEG_RE = re.compile(
    rb"<(?:[A-Za-z0-9_.-]+:)?segment\b[^>]*>\s*([^<\s][^<]*?)\s*</(?:[A-Za-z0-9_.-]+:)?segment>",
    re.IGNORECASE,
)
_AUX_FILE_RE = re.compile(
    r"(?:\.vol\d+\+\d+|\.vol-\d+)?\.par2\b|\.(?:nfo|sfv|srr|srs|nzb|txt|jpg|jpeg|png|srt|sub|idx)\b",
    re.IGNORECASE,
)
_UNSTREAMABLE_FILE_RE = re.compile(
    r"\.(?:7z(?:\.\d+)?|zip|iso|img|exe|bat|scr)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class NntpServer:
    url: str
    scheme: str
    host: str
    port: int
    username: str
    password: str


def parse_nntp_url(raw: str) -> NntpServer | None:
    parsed = urllib.parse.urlsplit(raw.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("nntp", "nntps") or not parsed.hostname:
        return None
    port = parsed.port or (563 if scheme == "nntps" else 119)
    user = urllib.parse.unquote(parsed.username or "")
    pw = urllib.parse.unquote(parsed.password or "")
    return NntpServer(
        url=raw.strip(),
        scheme=scheme,
        host=parsed.hostname,
        port=port,
        username=user,
        password=pw,
    )


def _format_mid(raw: str) -> str:
    mid = raw.strip()
    return mid if mid.startswith("<") and mid.endswith(">") else f"<{mid}>"


def _extract_subject(open_tag: bytes) -> str:
    match = _SUBJECT_ATTR_RE.search(open_tag)
    if match is None:
        return ""
    raw = match.group(1) if match.group(1) is not None else (match.group(2) or b"")
    return html.unescape(raw.decode("utf-8", errors="ignore"))


def _sample_span_mids(nzb_xml: bytes, start: int, end: int, samples: int) -> list[bytes]:
    length = end - start
    if samples <= 1:
        match = _SEG_RE.search(nzb_xml, start, end)
        return [match.group(1)] if match is not None else []
    if length <= _FAST_SLICE_THRESHOLD:
        all_matches = _SEG_RE.findall(nzb_xml, start, end)
        n = len(all_matches)
        if n <= samples:
            return all_matches
        idxs = sorted({round(i * (n - 1) / (samples - 1)) for i in range(samples)})
        return [all_matches[i] for i in idxs]
    raw_mids: list[bytes] = []
    seen: set[bytes] = set()
    for i in range(samples):
        if i == samples - 1:
            tail_start = max(start, end - 8192)
            tail_matches = _SEG_RE.findall(nzb_xml, tail_start, end)
            val = tail_matches[-1] if tail_matches else None
        else:
            offset = start + int(i * length / (samples - 1))
            match = _SEG_RE.search(nzb_xml, offset, end)
            val = match.group(1) if match is not None else None
        if val is not None and val not in seen:
            seen.add(val)
            raw_mids.append(val)
    return raw_mids


def extract_sample_message_ids(nzb_xml: bytes, samples: int = _MAX_SAMPLES) -> tuple[list[str], bool]:
    """Return (sample_message_ids, is_rejected) from an NZB document.

    Uses O(1)-memory byte-slice scanning so 10-15 MiB 4K remux NZBs (~100k segments) never
    allocate a multi-hundred-MB ElementTree DOM.
    - Ignores .par2/.nfo/.sfv auxiliary files so multi-part RARs are never probed on recovery
      volumes while the actual video parts are DMCA'd.
    - Rejects unstreamable archives (.7z/.7z.001/.zip/.iso/.img).
    - Note: <meta type="password"> is intentionally ignored because indexers such as
      NZBGeek randomly inject 32-char watermark password tags into clean (password=0)
      NZBs; genuine passworded releases are filtered via Newznab extended=1 password=2.
    """
    payload_spans: list[tuple[int, int]] = []
    fallback_spans: list[tuple[int, int]] = []
    has_unstreamable = False
    pos = 0
    while True:
        m_start = _FILE_START_RE.search(nzb_xml, pos)
        if m_start is None:
            break
        if m_start.group(0).endswith(b"/>"):
            pos = m_start.end()
            continue
        close_idx = nzb_xml.find(b"</file>", m_start.end())
        if close_idx != -1:
            end_start = close_idx
            end_after = close_idx + 7
        else:
            m_end = _FILE_END_RE.search(nzb_xml, m_start.end())
            if m_end is None:
                break
            end_start = m_end.start()
            end_after = m_end.end()
        span = (m_start.end(), end_start)
        subject = _extract_subject(m_start.group(0))
        if _AUX_FILE_RE.search(subject):
            fallback_spans.append(span)
        elif _UNSTREAMABLE_FILE_RE.search(subject):
            has_unstreamable = True
        else:
            payload_spans.append(span)
        pos = end_after

    if not payload_spans and has_unstreamable:
        return [], True

    chosen_spans = payload_spans if payload_spans else fallback_spans
    if chosen_spans:
        total_len = sum(end - start for start, end in chosen_spans)
        largest = max(chosen_spans, key=lambda sp: sp[1] - sp[0])
        raw_mids: list[bytes] = []
        if len(chosen_spans) == 1 or (largest[1] - largest[0]) * 2 >= total_len:
            raw_mids = _sample_span_mids(nzb_xml, largest[0], largest[1], samples)
        else:
            n = len(chosen_spans)
            idxs = (
                list(range(n))
                if n <= samples
                else sorted({round(i * (n - 1) / (samples - 1)) for i in range(samples)})
            )
            seen: set[bytes] = set()
            for rank, idx in enumerate(idxs):
                st, en = chosen_spans[idx]
                if rank == len(idxs) - 1:
                    tail_matches = _SEG_RE.findall(nzb_xml, max(st, en - 8192), en)
                    val = tail_matches[-1] if tail_matches else None
                else:
                    match = _SEG_RE.search(nzb_xml, st, en)
                    val = match.group(1) if match is not None else None
                if val is not None and val not in seen:
                    seen.add(val)
                    raw_mids.append(val)

        if raw_mids:
            mids = [
                _format_mid(html.unescape(raw.decode("utf-8", errors="ignore")))
                for raw in raw_mids
            ]
            mids = [m for m in mids if m != "<>"]
            if mids:
                return mids, False

    if len(nzb_xml) > _FAST_SLICE_THRESHOLD * 2:
        return [], False

    try:
        root = ET.fromstring(nzb_xml)
    except ET.ParseError:
        return [], False

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1].lower()

    best_segments: list[str] = []
    xml_unstreamable = False
    for elem in root:
        if local(elem.tag) != "file":
            continue
        subj = str(elem.attrib.get("subject") or "")
        if _AUX_FILE_RE.search(subj):
            continue
        if _UNSTREAMABLE_FILE_RE.search(subj):
            xml_unstreamable = True
            continue
        segs: list[str] = []
        for child in elem.iter():
            if local(child.tag) == "segment" and (child.text or "").strip():
                segs.append(child.text.strip())
        if len(segs) > len(best_segments):
            best_segments = segs

    if not best_segments:
        return [], xml_unstreamable

    n = len(best_segments)
    if n <= samples:
        chosen = best_segments
    else:
        idxs = sorted({round(i * (n - 1) / (samples - 1)) for i in range(samples)})
        chosen = [best_segments[i] for i in idxs]

    return [_format_mid(mid) for mid in chosen], False


def _read_line(stream) -> str:
    line = stream.readline()
    return line.decode("utf-8", errors="ignore").strip()


class _NntpConn:
    __slots__ = ("sock", "stream")

    def __init__(self, sock: socket.socket, stream) -> None:
        self.sock = sock
        self.stream = stream

    def close(self) -> None:
        try:
            self.sock.sendall(b"QUIT\r\n")
        except OSError:
            pass
        try:
            self.stream.close()
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class NntpPool:
    """Per-server pool of persistent authenticated NNTP connections with shared TLS context."""

    def __init__(
        self,
        max_idle_per_server: int = 20,
        *,
        max_idle_seconds: float = 45.0,
        max_concurrent_per_server: int = 20,
    ) -> None:
        self._max_idle = max_idle_per_server
        self._max_idle_seconds = max_idle_seconds
        self._max_concurrent = max_concurrent_per_server
        self._ssl_context = ssl.create_default_context()
        self._lock = threading.Lock()
        self._pools: dict[NntpServer, queue.LifoQueue[tuple[_NntpConn, float]]] = {}
        self._semaphores: dict[NntpServer, threading.Semaphore] = {}

    def _queue_for(self, server: NntpServer) -> queue.LifoQueue[tuple[_NntpConn, float]]:
        with self._lock:
            q = self._pools.get(server)
            if q is None:
                q = queue.LifoQueue(maxsize=self._max_idle)
                self._pools[server] = q
            return q

    def semaphore_for(self, server: NntpServer) -> threading.Semaphore:
        with self._lock:
            sem = self._semaphores.get(server)
            if sem is None:
                sem = threading.Semaphore(self._max_concurrent)
                self._semaphores[server] = sem
            return sem

    def checkout(self, server: NntpServer) -> _NntpConn | None:
        q = self._queue_for(server)
        now = time.monotonic()
        while True:
            try:
                conn, last_used = q.get_nowait()
            except queue.Empty:
                return None
            if (now - last_used) > self._max_idle_seconds:
                conn.close()
                continue
            return conn

    def checkin(self, server: NntpServer, conn: _NntpConn) -> None:
        q = self._queue_for(server)
        try:
            q.put_nowait((conn, time.monotonic()))
        except queue.Full:
            conn.close()

    def _open(self, server: NntpServer, timeout: float) -> _NntpConn | None:
        raw = socket.create_connection((server.host, server.port), timeout=timeout)
        conn: socket.socket = raw
        stream = None
        try:
            if server.scheme == "nntps":
                conn = self._ssl_context.wrap_socket(raw, server_hostname=server.host)
            conn.settimeout(timeout)
            stream = conn.makefile("rb", buffering=65536)
            greeting = _read_line(stream)
            if not greeting.startswith(("200", "201")):
                _NntpConn(conn, stream).close()
                return None
            if server.username:
                conn.sendall(f"AUTHINFO USER {server.username}\r\n".encode("utf-8"))
                resp = _read_line(stream)
                if resp.startswith("381"):
                    conn.sendall(f"AUTHINFO PASS {server.password}\r\n".encode("utf-8"))
                    resp = _read_line(stream)
                if not resp.startswith("281"):
                    _NntpConn(conn, stream).close()
                    return None
            return _NntpConn(conn, stream)
        except OSError:
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass
            return None

    def _head_batch(self, conn: _NntpConn, message_ids: list[str]) -> bool:
        payload = "".join(f"HEAD {mid}\r\n" for mid in message_ids).encode("utf-8")
        conn.sock.sendall(payload)
        alive = True
        for _ in message_ids:
            resp = _read_line(conn.stream)
            if not resp:
                raise OSError("empty NNTP response")
            if resp.startswith("221"):
                while True:
                    hdr_line = conn.stream.readline()
                    if not hdr_line:
                        raise OSError("truncated NNTP HEAD response")
                    if hdr_line in (b".\r\n", b".\n"):
                        break
                continue
            if resp.startswith("430"):
                alive = False
                continue
            raise OSError(f"unexpected NNTP HEAD status: {resp[:3]}")
        return alive

    def probe_status(
        self, server: NntpServer, message_ids: list[str], timeout: float = 6.0
    ) -> bool | None:
        """Return True (alive), False (definitive 430), or None (transient network/timeout error).

        Uses 2-step fail-fast HEAD: probes message_ids[0] first so dead releases (430) abort
        after a single ~1s lookup instead of paying 3x sequential 430 penalties (~3.6s),
        while alive releases pipeline the remaining samples in one extra ~70ms RTT.
        """
        if not message_ids:
            return False
        sem = self.semaphore_for(server)
        with sem:
            for attempt in range(2):
                conn: _NntpConn | None = None
                reused = False
                if attempt == 0:
                    conn = self.checkout(server)
                    reused = conn is not None
                if conn is None:
                    try:
                        conn = self._open(server, timeout)
                    except OSError:
                        return None
                    if conn is None:
                        return None
                try:
                    conn.sock.settimeout(timeout)
                    alive = self._head_batch(conn, [message_ids[0]])
                    if alive and len(message_ids) > 1:
                        alive = self._head_batch(conn, message_ids[1:])
                    self.checkin(server, conn)
                    return alive
                except OSError:
                    conn.close()
                    if not reused:
                        return None
        return None

    def probe(self, server: NntpServer, message_ids: list[str], timeout: float = 6.0) -> bool:
        return self.probe_status(server, message_ids, timeout=timeout) is True

    def close(self) -> None:
        with self._lock:
            queues = list(self._pools.values())
        for q in queues:
            while True:
                try:
                    conn, _ = q.get_nowait()
                    conn.close()
                except queue.Empty:
                    break


_DEFAULT_POOL = NntpPool(
    max_idle_per_server=20,
    max_idle_seconds=45.0,
    max_concurrent_per_server=20,
)
_SERVER_PROBE_EXECUTOR = ThreadPoolExecutor(max_workers=48, thread_name_prefix="nntp-srv")


def probe_nntp_server_status(
    server: NntpServer,
    message_ids: list[str],
    *,
    timeout: float = 6.0,
    pool: NntpPool | None = None,
) -> bool | None:
    """Return True (alive), False (definitive 430), or None (transient error/timeout)."""
    return (pool or _DEFAULT_POOL).probe_status(server, message_ids, timeout=timeout)


def probe_nntp_server(
    server: NntpServer,
    message_ids: list[str],
    *,
    timeout: float = 6.0,
    pool: NntpPool | None = None,
) -> bool:
    """Return True iff every sampled message ID returns 221 on HEAD."""
    return probe_nntp_server_status(server, message_ids, timeout=timeout, pool=pool) is True


def check_nzb_servers_detailed(
    nzb_xml: bytes,
    nntp_servers: tuple[str, ...],
    *,
    timeout: float = 6.0,
    prober: Callable[[NntpServer, list[str]], bool | None] | None = None,
    primary_only: bool = False,
    alive_grace_seconds: float | None = 0.55,
    soft_dead_grace_seconds: float | None = None,
    on_complete: Callable[[list[int], bool], None] | None = None,
) -> tuple[list[int], bool]:
    """Return (working_server_indices, definitive).

    `definitive` is False if at least one server suffered a transient error/timeout (or was
    released early via `soft_dead_grace_seconds`) and no working server was found yet, signaling
    callers not to poison negative health cache. When returning early while slower server probes
    are still in flight, `on_complete(final_working, final_definitive)` is invoked once all
    servers settle so callers can asynchronously update their health cache.
    """
    mids, protected = extract_sample_message_ids(nzb_xml)
    if protected or not mids:
        return [], True

    parsed = [(idx, parse_nntp_url(url)) for idx, url in enumerate(nntp_servers)]
    valid = [(idx, srv) for idx, srv in parsed if srv is not None]
    if not valid:
        return [], True

    run_probe = prober or (lambda srv, ids: probe_nntp_server_status(srv, ids, timeout=timeout))

    if primary_only or len(valid) == 1:
        _, primary_srv = valid[0]
        outcome = run_probe(primary_srv, mids)
        if outcome is True:
            return [idx for idx, _ in valid], True
        return [], outcome is False

    fut_to_idx: dict[Future[bool | None], int] = {
        _SERVER_PROBE_EXECUTOR.submit(run_probe, srv, mids): idx for idx, srv in valid
    }
    pending: set[Future[bool | None]] = set(fut_to_idx)
    outcomes: dict[int, bool | None] = {}
    first_alive_at: float | None = None
    first_dead_at: float | None = None

    while pending:
        now = time.monotonic()
        wait_t: float | None = None
        if first_alive_at is not None and alive_grace_seconds is not None:
            remaining = alive_grace_seconds - (now - first_alive_at)
            if remaining <= 0.0:
                break
            wait_t = remaining
        elif first_dead_at is not None and soft_dead_grace_seconds is not None:
            remaining = soft_dead_grace_seconds - (now - first_dead_at)
            if remaining <= 0.0:
                break
            wait_t = remaining

        done, pending = wait(pending, timeout=wait_t, return_when=FIRST_COMPLETED)
        if not done:
            break
        for fut in done:
            idx = fut_to_idx[fut]
            try:
                out = fut.result()
            except Exception:
                out = None
            outcomes[idx] = out
            if out is True and first_alive_at is None:
                first_alive_at = time.monotonic()
            elif out is False and first_dead_at is None:
                first_dead_at = time.monotonic()

    working = sorted(idx for idx, out in outcomes.items() if out is True)
    if not pending:
        had_transient = any(out is None for out in outcomes.values())
        return working, (bool(working) or not had_transient)

    # Returning early while straggler server probes finish in the background.
    if on_complete is not None:
        lock = threading.Lock()
        shared_outcomes = dict(outcomes)
        remaining_count = [len(pending)]

        def _on_straggler_done(f: Future[bool | None]) -> None:
            idx = fut_to_idx[f]
            try:
                out = f.result()
            except Exception:
                out = None
            fire = False
            with lock:
                shared_outcomes[idx] = out
                remaining_count[0] -= 1
                if remaining_count[0] == 0:
                    fire = True
                    final_working = sorted(k for k, v in shared_outcomes.items() if v is True)
                    had_tr = any(v is None for v in shared_outcomes.values())
                    final_def = bool(final_working) or not had_tr
            if fire:
                try:
                    on_complete(final_working, final_def)
                except Exception:
                    pass

        for pf in list(pending):
            pf.add_done_callback(_on_straggler_done)

    return working, bool(working)


def check_nzb_servers(
    nzb_xml: bytes,
    nntp_servers: tuple[str, ...],
    *,
    timeout: float = 6.0,
    prober: Callable[[NntpServer, list[str]], bool | None] | None = None,
    primary_only: bool = False,
) -> list[int]:
    """Return indices of servers (preserving order) where all sampled segments exist.

    By default (primary_only=False), probes all configured servers in parallel so each
    returned stream includes only the provider(s) that actually hold the release.
    """
    working, _ = check_nzb_servers_detailed(
        nzb_xml,
        nntp_servers,
        timeout=timeout,
        prober=prober,
        primary_only=primary_only,
    )
    return working


def test_nntp_server(raw_url: str, *, timeout: float = 6.0) -> tuple[bool, str]:
    """Quickly verify TCP/TLS connectivity and NNTP AUTHINFO credentials without leaking secrets."""
    server = parse_nntp_url(raw_url)
    if server is None:
        return False, "Invalid NNTP URL (expected nntps://user:pass@host:563)"
    raw = None
    conn = None
    stream = None
    try:
        raw = socket.create_connection((server.host, server.port), timeout=timeout)
        conn = (
            _DEFAULT_POOL._ssl_context.wrap_socket(raw, server_hostname=server.host)
            if server.scheme == "nntps"
            else raw
        )
        conn.settimeout(timeout)
        stream = conn.makefile("rb", buffering=65536)
        greeting = _read_line(stream)
        if not (greeting.startswith("200") or greeting.startswith("201")):
            return False, "Unexpected NNTP server greeting"
        if server.username:
            conn.sendall(f"AUTHINFO USER {server.username}\r\n".encode("utf-8"))
            resp = _read_line(stream)
            if resp.startswith("381"):
                conn.sendall(f"AUTHINFO PASS {server.password}\r\n".encode("utf-8"))
                resp = _read_line(stream)
            if not resp.startswith("281"):
                return False, "NNTP authentication rejected"
        return True, f"Connected ({server.host}:{server.port})"
    except ssl.SSLError:
        return False, "TLS handshake failed"
    except TimeoutError:
        return False, "Connection timed out"
    except OSError:
        return False, "Unable to reach NNTP server"
    finally:
        try:
            if conn is not None:
                conn.sendall(b"QUIT\r\n")
        except OSError:
            pass
        try:
            if stream is not None:
                stream.close()
        except OSError:
            pass
        try:
            if conn is not None:
                conn.close()
            elif raw is not None:
                raw.close()
        except OSError:
            pass
