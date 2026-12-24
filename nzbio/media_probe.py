"""Lightweight pure-stdlib Matroska (EBML) and RAR-store header probe over NNTP."""

from __future__ import annotations

import html
import re
import struct
from typing import Any

from .health import (
    _AUX_FILE_RE,
    _DEFAULT_POOL,
    _FILE_END_RE,
    _FILE_START_RE,
    _SEG_RE,
    _UNSTREAMABLE_FILE_RE,
    NntpPool,
    NntpServer,
    _extract_subject,
    _format_mid,
    parse_nntp_url,
)

_EBML_MAGIC = b"\x1a\x45\xdf\xa3"
_RAR4_MAGIC = b"Rar!\x1a\x07\x00"
_RAR5_MAGIC = b"Rar!\x1a\x07\x01\x00"
_MAX_DECODE_BYTES = 131072
_YENC_TABLE = bytes((b - 42) & 0xFF for b in range(256))

_CODEC_MAP: dict[str, str] = {
    "V_MPEGH/ISO/HEVC": "HEVC",
    "V_MPEG4/ISO/AVC": "x264",
    "V_AV1": "AV1",
    "V_VP9": "VP9",
    "A_TRUEHD": "TRUEHD",
    "A_EAC3": "DDP",
    "A_AC3": "DD",
    "A_DTS": "DTS",
    "A_AAC": "AAC",
    "A_FLAC": "FLAC",
    "A_OPUS": "OPUS",
}

_LATAM_RE = re.compile(
    r"(?:es[-_](?:419|mx|ar|co|cl|pe|ve|la)|latino|latin\b|lat\.?am|mexic|am[eé]rica|hispano|neutro)",
    re.IGNORECASE,
)
_SPAIN_RE = re.compile(
    r"(?:es[-_]es|castellano|espa[nñ]a|castilian|european|iberian)",
    re.IGNORECASE,
)
_ISO3_TO_CODE: dict[str, str] = {
    "eng": "en",
    "en": "en",
    "spa": "es",
    "es": "es",
    "fre": "fr",
    "fra": "fr",
    "fr": "fr",
    "ger": "de",
    "deu": "de",
    "de": "de",
    "ita": "it",
    "it": "it",
    "por": "pt",
    "pt": "pt",
    "rus": "ru",
    "ru": "ru",
    "hin": "in",
    "tam": "in",
    "tel": "in",
    "dut": "nl",
    "nld": "nl",
    "nl": "nl",
    "hun": "hu",
    "hu": "hu",
    "jpn": "ja",
    "ja": "ja",
    "kor": "ko",
    "ko": "ko",
    "chi": "zh",
    "zho": "zh",
    "zh": "zh",
    "pol": "pl",
    "pl": "pl",
    "tur": "tr",
    "tr": "tr",
    "cze": "cs",
    "ces": "cs",
    "cs": "cs",
    "bul": "bg",
    "bg": "bg",
    "heb": "he",
    "he": "he",
    "ara": "ar",
    "ar": "ar",
    "swe": "sv",
    "sv": "sv",
    "dan": "da",
    "da": "da",
    "nor": "no",
    "nob": "no",
    "nno": "no",
    "no": "no",
    "fin": "fi",
    "fi": "fi",
    "ron": "ro",
    "rum": "ro",
    "ro": "ro",
    "gre": "el",
    "ell": "el",
    "el": "el",
    "ukr": "uk",
    "uk": "uk",
    "cat": "es",
    "baq": "es",
    "eus": "es",
    "glg": "es",
}


def _normalize_lang(lang: str | None, lang_ietf: str | None, name: str | None) -> str | None:
    ietf = (lang_ietf or "").strip().lower()
    raw = (lang or "").strip().lower()
    label = (name or "").strip()
    combined = f"{ietf} {label}".strip()

    if ietf.startswith("es") or raw in ("spa", "es"):
        if _LATAM_RE.search(combined) and not _SPAIN_RE.search(combined):
            return "la"
        return "es"
    if ietf:
        base = ietf.split("-", 1)[0]
        if base in _ISO3_TO_CODE:
            return _ISO3_TO_CODE[base]
    if raw and raw not in ("und", "zxx"):
        return _ISO3_TO_CODE.get(raw, raw[:2])
    return None


def _vint(buf: bytes, pos: int, *, mask: bool = True) -> tuple[int | None, int]:
    if pos >= len(buf):
        raise ValueError("EOF in vint")
    first = buf[pos]
    length = 1
    bit = 0x80
    while length <= 8 and not (first & bit):
        length += 1
        bit >>= 1
    if length > 8 or pos + length > len(buf):
        raise ValueError("invalid vint")
    val = (first & (bit - 1)) if mask else first
    for i in range(1, length):
        val = (val << 8) | buf[pos + i]
    if mask and val == (1 << (7 * length)) - 1:
        return None, pos + length
    return val, pos + length


def _iter_elems(buf: bytes, start: int, end: int):
    pos = start
    limit = min(end, len(buf))
    while pos < limit:
        try:
            eid, j = _vint(buf, pos, mask=False)
            sz, k = _vint(buf, j, mask=True)
        except ValueError:
            return
        if eid is None:
            return
        elem_end = limit if sz is None else min(k + sz, limit)
        yield eid, k, elem_end
        if sz is None or k + sz > limit:
            return
        pos = k + sz


def _ebml_uint(buf: bytes, start: int, end: int) -> int:
    return int.from_bytes(buf[start:end], "big") if end > start else 0


def _ebml_str(buf: bytes, start: int, end: int) -> str:
    return buf[start:end].rstrip(b"\x00").decode("utf-8", errors="replace").strip()


def inspect_archive_prefix(raw: bytes) -> tuple[bool, int]:
    """Return (is_streamable, mkv_offset) from the start of a payload file.

    Rejects encrypted RAR4/RAR5 archives and compressed (non-STORE) RAR4 archives
    because Usenet streaming players cannot stream them.
    """
    if not raw:
        return True, -1
    if raw.startswith(_EBML_MAGIC):
        return True, 0

    if raw.startswith(_RAR4_MAGIC) and len(raw) >= 14:
        main_flags = struct.unpack_from("<H", raw, 10)[0]
        main_size = struct.unpack_from("<H", raw, 12)[0]
        if main_flags & 0x0080:
            # Encrypted headers.
            return False, -1
        pos = 7 + main_size
        if pos + 26 <= len(raw) and raw[pos + 2] == 0x74:
            file_flags = struct.unpack_from("<H", raw, pos + 3)[0]
            if file_flags & 0x0004:
                # Password-encrypted file data.
                return False, -1
            method = raw[pos + 25]
            if method != 0x30:
                # Compressed RAR4 (not store mode -m0).
                return False, -1
        mkv_idx = raw.find(_EBML_MAGIC, 0, min(len(raw), 4096))
        return True, mkv_idx

    if raw.startswith(_RAR5_MAGIC) and len(raw) >= 16:
        # RAR5 block header after 8-byte signature: CRC32(4), header_size(vint), header_type(vint).
        # Header type 4 = Archive encryption header (password-protected).
        pos = 8 + 4
        # Read RAR5 base-128 vint for header_size then header_type.
        try:
            for _ in range(1):
                while pos < len(raw) and (raw[pos] & 0x80):
                    pos += 1
                pos += 1
            if pos < len(raw):
                hdr_type = raw[pos] & 0x7F
                if hdr_type == 4:
                    return False, -1
        except IndexError:
            pass
        mkv_idx = raw.find(_EBML_MAGIC, 0, min(len(raw), 8192))
        return True, mkv_idx

    mkv_idx = raw.find(_EBML_MAGIC, 0, min(len(raw), 4096))
    return True, mkv_idx


def parse_ebml_tracks(buf: bytes) -> dict[str, Any] | None:
    """Parse Matroska EBML Tracks metadata from a file prefix buffer."""
    if not buf.startswith(_EBML_MAGIC):
        return None
    seg: tuple[int, int] | None = None
    for eid, s, e in _iter_elems(buf, 0, len(buf)):
        if eid == 0x18538067:  # Segment
            seg = (s, e)
            break
    if seg is None:
        return None

    tracks: list[dict[str, Any]] | None = None
    for eid, s, e in _iter_elems(buf, seg[0], seg[1]):
        if eid == 0x1654AE6B:  # Tracks
            tracks = []
            for tid, s2, e2 in _iter_elems(buf, s, e):
                if tid != 0xAE:  # TrackEntry
                    continue
                entry: dict[str, Any] = {
                    "type": 0,
                    "codec": "",
                    "lang": "eng",
                    "lang_ietf": "",
                    "name": "",
                    "forced": False,
                    "height": 0,
                    "channels": 0,
                }
                for fid, s3, e3 in _iter_elems(buf, s2, e2):
                    if fid == 0x83:  # TrackType
                        entry["type"] = _ebml_uint(buf, s3, e3)
                    elif fid == 0x86:  # CodecID
                        entry["codec"] = _ebml_str(buf, s3, e3)
                    elif fid == 0x22B59C:  # Language
                        entry["lang"] = _ebml_str(buf, s3, e3)
                    elif fid == 0x22B59D:  # LanguageIETF
                        entry["lang_ietf"] = _ebml_str(buf, s3, e3)
                    elif fid == 0x536E:  # Name
                        entry["name"] = _ebml_str(buf, s3, e3)
                    elif fid == 0x55AA:  # FlagForced
                        entry["forced"] = _ebml_uint(buf, s3, e3) == 1
                    elif fid == 0xE0:  # Video
                        for vid, s4, e4 in _iter_elems(buf, s3, e3):
                            if vid == 0xBA:  # PixelHeight
                                entry["height"] = _ebml_uint(buf, s4, e4)
                    elif fid == 0xE1:  # Audio
                        for aid, s4, e4 in _iter_elems(buf, s3, e3):
                            if aid == 0x9F:  # Channels
                                entry["channels"] = _ebml_uint(buf, s4, e4)
                tracks.append(entry)
            break
        if eid == 0x1F43B675:  # Cluster -> past header
            break

    if not tracks:
        return None

    audio_langs: list[str] = []
    audio_codecs: list[str] = []
    max_channels = 0
    sub_langs: list[str] = []
    sub_total = 0
    has_forced_es = False
    vcodec = ""
    height = 0

    for t in tracks:
        ttype = t["type"]
        codec = _CODEC_MAP.get(t["codec"], "")
        if ttype == 1:  # Video
            if not vcodec and codec:
                vcodec = codec
            if t["height"] > height:
                height = t["height"]
        elif ttype == 2:  # Audio
            if codec and codec not in audio_codecs:
                audio_codecs.append(codec)
            if t["channels"] > max_channels:
                max_channels = t["channels"]
            lang = _normalize_lang(t["lang"], t["lang_ietf"], t["name"])
            if lang and lang not in audio_langs:
                audio_langs.append(lang)
        elif ttype == 17:  # Subtitle
            sub_total += 1
            lang = _normalize_lang(t["lang"], t["lang_ietf"], t["name"])
            if lang:
                if lang not in sub_langs:
                    sub_langs.append(lang)
                if lang in ("es", "la") and (
                    t["forced"] or "forced" in t["name"].lower() or "forzad" in t["name"].lower()
                ):
                    has_forced_es = True

    return {
        "streamable": True,
        "audio_langs": audio_langs,
        "sub_langs": sub_langs,
        "sub_count": sub_total,
        "has_forced_es": has_forced_es,
        "audio_codecs": audio_codecs,
        "audio_channels": max_channels,
        "vcodec": vcodec,
        "height": height,
    }


_FIRST_VOL_RE = re.compile(r"\.(?:part0*1\.rar|r00|001)\b", re.IGNORECASE)
_ANY_PART_RAR_RE = re.compile(r"\.part(\d+)\.rar\b", re.IGNORECASE)
_VIDEO_FILE_RE = re.compile(r"\.(?:mkv|mp4|m4v|avi|ts|m2ts)\b", re.IGNORECASE)


def extract_first_payload_message_id(nzb_xml: bytes) -> str | None:
    """Return the first <segment> message-ID of the primary payload file (mkv/part01.rar).

    Prefers direct video files or volume 1 (.part01.rar / .rar / .001) even when NZB
    <file> elements are listed out of order.
    """
    candidates: list[tuple[int, int, str]] = []  # (priority, order, mid)
    pos = 0
    order = 0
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
        subject = _extract_subject(m_start.group(0))
        if not _AUX_FILE_RE.search(subject) and not _UNSTREAMABLE_FILE_RE.search(subject):
            match = _SEG_RE.search(nzb_xml, m_start.end(), end_start)
            if match is not None:
                mid = _format_mid(html.unescape(match.group(1).decode("utf-8", errors="ignore")))
                if mid != "<>":
                    if _VIDEO_FILE_RE.search(subject):
                        prio = 0
                    elif _FIRST_VOL_RE.search(subject):
                        prio = 1
                    elif ".rar" in subject.lower() and not _ANY_PART_RAR_RE.search(subject):
                        prio = 1
                    else:
                        part_m = _ANY_PART_RAR_RE.search(subject)
                        prio = 10 + int(part_m.group(1)) if part_m else 5
                    candidates.append((prio, order, mid))
                    order += 1
                    if prio == 0:
                        return mid
        pos = end_after
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1]))
    return candidates[0][2]


def _drain_to_dot(stream, last_line: bytes) -> None:
    """Drain the remainder of a multi-line NNTP response in 64 KiB chunks until '.' terminator."""
    read_chunk = getattr(stream, "read1", None) or stream.read
    tail = last_line[-5:]
    while True:
        chunk = read_chunk(65536)
        if not chunk:
            raise OSError("truncated NNTP BODY response")
        window = tail + chunk
        if (
            b"\r\n.\r\n" in window
            or b"\n.\n" in window
            or b"\r\n.\n" in window
            or b"\n.\r\n" in window
        ):
            return
        tail = window[-5:]


def _decode_yenc_stream(stream, max_bytes: int = _MAX_DECODE_BYTES) -> bytes:
    """Decode up to max_bytes from a yEnc NNTP BODY response while draining to '.'."""
    out = bytearray()
    in_body = False
    while True:
        line = stream.readline()
        if not line:
            raise OSError("truncated NNTP BODY response")
        if line in (b".\r\n", b".\n"):
            break
        if line.startswith(b"=ybegin "):
            in_body = True
            continue
        if line.startswith(b"=ypart "):
            continue
        if line.startswith(b"=yend "):
            in_body = False
            continue
        if not in_body:
            continue
        if line.startswith(b".."):
            line = line[1:]
        stripped = line.rstrip(b"\r\n")
        if b"=" not in stripped:
            out.extend(stripped.translate(_YENC_TABLE))
        else:
            i = 0
            n = len(stripped)
            while i < n:
                eq = stripped.find(b"=", i)
                if eq < 0:
                    out.extend(stripped[i:].translate(_YENC_TABLE))
                    break
                if eq > i:
                    out.extend(stripped[i:eq].translate(_YENC_TABLE))
                if eq + 1 < n:
                    out.append((stripped[eq + 1] - 106) & 0xFF)
                i = eq + 2
        if len(out) >= max_bytes:
            del out[max_bytes:]
            _drain_to_dot(stream, line)
            break
    return bytes(out)


def fetch_segment_prefix(
    server: NntpServer,
    message_id: str,
    *,
    timeout: float = 8.0,
    max_bytes: int = _MAX_DECODE_BYTES,
    pool: NntpPool | None = None,
) -> bytes | None:
    """Fetch and yEnc-decode the first max_bytes of a single NNTP article using NntpPool."""
    active_pool = pool or _DEFAULT_POOL
    sem = active_pool.semaphore_for(server)
    with sem:
        for attempt in range(2):
            conn = None
            reused = False
            if attempt == 0:
                conn = active_pool.checkout(server)
                reused = conn is not None
            if conn is None:
                try:
                    conn = active_pool._open(server, timeout)
                except OSError:
                    return None
                if conn is None:
                    return None
            try:
                conn.sock.settimeout(timeout)
                conn.sock.sendall(f"BODY {message_id}\r\n".encode("utf-8"))
                resp = conn.stream.readline().decode("utf-8", errors="ignore").strip()
                if not resp:
                    raise OSError("empty NNTP BODY response")
                if resp.startswith("430"):
                    active_pool.checkin(server, conn)
                    return None
                if not resp.startswith("222"):
                    raise OSError(f"unexpected NNTP BODY status: {resp[:3]}")
                decoded = _decode_yenc_stream(conn.stream, max_bytes=max_bytes)
                active_pool.checkin(server, conn)
                return decoded
            except OSError:
                conn.close()
                if not reused:
                    return None
    return None


def probe_nzb_media(
    nzb_xml: bytes,
    nntp_servers: tuple[str, ...],
    *,
    timeout: float = 8.0,
    pool: NntpPool | None = None,
    first_mid: str | None = None,
) -> dict[str, Any] | None:
    """Inspect segment 1 of an NZB to detect embedded audio/subtitle tracks and RAR store mode."""
    mid = first_mid or extract_first_payload_message_id(nzb_xml)
    if not mid:
        return None
    prefix: bytes | None = None
    for raw_url in nntp_servers:
        parsed = parse_nntp_url(raw_url)
        if parsed is None:
            continue
        prefix = fetch_segment_prefix(parsed, mid, timeout=timeout, pool=pool)
        if prefix is not None:
            break
    if prefix is None:
        return None

    streamable, mkv_offset = inspect_archive_prefix(prefix)
    if not streamable:
        return {"streamable": False}
    if mkv_offset >= 0:
        parsed_tracks = parse_ebml_tracks(prefix[mkv_offset:])
        if parsed_tracks is not None:
            return parsed_tracks
    return {"streamable": True}
