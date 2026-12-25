"""Release quality parsing, configurable filtering, ranking, and Stremio stream formatting."""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass
from typing import Any

from .preferences import UserPreferences, build_storage_nzb_id

_RES_2160P_RE = re.compile(r"(?:^|[^0-9])2160p(?:$|[^a-z0-9])", re.IGNORECASE)
_RES_4K_WORD_RE = re.compile(r"(?:^|[^a-z0-9])(4k|uhd)(?:$|[^a-z0-9])", re.IGNORECASE)
_FOURK_REMASTER_RE = re.compile(r"\b(?:4k[ ._-]?remaster(?:ed)?|ds4k)\b", re.IGNORECASE)
_RES_1080_RE = re.compile(r"(?:^|[^0-9])1080[pi](?:$|[^a-z0-9])", re.IGNORECASE)
_RES_1080_BARE_RE = re.compile(r"(?:^|[._\s-])1080(?:$|[._\s-])")
_RES_720_RE = re.compile(r"(?:^|[^0-9])720p(?:$|[^a-z0-9])", re.IGNORECASE)
_RES_480_RE = re.compile(r"(?:^|[^0-9])(480p|576p|dvdrip|sdtv)(?:$|[^a-z0-9])", re.IGNORECASE)
_TAG_3D_RE = re.compile(r"(?:^|[^a-z0-9])(?:3d|hsbs|hou|sbs)(?:$|[^a-z0-9])", re.IGNORECASE)
_INDEXER_SUFFIX_RE = re.compile(
    r"(?:[._\s-]+(?:asrequested|obfuscated|postbot|xpost|rakuv|rp|nzbgeek|scrambled))+$",
    re.IGNORECASE,
)

_SOURCE_PATTERNS: tuple[tuple[re.Pattern[str], str, int], ...] = (
    (re.compile(r"\bremux\b", re.IGNORECASE), "REMUX", 5),
    (re.compile(r"\b(?:blu-?ray|bdrip|brrip)\b", re.IGNORECASE), "BluRay", 4),
    (re.compile(r"\bweb-?dl\b", re.IGNORECASE), "WEB-DL", 3),
    (re.compile(r"\bweb-?rip\b", re.IGNORECASE), "WEBRip", 2),
    (re.compile(r"\bhdtv\b", re.IGNORECASE), "HDTV", 1),
)

_HDR_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:dv|dovi|dolby[ ._-]?vision)\b", re.IGNORECASE), "DV"),
    (re.compile(r"\bhdr10\+", re.IGNORECASE), "HDR10+"),
    (re.compile(r"\bhdr(?:10)?\b", re.IGNORECASE), "HDR"),
)

_CODEC_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:av1)\b", re.IGNORECASE), "AV1"),
    (re.compile(r"\b(?:hevc|[xh]\.?265)\b", re.IGNORECASE), "HEVC"),
    (re.compile(r"\b(?:avc|[xh]\.?264)\b", re.IGNORECASE), "x264"),
)

_SPEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("REMUX", re.compile(r"\bremux\b", re.IGNORECASE)),
    ("DV", re.compile(r"\b(?:dv|dovi|dolby[ ._-]?vision)\b", re.IGNORECASE)),
    ("HDR10+", re.compile(r"\bhdr10\+", re.IGNORECASE)),
    ("HDR", re.compile(r"\bhdr(?:10)?\b", re.IGNORECASE)),
    ("ATMOS", re.compile(r"\b(?:atmos|dolby[ ._-]?atmos)\b", re.IGNORECASE)),
    ("TRUEHD", re.compile(r"\btrue[ ._-]?hd\b", re.IGNORECASE)),
    ("DTS-HD", re.compile(r"\bdts[ ._-]?hd(?:[ ._-]?ma)?\b", re.IGNORECASE)),
    ("DTS", re.compile(r"\bdts\b", re.IGNORECASE)),
    ("DDP", re.compile(r"\b(?:ddp|dd\+|e-?ac-?3)\b", re.IGNORECASE)),
    ("DD", re.compile(r"\b(?:dd5\.1|dd7\.1|ac-?3)\b", re.IGNORECASE)),
    ("FLAC", re.compile(r"\bflac\b", re.IGNORECASE)),
    ("OPUS", re.compile(r"\bopus\b", re.IGNORECASE)),
    ("AAC", re.compile(r"\baac\b", re.IGNORECASE)),
    ("AV1", re.compile(r"\bav1\b", re.IGNORECASE)),
    ("HEVC", re.compile(r"\b(?:hevc|[xh]\.?265)\b", re.IGNORECASE)),
    ("x264", re.compile(r"\b(?:avc|[xh]\.?264)\b", re.IGNORECASE)),
    ("BLURAY", re.compile(r"\b(?:blu-?ray|bdrip|brrip)\b", re.IGNORECASE)),
    ("WEBDL", re.compile(r"\bweb-?dl\b", re.IGNORECASE)),
    ("WEBRIP", re.compile(r"\bweb-?rip\b", re.IGNORECASE)),
    ("HDTV", re.compile(r"\bhdtv\b", re.IGNORECASE)),
    ("SDR", re.compile(r"\bsdr\b", re.IGNORECASE)),
)

_LANGUAGE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("es", re.compile(r"\b(?:spanish|castellano|espa[nñ]ol|esp|spa)\b", re.IGNORECASE)),
    ("la", re.compile(r"\b(?:latino|latam|latin[ ._-]?american?|es[._-]?419)\b", re.IGNORECASE)),
    ("en", re.compile(r"\b(?:english|eng)\b", re.IGNORECASE)),
    ("fr", re.compile(r"\b(?:french|truefrench|vff|vfq|vf2|fra)\b", re.IGNORECASE)),
    ("de", re.compile(r"\b(?:german|deutsch|ger|deu)\b", re.IGNORECASE)),
    ("it", re.compile(r"\b(?:italian|ita)\b", re.IGNORECASE)),
    ("pt", re.compile(r"\b(?:portuguese|por|dublado|pt[._-]?br|brazilian)\b", re.IGNORECASE)),
    ("ru", re.compile(r"\b(?:russian|rus)\b", re.IGNORECASE)),
    ("in", re.compile(r"\b(?:hindi|tamil|telugu|malayalam|kannada|punjabi)\b", re.IGNORECASE)),
    ("nl", re.compile(r"\b(?:dutch|nld)\b", re.IGNORECASE)),
    ("hu", re.compile(r"\b(?:hungarian|hun)\b", re.IGNORECASE)),
    ("pl", re.compile(r"\b(?:polish|pol)\b", re.IGNORECASE)),
    ("ja", re.compile(r"\b(?:japanese|jpn)\b", re.IGNORECASE)),
    ("ko", re.compile(r"\b(?:korean|kor)\b", re.IGNORECASE)),
    ("zh", re.compile(r"\b(?:chinese|chs|cht|mandarin|cantonese)\b", re.IGNORECASE)),
    ("tr", re.compile(r"\b(?:turkish|tur|trdub)\b", re.IGNORECASE)),
    ("sv", re.compile(r"\b(?:swedish|swe)\b", re.IGNORECASE)),
    ("da", re.compile(r"\b(?:danish|dan)\b", re.IGNORECASE)),
    ("no", re.compile(r"\b(?:norwegian|nor)\b", re.IGNORECASE)),
    ("fi", re.compile(r"\b(?:finnish|fin)\b", re.IGNORECASE)),
    ("cs", re.compile(r"\b(?:czech|cze)\b", re.IGNORECASE)),
    ("ro", re.compile(r"\b(?:romanian|rum|ron)\b", re.IGNORECASE)),
    ("el", re.compile(r"\b(?:greek|gre|ell)\b", re.IGNORECASE)),
    ("ar", re.compile(r"\b(?:arabic|ara)\b", re.IGNORECASE)),
    ("multi", re.compile(r"\b(?:multi|dual)\b", re.IGNORECASE)),
)

_LANGUAGE_EMOJIS: dict[str, str] = {
    "fr": "🇫🇷",
    "en": "🇬🇧",
    "es": "🇪🇸",
    "de": "🇩🇪",
    "it": "🇮🇹",
    "pt": "🇵🇹",
    "ru": "🇷🇺",
    "in": "🇮🇳",
    "nl": "🇳🇱",
    "hu": "🇭🇺",
    "la": "🇲🇽",
    "ja": "🇯🇵",
    "ko": "🇰🇷",
    "zh": "🇨🇳",
    "pl": "🇵🇱",
    "sv": "🇸🇪",
    "da": "🇩🇰",
    "no": "🇳🇴",
    "fi": "🇫🇮",
    "tr": "🇹🇷",
    "ar": "🇸🇦",
    "cs": "🇨🇿",
    "ro": "🇷🇴",
    "el": "🇬🇷",
    "multi": "🌍",
}

_LANGUAGE_ISO_LABELS: dict[str, str] = {
    "en": "EN",
    "es": "ES",
    "la": "LAT",
    "fr": "FR",
    "de": "DE",
    "it": "IT",
    "pt": "PT",
    "ru": "RU",
    "in": "IN",
    "nl": "NL",
    "hu": "HU",
    "ja": "JA",
    "ko": "KO",
    "zh": "ZH",
    "pl": "PL",
    "sv": "SV",
    "da": "DA",
    "no": "NO",
    "fi": "FI",
    "tr": "TR",
    "ar": "AR",
    "cs": "CS",
    "ro": "RO",
    "el": "EL",
    "multi": "MULTI",
}

_LATINO_TITLE_RE = re.compile(
    r"\b(?:latino|latam|latin[ ._-]?american?|es[._-]?419|spa[._-]?lat|esp[._-]?lat)\b",
    re.IGNORECASE,
)
_CASTELLANO_EXPLICIT_RE = re.compile(
    r"\b(?:castellano|es[._-]?es|espa[nñ]a)\b",
    re.IGNORECASE,
)
_FOREIGN_DUB_TITLE_RE = re.compile(
    r"\b(?:"
    r"french|truefrench|vff|vfq|vf2|vostfr|subfrench|fra|fre|"
    r"german|deutsch|ger|deu|"
    r"italian|ita|subita|"
    r"portuguese|por|dublado|pt[._-]?br|brazilian|"
    r"turkish|tur|trdub|"
    r"russian|rus|ukrainian|ukr|"
    r"hindi|tamil|telugu|malayalam|kannada|punjabi|"
    r"dutch|nld|hungarian|hun|polish|pol|czech|cze|"
    r"hebrew|hebdub|arabic|swedish|swe|norwegian|nor|danish|dan|finnish|fin|greek|romanian|"
    r"chinese|chs|cht|mandarin|cantonese|japanese|jpn|korean|kor"
    r")\b",
    re.IGNORECASE,
)
_GENERIC_DUAL_RE = re.compile(r"\b(?:dual|multi)\b", re.IGNORECASE)
_HAS_ENGLISH_TAG_RE = re.compile(r"\b(?:english|eng|multi|dual)\b", re.IGNORECASE)

_NAME_SPACER = "\u2800" * 5

_REJECT_ALWAYS_RE = re.compile(
    r"\b(?:sample|trailer|teaser)\b",
    re.IGNORECASE,
)
_REJECT_LOW_SOURCE_RE = re.compile(
    r"\b(?:cam|hdcam|ts|telesync|hdts|workprint|scr|dvdscr)\b",
    re.IGNORECASE,
)
_GOOD_SOURCE_RE = re.compile(
    r"\b(?:remux|blu-?ray|bdrip|brrip|web-?dl|web-?rip|hdtv)\b",
    re.IGNORECASE,
)

# Reasonable size bands (min_bytes, ideal_bytes, max_bytes) per (media_type, quality_tier)
_SIZE_BANDS: dict[tuple[str, int], tuple[int, int, int]] = {
    ("movie", 4): (4 * 1024**3, 18 * 1024**3, 95 * 1024**3),
    ("movie", 3): (1 * 1024**3, 7 * 1024**3, 35 * 1024**3),
    ("movie", 2): (500 * 1024**2, 2500 * 1024**2, 12 * 1024**3),
    ("movie", 1): (250 * 1024**2, 1200 * 1024**2, 5 * 1024**3),
    ("series", 4): (1 * 1024**3, 6 * 1024**3, 25 * 1024**3),
    ("series", 3): (300 * 1024**2, 2200 * 1024**2, 12 * 1024**3),
    ("series", 2): (120 * 1024**2, 900 * 1024**2, 5 * 1024**3),
    ("series", 1): (60 * 1024**2, 400 * 1024**2, 2 * 1024**3),
}

_TIER_LABELS = {
    4: "4K",
    3: "1080p",
    2: "720p",
    1: "480p",
    0: "SD",
}


@dataclass(frozen=True)
class ReleaseItem:
    nzb_id: str
    title: str
    size_bytes: int
    grabs: int = 0
    password: int = 0
    thumbs_up: int = 0
    thumbs_down: int = 0
    pub_timestamp: int = 0
    indexer_id: str = ""
    indexer_name: str = ""
    password_reject_min: int = 2
    indexer_priority: int = 0
    indexer_cost: int = 0

    @property
    def storage_nzb_id(self) -> str:
        return build_storage_nzb_id(self.nzb_id, self.indexer_id)


QUALITY_BUCKET_ORDER: tuple[str, ...] = (
    "4k_top",
    "4k_light",
    "1080_remux",
    "1080_good",
    "1080_light",
    "fallback",
)

HD_QUALITY_BUCKETS: tuple[str, ...] = (
    "4k_top",
    "4k_light",
    "1080_remux",
    "1080_good",
    "1080_light",
)

BUCKET_QUOTAS: dict[str, dict[str, int]] = {
    "movie": {
        "4k_top": 3,
        "4k_light": 3,
        "1080_remux": 1,
        "1080_good": 3,
        "1080_light": 2,
    },
    "series": {
        "4k_top": 2,
        "4k_light": 3,
        "1080_remux": 1,
        "1080_good": 3,
        "1080_light": 2,
    },
}


def detect_quality_tier(title: str) -> int:
    cleaned = _FOURK_REMASTER_RE.sub(" ", title)
    if _RES_2160P_RE.search(cleaned):
        return 4
    # Explicit 1080p/720p/480p takes precedence over source tags like 'UHD.BluRay' or 'DS4K'.
    if _RES_1080_RE.search(cleaned):
        return 3
    if _RES_720_RE.search(cleaned):
        return 2
    if _RES_480_RE.search(cleaned):
        return 1
    if _RES_4K_WORD_RE.search(cleaned):
        return 4
    if _RES_1080_BARE_RE.search(cleaned):
        return 3
    return 0


def classify_quality_bucket(item: ReleaseItem, media_type: str) -> str:
    """Assign a release to a stratified quality bucket (4K top/light, 1080p remux/good/light, fallback)."""
    tier = detect_quality_tier(item.title)
    source, _ = detect_source(item.title)
    size = item.size_bytes
    if tier == 4:
        heavy_threshold = 25 * 1024**3 if media_type == "movie" else 7 * 1024**3
        if source == "REMUX" or size >= heavy_threshold:
            return "4k_top"
        return "4k_light"
    if tier == 3:
        if source == "REMUX":
            return "1080_remux"
        good_threshold = 6 * 1024**3 if media_type == "movie" else int(2.2 * 1024**3)
        if size == 0 or size >= good_threshold:
            return "1080_good"
        return "1080_light"
    return "fallback"


def language_preference_score(
    title: str,
    priority_languages: tuple[str, ...],
    media_info: dict[str, Any] | None = None,
) -> int:
    """Return >0 when the release matches a configured priority language (higher = earlier priority)."""
    if not priority_languages:
        return 0
    detected: list[str] = []
    if media_info:
        detected = [str(c).lower() for c in (media_info.get("audio_langs") or []) if c]
    if not detected:
        raw_langs = detect_languages(title)
        if _LATINO_TITLE_RE.search(title) and not _CASTELLANO_EXPLICIT_RE.search(title):
            raw_langs = [c for c in raw_langs if c != "es"]
        detected = raw_langs
    total = len(priority_languages)
    for idx, code in enumerate(priority_languages):
        if code in detected:
            return total - idx + 1
    return 0


def spanish_preference_score(title: str, media_info: dict[str, Any] | None = None) -> int:
    """Return 2 ONLY for genuine Castellano (es-ES) audio; never promote Latino or generic Dual."""
    return 2 if language_preference_score(title, ("es",), media_info=media_info) > 0 else 0


def is_latino_release(
    title: str,
    media_info: dict[str, Any] | None = None,
    *,
    media_title: str = "",
) -> bool:
    """Return True if the release is a Latino (LatAm) dub without Castellano (es-ES)."""
    if media_info:
        audio_langs = [str(c).lower() for c in (media_info.get("audio_langs") or [])]
        if audio_langs:
            return "la" in audio_langs and "es" not in audio_langs
    check_text = _strip_media_title_prefix(title, media_title)
    return bool(_LATINO_TITLE_RE.search(check_text)) and not bool(
        _CASTELLANO_EXPLICIT_RE.search(check_text)
    )


def is_foreign_dub_release(
    title: str,
    media_info: dict[str, Any] | None = None,
    *,
    media_title: str = "",
    allowed_languages: tuple[str, ...] = ("en", "es"),
    exclude_latino: bool = True,
) -> bool:
    """Return True for unwanted foreign-dub releases while preserving VOSE original-audio tracks
    (single-track non-allowed audio without an explicit dub tag) and multi-track discs containing
    a preferred language."""
    allowed = set(allowed_languages) | {"en"}
    check_text = _strip_media_title_prefix(title, media_title)
    has_dub_tag = bool(_FOREIGN_DUB_TITLE_RE.search(check_text))
    if media_info:
        audio_langs = [str(c).lower() for c in (media_info.get("audio_langs") or [])]
        if audio_langs:
            # Explicit non-English priority language present (e.g. Castellano, French, etc.)
            non_en_allowed = allowed - {"en"}
            if any(c in non_en_allowed for c in audio_langs):
                return False
            if exclude_latino and "la" in audio_langs and "la" not in allowed:
                return True
            if "en" in audio_langs:
                foreign = [c for c in audio_langs if c not in allowed]
                return bool(foreign) and len(audio_langs) <= 3
            # Single-track VO release without an explicit foreign-dub tag in the title
            # (e.g. Parasite [ko], Dark [de], The Bureau [fr]): treat as clean VO.
            if len(audio_langs) == 1 and not has_dub_tag:
                return False
            return True
    non_en_allowed = tuple(c for c in allowed if c != "en")
    if non_en_allowed and language_preference_score(check_text, non_en_allowed) > 0:
        return False
    if exclude_latino and "la" not in allowed and _LATINO_TITLE_RE.search(check_text):
        return True
    if has_dub_tag:
        # Allow if the title explicitly tags one of the allowed non-EN languages.
        detected = set(detect_languages(check_text))
        if detected & set(non_en_allowed):
            return False
        return True
    return False


def is_pure_foreign_dub_title(
    title: str,
    media_title: str = "",
    *,
    allowed_languages: tuple[str, ...] = ("en", "es"),
    exclude_latino: bool = True,
) -> bool:
    """Return True when title explicitly indicates an unwanted dub with no allowed language."""
    allowed = set(allowed_languages) | {"en"}
    non_en_allowed = tuple(c for c in allowed if c != "en")
    check_text = _strip_media_title_prefix(title, media_title)
    if non_en_allowed and language_preference_score(check_text, non_en_allowed) > 0:
        return False
    if exclude_latino and "la" not in allowed and _LATINO_TITLE_RE.search(check_text):
        return True
    if _FOREIGN_DUB_TITLE_RE.search(check_text) and not _HAS_ENGLISH_TAG_RE.search(check_text):
        detected = set(detect_languages(check_text))
        if detected & set(non_en_allowed):
            return False
        return True
    return False


def _language_cleanliness_rank(
    title: str,
    media_title: str = "",
    *,
    prefs: UserPreferences | None = None,
) -> int:
    """Rank language preference/cleanliness respecting exact multi-language priority order."""
    if prefs is None:
        prefs = UserPreferences()
    prio_score = (
        language_preference_score(title, prefs.priority_languages)
        if prefs.priority_languages
        else 0
    )
    if not prefs.excludes_foreign_dubs() and not prefs.excludes_latino():
        return (2 + prio_score) if prio_score > 0 else 2
    allowed = tuple(dict.fromkeys(("en",) + prefs.priority_languages))
    check_text = _strip_media_title_prefix(title, media_title)
    non_en = tuple(c for c in prefs.priority_languages if c != "en")
    if non_en and language_preference_score(check_text, non_en) > 0:
        return 2 + prio_score
    if is_foreign_dub_release(
        title,
        media_title=media_title,
        allowed_languages=allowed,
        exclude_latino=prefs.excludes_latino(),
    ):
        return 0
    if _GENERIC_DUAL_RE.search(check_text):
        return 1
    return 2 + prio_score


@functools.lru_cache(maxsize=4096)
def normalize_release_title_for_dedup(title: str) -> str:
    cleaned = _INDEXER_SUFFIX_RE.sub("", title.strip())
    return re.sub(r"[^a-z0-9]+", "", cleaned.lower())


def are_duplicate_releases(a: ReleaseItem, b: ReleaseItem) -> bool:
    """Detect re-uploads of the exact same release (including cross-indexer duplicates)."""
    if a.storage_nzb_id and a.storage_nzb_id == b.storage_nzb_id:
        return True
    na = normalize_release_title_for_dedup(a.title)
    nb = normalize_release_title_for_dedup(b.title)
    if not na or not nb:
        return False
    size_close = True
    if a.size_bytes > 0 and b.size_bytes > 0:
        hi = max(a.size_bytes, b.size_bytes)
        lo = min(a.size_bytes, b.size_bytes)
        size_close = (hi - lo) / float(hi) <= 0.03
    if na == nb and size_close:
        return True
    shorter, longer = (na, nb) if len(na) <= len(nb) else (nb, na)
    if len(shorter) >= 35 and longer.startswith(shorter) and size_close:
        return True
    return False


def promote_priority_language_candidate(
    items: list[ReleaseItem],
    priority_languages: tuple[str, ...],
) -> list[ReleaseItem]:
    """Keep #1 strictly by technical quality while promoting the best priority-language
    release to #2 when priority_languages is configured (no-op when empty)."""
    if len(items) < 2 or not priority_languages:
        return list(items)
    # If the only priority language is 'en', untagged releases are already English by default.
    effective_langs = tuple(c for c in priority_languages if c != "en")
    if not effective_langs:
        return list(items)
    ordered = list(items)
    if language_preference_score(ordered[0].title, effective_langs) > 0:
        return ordered
    best_idx = -1
    best_score = 0
    max_possible = len(effective_langs) + 1
    for idx in range(1, len(ordered)):
        score = language_preference_score(ordered[idx].title, effective_langs)
        if score > best_score:
            best_score = score
            best_idx = idx
            if best_score >= max_possible:
                break
    if best_idx > 1:
        chosen = ordered.pop(best_idx)
        ordered.insert(1, chosen)
    return ordered


def promote_spanish_candidate(items: list[ReleaseItem]) -> list[ReleaseItem]:
    """Backwards-compatible helper promoting Castellano (es-ES) to #2."""
    return promote_priority_language_candidate(items, ("es",))


def group_into_quality_buckets(
    items: list[ReleaseItem],
    media_type: str,
    *,
    prefs: UserPreferences | None = None,
) -> dict[str, list[ReleaseItem]]:
    """Group already-ranked releases into quality buckets with optional priority-language promotion."""
    active_prefs = prefs or UserPreferences()
    grouped: dict[str, list[ReleaseItem]] = {b: [] for b in QUALITY_BUCKET_ORDER}
    for item in items:
        grouped[classify_quality_bucket(item, media_type)].append(item)
    if active_prefs.priority_languages:
        for bucket in HD_QUALITY_BUCKETS:
            if len(grouped[bucket]) >= 2:
                grouped[bucket] = promote_priority_language_candidate(
                    grouped[bucket], active_prefs.priority_languages
                )
    return grouped


def bucket_quotas_for_target(media_type: str, target_alive: int) -> dict[str, int]:
    """Return per-bucket alive quotas scaled cleanly to target_alive."""
    base = dict(BUCKET_QUOTAS.get(media_type, BUCKET_QUOTAS["movie"]))
    base_total = sum(base.values())
    if target_alive >= base_total:
        return base
    quotas = {b: 0 for b in HD_QUALITY_BUCKETS}
    remaining = max(1, target_alive)
    while remaining > 0:
        progressed = False
        for b in HD_QUALITY_BUCKETS:
            if remaining <= 0:
                break
            if quotas[b] < base[b]:
                quotas[b] += 1
                remaining -= 1
                progressed = True
        if not progressed:
            break
    return quotas


def detect_source(title: str) -> tuple[str, int]:
    for pattern, label, weight in _SOURCE_PATTERNS:
        if pattern.search(title):
            return label, weight
    return "", 0


def detect_hdr(title: str) -> str:
    for pattern, label in _HDR_PATTERNS:
        if pattern.search(title):
            return label
    return ""


def detect_codec(title: str) -> str:
    for pattern, label in _CODEC_PATTERNS:
        if pattern.search(title):
            return label
    return ""


def detect_quality_specs(title: str) -> list[str]:
    specs: list[str] = []
    for label, pattern in _SPEC_PATTERNS:
        if not pattern.search(title):
            continue
        if label == "HDR" and "HDR10+" in specs:
            continue
        if label == "DTS" and "DTS-HD" in specs:
            continue
        if label == "DD" and "DDP" in specs:
            continue
        if label == "BLURAY" and "REMUX" in specs:
            continue
        specs.append(label)
    return specs


def detect_languages(title: str) -> list[str]:
    langs: list[str] = []
    for code, pattern in _LANGUAGE_PATTERNS:
        if pattern.search(title):
            langs.append(code)
    if not langs:
        return ["en"]
    return langs


def format_language_flags(
    languages: list[str],
    *,
    max_flags: int = 0,
    flag_style: str = "emoji",
    priority_order: tuple[str, ...] = (),
) -> str:
    def _render_code(code: str) -> str:
        low = code.lower()
        if flag_style == "iso":
            return _LANGUAGE_ISO_LABELS.get(low, low.upper())
        return _LANGUAGE_EMOJIS.get(low, low.upper())

    if not languages:
        return _render_code("en")
    unique = list(dict.fromkeys(c.lower() for c in languages))
    order_pref = priority_order if priority_order else ("en",)
    if max_flags > 0:
        prioritized = [c for c in order_pref if c in unique]
        rest = [c for c in unique if c not in prioritized]
        ordered = prioritized + rest
        shown = ordered[:max_flags]
        extra = len(ordered) - len(shown)
        rendered = "/".join(_render_code(code) for code in shown)
        return f"{rendered} (+{extra})" if extra > 0 else rendered
    return "/".join(_render_code(code) for code in unique)


def _format_tracks_line(
    title: str,
    media_info: dict[str, Any] | None,
    *,
    flag_style: str = "emoji",
    priority_languages: tuple[str, ...] = (),
) -> str:
    if not media_info:
        return format_language_flags(
            detect_languages(title),
            flag_style=flag_style,
            priority_order=priority_languages,
        )
    raw_audio = [str(c) for c in (media_info.get("audio_langs") or []) if c]
    raw_subs = [str(c) for c in (media_info.get("sub_langs") or []) if c]
    if not raw_audio and not raw_subs:
        return format_language_flags(
            detect_languages(title),
            flag_style=flag_style,
            priority_order=priority_languages,
        )
    audio_langs = raw_audio or detect_languages(title)
    audio_part = (
        f"🔊 {format_language_flags(audio_langs, max_flags=4, flag_style=flag_style, priority_order=priority_languages)}"
    )
    if not raw_subs:
        return audio_part
    subs_part = (
        f"💬 {format_language_flags(raw_subs, max_flags=4, flag_style=flag_style, priority_order=priority_languages)}"
    )
    return f"{audio_part}  ·  {subs_part}"


def format_size(size_bytes: int) -> str:
    if size_bytes <= 0:
        return "Unknown"
    gib = size_bytes / (1024**3)
    if gib >= 1.0:
        return f"{round(gib, 2)}GB"
    mib = size_bytes / (1024**2)
    return f"{round(mib)}MB"


def _size_reasonableness_score(media_type: str, tier: int, size_bytes: int) -> tuple[int, float]:
    """Returns (in_band_flag, negative_distance_from_ideal) for sorting within a quality tier."""
    if size_bytes <= 0:
        return (0, -1e12)
    band = _SIZE_BANDS.get((media_type, tier))
    if band is None:
        ideal = 1500 * 1024**2
        return (1, -abs(size_bytes - ideal) / float(ideal))
    low, ideal, high = band
    if low <= size_bytes <= high:
        return (2, -abs(size_bytes - ideal) / float(ideal))
    if size_bytes < low:
        return (1, -10.0 - (low - size_bytes) / float(low))
    return (1, -10.0 - (size_bytes - high) / float(high))


def sanitize_filename(title: str) -> str:
    cleaned = re.sub(r"[\r\n\t/\\<>:\"|?*\x00-\x1f]+", ".", title).strip(" .")
    if not cleaned:
        cleaned = "release"
    if not re.search(r"\.(?:mkv|mp4|avi|ts|m2ts)$", cleaned, re.IGNORECASE):
        cleaned = f"{cleaned}.mkv"
    return cleaned[:200]


def _strip_media_title_prefix(release_title: str, media_title: str) -> str:
    """Strip the show/movie name prefix so words like 'Trailer' or 'Cam' in the title
    itself (e.g. 'Trailer Park Boys', 'Cam (2018)') do not trigger junk-release rejection."""
    words = [re.escape(w) for w in re.findall(r"[A-Za-z0-9]+", media_title)]
    if not words:
        return release_title
    pattern = r"^\s*" + r"[\W_]+".join(words) + r"(?:[\W_]+|$)"
    return re.sub(pattern, " ", release_title, count=1, flags=re.IGNORECASE)


def _is_rejected_release(
    release_title: str,
    media_title: str = "",
    *,
    exclude_qualities: tuple[str, ...] = ("cam",),
) -> bool:
    check_text = _strip_media_title_prefix(release_title, media_title)
    if _REJECT_ALWAYS_RE.search(check_text):
        return True
    exq = set(exclude_qualities)
    if "cam" in exq and _REJECT_LOW_SOURCE_RE.search(check_text) and not _GOOD_SOURCE_RE.search(check_text):
        return True
    if not exq - {"cam"}:
        return False
    tier = detect_quality_tier(release_title)
    if "4k" in exq and tier == 4:
        return True
    if "1080p" in exq and tier == 3:
        return True
    if "720p" in exq and tier == 2:
        return True
    if "480p" in exq and tier == 1:
        return True
    if "sd" in exq and tier <= 1:
        return True
    source, _ = detect_source(release_title)
    if "remux" in exq and source == "REMUX":
        return True
    hdr = detect_hdr(release_title)
    if "dv" in exq and hdr == "DV":
        return True
    if "hdr" in exq and hdr in ("HDR", "HDR10+"):
        return True
    if "3d" in exq and _TAG_3D_RE.search(check_text):
        return True
    return False


def release_sort_key(
    item: ReleaseItem,
    media_type: str,
    *,
    media_title: str = "",
    prefs: UserPreferences | None = None,
) -> tuple[Any, ...]:
    """Deterministic quality/language/cost ranking key for sorting and cross-indexer merging."""
    active_prefs = prefs or UserPreferences()
    tier = detect_quality_tier(item.title)
    _, source_weight = detect_source(item.title)
    hdr_label = detect_hdr(item.title)
    hdr_weight = 2 if hdr_label == "DV" else (1 if hdr_label else 0)
    size_band_rank, size_closeness = _size_reasonableness_score(
        media_type, tier, item.size_bytes
    )
    not_downvoted = 0 if item.thumbs_down > item.thumbs_up else 1
    lang_clean = _language_cleanliness_rank(item.title, media_title, prefs=active_prefs)
    lang_prio = (
        language_preference_score(item.title, active_prefs.priority_languages)
        if (active_prefs.lang_first and active_prefs.priority_languages)
        else 0
    )
    thumbs_delta = item.thumbs_up - item.thumbs_down
    thumbs_pref = 1 if thumbs_delta > 0 else (-1 if thumbs_delta < 0 else 0)

    if active_prefs.sort == "size_desc":
        return (
            lang_prio,
            not_downvoted,
            lang_clean,
            item.size_bytes,
            tier,
            source_weight,
            hdr_weight,
            -item.indexer_priority,
            -item.indexer_cost,
        )
    if active_prefs.sort == "size_asc":
        non_zero = 1 if item.size_bytes > 0 else 0
        return (
            lang_prio,
            not_downvoted,
            lang_clean,
            non_zero,
            -item.size_bytes,
            tier,
            source_weight,
            -item.indexer_priority,
            -item.indexer_cost,
        )
    if active_prefs.sort == "quality_size":
        return (
            lang_prio,
            tier,
            not_downvoted,
            lang_clean,
            source_weight,
            hdr_weight,
            thumbs_pref,
            item.size_bytes,
            -item.indexer_priority,
            -item.indexer_cost,
        )
    return (
        lang_prio,
        tier,
        not_downvoted,
        lang_clean,
        size_band_rank,
        source_weight,
        hdr_weight,
        thumbs_pref,
        round(size_closeness, 4),
        -item.indexer_priority,
        -item.indexer_cost,
        min(item.grabs, 10000),
        item.size_bytes,
    )


def rank_releases(
    items: list[ReleaseItem],
    media_type: str,
    *,
    max_results: int = 40,
    media_title: str = "",
    prefs: UserPreferences | None = None,
) -> list[ReleaseItem]:
    active_prefs = prefs or UserPreferences()
    min_allowed = 50 * 1024**2 if media_type == "movie" else 20 * 1024**2
    max_allowed = active_prefs.max_size_bytes()
    exclude_latino = active_prefs.excludes_latino()
    exclude_foreign = active_prefs.excludes_foreign_dubs()
    allowed_langs = tuple(dict.fromkeys(("en",) + active_prefs.priority_languages))

    seen: set[str] = set()
    candidates: list[ReleaseItem] = []
    foreign_only_candidates: list[ReleaseItem] = []
    for item in items:
        key = item.storage_nzb_id
        if not item.nzb_id or key in seen:
            continue
        if _is_rejected_release(
            item.title,
            media_title,
            exclude_qualities=active_prefs.exclude_qualities,
        ):
            continue
        if exclude_latino and is_latino_release(item.title, media_title=media_title):
            continue
        if item.password >= max(1, item.password_reject_min):
            continue
        if item.thumbs_down > item.thumbs_up:
            continue
        if item.size_bytes > 0 and item.size_bytes < min_allowed:
            continue
        if max_allowed > 0 and item.size_bytes > max_allowed:
            continue
        seen.add(key)
        if exclude_foreign and is_pure_foreign_dub_title(
            item.title,
            media_title,
            allowed_languages=allowed_langs,
            exclude_latino=exclude_latino,
        ):
            foreign_only_candidates.append(item)
        else:
            candidates.append(item)
    # Keep original-language VO releases (e.g. Parasite, Dark, The Bureau) when <3 clean candidates exist.
    if len(candidates) < 3 and foreign_only_candidates:
        candidates.extend(foreign_only_candidates)

    def sort_key(item: ReleaseItem) -> tuple[Any, ...]:
        tier = detect_quality_tier(item.title)
        _, source_weight = detect_source(item.title)
        hdr_label = detect_hdr(item.title)
        hdr_weight = 2 if hdr_label == "DV" else (1 if hdr_label else 0)
        size_band_rank, size_closeness = _size_reasonableness_score(
            media_type, tier, item.size_bytes
        )
        not_downvoted = 0 if item.thumbs_down > item.thumbs_up else 1
        lang_clean = _language_cleanliness_rank(item.title, media_title, prefs=active_prefs)
        lang_prio = (
            language_preference_score(item.title, active_prefs.priority_languages)
            if (active_prefs.lang_first and active_prefs.priority_languages)
            else 0
        )
        thumbs_delta = item.thumbs_up - item.thumbs_down
        thumbs_pref = 1 if thumbs_delta > 0 else (-1 if thumbs_delta < 0 else 0)

        if active_prefs.sort == "size_desc":
            return (
                lang_prio,
                not_downvoted,
                lang_clean,
                item.size_bytes,
                tier,
                source_weight,
                hdr_weight,
                -item.indexer_priority,
                -item.indexer_cost,
            )
        if active_prefs.sort == "size_asc":
            non_zero = 1 if item.size_bytes > 0 else 0
            return (
                lang_prio,
                not_downvoted,
                lang_clean,
                non_zero,
                -item.size_bytes,
                tier,
                source_weight,
                -item.indexer_priority,
                -item.indexer_cost,
            )
        if active_prefs.sort == "quality_size":
            return (
                lang_prio,
                tier,
                not_downvoted,
                lang_clean,
                source_weight,
                hdr_weight,
                thumbs_pref,
                item.size_bytes,
                -item.indexer_priority,
                -item.indexer_cost,
            )
        # Default: "balanced"
        return (
            lang_prio,
            tier,
            not_downvoted,
            lang_clean,
            size_band_rank,
            source_weight,
            hdr_weight,
            thumbs_pref,
            round(size_closeness, 4),
            -item.indexer_priority,
            -item.indexer_cost,
            min(item.grabs, 10000),
            item.size_bytes,
        )

    candidates.sort(key=sort_key, reverse=True)
    if len(candidates) <= max_results or active_prefs.sort != "balanced":
        return candidates[:max_results]

    # Preserve representation across all quality buckets so rich titles retain 4K top/light & 1080p.
    by_bucket: dict[str, list[ReleaseItem]] = {b: [] for b in QUALITY_BUCKET_ORDER}
    for item in candidates:
        by_bucket[classify_quality_bucket(item, media_type)].append(item)
    if active_prefs.priority_languages:
        for bucket in HD_QUALITY_BUCKETS:
            if len(by_bucket[bucket]) >= 2:
                by_bucket[bucket] = promote_priority_language_candidate(
                    by_bucket[bucket], active_prefs.priority_languages
                )

    per_bucket_cap = max(4, max_results // len(QUALITY_BUCKET_ORDER))
    selected: list[ReleaseItem] = []
    selected_ids: set[str] = set()
    for bucket in QUALITY_BUCKET_ORDER:
        for item in by_bucket[bucket][:per_bucket_cap]:
            if len(selected) >= max_results:
                break
            key = item.storage_nzb_id
            if key not in selected_ids:
                selected_ids.add(key)
                selected.append(item)
    if len(selected) < max_results:
        for item in candidates:
            if len(selected) >= max_results:
                break
            key = item.storage_nzb_id
            if key not in selected_ids:
                selected_ids.add(key)
                selected.append(item)
    selected.sort(key=sort_key, reverse=True)
    return selected[:max_results]


def build_stream_object(
    item: ReleaseItem,
    *,
    media_type: str,
    nzb_url: str,
    include_servers: bool,
    nntp_servers: tuple[str, ...],
    media_title: str = "",
    imdb_id: str = "",
    season: int = 0,
    episode: int = 0,
    verified: bool = False,
    media_info: dict[str, Any] | None = None,
    prefs: UserPreferences | None = None,
    default_indexer_name: str = "NZBio",
) -> dict[str, Any]:
    active_prefs = prefs or UserPreferences()
    tier = detect_quality_tier(item.title)
    quality_label = _TIER_LABELS[tier]
    res_desc = "2160p" if tier == 4 else quality_label
    specs = detect_quality_specs(item.title)
    if media_info:
        channels = int(media_info.get("audio_channels") or 0)
        ch_tag = "7.1" if channels >= 8 else ("5.1" if channels >= 6 else "")
        if ch_tag and ch_tag not in specs:
            specs.append(ch_tag)
        vcodec = str(media_info.get("vcodec") or "")
        if vcodec and vcodec not in specs and not any(c in specs for c in ("AV1", "HEVC", "x264")):
            specs.append(vcodec)
    size_label = format_size(item.size_bytes)
    tracks_line = _format_tracks_line(
        item.title,
        media_info,
        flag_style=active_prefs.flag_style,
        priority_languages=active_prefs.priority_languages,
    )

    indexer_label = (item.indexer_name or default_indexer_name or "NZB").strip()

    if active_prefs.display_format == "compact":
        description = f"{item.title}\n💾 {size_label}  ·  {tracks_line}  ·  🔎 {indexer_label}"
    else:
        clean_title = media_title.strip()
        if clean_title:
            if media_type == "series" and season > 0 and episode > 0:
                title_desc = f"{clean_title} S{season:02d}E{episode:02d} - {res_desc}"
            else:
                title_desc = f"{clean_title} - {res_desc}"
        else:
            title_desc = f"{item.title} - {res_desc}"

        if specs:
            title_desc = f"{title_desc} ({'|'.join(specs)})"

        description = f"{title_desc}\n💾 {size_label}  ·  🔎 {indexer_label}\n{tracks_line}"

    stream_name = f"{indexer_label}{_NAME_SPACER} {quality_label}"

    binge_id = imdb_id or media_type
    behavior_hints: dict[str, Any] = {
        "filename": sanitize_filename(item.title),
        "bingeGroup": f"{indexer_label} | {media_type}_{binge_id}_{quality_label}",
    }
    if item.size_bytes > 0:
        behavior_hints["videoSize"] = item.size_bytes

    stream: dict[str, Any] = {
        "name": stream_name,
        "description": description,
        "nzbUrl": nzb_url,
        "behaviorHints": behavior_hints,
    }
    if include_servers and nntp_servers:
        stream["servers"] = list(nntp_servers)
    return stream
