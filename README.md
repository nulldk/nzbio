# NZBio

Fast, lightweight, **zero-dependency** native Usenet (**Newznab + NNTP**) addon for **Stremio** and **Nuvio** with Torrentio-style URL configuration, live NNTP health checks, MKV/MP4 embedded track probing, and stratified quality selection.

Unlike NZBDav / WebDAV bridge stacks, **NZBio** returns native `nzbUrl` (+ optional `servers[]`) streams directly to **Stremio v5** and **Nuvio**'s built-in Usenet engines — **zero video traffic flows through your server**, keeping idle RAM around **~25 MiB**.

---

## Client Compatibility (Stremio & Nuvio)

| Client | Support | Notes |
| :--- | :---: | :--- |
| **Stremio v5 (Desktop)** | Full | Native Usenet streaming via `nzbUrl` + `servers[]` |
| **Nuvio (Android TV / Mobile / Desktop)** | Full | Works seamlessly with `nuvio-usenet-engine` (native Usenet playback). Unlike Nuvio's built-in indexer search, NZBio adds single-IP indexing, shared SQLite caching, live DMCA filtering, EBML/MP4 audio & subtitle detection, and stratified quality buckets. |
| **Legacy Stremio clients without NNTP** | Not supported | Requires a client with native `nzbUrl` playback (no WebDAV/NZBDav proxy). |

---

## Highlights

- **Any Newznab Indexer with Parallel Priority Tiers & Quota Guard:** NZBGeek, DrunkenSlug, NZBfinder, NZBPlanet, AltHUB, Tabula Rasa, NinjaCentral, **Prowlarr**, **NZBHydra2**, or any custom Newznab endpoint (JSON & RSS/XML). Indexers in the same tier (`priority: 0`) run **in parallel** for the best combined results; higher tiers (`priority: 1+`) trigger **only as automatic fallback** when earlier tiers lack enough healthy results. Supports unlimited vs. rolling 24h limited accounts, live header/error quota detection (`X-API-*`, `429`/`500`/`501`/`101`), automatic cooldowns, and `lazy`/`budget` NNTP health modes so free tiers (e.g. DrunkenSlug Free's 25 hits / 5 grabs) aren't burned by speculative checks.
- **Torrentio-Style Configuration UI (`/configure`):** clean dark web UI with built-in **Test Indexer** / **Test NNTP** buttons and readable pipe-delimited URLs (`sort=balanced|exclude=cam,720p|maxSize=25|lang=es,fr|langFirst=1|flags=iso`).
- **Stratified Quality Selection (Default):** automatically balances `4K Top` (REMUX / heavy), `4K Light`, `1080p REMUX`, `1080p Good`, `1080p Light`, and `720p/SD` fallback — prioritizing `DV > HDR10+ > HDR` with cross-indexer deduplication.
- **Language-Neutral Defaults + Ordered Priority Languages:** neutral international ranking out of the box; optionally pick priority languages in exact order (`#1 > #2 > #3`), enable Torrentio-style **Priority language above resolution** (`langFirst=1`), filter Latino/foreign dubs while preserving single-track VO, or switch between emoji flags (`🇬🇧`/`🇪🇸`) and Windows-friendly ISO badges (`EN`/`ES`).
- **Fast Live NNTP Health Checking:** pooled TLS NNTP `STAT` checks with asymmetric straggler grace, permanent DMCA dead-release caching (with a 2h propagation guard for fresh `<6h` uploads), and zero disk writes for dead NZBs.
- **Embedded Audio & Subtitle Track Probing:** inspects the first MKV (EBML) / MP4 (`moov`) segment via NNTP `BODY` to display real audio/subtitle tracks (`🔊` / `💬`) and reject encrypted or non-streamable RAR archives.
- **Two Deployment Modes:**
  - **Public / Torrentio BYOK Mode (`--public` / `PUBLIC_MODE=1`):** open `/configure`, test & add your indexers + optional NNTP servers, and install directly into **Stremio** or **Nuvio**. Built-in SSRF protection blocks private/loopback/metadata IPs unless `--allow-private-indexers` is enabled.
  - **Private Self-Hosted Mode (`--secret-file`):** keeps all API keys and NNTP passwords strictly on your server behind a high-entropy `access_token` (`/<token>/manifest.json` and `/<token>/configure` for per-profile URLs with zero credentials exposed).
- **Zero External Dependencies:** pure Python 3.11+ standard library + SQLite WAL cache.

---

## Quick Start

### Option 1: Docker Compose (Recommended)

```yaml
services:
  nzbio:
    image: ghcr.io/nulldk/nzbio:latest
    container_name: nzbio
    restart: unless-stopped
    ports:
      - "8390:8390"
    environment:
      PUBLIC_MODE: "1"
      # Set when behind a reverse proxy or Cloudflare Tunnel:
      # PUBLIC_BASE_URL: "https://nzbio.example.com"
      # Uncomment for local/LAN Prowlarr or NZBHydra2:
      # ALLOW_PRIVATE_INDEXERS: "1"
      # ALLOW_INSECURE_URLS: "1"
    volumes:
      - nzbio_cache:/data/cache

volumes:
  nzbio_cache:
```

Start the container:

```bash
docker compose up -d
```

Open `http://localhost:8390/configure`:
1. Add your Newznab indexer(s) and click **Test** to verify your API key.
2. *(Optional)* Add your NNTP server(s) (`nntps://user:pass@news.provider.com:563/12`) and click **Test**.
3. Pick sorting, quality exclusions, priority languages, and display format.
4. Click **Install in Stremio** or **Copy Manifest URL** and paste it into **Stremio** or **Nuvio** (`Settings → Addons`).

### Option 2: Nix Flake

```bash
nix run github:nulldk/nzbio -- \
  --public \
  --allow-insecure-urls \
  --bind-host 0.0.0.0 \
  --bind-port 8390 \
  --cache-dir ./cache
```

### Option 3: Python 3.11+ Directly

```bash
python3 -m nzbio --public --allow-insecure-urls --bind-port 8390 --cache-dir ./cache
```

---

## Private Self-Hosted Mode (Keep Credentials on Your Server)

Create a secret config JSON (e.g. `config.json`, `chmod 600`):

```json
{
  "access_token": "replace-with-32-to-128-random-url-safe-characters",
  "indexers": [
    {
      "name": "NZBGeek",
      "url": "https://api.nzbgeek.info",
      "apikey": "YOUR_API_KEY",
      "limit": 500,
      "priority": 0
    },
    {
      "preset": "ninjacentral_trial",
      "apikey": "YOUR_NINJACENTRAL_API_KEY"
    },
    {
      "preset": "drunkenslug_free",
      "apikey": "YOUR_DRUNKENSLUG_API_KEY"
    }
  ],
  "nntp_servers": [
    "nntps://user:pass@news.provider1.com:563/12",
    "nntps://user:pass@news.provider2.com:563/8"
  ],
  "health_check": true,
  "include_servers": true,
  "public_base_url": "https://nzbio.example.com",
  "default_preferences": ""
}
```

> Legacy single-indexer configs using `"nzbgeek_apikey"` + `"nzbgeek_base_url"` remain 100% supported. Any server-side indexer entry can also set an optional `"proxy": "http://127.0.0.1:8080"` (HTTP CONNECT proxy, server-config only, never accepted via public URL parameters) to route that specific indexer through a dedicated egress proxy.

Run the server:

```bash
nzbio --secret-file /path/to/config.json --cache-dir /var/cache/nzbio
```

- Default manifest: `https://nzbio.example.com/<access_token>/manifest.json`
- Private `/configure` UI (no secrets embedded in URL): `https://nzbio.example.com/<access_token>/configure`
- Custom profile manifest: `https://nzbio.example.com/<access_token>/lang=es,en|excludeLang=latino,foreign|flags=iso/manifest.json`

---

## Torrentio-Style URL Parameters

Parameters are pipe-delimited (`|`) in the manifest path prefix:

| Parameter | Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `sort` | `balanced`, `quality_size`, `size_desc`, `size_asc` | `balanced` | Stratified quality buckets or flat sorting |
| `exclude` | `4k,1080p,720p,480p,sd,remux,dv,hdr,3d,cam` or `none` | `cam` | Exclude resolutions or tags |
| `maxSize` | Number in GB (e.g. `25`) | Unlimited | Maximum release size |
| `limit` | `1`–`20` | `12` | Maximum streams returned |
| `lang` | Ordered comma-separated ISO codes (e.g. `es,fr`, `es,en`) | *(none)* | Priority languages in exact preference order (`#1 > #2 > ...`) |
| `langFirst` | `0`, `1` | `0` | Torrentio-style: place priority languages above resolution (uses title tags + probed EBML audio tracks) |
| `excludeLang` | `latino`, `foreign` | *(none)* | Exclude Latino dubs and/or demote non-priority foreign dubs (keeps single-track VO) |
| `format` | `clean`, `compact` | `clean` | Clean metadata card vs raw release filename |
| `flags` | `emoji`, `iso` | `emoji` | Emoji flags (`🇬🇧`) vs ISO codes (`EN` — great for Windows) |
| `health` | `0`, `1` | `1` *(with NNTP)* | Live NNTP `STAT` health checking |
| `probe` | `0`, `1` | `1` *(with NNTP)* | Embedded MKV/MP4 audio & subtitle track probing |
| `includeServers` | `0`, `1` | `1` *(BYOK)* | Embed `servers[]` in Stremio / Nuvio stream objects |
| `fallbackQuality` | `4k`, `remux`, `hd` | `4k` | Target quality required from Tier 0 before skipping fallback tiers (auto-downgrades if excluded by `exclude`/`maxSize`) |
| `fallbackMin` | `1`–`10` | `2` | Minimum functional releases of `fallbackQuality` in Tier 0 before skipping fallback (default `2`: 1 primary + 1 backup for subs) |
| `idx` / `nntp` | Base64URL JSON *(generated by `/configure`)* | — | Indexers and NNTP servers in public BYOK mode |

---

## Building with Nix

```bash
nix build
```

## License

[MIT](LICENSE)
