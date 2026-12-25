"""Self-contained Torrentio-style /configure web UI (zero external dependencies)."""

from __future__ import annotations

import html
import json
from typing import Any

from .preferences import INDEXER_PRESETS, UserPreferences

_LANGUAGE_OPTIONS: tuple[tuple[str, str], ...] = (
    ("en", "English (EN)"),
    ("es", "Spanish - Castellano (ES)"),
    ("la", "Spanish - Latino (LAT)"),
    ("fr", "French (FR)"),
    ("de", "German (DE)"),
    ("it", "Italian (IT)"),
    ("pt", "Portuguese (PT)"),
    ("nl", "Dutch (NL)"),
    ("pl", "Polish (PL)"),
    ("ru", "Russian (RU)"),
    ("ja", "Japanese (JA)"),
    ("ko", "Korean (KO)"),
    ("zh", "Chinese (ZH)"),
    ("sv", "Swedish (SV)"),
    ("da", "Danish (DA)"),
    ("no", "Norwegian (NO)"),
    ("fi", "Finnish (FI)"),
    ("tr", "Turkish (TR)"),
    ("cs", "Czech (CS)"),
    ("hu", "Hungarian (HU)"),
    ("ro", "Romanian (RO)"),
    ("el", "Greek (EL)"),
    ("ar", "Arabic (AR)"),
    ("in", "Hindi / Indian (IN)"),
)

_EXCLUDE_QUALITY_OPTIONS: tuple[tuple[str, str], ...] = (
    ("4k", "4K / 2160p"),
    ("1080p", "1080p"),
    ("720p", "720p"),
    ("480p", "480p"),
    ("sd", "SD / Unknown"),
    ("remux", "REMUX"),
    ("dv", "Dolby Vision (DV)"),
    ("hdr", "HDR / HDR10+"),
    ("3d", "3D"),
    ("cam", "CAM / TS / Screener"),
)


def render_configure_html(
    *,
    addon_name: str,
    public_base_url: str,
    private_mode: bool,
    token_prefix: str = "",
    initial_prefs: UserPreferences | None = None,
    server_has_nntp: bool = False,
    server_health_default: bool = False,
    server_include_servers_default: bool = False,
    server_indexers_names: tuple[str, ...] = (),
) -> str:
    """Render a responsive, dark-theme Torrentio-style HTML configuration page."""
    prefs = initial_prefs or UserPreferences()
    presets_payload = [
        {
            "key": p.key,
            "name": p.name,
            "label": p.label,
            "url": p.base_url,
            "limit": p.limit,
            "priority": p.priority,
            "dailyApiLimit": p.daily_api_limit,
            "dailyGrabLimit": p.daily_grab_limit,
            "healthMode": p.health_mode,
        }
        for p in INDEXER_PRESETS.values()
    ]
    initial_state: dict[str, Any] = {
        "privateMode": private_mode,
        "tokenPrefix": token_prefix,
        "publicBaseUrl": public_base_url.rstrip("/"),
        "serverHasNntp": server_has_nntp,
        "serverHealthDefault": server_health_default,
        "serverIncludeServersDefault": server_include_servers_default,
        "sort": prefs.sort,
        "priorityLanguages": list(prefs.priority_languages),
        "langFirst": prefs.lang_first,
        "excludeLanguages": list(prefs.exclude_languages),
        "excludeQualities": list(prefs.exclude_qualities),
        "maxSizeGb": prefs.max_size_gb,
        "maxResults": prefs.max_results,
        "displayFormat": prefs.display_format,
        "flagStyle": prefs.flag_style,
        "healthCheck": prefs.health_check,
        "mediaProbe": prefs.media_probe,
        "includeServers": prefs.include_servers,
        "fallbackQuality": prefs.fallback_quality,
        "fallbackMin": prefs.fallback_min_results,
        "indexers": [
            {
                "name": idx.name,
                "url": idx.base_url,
                "apikey": idx.apikey,
                "limit": idx.limit,
                "priority": idx.priority,
                "dailyApiLimit": idx.daily_api_limit,
                "dailyGrabLimit": idx.daily_grab_limit,
                "healthMode": idx.health_mode,
            }
            for idx in prefs.indexers
        ],
        "nntpServers": list(prefs.nntp_servers),
        "presets": presets_payload,
    }
    safe_json = json.dumps(initial_state, separators=(",", ":")).replace("</", "<\\/")
    escaped_title = html.escape(addon_name)

    lang_chips_html = "\n".join(
        f'<label class="chip lang-chip" data-code="{html.escape(code)}">'
        f'<input type="checkbox" name="lang" value="{html.escape(code)}">'
        f'<span class="ord-badge"></span>'
        f'<span>{html.escape(label)}</span></label>'
        for code, label in _LANGUAGE_OPTIONS
    )
    quality_chips_html = "\n".join(
        f'<label class="chip"><input type="checkbox" name="exclude" value="{html.escape(code)}"><span>{html.escape(label)}</span></label>'
        for code, label in _EXCLUDE_QUALITY_OPTIONS
    )

    server_badge_html = ""
    if private_mode:
        idx_summary = ", ".join(server_indexers_names) if server_indexers_names else "Server-managed"
        nntp_summary = "Configured on server" if server_has_nntp else "Disabled on server"
        server_badge_html = (
            '<div class="banner">'
            '<strong>Private Server Mode</strong> — Indexer API keys and NNTP credentials stay on the server '
            'and are never embedded in your Stremio URL.<br>'
            f'<span class="muted">Indexers: {html.escape(idx_summary)} &middot; NNTP: {html.escape(nntp_summary)}</span>'
            '</div>'
        )

    credentials_section = "" if private_mode else """
      <div class="banner">
        <strong>Privacy Notice (BYOK Mode)</strong> — Just like Torrentio with Debrid keys, your indexer API keys and NNTP servers are encoded in the generated manifest URL so this server stays stateless. To keep credentials strictly on your server instead, run NZBio in Private Mode (<code>--secret-file</code>).
      </div>

      <section class="card">
        <div class="section-head">
          <div>
            <h2>1. Newznab Indexers</h2>
            <p class="hint">Add one or more Newznab indexers. Same tier runs in parallel; higher tiers act as automatic fallback when earlier tiers lack enough healthy results. Leave daily limits empty for unlimited accounts.</p>
          </div>
          <button type="button" class="btn-secondary" id="add-indexer-btn">+ Add Indexer</button>
        </div>
        <div id="indexers-list" class="stack"></div>
      </section>

      <section class="card">
        <div class="section-head">
          <div>
            <h2>2. NNTP Servers <span class="badge">Optional</span></h2>
            <p class="hint">Format: <code>nntps://user:pass@news.provider.com:563/12</code>. Enables live NNTP health checks, MKV/MP4 track probing, and native Stremio v5 / Nuvio playback.</p>
          </div>
          <button type="button" class="btn-secondary" id="add-nntp-btn">+ Add NNTP</button>
        </div>
        <div id="nntp-list" class="stack"></div>
      </section>
    """

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{escaped_title} — Configure</title>
  <style>
    :root {{
      --bg: #0d1117;
      --card: #161b22;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --accent: #7c5cff;
      --accent-hover: #9075ff;
      --danger: #f85149;
      --ok: #3fb950;
      --input-bg: #0d1117;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .wrap {{
      max-width: 820px;
      margin: 0 auto;
      padding: 28px 18px 64px;
    }}
    header {{
      text-align: center;
      margin-bottom: 24px;
    }}
    header h1 {{
      margin: 0 0 6px;
      font-size: 1.9rem;
      letter-spacing: -0.02em;
    }}
    header p {{
      margin: 0;
      color: var(--muted);
      font-size: 0.96rem;
    }}
    .banner {{
      background: rgba(124, 92, 255, 0.12);
      border: 1px solid rgba(124, 92, 255, 0.45);
      border-radius: 10px;
      padding: 12px 16px;
      margin-bottom: 18px;
      font-size: 0.92rem;
    }}
    .card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px 20px;
      margin-bottom: 16px;
    }}
    .section-head {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      margin-bottom: 12px;
    }}
    h2 {{
      margin: 0 0 4px;
      font-size: 1.08rem;
    }}
    .hint, .muted {{
      color: var(--muted);
      font-size: 0.86rem;
      margin: 0;
    }}
    code {{
      background: rgba(110, 118, 129, 0.2);
      padding: 2px 5px;
      border-radius: 5px;
      font-size: 0.84em;
    }}
    .badge {{
      display: inline-block;
      font-size: 0.72rem;
      padding: 2px 7px;
      border-radius: 999px;
      background: rgba(139, 148, 158, 0.2);
      color: var(--muted);
      vertical-align: middle;
      margin-left: 6px;
    }}
    .grid-2 {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 14px;
    }}
    .grid-3 {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
      gap: 8px;
    }}
    .field {{
      display: flex;
      flex-direction: column;
      gap: 6px;
    }}
    .field label {{
      font-size: 0.88rem;
      font-weight: 600;
    }}
    input[type="text"], input[type="password"], input[type="number"], input[type="url"], select {{
      background: var(--input-bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 9px 11px;
      font-size: 0.92rem;
      width: 100%;
    }}
    input:focus, select:focus {{
      outline: none;
      border-color: var(--accent);
    }}
    .stack {{
      display: flex;
      flex-direction: column;
      gap: 10px;
    }}
    .row-card {{
      background: var(--input-bg);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px;
      display: grid;
      gap: 10px;
    }}
    .idx-grid {{
      display: grid;
      grid-template-columns: 150px 1fr 1fr auto auto;
      gap: 8px;
      align-items: center;
    }}
    .nntp-grid {{
      display: grid;
      grid-template-columns: 1fr auto auto;
      gap: 8px;
      align-items: center;
    }}
    .row-test-status {{
      font-size: 0.82rem;
      min-height: 1.1em;
    }}
    .row-test-status.ok {{ color: var(--ok); }}
    .row-test-status.err {{ color: var(--danger); }}
    @media (max-width: 680px) {{
      .idx-grid {{ grid-template-columns: 1fr; }}
    }}
    .chips {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-top: 8px;
    }}
    .chip {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 6px 10px;
      background: var(--input-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      cursor: pointer;
      font-size: 0.85rem;
      user-select: none;
    }}
    .chip input {{ accent-color: var(--accent); margin: 0; }}
    .ord-badge {{
      display: none;
      background: var(--accent);
      color: #fff;
      font-size: 0.72rem;
      font-weight: 700;
      padding: 1px 5px;
      border-radius: 999px;
    }}
    .lang-chip.selected {{
      border-color: var(--accent);
      background: rgba(124, 92, 255, 0.14);
    }}
    .lang-chip.selected .ord-badge {{
      display: inline-block;
    }}
    .lang-order-bar {{
      margin-top: 8px;
      font-size: 0.84rem;
      color: var(--muted);
    }}
    .toggles {{
      display: flex;
      flex-wrap: wrap;
      gap: 16px;
      margin-top: 10px;
    }}
    .toggle {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 0.9rem;
      cursor: pointer;
    }}
    .toggle input {{ accent-color: var(--accent); width: 16px; height: 16px; }}
    button {{
      cursor: pointer;
      border: none;
      border-radius: 8px;
      font-weight: 600;
      font-size: 0.92rem;
      padding: 10px 16px;
      transition: background 0.15s ease;
    }}
    .btn-primary {{
      background: var(--accent);
      color: #fff;
    }}
    .btn-primary:hover {{ background: var(--accent-hover); }}
    .btn-secondary {{
      background: #21262d;
      color: var(--text);
      border: 1px solid var(--border);
      padding: 7px 12px;
      font-size: 0.85rem;
    }}
    .btn-secondary:hover {{ background: #30363d; }}
    .btn-danger {{
      background: transparent;
      color: var(--danger);
      border: 1px solid rgba(248, 81, 73, 0.4);
      padding: 8px 10px;
      font-size: 0.84rem;
    }}
    .actions {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 14px;
    }}
    .url-box {{
      width: 100%;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.82rem;
      background: var(--input-bg);
      color: #a5d6ff;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      word-break: break-all;
    }}
    .status {{
      margin-top: 8px;
      font-size: 0.86rem;
      min-height: 1.2em;
    }}
    .status.ok {{ color: var(--ok); }}
    .status.err {{ color: var(--danger); }}
    .divider {{
      height: 1px;
      background: var(--border);
      margin: 14px 0;
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1>{escaped_title}</h1>
      <p>Fast native Usenet (Newznab + NNTP) addon for Stremio v5 &amp; Nuvio — Torrentio-style URL configuration</p>
    </header>

    {server_badge_html}

    <form id="cfg-form">
      {credentials_section}

      <section class="card">
        <h2>Sorting &amp; Quality Limits</h2>
        <div class="grid-2" style="margin-top:10px;">
          <div class="field">
            <label for="sort">Sorting / Selection Mode</label>
            <select id="sort">
              <option value="balanced">Balanced (Stratified 4K + 1080p Buckets — Recommended)</option>
              <option value="quality_size">By quality then size</option>
              <option value="size_desc">By size (largest first)</option>
              <option value="size_asc">By size (lightest first)</option>
            </select>
          </div>
          <div class="field">
            <label for="limit">Max Results</label>
            <input type="number" id="limit" min="1" max="20" value="12">
          </div>
          <div class="field">
            <label for="maxSize">Max File Size (GB, empty = unlimited)</label>
            <input type="number" id="maxSize" min="0" max="500" step="0.5" placeholder="Unlimited">
          </div>
          <div class="field">
            <label for="format">Stream Description Style</label>
            <select id="format">
              <option value="clean">Clean (Title + Quality Specs + Track Info)</option>
              <option value="compact">Compact (Raw Release Filename)</option>
            </select>
          </div>
          <div class="field">
            <label for="fallbackQuality">Fallback Quality Target</label>
            <select id="fallbackQuality">
              <option value="4k">4K / 2160p (Fallback if Tier 0 lacks 4K)</option>
              <option value="remux">REMUX / 4K Top (Fallback if Tier 0 lacks REMUX)</option>
              <option value="hd">Any HD · 1080p/4K (Maximum quota saving)</option>
            </select>
          </div>
          <div class="field">
            <label for="fallbackMin">Min Functional Streams to Skip Fallback</label>
            <input type="number" id="fallbackMin" min="1" max="10" value="2">
          </div>
        </div>

        <div class="divider"></div>
        <label style="font-size:0.88rem;font-weight:600;">Exclude Qualities / Tags</label>
        <div class="chips">
          {quality_chips_html}
        </div>
      </section>

      <section class="card">
        <h2>Priority Languages <span class="badge">Neutral by default</span></h2>
        <p class="hint">Click languages in your preferred order (#1, #2, #3...). Leave all unchecked for neutral international ranking.</p>
        <div class="chips">
          {lang_chips_html}
        </div>
        <div class="lang-order-bar" id="lang-order-bar"></div>

        <div class="divider"></div>
        <div class="grid-2">
          <div class="field">
            <label>Language Behavior &amp; Filters</label>
            <div class="toggles" style="margin-top:4px;">
              <label class="toggle"><input type="checkbox" id="lang-first"> Prioritize selected languages above resolution (Torrentio-style)</label>
              <label class="toggle"><input type="checkbox" id="ex-latino"> Exclude Latino dubs (without Castellano)</label>
              <label class="toggle"><input type="checkbox" id="ex-foreign"> Demote non-priority foreign dubs (keeps VO)</label>
            </div>
          </div>
          <div class="field">
            <label for="flags">Language Badge Style</label>
            <select id="flags">
              <option value="emoji">Emoji Flags (🇬🇧 / 🇪🇸)</option>
              <option value="iso">ISO Text Codes (EN / ES — Windows friendly)</option>
            </select>
          </div>
        </div>
      </section>

      <section class="card">
        <h2>NNTP Health Check &amp; Track Probing</h2>
        <p class="hint">Applies when at least one NNTP server is configured.</p>
        <div class="toggles">
          <label class="toggle"><input type="checkbox" id="health"> Live NNTP health check (filters DMCA dead NZBs)</label>
          <label class="toggle"><input type="checkbox" id="probe"> Probe MKV/MP4 headers for embedded audio &amp; subtitle tracks</label>
          <label class="toggle"><input type="checkbox" id="includeServers"> Include <code>servers[]</code> in stream responses (Stremio v5 / Nuvio)</label>
        </div>
      </section>

      <section class="card">
        <h2>Install</h2>
        <div class="url-box" id="manifest-preview"></div>
        <div class="actions">
          <button type="button" class="btn-primary" id="install-btn">Install in Stremio</button>
          <button type="button" class="btn-secondary" id="copy-btn">Copy Manifest URL</button>
          <button type="button" class="btn-secondary" id="reset-btn">Reset Defaults</button>
        </div>
        <div class="status" id="status-msg"></div>
      </section>
    </form>
  </div>

  <script>
    const STATE = {safe_json};
    let selectedLangs = [];

    function syncLangBadges() {{
      document.querySelectorAll(".lang-chip").forEach((chip) => {{
        const code = chip.dataset.code;
        const idx = selectedLangs.indexOf(code);
        const input = chip.querySelector('input[name="lang"]');
        const badge = chip.querySelector(".ord-badge");
        if (idx >= 0) {{
          chip.classList.add("selected");
          input.checked = true;
          badge.textContent = "#" + (idx + 1);
        }} else {{
          chip.classList.remove("selected");
          input.checked = false;
          badge.textContent = "";
        }}
      }});
      const bar = document.getElementById("lang-order-bar");
      if (bar) {{
        bar.textContent = selectedLangs.length
          ? "Priority order: " + selectedLangs.map((c, i) => `#${{i + 1}} ${{c.toUpperCase()}}`).join(" → ")
          : "Priority order: Neutral (no language boost)";
      }}
    }}

    function b64urlEncode(str) {{
      const bytes = new TextEncoder().encode(str);
      let bin = "";
      for (const b of bytes) bin += String.fromCharCode(b);
      return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
    }}

    function originBase() {{
      if (window.location && window.location.origin && window.location.origin !== "null") {{
        return window.location.origin.replace(/\\/+$/, "");
      }}
      return STATE.publicBaseUrl;
    }}

    function createIndexerRow(data = {{}}) {{
      const list = document.getElementById("indexers-list");
      if (!list) return;
      const row = document.createElement("div");
      row.className = "row-card";
      const presetOptions = STATE.presets
        .map((p) => `<option value="${{p.key}}">${{p.label || p.name}}</option>`)
        .join("");
      row.innerHTML = `
        <div class="idx-grid">
          <select class="idx-preset">${{presetOptions}}</select>
          <input type="url" class="idx-url" placeholder="https://api.nzbgeek.info" required>
          <input type="password" class="idx-key" placeholder="Indexer API Key" required>
          <button type="button" class="btn-secondary idx-test">Test</button>
          <button type="button" class="btn-danger idx-del" title="Remove">&times;</button>
        </div>
        <div class="grid-3">
          <input type="text" class="idx-name" placeholder="Display Name (optional)">
          <select class="idx-priority" title="Same tier runs in parallel; higher tiers are automatic fallback">
            <option value="0">Tier 0 · Primary (Parallel)</option>
            <option value="1">Tier 1 · Fallback</option>
            <option value="2">Tier 2 · Backup</option>
            <option value="3">Tier 3 · Last Resort</option>
          </select>
          <select class="idx-health-mode" title="Controls speculative NZB downloads during NNTP health checks">
            <option value="auto">Health: Auto (by grab limit)</option>
            <option value="full">Health: Full NNTP check</option>
            <option value="budget">Health: Budget (cap grabs)</option>
            <option value="lazy">Health: Lazy (0 grabs until Play)</option>
          </select>
        </div>
        <div class="grid-3">
          <input type="number" class="idx-limit" min="10" max="500" placeholder="Max results/query (100 / 500)">
          <input type="number" class="idx-api-limit" min="0" max="1000000" placeholder="Daily API limit (empty = unlimited)">
          <input type="number" class="idx-grab-limit" min="0" max="1000000" placeholder="Daily Grab limit (empty = unlimited)">
        </div>
        <div class="row-test-status idx-status"></div>
      `;
      const sel = row.querySelector(".idx-preset");
      const urlEl = row.querySelector(".idx-url");
      const keyEl = row.querySelector(".idx-key");
      const nameEl = row.querySelector(".idx-name");
      const limEl = row.querySelector(".idx-limit");
      const prioEl = row.querySelector(".idx-priority");
      const apiLimEl = row.querySelector(".idx-api-limit");
      const grabLimEl = row.querySelector(".idx-grab-limit");
      const hmEl = row.querySelector(".idx-health-mode");

      const matched = STATE.presets.find((p) =>
        data.url && p.url &&
        data.url.toLowerCase().startsWith(p.url.toLowerCase()) &&
        (data.dailyApiLimit ?? 0) === (p.dailyApiLimit ?? 0) &&
        (data.dailyGrabLimit ?? 0) === (p.dailyGrabLimit ?? 0)
      ) || STATE.presets.find((p) =>
        data.url && p.url && data.url.toLowerCase().startsWith(p.url.toLowerCase())
      );
      sel.value = matched ? matched.key : (data.url ? "custom" : "nzbgeek");
      const initPreset = STATE.presets.find((p) => p.key === sel.value) || STATE.presets[0];
      urlEl.value = data.url || initPreset.url || "";
      keyEl.value = data.apikey || "";
      nameEl.value = data.name || (data.url ? "" : initPreset.name);
      limEl.value = data.limit || initPreset.limit || "";
      prioEl.value = String(data.priority ?? initPreset.priority ?? 0);
      const initApiLim = data.dailyApiLimit !== undefined ? data.dailyApiLimit : (initPreset.dailyApiLimit || 0);
      const initGrabLim = data.dailyGrabLimit !== undefined ? data.dailyGrabLimit : (initPreset.dailyGrabLimit || 0);
      apiLimEl.value = initApiLim > 0 ? String(initApiLim) : "";
      grabLimEl.value = initGrabLim > 0 ? String(initGrabLim) : "";
      hmEl.value = data.healthMode || initPreset.healthMode || "auto";

      sel.addEventListener("change", () => {{
        const p = STATE.presets.find((x) => x.key === sel.value);
        if (p) {{
          if (p.url) urlEl.value = p.url;
          nameEl.value = p.key === "custom" ? "" : p.name;
          limEl.value = p.limit;
          prioEl.value = String(p.priority || 0);
          apiLimEl.value = p.dailyApiLimit > 0 ? String(p.dailyApiLimit) : "";
          grabLimEl.value = p.dailyGrabLimit > 0 ? String(p.dailyGrabLimit) : "";
          hmEl.value = p.healthMode || "auto";
        }}
        updatePreview();
      }});
      row.querySelector(".idx-test").addEventListener("click", async () => {{
        const st = row.querySelector(".idx-status");
        const u = urlEl.value.trim();
        const k = keyEl.value.trim();
        const n = nameEl.value.trim();
        if (!u || !k) {{
          st.className = "row-test-status err";
          st.textContent = "Enter both URL and API key first.";
          return;
        }}
        st.className = "row-test-status";
        st.textContent = "Testing indexer...";
        try {{
          const res = await fetch("/api/test-indexer", {{
            method: "POST",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{ url: u, apikey: k, name: n }}),
          }});
          const data = await res.json();
          st.className = "row-test-status " + (data.ok ? "ok" : "err");
          st.textContent = (data.ok ? "✓ " : "✕ ") + (data.message || (data.ok ? "OK" : "Failed"));
        }} catch (_e) {{
          st.className = "row-test-status err";
          st.textContent = "✕ Connection test failed";
        }}
      }});
      row.querySelector(".idx-del").addEventListener("click", () => {{
        row.remove();
        updatePreview();
      }});
      row.querySelectorAll("input, select").forEach((el) => {{
        el.addEventListener("input", updatePreview);
        el.addEventListener("change", updatePreview);
      }});
      list.appendChild(row);
    }}

    function createNntpRow(value = "") {{
      const list = document.getElementById("nntp-list");
      if (!list) return;
      const row = document.createElement("div");
      row.className = "row-card";
      row.innerHTML = `
        <div class="nntp-grid">
          <input type="text" class="nntp-url" placeholder="nntps://username:password@news.provider.com:563/12">
          <button type="button" class="btn-secondary nntp-test">Test</button>
          <button type="button" class="btn-danger nntp-del" title="Remove">&times;</button>
        </div>
        <div class="row-test-status nntp-status"></div>
      `;
      const input = row.querySelector(".nntp-url");
      input.value = value;
      input.addEventListener("input", updatePreview);
      row.querySelector(".nntp-test").addEventListener("click", async () => {{
        const st = row.querySelector(".nntp-status");
        const u = input.value.trim();
        if (!u) {{
          st.className = "row-test-status err";
          st.textContent = "Enter an NNTP URL first.";
          return;
        }}
        st.className = "row-test-status";
        st.textContent = "Testing NNTP connection...";
        try {{
          const res = await fetch("/api/test-nntp", {{
            method: "POST",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{ url: u }}),
          }});
          const data = await res.json();
          st.className = "row-test-status " + (data.ok ? "ok" : "err");
          st.textContent = (data.ok ? "✓ " : "✕ ") + (data.message || (data.ok ? "OK" : "Failed"));
        }} catch (_e) {{
          st.className = "row-test-status err";
          st.textContent = "✕ NNTP test failed";
        }}
      }});
      row.querySelector(".nntp-del").addEventListener("click", () => {{
        row.remove();
        updatePreview();
      }});
      list.appendChild(row);
    }}

    function buildConfigSegment() {{
      const parts = [];
      const errors = [];

      if (!STATE.privateMode) {{
        const idxRows = Array.from(document.querySelectorAll("#indexers-list .row-card"));
        const idxPayload = [];
        for (const row of idxRows) {{
          const u = row.querySelector(".idx-url").value.trim().replace(/\\/+$/, "");
          const k = row.querySelector(".idx-key").value.trim();
          const n = row.querySelector(".idx-name").value.trim();
          const l = parseInt(row.querySelector(".idx-limit").value.trim(), 10);
          const p = parseInt(row.querySelector(".idx-priority").value, 10);
          const al = parseInt(row.querySelector(".idx-api-limit").value.trim(), 10);
          const gl = parseInt(row.querySelector(".idx-grab-limit").value.trim(), 10);
          const hm = row.querySelector(".idx-health-mode").value;
          if (!u && !k) continue;
          if (!u || !k) {{
            errors.push("Every indexer row needs both URL and API key.");
            continue;
          }}
          const entry = {{ u, k }};
          if (n) entry.n = n;
          if (!Number.isNaN(l) && l >= 10 && l <= 500) entry.l = l;
          if (!Number.isNaN(p) && p > 0) entry.p = p;
          if (!Number.isNaN(al) && al > 0) entry.al = al;
          if (!Number.isNaN(gl) && gl > 0) entry.gl = gl;
          if (hm && hm !== "auto") entry.hm = hm;
          idxPayload.push(entry);
        }}
        if (idxPayload.length === 0) {{
          errors.push("Add at least one Newznab indexer (URL + API key).");
        }} else {{
          parts.push("idx=" + b64urlEncode(JSON.stringify(idxPayload)));
        }}

        const nntpVals = Array.from(document.querySelectorAll("#nntp-list .nntp-url"))
          .map((el) => el.value.trim())
          .filter(Boolean);
        if (nntpVals.length > 0) {{
          for (const srv of nntpVals) {{
            if (!/^nntps?:\\/\\//i.test(srv)) {{
              errors.push("NNTP servers must start with nntp:// or nntps://");
            }}
          }}
          parts.push("nntp=" + b64urlEncode(JSON.stringify(nntpVals)));
        }}
      }}

      const sortVal = document.getElementById("sort").value;
      if (sortVal !== "balanced") parts.push("sort=" + sortVal);

      if (selectedLangs.length > 0) parts.push("lang=" + selectedLangs.join(","));
      if (document.getElementById("lang-first").checked && selectedLangs.length > 0) {{
        parts.push("langFirst=1");
      }}

      const exLangs = [];
      if (document.getElementById("ex-latino").checked) exLangs.push("latino");
      if (document.getElementById("ex-foreign").checked) exLangs.push("foreign");
      if (exLangs.length > 0) parts.push("excludeLang=" + exLangs.join(","));

      const exQuals = Array.from(document.querySelectorAll('input[name="exclude"]:checked')).map((el) => el.value);
      if (!(exQuals.length === 1 && exQuals[0] === "cam")) {{
        parts.push("exclude=" + (exQuals.length ? exQuals.join(",") : "none"));
      }}

      const maxSizeRaw = document.getElementById("maxSize").value.trim();
      const maxSizeVal = parseFloat(maxSizeRaw);
      if (!Number.isNaN(maxSizeVal) && maxSizeVal > 0) {{
        parts.push("maxSize=" + maxSizeVal);
      }}

      const limitVal = parseInt(document.getElementById("limit").value, 10);
      if (!Number.isNaN(limitVal) && limitVal !== 12 && limitVal >= 1 && limitVal <= 20) {{
        parts.push("limit=" + limitVal);
      }}

      const fmtVal = document.getElementById("format").value;
      if (fmtVal !== "clean") parts.push("format=" + fmtVal);

      const flagsVal = document.getElementById("flags").value;
      if (flagsVal !== "emoji") parts.push("flags=" + flagsVal);

      const fqVal = document.getElementById("fallbackQuality").value;
      if (fqVal && fqVal !== "4k") parts.push("fallbackQuality=" + fqVal);

      const fminVal = parseInt(document.getElementById("fallbackMin").value, 10);
      if (!Number.isNaN(fminVal) && fminVal !== 2 && fminVal >= 1 && fminVal <= 10) {{
        parts.push("fallbackMin=" + fminVal);
      }}

      const healthEl = document.getElementById("health");
      const probeEl = document.getElementById("probe");
      const incEl = document.getElementById("includeServers");

      if (STATE.privateMode) {{
        if (healthEl.checked !== STATE.serverHealthDefault) {{
          parts.push("health=" + (healthEl.checked ? "1" : "0"));
        }}
        if (!probeEl.checked) parts.push("probe=0");
        if (incEl.checked !== STATE.serverIncludeServersDefault) {{
          parts.push("includeServers=" + (incEl.checked ? "1" : "0"));
        }}
      }} else {{
        if (!healthEl.checked) parts.push("health=0");
        if (!probeEl.checked) parts.push("probe=0");
        if (!incEl.checked) parts.push("includeServers=0");
        else parts.push("includeServers=1");
      }}

      return {{ segment: parts.join("|"), errors }};
    }}

    function buildManifestUrl() {{
      const base = originBase();
      const {{ segment, errors }} = buildConfigSegment();
      let path = "/manifest.json";
      if (STATE.privateMode) {{
        path = segment
          ? `/${{STATE.tokenPrefix}}/${{segment}}/manifest.json`
          : `/${{STATE.tokenPrefix}}/manifest.json`;
      }} else {{
        path = segment ? `/${{segment}}/manifest.json` : "/manifest.json";
      }}
      return {{ url: base + path, errors }};
    }}

    function updatePreview() {{
      const {{ url, errors }} = buildManifestUrl();
      document.getElementById("manifest-preview").textContent = url;
      const status = document.getElementById("status-msg");
      if (errors.length) {{
        status.className = "status err";
        status.textContent = errors[0];
      }} else {{
        status.className = "status";
        status.textContent = "";
      }}
    }}

    function applyState(s) {{
      document.getElementById("sort").value = s.sort || "balanced";
      document.getElementById("limit").value = s.maxResults || 12;
      document.getElementById("maxSize").value = s.maxSizeGb > 0 ? s.maxSizeGb : "";
      document.getElementById("format").value = s.displayFormat || "clean";
      document.getElementById("flags").value = s.flagStyle || "emoji";
      document.getElementById("fallbackQuality").value = s.fallbackQuality || "4k";
      document.getElementById("fallbackMin").value = s.fallbackMin || 2;

      selectedLangs = Array.isArray(s.priorityLanguages) ? [...s.priorityLanguages] : [];
      syncLangBadges();
      document.getElementById("lang-first").checked = !!s.langFirst;

      const exLangs = new Set(s.excludeLanguages || []);
      document.getElementById("ex-latino").checked = exLangs.has("latino");
      document.getElementById("ex-foreign").checked = exLangs.has("foreign");

      const exQuals = new Set(s.excludeQualities || ["cam"]);
      document.querySelectorAll('input[name="exclude"]').forEach((el) => {{
        el.checked = exQuals.has(el.value);
      }});

      document.getElementById("health").checked =
        s.healthCheck !== null && s.healthCheck !== undefined
          ? !!s.healthCheck
          : (s.privateMode ? !!s.serverHealthDefault : true);
      document.getElementById("probe").checked = s.mediaProbe !== false;
      document.getElementById("includeServers").checked =
        s.includeServers !== null && s.includeServers !== undefined
          ? !!s.includeServers
          : (s.privateMode ? !!s.serverIncludeServersDefault : true);

      if (!s.privateMode) {{
        const idxList = document.getElementById("indexers-list");
        idxList.innerHTML = "";
        if (s.indexers && s.indexers.length) {{
          s.indexers.forEach((idx) => createIndexerRow(idx));
        }} else {{
          createIndexerRow();
        }}
        const nntpList = document.getElementById("nntp-list");
        nntpList.innerHTML = "";
        if (s.nntpServers && s.nntpServers.length) {{
          s.nntpServers.forEach((u) => createNntpRow(u));
        }}
      }}
      updatePreview();
    }}

    document.getElementById("add-indexer-btn")?.addEventListener("click", () => {{
      createIndexerRow({{ url: "", name: "" }});
      updatePreview();
    }});
    document.getElementById("add-nntp-btn")?.addEventListener("click", () => {{
      createNntpRow("");
      updatePreview();
    }});
    document.querySelectorAll('input[name="lang"]').forEach((el) => {{
      el.addEventListener("change", () => {{
        const code = el.value;
        if (el.checked) {{
          if (!selectedLangs.includes(code)) selectedLangs.push(code);
        }} else {{
          selectedLangs = selectedLangs.filter((c) => c !== code);
        }}
        syncLangBadges();
        updatePreview();
      }});
    }});
    document.querySelectorAll("#cfg-form input:not([name='lang']), #cfg-form select").forEach((el) => {{
      el.addEventListener("input", updatePreview);
      el.addEventListener("change", updatePreview);
    }});

    document.getElementById("install-btn").addEventListener("click", () => {{
      const {{ url, errors }} = buildManifestUrl();
      if (errors.length) {{
        updatePreview();
        return;
      }}
      const stremioUrl = url.replace(/^https?:\\/\\//i, "stremio://");
      window.location.href = stremioUrl;
    }});

    document.getElementById("copy-btn").addEventListener("click", async () => {{
      const {{ url, errors }} = buildManifestUrl();
      const status = document.getElementById("status-msg");
      if (errors.length) {{
        updatePreview();
        return;
      }}
      try {{
        await navigator.clipboard.writeText(url);
        status.className = "status ok";
        status.textContent = "Manifest URL copied to clipboard.";
      }} catch (_e) {{
        status.className = "status ok";
        status.textContent = "Copy the URL shown above and paste it into Stremio or Nuvio.";
      }}
    }});

    document.getElementById("reset-btn").addEventListener("click", () => {{
      applyState({{
        ...STATE,
        sort: "balanced",
        priorityLanguages: [],
        langFirst: false,
        excludeLanguages: [],
        excludeQualities: ["cam"],
        maxSizeGb: 0,
        maxResults: 12,
        displayFormat: "clean",
        flagStyle: "emoji",
        healthCheck: null,
        mediaProbe: true,
        includeServers: null,
        fallbackQuality: "4k",
        fallbackMin: 2,
      }});
    }});

    applyState(STATE);
  </script>
</body>
</html>
"""
