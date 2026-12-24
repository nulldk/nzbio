"""CLI entry point for NZBio."""

from __future__ import annotations

import argparse
import os
import signal
import sys
from typing import Sequence

from .config import load_config
from .server import AddonApplication, serve_forever


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="NZBio — Fast native Usenet (Newznab + NNTP) addon for Stremio v5 & Nuvio"
    )
    parser.add_argument(
        "--secret-file",
        default=os.environ.get("NZBIO_SECRET_FILE", ""),
        help="Path to JSON secret config file (required unless --public / PUBLIC_MODE=1)",
    )
    parser.add_argument(
        "--public",
        action="store_true",
        default=None,
        help="Enable public configurable BYOK mode (/configure, /<config>/manifest.json)",
    )
    parser.add_argument(
        "--allow-private-indexers",
        action="store_true",
        default=None,
        help="Allow private/LAN indexer and NNTP hostnames (e.g. local Prowlarr/NZBHydra2)",
    )
    parser.add_argument(
        "--allow-insecure-urls",
        action="store_true",
        default=False,
        help="Allow http:// URLs for public_base_url and indexers (for local/LAN deployments)",
    )
    parser.add_argument("--public-base-url", default=None)
    parser.add_argument("--bind-host", default=None)
    parser.add_argument("--bind-port", type=int, default=None)
    parser.add_argument("--health-port", type=int, default=None)
    parser.add_argument("--cache-dir", default=None)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    env_public = os.environ.get("PUBLIC_MODE", "").strip().lower() in ("1", "true", "yes", "on")
    public_mode = True if args.public else (True if env_public else None)

    if not args.secret_file and not public_mode and not os.environ.get("ACCESS_TOKEN"):
        sys.stderr.write(
            "error: pass --secret-file (private mode) or --public / PUBLIC_MODE=1 (configurable BYOK mode)\n"
        )
        return 2

    config = load_config(
        args.secret_file or None,
        public_base_url=args.public_base_url,
        bind_host=args.bind_host,
        bind_port=args.bind_port,
        health_port=args.health_port,
        cache_dir=args.cache_dir,
        allow_insecure_urls=args.allow_insecure_urls,
        public_mode=public_mode,
        allow_private_indexers=args.allow_private_indexers,
    )
    app = AddonApplication(config)

    def _handle_sigterm(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _handle_sigterm)
    try:
        serve_forever(app)
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
