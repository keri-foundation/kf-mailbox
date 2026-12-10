# -*- encoding: utf-8 -*-
"""kfmailbox command line."""
from __future__ import annotations

import argparse
import logging
import os

from hio.base import doing
from keri import help

from kfmailbox.mailboxing import setup

LOG_LEVELS = {"CRITICAL": logging.CRITICAL, "ERROR": logging.ERROR, "WARNING": logging.WARNING,
              "INFO": logging.INFO, "DEBUG": logging.DEBUG}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="KERI Foundation mailbox service")
    parser.add_argument("command", nargs="?", default="serve", choices=["serve"])
    parser.add_argument("--boot-host", default=os.environ.get("KF_MAILBOX_BOOT_HOST", "127.0.0.1"))
    parser.add_argument("--boot-port", type=int, default=int(os.environ.get("KF_MAILBOX_BOOT_PORT", "6731")))
    parser.add_argument("--host", default=os.environ.get("KF_MAILBOX_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("KF_MAILBOX_PORT", "6732")))
    parser.add_argument("--base", default=os.environ.get("KF_MAILBOX_BASE", ""))
    parser.add_argument("--public-url", default=os.environ.get("KF_MAILBOX_PUBLIC_URL", ""))
    parser.add_argument(
        "--cors-allow-origins",
        default=os.environ.get("KF_MAILBOX_CORS_ALLOW_ORIGINS", "*"),
        help="Allowed CORS origins for the public mailbox API ('*' or comma-separated HTTP(S) origins).",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("KF_MAILBOX_LOG_LEVEL") or "WARNING",
        type=str.upper,
        choices=list(LOG_LEVELS),
        help="Log level for kfmailbox and keripy (default WARNING).",
    )
    args = parser.parse_args(argv)
    if args.log_level not in LOG_LEVELS:  # argparse does not check a default against choices
        parser.error(f"invalid KF_MAILBOX_LOG_LEVEL {args.log_level!r} (choose from {', '.join(LOG_LEVELS)})")
    # kfmailbox and keripy log through the same hio ogler logger, which defaults to CRITICAL.
    help.ogler.resetLevel(level=LOG_LEVELS[args.log_level], globally=True)

    doers = setup(
        bootHost=args.boot_host,
        bootPort=args.boot_port,
        host=args.host,
        port=args.port,
        base=args.base,
        publicUrlValue=args.public_url or None,
        corsAllowOrigins=args.cors_allow_origins,
    )
    tock = float(os.environ.get("KF_MAILBOX_DOIST_TOCK", "0.03125"))
    doing.Doist(limit=0.0, tock=tock, real=True).do(doers=doers)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
