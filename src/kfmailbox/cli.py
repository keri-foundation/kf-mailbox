# -*- encoding: utf-8 -*-
"""kfmailbox command line."""
from __future__ import annotations

import argparse
import logging
import os
import re

from hio.base import doing
from keri import help

from kfmailbox.mailboxing import setup

LOG_LEVELS = {"CRITICAL": logging.CRITICAL, "ERROR": logging.ERROR, "WARNING": logging.WARNING,
              "INFO": logging.INFO, "DEBUG": logging.DEBUG}
MAX_LOG_CHARS = 4096
_LINE_BREAKERS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _escape(match: re.Match) -> str:
    char = match.group()
    return {"\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(char) or f"\\u{ord(char):04x}"


class OneLineLogFilter(logging.Filter):
    """Write each record as one escaped line of at most MAX_LOG_CHARS characters.

    keripy's ERROR lines quote fields of unauthenticated deposits (an ilk, a whole message
    body), so a sender could forge log lines with embedded line breaks or flood the log with
    large bodies. Tracebacks (DEBUG) are folded into the same line.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            text = record.getMessage()
        except Exception:  # a broken format call must not stop the caller
            text = f"{record.msg!r} % {record.args!r}"
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        for extra in (record.exc_text, record.stack_info):
            if extra:
                text = f"{text}\n{extra}"
        size = len(text)
        text = _LINE_BREAKERS.sub(_escape, text[:MAX_LOG_CHARS])
        if size > MAX_LOG_CHARS or len(text) > MAX_LOG_CHARS:
            text = f"{text[:MAX_LOG_CHARS]}...[truncated, {size} chars]"
        record.msg, record.args = text, ()
        record.exc_info = record.exc_text = record.stack_info = None
        return True


LOG_FILTER = OneLineLogFilter()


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
    # On the logger, not a handler: ogler.getLogger() replaces the handlers. Idempotent.
    help.ogler.getLogger().addFilter(LOG_FILTER)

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
