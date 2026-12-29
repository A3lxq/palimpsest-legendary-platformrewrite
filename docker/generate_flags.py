#!/usr/bin/env python3
"""
Deterministic per-deployment flag generator for palimpsest-legendary-platformrewrite.

Flags are HMAC-SHA256(secret, "<box_id>:<flag_number>"), truncated to 10 hex
chars, wrapped as <FLAG_PREFIX>{...} (FLAG_PREFIX env var, default "HLC")
-- same scheme every other box uses.
"""
import hmac
import hashlib
import os
import sys

BOX_ID = "palimpsest-legendary-platformrewrite"
FLAG_PREFIX = os.environ.get("FLAG_PREFIX", "HLC")


def flag_for(n: int, secret: str) -> str:
    digest = hmac.new(secret.encode(), f"{BOX_ID}:{n}".encode(), hashlib.sha256).hexdigest()
    return f"{FLAG_PREFIX}{{{digest[:10]}}}"


if __name__ == "__main__":
    secret = os.environ.get("CTF_SECRET")
    if not secret:
        print("CTF_SECRET not set", file=sys.stderr)
        sys.exit(1)
    if len(sys.argv) != 2:
        print("usage: generate_flags.py <n>", file=sys.stderr)
        sys.exit(1)
    print(flag_for(int(sys.argv[1]), secret))
