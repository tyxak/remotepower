#!/usr/bin/env python3
"""Copy the ML-DSA-87 verifier (server/cgi-bin/mldsa_verify.py) into the three agents, between its BEGIN and END lines.

The agents are single files that hosts download, so they cannot import the server's module; each carries the verifier as-is.
Run this after changing the canonical copy, then `cp client/remotepower-agent.py client/remotepower-agent`.
tests/test_v803_mldsa.py fails when a copy differs. `--check` only reports.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CANON = ROOT / "server" / "cgi-bin" / "mldsa_verify.py"
AGENTS = [ROOT / "client" / n for n in ("remotepower-agent.py", "remotepower-agent-win.py", "remotepower-agent-mac.py")]
BEGIN = "# --- BEGIN mldsa87-verify"
END = "# --- END mldsa87-verify ---"


def block(text):
    """(start, end) line indexes of the block, end inclusive, or None."""
    lines = text.split("\n")
    starts = [i for i, ln in enumerate(lines) if ln.startswith(BEGIN)]
    ends = [i for i, ln in enumerate(lines) if ln == END]
    if len(starts) != 1 or len(ends) != 1 or ends[0] < starts[0]:
        return None
    return starts[0], ends[0]


def canonical_block():
    text = CANON.read_text()
    span = block(text)
    if span is None:
        raise SystemExit(f"{CANON}: no single BEGIN/END pair")
    return "\n".join(text.split("\n")[span[0]:span[1] + 1])


def main():
    check = "--check" in sys.argv[1:]
    want = canonical_block()
    bad = 0
    for path in AGENTS:
        text = path.read_text()
        span = block(text)
        if span is None:
            print(f"{path.relative_to(ROOT)}: no single BEGIN/END pair")
            bad += 1
            continue
        lines = text.split("\n")
        have = "\n".join(lines[span[0]:span[1] + 1])
        if have == want:
            continue
        if check:
            print(f"{path.relative_to(ROOT)}: differs from {CANON.relative_to(ROOT)}")
            bad += 1
            continue
        path.write_text("\n".join(lines[:span[0]] + want.split("\n") + lines[span[1] + 1:]))
        print(f"{path.relative_to(ROOT)}: updated")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
