#!/usr/bin/env python3
"""Sign RemotePower agent releases with an ML-DSA-87 (post-quantum) key that never touches the server.

The server's "Sign current agent" button keeps its key on the server, so it protects the published files against tampering, not
against someone who holds the server. Keep the key on another machine, sign there, and copy only the signatures to the server:

    tools/pq-sign.py keygen --dir ~/rp-release-key            # once: writes key.seed (0600) and release-mldsa.pub
    tools/pq-sign.py sign --dir ~/rp-release-key client/remotepower-agent client/remotepower-agent-win.py client/remotepower-agent-mac.py
    tools/pq-sign.py verify --pub ~/rp-release-key/release-mldsa.pub client/remotepower-agent

`sign` writes <file>.mldsa beside each file. Copy them next to the published agents on the server (the `agent/` folder of the web
root, beside the `.asc` files). So that the server's self-check can read them, store the contents of release-mldsa.pub with
`POST /api/config` {"release_mldsa_pubkey": "<contents>"}, signed in as the platform operator (the web interface shows the key
and has no field to enter one). Pin the same file on each host as /etc/remotepower/release-mldsa.pub
(%ProgramData%\\RemotePower\\release-mldsa.pub on Windows).

Needs the `cryptography` package, version 50 or later, for keygen and sign. `verify` works with the standard library alone.
"""
import argparse
import base64
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "server" / "cgi-bin"))
import mldsa_verify  # noqa: E402
import pq_sign  # noqa: E402


def _sig_path(path):
    return Path(str(path) + ".mldsa")


def cmd_keygen(args):
    d = Path(args.dir).expanduser()
    if (d / pq_sign.SEED_NAME).exists() and not args.force:
        print(f"{d / pq_sign.SEED_NAME} exists; pass --force to replace it (hosts that pinned the old key stop updating)", file=sys.stderr)
        return 1
    pub = pq_sign.generate(d)
    (d / "release-mldsa.pub").write_text(pub + "\n")
    os.chmod(d / "release-mldsa.pub", 0o644)          # a public key: readable, so it can be copied to the hosts
    print(f"key:         {d / pq_sign.SEED_NAME} (0600; keep it off the server, and back it up)")
    print(f"public key:  {d / 'release-mldsa.pub'}")
    print(f"fingerprint: {pq_sign.fingerprint(pub)}")
    return 0


def cmd_sign(args):
    d = Path(args.dir).expanduser()
    if not pq_sign.has_key(d):
        print(f"no key in {d}; run keygen first", file=sys.stderr)
        return 1
    pub = pq_sign.public_key_b64(d)
    for f in args.files:
        data = Path(f).read_bytes()
        sig = pq_sign.sign(d, data, pq_sign.CTX_RELEASE)
        if not pq_sign.verify(pub, data, sig, pq_sign.CTX_RELEASE):
            print(f"{f}: the signature just made does not verify; nothing written", file=sys.stderr)
            return 1
        _sig_path(f).write_text(sig + "\n")
        print(f"{_sig_path(f)}")
    print(f"fingerprint: {pq_sign.fingerprint(pub)}")
    return 0


def cmd_verify(args):
    raw = pq_sign.decode_public(Path(args.pub).expanduser().read_text())
    if not raw:
        print(f"{args.pub} is not an ML-DSA-87 public key", file=sys.stderr)
        return 1
    bad = 0
    for f in args.files:
        sp = Path(args.sig) if args.sig else _sig_path(f)
        try:
            sig = base64.b64decode("".join(sp.read_text().split()), validate=True)
        except (OSError, ValueError) as e:
            print(f"{f}: no usable signature ({e})")
            bad += 1
            continue
        ok = mldsa_verify.mldsa87_verify(raw, Path(f).read_bytes(), sig, pq_sign.CTX_RELEASE)
        print(f"{f}: {'valid' if ok else 'INVALID'}")
        bad += 0 if ok else 1
    return 1 if bad else 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="make a new key")
    k.add_argument("--dir", required=True)
    k.add_argument("--force", action="store_true")
    s = sub.add_parser("sign", help="write <file>.mldsa for each file")
    s.add_argument("--dir", required=True)
    s.add_argument("files", nargs="+")
    v = sub.add_parser("verify", help="check <file>.mldsa against a public key (standard library only)")
    v.add_argument("--pub", required=True)
    v.add_argument("--sig", help="signature file (default: <file>.mldsa); only with one file")
    v.add_argument("files", nargs="+")
    args = p.parse_args(argv)
    if args.cmd == "verify" and args.sig and len(args.files) != 1:
        p.error("--sig takes one file")
    os.umask(0o077)
    return {"keygen": cmd_keygen, "sign": cmd_sign, "verify": cmd_verify}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
