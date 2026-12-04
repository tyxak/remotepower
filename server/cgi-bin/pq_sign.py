"""Post-quantum signing for the agent release and command channels (8.0.3).

ML-DSA-87 (FIPS 204), the CNSA 2.0 signature algorithm, beside the GPG key the product already uses. The server keeps a 32-byte
seed (`key.seed`, 0600) in its own folder and signs through the `cryptography` package; agents check the signature with the
standard-library verifier in `mldsa_verify.py`, which they carry. Each channel signs with its own FIPS 204 context string, so a
signature made for one can never be accepted by the other.

The private key lives on the server, like the GPG key of the "Sign current agent" button: it protects against tampering with
the published files and the command queue, not against an attacker who holds the server. For that, sign the release off the
server with `tools/pq-sign.py` and keep the key there.
"""
import base64
import hashlib
import os
from pathlib import Path

import mldsa_verify

CTX_RELEASE = b'remotepower/agent-release/v1'
CTX_COMMAND = b'remotepower/command/v1'
SEED_NAME = 'key.seed'


def available():
    """True when the installed `cryptography` can make ML-DSA-87 keys (50 and later; OpenSSL 3.5 or AWS-LC underneath)."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        mldsa.MLDSA87PrivateKey.generate()
        return True
    except Exception:
        return False


def _seed_path(key_dir):
    return Path(key_dir) / SEED_NAME


def _private_key(key_dir):
    path = _seed_path(key_dir)
    try:
        seed = path.read_bytes()
    except OSError:
        return None
    if len(seed) != 32:
        return None
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)
    except Exception:
        return None


def _raw_public(private_key):
    from cryptography.hazmat.primitives import serialization
    return private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def has_key(key_dir):
    return _private_key(key_dir) is not None


def public_key_b64(key_dir):
    """The public key as one base64 line (what a host pins as release-mldsa.pub), or ''."""
    key = _private_key(key_dir)
    return base64.b64encode(_raw_public(key)).decode('ascii') if key is not None else ''


def fingerprint(public_b64):
    """SHA-256 of the raw public key, upper-case hex, or '' for a value that is not an ML-DSA-87 public key."""
    raw = decode_public(public_b64)
    return hashlib.sha256(raw).hexdigest().upper() if raw else ''


def decode_public(public_b64):
    try:
        raw = base64.b64decode(''.join(str(public_b64 or '').split()), validate=True)
    except Exception:
        return b''
    return raw if len(raw) == mldsa_verify.MLDSA87_PUBLIC_KEY_BYTES else b''


def generate(key_dir):
    """Make a new key in `key_dir` (replacing one that is there) and return its public key in base64.

    The seed is written to a temporary file opened 0600 and renamed into place, so a reader never sees half a key."""
    from cryptography.hazmat.primitives.asymmetric import mldsa
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(key_dir, 0o700)
    key = mldsa.MLDSA87PrivateKey.generate()
    tmp = key_dir / (SEED_NAME + '.tmp')
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(key.private_bytes_raw())
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, _seed_path(key_dir))
    return base64.b64encode(_raw_public(key)).decode('ascii')


def sign(key_dir, data, context):
    """Base64 ML-DSA-87 signature over `data`, or None when there is no key."""
    key = _private_key(key_dir)
    if key is None:
        return None
    return base64.b64encode(key.sign(bytes(data), context)).decode('ascii')


def verify(public_b64, data, signature_b64, context):
    """True when `signature_b64` verifies against `public_b64`. Uses `cryptography` when it can, the standard-library verifier
    otherwise; the two agree (tests/test_v803_mldsa.py holds them to each other)."""
    raw_pub = decode_public(public_b64)
    if not raw_pub:
        return False
    try:
        sig = base64.b64decode(''.join(str(signature_b64 or '').split()), validate=True)
    except Exception:
        return False
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import mldsa
        try:
            mldsa.MLDSA87PublicKey.from_public_bytes(raw_pub).verify(sig, bytes(data), context)
            return True
        except InvalidSignature:
            return False
    except Exception:
        return mldsa_verify.mldsa87_verify(raw_pub, bytes(data), sig, context)


def command_payload(dev_id, ts, cmd):
    """The bytes a command signature covers: the same canonical text the GPG signature covers."""
    return f'rp-cmd\nv1\n{dev_id}\n{ts}\n{cmd}'.encode()
