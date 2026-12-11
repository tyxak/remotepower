# --- BEGIN mldsa87-verify (canonical copy: server/cgi-bin/mldsa_verify.py; the three agents carry it unchanged) ---
# ML-DSA-87 signature verification (FIPS 204, the pure form with a context string), in the standard library only.
#
# The agents run on hosts that may have no `cryptography` package, and the signature they check is what lets them refuse
# an update or a command that the server did not get from the key's owner. ML-DSA-87 is the CNSA 2.0 signature algorithm:
# a quantum computer that breaks Ed25519 or RSA does not break it. This is VERIFICATION only (no secret is handled), so
# it needs no constant-time care. Algorithm numbers below are those of FIPS 204.

_MLDSA_Q = 8380417
_MLDSA_N = 256
_MLDSA_D = 13
_MLDSA_K = 8
_MLDSA_L = 7
_MLDSA_TAU = 60
_MLDSA_LAMBDA_BYTES = 64          # lambda / 4 = 256 / 4: the length of c~
_MLDSA_GAMMA1 = 1 << 19
_MLDSA_GAMMA2 = (_MLDSA_Q - 1) // 32
_MLDSA_BETA = _MLDSA_TAU * 2      # tau * eta, eta = 2
_MLDSA_OMEGA = 75
MLDSA87_PUBLIC_KEY_BYTES = 32 + 32 * _MLDSA_K * 10            # 2592
MLDSA87_SIGNATURE_BYTES = (_MLDSA_LAMBDA_BYTES + _MLDSA_L * 32 * 20 + _MLDSA_OMEGA + _MLDSA_K)   # 4627


def _mldsa_brv8(x):
    return int('{:08b}'.format(x)[::-1], 2)


_MLDSA_ZETAS = [pow(1753, _mldsa_brv8(_i), _MLDSA_Q) for _i in range(256)]
_MLDSA_N_INV = pow(256, _MLDSA_Q - 2, _MLDSA_Q)              # 8347681


def _mldsa_ntt(w):
    """Algorithm 41."""
    q = _MLDSA_Q
    w = list(w)
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            z = _MLDSA_ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % q
                w[j + length] = (w[j] - t) % q
                w[j] = (w[j] + t) % q
            start += 2 * length
        length //= 2
    return w


def _mldsa_ntt_inv(w):
    """Algorithm 42."""
    q = _MLDSA_Q
    w = list(w)
    m = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = q - _MLDSA_ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % q
                w[j + length] = z * ((t - w[j + length]) % q) % q
            start += 2 * length
        length *= 2
    return [x * _MLDSA_N_INV % q for x in w]


def _mldsa_unpack(data, bits):
    """SimpleBitUnpack: 256 coefficients of `bits` bits each, least significant bit first."""
    v = int.from_bytes(data, 'little')
    mask = (1 << bits) - 1
    return [(v >> (bits * i)) & mask for i in range(256)]


def _mldsa_shake(fn, data, n):
    import hashlib
    return getattr(hashlib, fn)(data).digest(n)


def _mldsa_rej_ntt_poly(seed):
    """Algorithm 30 (RejNTTPoly) over SHAKE128: coefficients below q from 3-byte groups, top bit of the third byte cleared."""
    out = []
    want = 894
    while True:
        stream = _mldsa_shake('shake_128', seed, want)
        out = []
        for i in range(0, len(stream) - 2, 3):
            z = stream[i] | (stream[i + 1] << 8) | ((stream[i + 2] & 0x7F) << 16)
            if z < _MLDSA_Q:
                out.append(z)
                if len(out) == 256:
                    return out
        want *= 2


def _mldsa_expand_a(rho):
    """Algorithm 32: A[r][s] from rho || s || r."""
    return [[_mldsa_rej_ntt_poly(rho + bytes([s, r])) for s in range(_MLDSA_L)] for r in range(_MLDSA_K)]


def _mldsa_sample_in_ball(c_tilde):
    """Algorithm 29."""
    want = 272
    while True:
        stream = _mldsa_shake('shake_256', c_tilde, want)
        signs = int.from_bytes(stream[:8], 'little')
        pos = 8
        c = [0] * 256
        ok = True
        j = 0
        for i in range(256 - _MLDSA_TAU, 256):
            while True:
                if pos >= len(stream):
                    ok = False
                    break
                j = stream[pos]
                pos += 1
                if j <= i:
                    break
            if not ok:
                break
            c[i] = c[j]
            c[j] = 1 if ((signs >> (i + _MLDSA_TAU - 256)) & 1) == 0 else _MLDSA_Q - 1
        if ok:
            return c
        want *= 2


def _mldsa_hint_unpack(y):
    """Algorithm 21. None when the encoding is malformed (the signature is then invalid)."""
    omega, k = _MLDSA_OMEGA, _MLDSA_K
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        end = y[omega + i]
        if end < index or end > omega:
            return None
        first = index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return None
    return h


def _mldsa_use_hint(hint, r):
    """Algorithms 36 (Decompose) and 40 (UseHint), m = (q - 1) / (2 gamma2) = 16."""
    q, g2 = _MLDSA_Q, _MLDSA_GAMMA2
    rp = r % q
    r0 = rp % (2 * g2)
    if r0 > g2:
        r0 -= 2 * g2
    if rp - r0 == q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (rp - r0) // (2 * g2)
    if hint:
        return (r1 + 1) % 16 if r0 > 0 else (r1 - 1) % 16
    return r1


def mldsa87_verify(public_key, message, signature, context=b''):
    """True when `signature` is a valid ML-DSA-87 signature over `message` with `context` (Algorithms 3 and 8)."""
    try:
        public_key, message, signature, context = bytes(public_key), bytes(message), bytes(signature), bytes(context)
    except (TypeError, ValueError):
        return False
    if len(context) > 255 or len(public_key) != MLDSA87_PUBLIC_KEY_BYTES or len(signature) != MLDSA87_SIGNATURE_BYTES:
        return False
    q, k, l = _MLDSA_Q, _MLDSA_K, _MLDSA_L
    rho = public_key[:32]
    t1 = [_mldsa_unpack(public_key[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(k)]
    c_tilde = signature[:_MLDSA_LAMBDA_BYTES]
    off = _MLDSA_LAMBDA_BYTES
    z = []
    for _i in range(l):
        z.append([_MLDSA_GAMMA1 - v for v in _mldsa_unpack(signature[off:off + 640], 20)])
        off += 640
    h = _mldsa_hint_unpack(signature[off:off + _MLDSA_OMEGA + k])
    if h is None:
        return False
    bound = _MLDSA_GAMMA1 - _MLDSA_BETA
    if any(abs(c) >= bound for poly in z for c in poly):
        return False
    tr = _mldsa_shake('shake_256', public_key, 64)
    m_prime = bytes([0, len(context)]) + context + message
    mu = _mldsa_shake('shake_256', tr + m_prime, 64)
    c_hat = _mldsa_ntt(_mldsa_sample_in_ball(c_tilde))
    a_hat = _mldsa_expand_a(rho)
    z_hat = [_mldsa_ntt([c % q for c in poly]) for poly in z]
    w1_bytes = bytearray()
    for r in range(k):
        acc = [0] * 256
        for s in range(l):
            a, zz = a_hat[r][s], z_hat[s]
            for i in range(256):
                acc[i] += a[i] * zz[i]
        t1_hat = _mldsa_ntt([(c << _MLDSA_D) % q for c in t1[r]])
        w = _mldsa_ntt_inv([(acc[i] - c_hat[i] * t1_hat[i]) % q for i in range(256)])
        w1 = [_mldsa_use_hint(h[r][i], w[i]) for i in range(256)]
        w1_bytes.extend(w1[2 * i] | (w1[2 * i + 1] << 4) for i in range(128))
    c_tilde_check = _mldsa_shake('shake_256', mu + bytes(w1_bytes), _MLDSA_LAMBDA_BYTES)
    return c_tilde == c_tilde_check        # both are public: a part of the signature and a hash anyone can compute
# --- END mldsa87-verify ---
