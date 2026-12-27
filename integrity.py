"""Challenge check: the overlay's login requests (/api/login/auto, /api/auth/start, /api/auth/device) must answer a
fresh one-time challenge (GET /api/challenge) with HMAC-SHA256(client secret, "rlo1|" + nonce + "|" + player key).
The secret ships inside the DLL (version_proxy/integrity.cpp), so this stops programs written from scratch and casual
copies, not someone who digs the secret out of the DLL. The publishing DLL also checks its own signature at start and
stays offline if it was changed (integrity.cpp)."""
import hashlib, hmac, os, secrets, time

HERE = os.path.dirname(os.path.abspath(__file__))
NONCE_LIFE = 120                       # seconds a challenge stays valid (used once)
_NONCES = globals().get('_NONCES', {})  # nonce -> time issued
REQUIRED = True


def _secret(name='client_secret.txt'):
    try:
        return bytes.fromhex(open(os.path.join(HERE, name)).read().strip())
    except (OSError, ValueError):
        return b''


def issue():
    now = time.monotonic()
    for n in [n for n, t in _NONCES.items() if now - t > NONCE_LIFE]:
        del _NONCES[n]
    if len(_NONCES) > 1000:                                   # flood: forget the oldest
        for n in sorted(_NONCES, key=_NONCES.get)[:500]:
            del _NONCES[n]
    n = secrets.token_hex(16)
    _NONCES[n] = now
    return n


def proof(secret, nonce, key):
    return hmac.new(secret, f'rlo1|{nonce}|{key or ""}'.encode(), hashlib.sha256).hexdigest()


def verify(req):
    """Which DLL answered the challenge: 'release' (the shipped DLL's secret), 'dev' (the development DLL's own secret,
    dev_secret.txt: only on a PC where the development DLL runs), or False. The challenge is used up either way."""
    if not REQUIRED:
        return 'release'
    n, p = str(req.get('nonce') or ''), str(req.get('proof') or '')
    t = _NONCES.pop(n, None)
    if t is None or time.monotonic() - t > NONCE_LIFE:
        return False
    for build, name in (('release', 'client_secret.txt'), ('dev', 'dev_secret.txt')):
        s = _secret(name)
        if s and hmac.compare_digest(proof(s, n, req.get('key')), p):
            return build
    return False


REFUSED = (403, {'ok': False, 'message': 'This copy of the online DLL was changed or is out of date: '
                                          'reinstall it to go online.'})
