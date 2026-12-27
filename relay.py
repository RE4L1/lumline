"""Lumline relay: what the shipped local server runs in place of rdv.py (CLOUD_PLAN.md step 5).

The game only speaks Quazal PRUDP/RMC to a server on this PC. The relay keeps the parts that must stay here:
  - sign-in (the game's login and secure-connection calls), with this PC's profiles (accounts.py),
  - ghost files: the game uploads and downloads runs over HTTP from this PC (logger.py serves /ghost/<id>),
and sends every other call unchanged to Lumline (POST /v2/rmc), which builds the answer.
While Lumline can't be reached, read-only calls get their last answer again (reply bytes only); writes fail.

Same interface as rdv.py for logger.py and cloud.py: handle(), set_profile(), set_client_build(), CLIENT_PROFILES,
CLIENT_HOSTS, SECURE_PORT, _PROFILE, delete_ghosts(), profile_meta(), shown_country(), cloud_push_card(),
cloud_backfill().
"""
import json
import os
import struct
import threading
import time

try:
    import cloud
except ImportError:
    cloud = None

RELAY_ONLY = True                # cloud.py: players on this PC are known to the game by their Lumline ids
HERE = os.path.dirname(os.path.abspath(__file__))
QRESULT_OK = 0x00010001
SECURE_PORT = 22651
SECURE_URL = f'prudp:/address=127.0.0.1;port={SECURE_PORT};sid=1;stream=3'
CONNECTION_ID = 0x2000
AUTH_PROTO, SECCONN_PROTO, USERSTORAGE_PROTO, OLS_PROTO = 0x10, 0x0B, 0x35, 200
AUTH_METHODS = {1: 'Authenticate', 2: 'LoginWithToken', 3: 'LoginWithTokenEx', 4: 'Login'}
REGISTER_GHOST = 13              # OLSStorage RegisterGhost(u64 ghost, u32 challenge, u32 costume, f32 score)
# calls that only read: their last answer is reused while Lumline can't be reached
READ_ONLY = {(OLS_PROTO, m) for m in (1, 4, 5, 6, 9, 10, 14, 15, 16)} | {(0x1D, 3), (0x1D, 11), (0x23, 1)} \
    | {(0x31, m) for m in (1, 2, 3, 4, 5, 6, 7)} | {(0x24, 3), (0x24, 4)}
TIMEOUT = 6                      # seconds to wait for Lumline (the game waits longer)
CACHE_FILE = os.path.join(HERE, 'relay_cache.json')
CACHE_MAX = 400
GHOST_DIR = os.path.join(HERE, 'ghosts')
GHOST_ID_MIN = 0x4000000000000000  # runs handed out by Lumline (other players, Switch players, your own best)

CLIENT_PROFILES = globals().get('CLIENT_PROFILES', {})
CLIENT_HOSTS = globals().get('CLIENT_HOSTS', {})
CURRENT_HOST = '127.0.0.1'
PLAYER_PID, PLAYER_NAME = 0x1000, 'LocalPlayer'
CLIENT_BUILD = 'unknown'
_PROFILE = globals().get('_PROFILE')
_GHOST_PENDING = globals().get('_GHOST_PENDING', {})
_LAST = globals().get('_LAST', {})      # (pid, proto, method, args hex) -> reply hex


# ---- framing ----
def w_string(s):
    b = s.encode() + b'\0'
    return struct.pack('<H', len(b)) + b


def r_string(buf, o):
    n = struct.unpack_from('<H', buf, o)[0]
    return buf[o + 2:o + 2 + n].rstrip(b'\0').decode('latin-1'), o + 2 + n


def proto_header(proto):
    return bytes([proto]) if proto < 0x7F else b'\x7f' + struct.pack('<H', proto)


def rmc_response(proto, call, method, data):
    body = proto_header(proto) + b'\x01' + struct.pack('<II', call, method | 0x8000) + data
    return b'\0' + struct.pack('<I', len(body)) + body


def rmc_error(proto, call, code=0x80010002):
    body = proto_header(proto) + b'\x00' + struct.pack('<II', code, call)
    return b'\0' + struct.pack('<I', len(body)) + body


def client_key(addr):
    ip = addr[0] if addr else None
    return 'local' if not ip or ip.startswith('127.') or ip == '::1' else ip


def _read_json(path, default):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _dll_profile():
    """The Lumline player the DLL signed in (cloud.use_token), or None: then the old local profiles (accounts.py)."""
    try:
        c = _cloud()
        return c.dll_profile() if c and hasattr(c, 'dll_profile') else None
    except Exception:
        return None


def _cloud():
    return cloud if cloud is not None and cloud.enabled() else None


# ---- profiles (accounts.py / the overlay) ----
def profile_meta(pid):
    if _PROFILE and pid == _PROFILE[0]:
        return _read_json(os.path.join(_PROFILE[2], 'meta.json'), {})
    try:
        import accounts
        for _, p, _, folder in accounts.all_profiles():
            if p == pid:
                return _read_json(os.path.join(folder, 'meta.json'), {})
    except Exception:
        pass
    return {}


def shown_country(code):
    return code or ''


def cloud_push_card():
    """The profile's name on Lumline (everything else comes from the game's own calls there)."""
    c = _cloud()
    if c and _PROFILE:
        try:
            c.push_profile(PLAYER_PID, {'name': PLAYER_NAME})
        except Exception:
            pass


def cloud_backfill():
    pass                         # results live on Lumline only


def set_profile(pid, name, folder, log=None):
    global _PROFILE, PLAYER_PID, PLAYER_NAME
    _PROFILE = (pid, name, folder)
    PLAYER_PID, PLAYER_NAME = pid, name
    os.makedirs(folder, exist_ok=True)
    if log:
        log(f'RELAY profile {name} (pid {pid:#x})')
    if _cloud():
        try:
            cloud.set_profile(pid)
            cloud_push_card()
        except Exception:
            pass


def set_client_build(build, log=None):
    global CLIENT_BUILD
    CLIENT_BUILD = build or 'unknown'


def delete_ghosts(pid):
    return 0                     # runs are kept by Lumline (deleted with the Lumline account)


# ---- ghosts: files on this PC, served to the game by logger.py ----
def _content_url(cid):
    return w_string('http://') + w_string(CURRENT_HOST) + w_string(f'/ghost/{cid}')


def fetch_ghost(gid, log=None):
    path = os.path.join(GHOST_DIR, f'{gid}.ghost')
    if os.path.exists(path):
        return True
    c = _cloud()
    token = c and c._token(PLAYER_PID)
    if not token:
        return False
    try:
        status, data = c._call('GET', f'/v1/ghostid/{gid}', token=token)
    except Exception:
        status, data = 0, b''
    if status == 200 and isinstance(data, bytes) and data[:4] == b'\x0c\xfe\xed\xba':
        os.makedirs(GHOST_DIR, exist_ok=True)
        with open(path + '.part', 'wb') as f:
            f.write(data)
        os.replace(path + '.part', path)
        return True
    if log:
        log(f'RELAY ghost {gid} not available ({status})')
    return False


def _board_ghost_ids(method, data):
    """Ghost ids in a board answer (10: one list of rows, 14: four paintings with a list each). A row = u32 pid,
    string name, u64 ghost, 28 more bytes."""
    ids = []
    try:
        lists, o = [], 0
        if method == 10:
            lists.append(0)
        else:
            o = 4
            for _ in range(struct.unpack_from('<I', data, 0)[0]):
                o += 28
                lists.append(o)
                n, o = struct.unpack_from('<I', data, o)[0], o + 4
                for _ in range(n):
                    o += 4 + 2 + struct.unpack_from('<H', data, o + 4)[0] + 28
                o += 4
        for o in lists:
            n, o = struct.unpack_from('<I', data, o)[0], o + 4
            for _ in range(n):
                o += 4 + 2 + struct.unpack_from('<H', data, o + 4)[0]
                ids.append(struct.unpack_from('<Q', data, o)[0])
                o += 28
    except struct.error:
        pass
    return [g for g in ids if g >= GHOST_ID_MIN]


def _prefetch(method, data):
    for gid in _board_ghost_ids(method, data):
        try:
            fetch_ghost(gid)
        except Exception:
            pass


def userstorage_reply(method, args, log):
    if method == 6:                               # SaveContentAndGetUploadInfo -> upload URL, pending id, headers
        size, type_id, cid = struct.unpack_from('<IIQ', args, len(args) - 16)
        cid = cid or int(time.time() * 1000)
        _GHOST_PENDING[cid] = (type_id, cid)
        return _content_url(cid) + struct.pack('<Q', cid) + struct.pack('<I', 0)
    if method == 7:                               # UploadEnd -> content key
        pending = struct.unpack_from('<Q', args, 0)[0]
        type_id, cid = _GHOST_PENDING.pop(pending, (0x80000001, pending))
        return struct.pack('<IQ', type_id, cid)
    type_id, cid = struct.unpack_from('<IQ', args, 0)
    if cid >= GHOST_ID_MIN:
        fetch_ghost(cid, log)
    if method == 9:                               # GetContentURL
        return _content_url(cid)
    try:                                          # GetContentDB
        data = open(os.path.join(GHOST_DIR, f'{cid}.ghost'), 'rb').read()
    except OSError:
        data = b''
    return struct.pack('<I', len(data)) + data


def register_ghost(args, log):
    """The run just uploaded goes to Lumline with its score (Lumline keeps it if it is your stored best)."""
    gid, cid, costume, score = struct.unpack_from('<QIIf', args, 0)
    c = _cloud()
    if c:
        try:
            c.push_ghost(PLAYER_PID, cid, score, os.path.join(GHOST_DIR, f'{gid}.ghost'))
        except Exception:
            pass
    log(f'RELAY ghost {gid} of challenge {cid} ({score:.2f}) sent to Lumline')


# ---- everything else: Lumline ----
def _load_cache():
    if not _LAST:
        _LAST.update(_read_json(CACHE_FILE, {}))


def _save_cache():
    try:
        items = list(_LAST.items())[-CACHE_MAX:]
        with open(CACHE_FILE + '.tmp', 'w', encoding='utf-8') as f:
            json.dump(dict(items), f)
        os.replace(CACHE_FILE + '.tmp', CACHE_FILE)
    except OSError:
        pass


def _forward(proto, call, method, args, log):
    key = f'{PLAYER_PID}|{proto}|{method}|{args.hex()}'
    c = _cloud()
    token = c and c._token(PLAYER_PID)
    if token:
        old = c.TIMEOUT
        c.TIMEOUT = TIMEOUT
        try:
            status, r = c._call('POST', '/v2/rmc', {'proto': proto, 'method': method, 'args': args.hex(),
                                                    'ctx': {'pid': PLAYER_PID, 'name': PLAYER_NAME, 'rivals': True,
                                                            'own': [], 'local': []}}, token=token)
        except Exception as e:
            status, r = 0, str(e)
        finally:
            c.TIMEOUT = old
        if isinstance(r, dict) and r.get('ok'):
            data = bytes.fromhex(r.get('reply', ''))
            if (proto, method) in READ_ONLY:
                _load_cache()
                _LAST.pop(key, None)
                _LAST[key] = data.hex()
                _save_cache()
            if proto == OLS_PROTO and method in (10, 14):    # download the runs on this board before the run starts
                threading.Thread(target=_prefetch, args=(method, data), daemon=True).start()
            return rmc_response(proto, call, method, data)
        log(f'RELAY call {proto}/{method}: Lumline did not answer ({status})')
    else:
        log('RELAY this profile is not linked to Lumline: no online answers')
    _load_cache()
    if (proto, method) in READ_ONLY and key in _LAST:
        return rmc_response(proto, call, method, bytes.fromhex(_LAST[key]))
    return rmc_error(proto, call)


def handle(server, addr, conn, plain, log):
    """Called by PRUDPServer for each decrypted DATA payload. Returns a reply payload or None."""
    global CURRENT_HOST
    if len(plain) < 14 or plain[0] != 0 or not plain[5] & 0x80:
        return None
    proto, o = plain[5] & 0x7F, 6
    if proto == 0x7F:
        proto, o = struct.unpack_from('<H', plain, 6)[0], 8
    call, method = struct.unpack_from('<II', plain, o)
    args = plain[o + 8:]
    ckey = client_key(addr)
    CURRENT_HOST = CLIENT_HOSTS.get(ckey, '127.0.0.1')
    want = CLIENT_PROFILES.get(ckey)
    dll = _dll_profile() if ckey == 'local' else None
    if dll:
        want = dll
    elif not want and ckey == 'local' and any(k != 'local' for k in CLIENT_PROFILES):
        try:
            import accounts
            want = accounts.current()
        except Exception:
            want = None
    if want and (not _PROFILE or _PROFILE[0] != want[0]):
        set_profile(*want)
    if ckey == 'local' and not dll:               # logged out in the overlay: no online answers until a login
        try:
            import accounts
            if accounts.current() is None:
                return None
        except Exception:
            pass

    if proto == AUTH_PROTO and method in AUTH_METHODS:
        user, _ = r_string(args, 0)
        on_secure = server.transport.get_extra_info('sockname')[1] == SECURE_PORT
        url = '' if on_secure else SECURE_URL.replace('127.0.0.1', CURRENT_HOST)
        if user != 'Tracking' and ckey == 'local':
            try:
                import accounts
                cur = dll or accounts.current()
            except Exception:
                cur = dll
            if cur and (not _PROFILE or _PROFILE[0] != cur[0]):
                set_profile(*cur, log=log)
            if cur:
                CLIENT_PROFILES['local'] = cur
        log(f'RELAY {AUTH_METHODS[method]} -> pid {PLAYER_PID:#x}')
        data = (struct.pack('<II', QRESULT_OK, PLAYER_PID) + w_string(url) + struct.pack('<I', 0) + w_string('')
                + w_string('Welcome to Lumline'))
        return rmc_response(proto, call, method, data)

    if (proto == SECCONN_PROTO and method in (1, 4)) or (proto == AUTH_PROTO and method in (6, 7)):
        n = struct.unpack_from('<I', args, 0)[0]
        public = r_string(args, 4)[0] if n else 'prudp:/address=127.0.0.1;port=3074'
        return rmc_response(proto, call, method, struct.pack('<II', QRESULT_OK, CONNECTION_ID) + w_string(public))

    if proto == USERSTORAGE_PROTO:
        if method in (6, 7, 8, 9):
            return rmc_response(proto, call, method, userstorage_reply(method, args, log))
        return rmc_error(proto, call)

    if proto == OLS_PROTO and method == REGISTER_GHOST and len(args) >= 20:
        register_ghost(args, log)
        return rmc_response(proto, call, method, b'')

    return _forward(proto, call, method, args, log)
