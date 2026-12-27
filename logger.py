"""Local capture server for Rayman Legends online traffic.

Listens on 127.0.0.1 TCP 69/443/8080 (69 = HTTP: login, config, ghosts, control API; was 80) and logs every byte received to
capture.log (next to this script). Plain HTTP requests get an empty
404 reply so the game doesn't hang; TLS/other data is only logged.
"""
import asyncio
import os
import re, datetime, os, sys, json, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import accounts

LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'capture.log')
AUTH_PORT = 47069         # Steam / Discord sign-in answers only (auth.AUTH_PORT): browsers refuse port 69
PORTS = [69, 443, 8080]   # 69: HTTP (port 80 is often taken by other programs; version.dll sends the game here)
FAKE_TOKEN = bytes(range(1, 33))  # any non-empty bytes are accepted
# Real reply from onlineconfigservice.ubi.com for onlineConfigID=ab441328fcce4433932d2afa979fc6ef&target=client
REAL_CONFIG = ('[{"Name":"SandboxUrl","Values":["prudp:\\/address=lb-rdv-prod18.ubisoft.com;port=22650"]},'
               '{"Name":"SandboxUrlWS","Values":["mdc-mm-rdv21.ubisoft.com:22650"]}]')
LOCAL_CONFIG = ('[{"Name":"SandboxUrl","Values":["prudp:\\/address=127.0.0.1;port=22650"]},'
                '{"Name":"SandboxUrlWS","Values":["127.0.0.1:22650"]}]')
ONLINE_CONFIG = LOCAL_CONFIG if '--local' in sys.argv else REAL_CONFIG

# Shared server (opt-in): server.json next to this script, {"lan": true}. Off (or no file) = this PC only, as before.
# With lan on, the server also listens on the network. Other PCs may only log in as their own profile
# (their game's player key, accounts.login_key; or POST /api/login with a password) and use their own status/friend calls.
try:
    SERVER_CFG = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'server.json'), encoding='utf-8'))
except (OSError, ValueError):
    SERVER_CFG = {}
LAN = bool(SERVER_CFG.get('lan'))
BIND = '0.0.0.0' if LAN else '127.0.0.1'
ACCOUNTS_ONLY = '--accounts-only' in sys.argv   # publishing build of version.dll: only players with a player key (real Ubisoft account)
LOGIN_FAILS = {}                 # client IP -> times of wrong passwords (remote logins)
REMOTE = {}                      # client IP -> profile key (remote logins); kept until the server stops
REMOTE_API = {('GET', '/api/status'), ('GET', '/api/friends'), ('GET', '/api/friendids'), ('POST', '/api/friend/add'),
              ('POST', '/api/friend/accept'), ('POST', '/api/friend/remove'), ('POST', '/api/login'), ('POST', '/api/logout'),
              ('POST', '/api/login/auto'), ('GET', '/api/challenge')}
NEW_PLAYERS = {}                 # client IP -> times a new profile was made for it (at most 5 per hour)


def key_login(name, player_key, ip=None):
    """Automatic login with a player key; ip = another PC's address (None = this PC). Returns (ok, message)."""
    if ip is None:
        ok, msg, _ = accounts.login_key(name, player_key, local=True)
        return ok, msg
    now = time.time()
    made = [t for t in NEW_PLAYERS.get(ip, []) if now - t < 3600]
    before = len(accounts.all_profiles())
    ok, msg, key = accounts.login_key(name, player_key, local=False, may_create=len(made) < 5)
    if len(accounts.all_profiles()) > before:
        made.append(now)
    NEW_PLAYERS[ip] = made
    if ok:
        REMOTE[ip] = key
    return ok, msg


async def game_key_login(data, reader, remote_ip, keep_name=False):
    """The game's own login request {"userName", "password", "genomeId"}: version.dll puts the player key in the password.
    Anything that is not a player key (a real Ubisoft password with ubisoft_connect=1) is ignored and never kept.
    Returns True if a player key logged in."""
    head, _, body = data.partition(b'\r\n\r\n')
    m = re.search(rb'(?i)content-length:\s*(\d+)', head)
    need = min(int(m.group(1)), 65536) if m else len(body)
    while len(body) < need:
        more = await asyncio.wait_for(reader.read(65536), timeout=15)
        if not more:
            break
        body += more
    try:
        req = json.loads(body.decode('utf-8', 'replace'))
        name, pw = req.get('userName'), req.get('password')
    except (ValueError, AttributeError):
        return False
    if isinstance(name, str) and isinstance(pw, str) and accounts.KEY_RE.match(pw):
        keep = keep_name or accounts.keeps_name(pw)          # development DLL: accounts.KEEP_NAME
        ok, msg = key_login(None if keep else name, pw, remote_ip)
        log(f'automatic login: {msg}')
        return ok
    return False


def is_remote(peer):
    ip = peer[0] if peer else '127.0.0.1'
    return not (ip.startswith('127.') or ip == '::1')


def log(line):
    stamp = datetime.datetime.now().strftime('%H:%M:%S.%f')[:-3]
    with open(LOG, 'a', encoding='utf-8') as f:
        f.write(f'[{stamp}] {line}\n')
    print(f'[{stamp}] {line}', flush=True)
    c = sys.modules.get('cloud')                  # Lumline admin game log (cloud.game_log decides what may be sent)
    if c is not None and hasattr(c, 'game_log'):
        try:
            c.game_log(stamp[:8], line)
        except Exception:
            pass


def show(data):
    txt = re.sub(r'"(userName|password)": ?"[^"]*"?', r'"\1": "<redacted>"', data.decode('latin-1'))
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in data) / max(1, len(data))
    return txt if printable > 0.9 else 'HEX ' + data[:2048].hex()


ROOM = {'room': None, 'guest': None}   # hosted room (room.Room) / joined room (room.Guest), or None


async def room_api(method, path, body=b''):
    try:
        import room
    except ImportError:                          # LAN co-op is shelved: room.py isn't shipped any more
        return 200, {'ok': False, 'open': False, 'message': 'LAN co-op is not available in this version.'}
    r, g = ROOM['room'], ROOM['guest']
    if method == 'GET' and path == '/api/room':
        out = dict(ok=True, **(r.status() if r and r.open else {'open': False}))
        if g:
            out['guest'] = g.status()
        return 200, out
    if method == 'POST' and path == '/api/room/join':
        cur = accounts.current()
        if not cur:
            return 401, {'ok': False, 'message': 'Log in first: the host sees your profile name.'}
        if r and r.open:
            return 400, {'ok': False, 'message': 'Close your own room before joining another one.'}
        if g and g.state == 'joined':
            return 400, {'ok': False, 'message': 'Leave the current room first.'}
        try:
            req = json.loads(body.decode('utf-8') or '{}')
        except ValueError:
            return 400, {'ok': False, 'message': 'Bad request.'}
        addr = str(req.get('address', '')).strip()
        port = room.ROOM_PORT
        if addr.count(':') == 1:                     # "address:port"
            addr, p = addr.split(':')
            port = int(p) if p.isdigit() else -1
        if not addr or not 0 < port < 65536:
            return 400, {'ok': False, 'message': 'Type the host\'s address, e.g. 192.168.1.20'}
        g = ROOM['guest'] = room.Guest(log, addr, str(req.get('code', '')), cur[1], port)
        ok, msg = await g.connect()
        return (200 if ok else 400), {'ok': ok, 'message': msg}
    if method == 'POST' and path == '/api/room/leave':
        if g:
            await g.leave()
        ROOM['guest'] = None
        return 200, {'ok': True, 'message': 'Left the room.'}
    if method == 'POST' and path == '/api/room/create':
        cur = accounts.current()
        if not cur:
            return 401, {'ok': False, 'message': 'Log in first: the room shows your profile name.'}
        if g and g.state == 'joined':
            return 400, {'ok': False, 'message': 'Leave the room you joined before creating one.'}
        ROOM['guest'] = None                         # forget a failed / ended join
        if r and r.open:
            return 200, dict(ok=True, message='Room already open.', **r.status())
        bind = ['127.0.0.1'] if os.environ.get('RLONLINE_ROOM_BIND') == 'loopback' else None   # tests: no LAN ports
        r = room.Room(log, cur[1], bind=bind)
        if not await r.start():
            return 500, {'ok': False, 'message': 'Could not open the room on this network.'}
        ROOM['room'] = r
        return 200, dict(ok=True, message='Room created. Give the room code to the players who join.', **r.status())
    if method == 'POST' and path == '/api/room/sync':
        if not (r and r.open):
            return 400, {'ok': False, 'message': 'Only the host of an open room can start a sync session.'}
        try:
            req = json.loads(body.decode('utf-8') or '{}')
        except ValueError:
            return 400, {'ok': False, 'message': 'Bad request.'}
        if not req.get('on', True):
            r.stop_sync('The host stopped the sync session.')
            return 200, {'ok': True, 'message': 'Sync session stopped.'}
        delay = int(req.get('delay', 4))
        if not 1 <= delay <= 30:
            return 400, {'ok': False, 'message': 'Delay must be 1-30 frames.'}
        ok, msg = r.start_sync(delay)
        return (200 if ok else 400), {'ok': ok, 'message': msg}
    if method == 'POST' and path == '/api/room/close':
        if r:
            await r.close()
        ROOM['room'] = None
        return 200, {'ok': True, 'message': 'Room closed.'}
    return 404, {'ok': False, 'message': 'Unknown request.'}


LOGIN_WAIT = 60   # seconds the game's login is held open while nobody is logged in


def remote_api(method, path, body, ip):
    """Control API for another PC on a shared server: only its own login, status and friends."""
    if (method, path) not in REMOTE_API:
        return 403, {'ok': False, 'message': 'Not allowed from another PC.'}
    try:
        req = json.loads(body.decode('utf-8') or '{}') if body else {}
    except ValueError:
        return 400, {'ok': False, 'message': 'Bad request.'}
    if path == '/api/login':
        now = time.time()
        fails = [t for t in LOGIN_FAILS.get(ip, []) if now - t < 300]
        if len(fails) >= 10:                     # 10 wrong passwords in 5 minutes: wait
            return 429, {'ok': False, 'message': 'Too many wrong passwords. Try again in a few minutes.'}
        key = accounts.check_password(req.get('name'), req.get('password'))
        if not key:
            LOGIN_FAILS[ip] = fails + [now]
            return 401, {'ok': False, 'message': 'Wrong name or password.'}
        LOGIN_FAILS.pop(ip, None)
        REMOTE[ip] = key
        return 200, {'ok': True, 'message': f'Logged in as {accounts.profile_of(key)[1]} on the shared server.'}
    if path == '/api/challenge':
        import integrity
        return 200, {'ok': True, 'nonce': integrity.issue()}
    if path == '/api/login/auto':
        import integrity
        if not integrity.verify(req):
            return integrity.REFUSED
        if req.get('keep_name'):
            accounts.keep_name(req.get('key'))
        ok, msg = key_login(None if req.get('keep_name') else req.get('name'), req.get('key'), ip)
        return (200 if ok else 401), {'ok': ok, 'message': msg}
    if path == '/api/logout':
        REMOTE.pop(ip, None)
        return 200, {'ok': True, 'message': 'Logged out.'}
    key = REMOTE.get(ip)
    if not key:
        if path == '/api/status':
            return 200, {'ok': True, 'server': 'running', 'user': None, 'shared': True}
        return 401, {'ok': False, 'message': 'Log in first.'}
    accounts.AS_KEY = key
    try:
        status, reply = accounts.api(method, path, body)
    finally:
        accounts.AS_KEY = None
    if path == '/api/status':
        reply['shared'] = True
    return status, reply


_CLOUD_MTIME = [0.0]


def lumline_api(method, path, body):
    """/api/lumline/* -> cloud.api for the profile the game is logged in with. cloud.py reloads when it changes."""
    import importlib
    try:
        import cloud
        p = cloud.__file__
        mt = os.path.getmtime(p)
        if _CLOUD_MTIME[0] and mt != _CLOUD_MTIME[0]:
            cache, pend, state = dict(cloud.CACHE), dict(getattr(cloud, '_pending', {})), dict(cloud._state)
            started = cloud._started
            cloud = importlib.reload(cloud)
            cloud.CACHE.update(cache); cloud._pending.update(pend); cloud._state.update(state); cloud._started = started
        _CLOUD_MTIME[0] = mt
        cur = accounts.profile_of(accounts._me(accounts._load()))
        return cloud.api(method, path, body, cur[0] if cur else None)
    except Exception as e:
        log(f'lumline api error: {e!r}')
        return 500, {'ok': False, 'message': 'Lumline: server error (see the server log).'}


async def api_request(method, path, data, reader, writer, port):
    head, _, body = data.partition(b'\r\n\r\n')
    if not re.search(rb'(?im)^x-rlonline:', head):  # custom header: a web page can't send it without a preflight
        status, reply = 403, {'ok': False, 'message': 'Forbidden.'}
    else:
        m = re.search(rb'(?i)content-length:\s*(\d+)', head)
        need = int(m.group(1)) if m else 0
        while len(body) < need:
            more = await asyncio.wait_for(reader.read(65536), timeout=15)
            if not more:
                break
            body += more
        peer = writer.get_extra_info('peername')
        if ACCOUNTS_ONLY and method == 'POST' and path in ('/api/login', '/api/login/remembered', '/api/profile'):
            status, reply = 403, {'ok': False, 'message': 'Online needs Ubisoft Connect with your Ubisoft account.'}
        elif method == 'POST' and path in ('/api/login', '/api/login/remembered', '/api/profile'):
            # password logins are gone: Steam / Discord login with the Terms accepted (auth.py), then the player key
            status, reply = 410, {'ok': False, 'message': 'Link Steam or Discord in the game overlay (F1).'}
        elif is_remote(peer):
            status, reply = remote_api(method, path, body, peer[0])
        elif method == 'POST' and path == '/api/shutdown':
            status, reply = 200, {'ok': True, 'message': 'Server stopping.'}
            asyncio.get_running_loop().call_later(0.3, os._exit, 0)
        elif method == 'GET' and path == '/api/challenge':      # one-time challenge for the login requests (integrity.py)
            import integrity
            status, reply = 200, {'ok': True, 'nonce': integrity.issue()}
        elif method == 'POST' and path in ('/api/auth/start', '/api/auth/result', '/api/auth/device', '/api/auth/cancel',
                                           '/api/auth/ticket'):
            # Steam / Discord login (auth.py); device = QR code for another device
            import auth
            auth.GAME_STEAM_ONLY = ACCOUNTS_ONLY
            try:
                req = json.loads(body.decode('utf-8') or '{}')
            except ValueError:
                req = None
            import integrity
            if isinstance(req, dict) and path in ('/api/auth/start', '/api/auth/device', '/api/auth/ticket') and not integrity.verify(req):
                status, reply = integrity.REFUSED
            else:
              status, reply = (400, {'ok': False, 'message': 'Bad request.'}) if not isinstance(req, dict) else \
                {'start': auth.start, 'result': auth.result, 'device': auth.device_start, 'cancel': auth.cancel,
                 'ticket': auth.ticket_login}[path.rsplit('/', 1)[1]](req)
        elif path.startswith('/api/lumline/'):     # shared online (cloud.py), this PC only; reloads on edit
            status, reply = lumline_api(method, path, body)
        elif path.startswith('/api/room'):           # LAN co-op room (room.py)
            status, reply = await room_api(method, path, body)
        elif method == 'POST' and path == '/api/account/delete':     # this PC only (not in REMOTE_API)
            import prudp, rdv
            cur = accounts.profile_of(accounts._me(accounts._load()))   # also a profile not linked yet
            status, reply = accounts.api(method, path, body)
            if status == 200 and cur:
                g = rdv.delete_ghosts(cur[0])
                n = sum(srv.kick_all() for srv in prudp.ALL_SERVERS)
                log(f'account deleted: {g} ghost(s) removed, dropped {n} game connection(s)')
        elif method == 'POST' and path == '/api/kick':   # drop the game's online connection (it logs in again)
            import prudp
            n = sum(srv.kick_all() for srv in prudp.ALL_SERVERS)
            status, reply = 200, {'ok': True, 'message': f'Dropped {n} game connection(s).'}
        else:
            is_login = path in ('/api/login', '/api/login/remembered', '/api/login/auto')
            status, reply = accounts.api(method, path, body)
            after = accounts.current() if is_login else None
            rdv_mod = sys.modules.get('rdv')
            playing = getattr(rdv_mod, '_PROFILE', None)     # profile the game is playing as (set at its login)
            before = playing
            if is_login and status == 200 and reply.get('ok') and playing and after and playing[0] != after[0]:
                # profile switch while a game may be online: drop its connection; it logs in again as the new profile
                import prudp
                n = sum(srv.kick_all() for srv in prudp.ALL_SERVERS)
                log(f'profile switch {before[1]} -> {after[1]}: dropped {n} game connection(s)')
                if n:
                    reply['message'] = reply.get('message', '') + ' The game reconnects as this profile the next time it goes online.'
    out = json.dumps(reply).encode()
    writer.write(b'HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n'
                 % (status, b'OK' if status == 200 else b'Error', len(out)) + out)
    await writer.drain()
    log(f'port {port} API {method} {path} -> {status} {reply.get("message", "")}')


async def handle(reader, writer, port):
    peer = writer.get_extra_info('peername')
    log(f'--- TCP connect port {port} from {peer}')
    try:
        data = await asyncio.wait_for(reader.read(65536), timeout=15)
        while data:
            if re.match(rb'(GET|POST) /api/', data):   # control-app requests carry passwords: log the request line only
                log(f'port {port} recv {len(data)} bytes: {data.split(b"\r\n", 1)[0].decode("latin-1")}')
            elif re.match(rb'GET /auth/', data):      # Steam / Discord answers carry login codes: path only
                log(f'port {port} recv {len(data)} bytes: {data.split(b"?", 1)[0].split(b" HTTP")[0].decode("latin-1")}')
            else:
                log(f'port {port} recv {len(data)} bytes:\n{show(data)}')
            c = re.match(rb'GET /auth/(steam|discord)/callback\?([^ ]{1,8000}) HTTP', data)
            if port == AUTH_PORT and not c:          # the sign-in port answers nothing else
                writer.write(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                await writer.drain()
                break
            if c and not is_remote(peer):            # the browser, back from Steam / Discord (auth.py)
                import auth
                html = (await asyncio.get_running_loop().run_in_executor(
                    None, auth.callback, c.group(1).decode(), c.group(2).decode('latin-1'))).encode()
                writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n'
                             b'Referrer-Policy: no-referrer\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % len(html) + html)
                await writer.drain()
                log(f'port {port} -> {c.group(1).decode()} login answer handled')
                break
            a = re.match(rb'(GET|POST) (/api/[a-z/]+) HTTP', data)
            if a:                                    # control app (RLOnline.exe): profiles, login, shutdown
                await api_request(a.group(1).decode(), a.group(2).decode(), data, reader, writer, port)
                break
            if b'/REST/LogInAndGet' in data[:200]:
                # version.dll puts the exe build in the path: /steam/, /aio/ or /unknown/ (none = old dll)
                m = re.match(rb'[A-Z]+ /(\w+)/PublicSignupService', data)
                build = m.group(1).decode() if m else 'unknown'
                rdv_mod = sys.modules.get('rdv')
                remote = is_remote(peer)
                has_key = await game_key_login(data, reader, peer[0] if remote else None)
                if ACCOUNTS_ONLY and not has_key:    # emulated Uplay / no real account: no server login, no waiting
                    if remote:
                        REMOTE.pop(peer[0], None)
                    else:
                        accounts.logout()
                    writer.write(b'HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                    await writer.drain()
                    log(f'port {port} -> LogInAndGet refused: no Ubisoft account')
                    break
                cur = accounts.profile_of(REMOTE.get(peer[0])) if remote else accounts.current()
                if not cur and remote:
                    log(f'port {port} LogInAndGet from another PC that has not logged in a profile')
                elif not cur:                          # nobody logged in yet: the in-game overlay (F1) asks for a login
                    log(f'port {port} LogInAndGet waiting up to {LOGIN_WAIT}s for a profile login (overlay / RLOnline)')
                    for _ in range(LOGIN_WAIT * 2):
                        await asyncio.sleep(0.5)
                        cur = accounts.current()
                        if cur:
                            break
                if not cur:                          # still nobody logged in: refuse the game's login
                    writer.write(b'HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                    await writer.drain()
                    log(f'port {port} -> LogInAndGet refused: no profile logged in')
                    break
                if rdv_mod and hasattr(rdv_mod, 'set_profile'):
                    rdv_mod.set_profile(*cur, log=log)
                if rdv_mod and hasattr(rdv_mod, 'CLIENT_PROFILES'):
                    ck = peer[0] if remote else 'local'
                    rdv_mod.CLIENT_PROFILES[ck] = cur
                    rdv_mod.CLIENT_HOSTS[ck] = writer.get_extra_info('sockname')[0]
                if rdv_mod and hasattr(rdv_mod, 'set_client_build'):
                    rdv_mod.set_client_build(build, log)
                # Fake Ubisoft login: the game only needs a non-empty byte array
                # in LogInAndGetResult.Token (it base64-encodes and stores it).
                body = ('{"LogInAndGetResult": {"Token": [%s]}}' % ','.join(str(b) for b in FAKE_TOKEN)).encode()
                writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n'
                             b'Content-Length: %d\r\nConnection: close\r\n\r\n' % len(body) + body)
                await writer.drain()
                log(f'port {port} -> answered LogInAndGet with fake token ({len(FAKE_TOKEN)} bytes)')
                break
            if b'/OnlineConfigService.svc/GetOnlineConfig' in data[:200]:
                body = ONLINE_CONFIG.replace('127.0.0.1', writer.get_extra_info('sockname')[0]).encode()
                writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n'
                             b'Content-Length: %d\r\nConnection: close\r\n\r\n' % len(body) + body)
                await writer.drain()
                log(f'port {port} -> answered GetOnlineConfig: {ONLINE_CONFIG}')
                break
            g = re.match(rb'(GET|PUT|POST) /ghost/(\d+) ', data)
            if g:                                    # challenge ghosts (UserStorage upload/download URLs)
                gdir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ghosts')
                path = os.path.join(gdir, g.group(2).decode() + '.ghost')
                head, _, body = data.partition(b'\r\n\r\n')
                if g.group(1) == b'GET':
                    try:
                        body = open(path, 'rb').read()
                        writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n'
                                     b'Content-Length: %d\r\nConnection: close\r\n\r\n' % len(body) + body)
                    except OSError:
                        writer.write(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                else:
                    m = re.search(rb'(?i)content-length:\s*(\d+)', head)
                    need = int(m.group(1)) if m else len(body)
                    while len(body) < need:
                        more = await asyncio.wait_for(reader.read(65536), timeout=15)
                        if not more:
                            break
                        body += more
                    os.makedirs(gdir, exist_ok=True)
                    with open(path, 'wb') as f:
                        f.write(body)
                    writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                    log(f'port {port} -> stored ghost {g.group(2).decode()} ({len(body)} bytes)')
                await writer.drain()
                break
            if data[:4] in (b'GET ', b'POST', b'HEAD', b'PUT '):
                writer.write(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                await writer.drain()
                break
            data = await asyncio.wait_for(reader.read(65536), timeout=15)
    except Exception as e:
        log(f'port {port} {type(e).__name__}: {e}')
    finally:
        writer.close()
        log(f'--- TCP close port {port}')


class UDPLog(asyncio.DatagramProtocol):
    """Logs PRUDP (Quazal Rendez-Vous) packets; sends nothing back yet."""
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        log(f'UDP 22650 from {addr} {len(data)} bytes: {data.hex()}')


def watch_parent():
    """--parent-pid N (given by version.dll when it starts the server with the game): exit when that game process
    ends, the same way /api/shutdown does."""
    if '--parent-pid' not in sys.argv:
        return
    try:
        pid = int(sys.argv[sys.argv.index('--parent-pid') + 1])
    except (IndexError, ValueError):
        return
    import ctypes, threading, time as _t
    from ctypes import wintypes as wt
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.restype = wt.HANDLE
    k32.OpenProcess.argtypes = (wt.DWORD, wt.BOOL, wt.DWORD)
    k32.WaitForSingleObject.argtypes = (wt.HANDLE, wt.DWORD)
    k32.QueryFullProcessImageNameW.argtypes = (wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD))
    k32.CloseHandle.argtypes = (wt.HANDLE,)
    psapi = ctypes.windll.psapi

    def image(h):
        buf = ctypes.create_unicode_buffer(1024); n = wt.DWORD(1024)
        return buf.value.lower() if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)) else ''

    def open_(p):
        return k32.OpenProcess(0x00100000 | 0x1000, False, p)     # SYNCHRONIZE | QUERY_LIMITED_INFORMATION

    h = open_(pid)
    if not h:
        log(f'--parent-pid {pid}: process not found, not watching')
        return
    exe = image(h)

    def successor():
        """The game restarted (e.g. through Steam), or another launcher's copy of it was started: follow that process."""
        ids = (wt.DWORD * 4096)(); got = wt.DWORD()
        if not psapi.EnumProcesses(ids, ctypes.sizeof(ids), ctypes.byref(got)):
            return None
        for p in ids[:got.value // 4]:
            if not p or p == os.getpid():
                continue
            hh = open_(p)
            if hh:
                if exe and os.path.basename(image(hh)) == os.path.basename(exe):
                    return hh
                k32.CloseHandle(hh)
        return None

    def wait():
        nonlocal h
        while True:
            k32.WaitForSingleObject(h, 0xFFFFFFFF)
            k32.CloseHandle(h)
            h = None
            for _ in range(30):                     # up to 15 s for a restarted game to appear
                h = successor()
                if h:
                    break
                _t.sleep(0.5)
            if not h:
                break
            log('the game restarted: the server keeps running for the new game process')
        log('the game has exited: stopping the server')
        os._exit(0)
    threading.Thread(target=wait, daemon=True).start()
    log(f'server will stop when the game (pid {pid}) exits')


async def main():
    loop = asyncio.get_running_loop()
    watch_parent()
    if ACCOUNTS_ONLY:
        accounts.logout()                        # nobody is logged in until a real account is
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from prudp import PRUDPServer
    import importlib
    here = os.path.dirname(os.path.abspath(__file__))
    dev = _read_json_quiet(os.path.join(here, 'dev_overrides.json'))
    try:                                         # the shipped package runs the relay (CLOUD_PLAN.md step 5): core.txt
        try:                                     # says so, and an rdv.py left by an older version is then ignored.
            core = open(os.path.join(here, 'core.txt'), encoding='ascii').read().strip()
        except OSError:
            core = ''
        if (core == 'relay' or dev.get('use_relay')) and not dev.get('use_rdv'):
            raise ImportError('relay chosen')    # dev_overrides.json: "use_relay": true tries it, "use_rdv": true the old server
        import rdv
    except ImportError:
        import relay as rdv
        sys.modules['rdv'] = rdv                 # cloud.py and the control API find it by that name
        log('relay: game calls go to Lumline')
    rdv_path = rdv.__file__
    state = {'mod': rdv, 'mtime': os.path.getmtime(rdv_path)}

    def rdv_handle(*a, **k):                     # live reload: edits to rdv.py apply on the next request
        try:
            mt = os.path.getmtime(rdv_path)
            if mt != state['mtime']:
                state['mtime'] = mt
                state['mod'] = importlib.reload(state['mod'])
                log('[reload] rdv.py reloaded')
        except Exception as e:                   # keep serving the previous version if the edit is broken
            log(f'[reload] rdv.py reload FAILED, keeping old handlers: {e!r}')
        return state['mod'].handle(*a, **k)

    await loop.create_datagram_endpoint(lambda: PRUDPServer(lambda m: log('[auth] ' + m), rdv_handle), local_addr=(BIND, 22650))
    await loop.create_datagram_endpoint(lambda: PRUDPServer(lambda m: log('[secure] ' + m), rdv_handle), local_addr=(BIND, rdv.SECURE_PORT))
    log(f'PRUDP auth server on UDP 22650, secure server on UDP {rdv.SECURE_PORT}')
    servers = []
    for p in PORTS + [AUTH_PORT]:
        try:
            servers.append(await asyncio.start_server(lambda r, w, p=p: handle(r, w, p), BIND, p))
            log(f'listening on {BIND}:{p}' + (' (shared server: other PCs allowed)' if LAN else ''))
        except OSError as e:
            log(f'could not listen on {p}: {e}')
    await asyncio.gather(*(s.serve_forever() for s in servers))

def _read_json_quiet(path):
    try:
        with open(path, encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


if __name__ == '__main__':
    asyncio.run(main())
