"""Shared online: syncs this PC's server with the shared Worker (cloud/src/index.js on Cloudflare).

The game only ever talks to the local server. This module, in a background thread:
  - pulls everyone's profiles and best challenge results (GET /v1/sync, every SYNC_EVERY s) into CACHE, which rdv.py
    shows next to the local profiles (boards, Cups Ranking, player cards, flags);
  - downloads the ghost runs of those results into ghosts/ under a cloud ghost id, so the game can race them;
  - pushes the playing profile's results, its best runs' ghosts and its card (name, costume, country, cups).
If the Worker can't be reached, nothing changes for the game: the local server keeps working on its own.

cloud.json (next to this file, local only):
  {"url": "https://<worker>", "tokens": {"<local pid>": "<login token from the Worker's Steam sign-in>"}}
No url = shared online off. A profile without a token only reads (boards); it pushes nothing.
Sign-in: python -I cloud.py link <local pid>  (opens Steam's sign-in page; the Worker checks it with Steam).
"""
import collections, json, os, queue, re, secrets, sys, threading, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = os.path.join(HERE, 'cloud.json')
CACHE_FILE = os.path.join(HERE, 'cloud_cache.json')
GHOST_DIR = os.path.join(HERE, 'ghosts')
SYNC_EVERY = 60
GHOST_ID_BASE = 0x4000000000000000      # cloud ghost ids: BASE + cid * 2**20 + (pid - 0x20000); never a local id
CLOUD_PID_BASE = 0x20000
TIMEOUT = 10

CACHE = {}                               # last /v1/sync answer (players, scores, modes, you)
_q = queue.Queue()
_started = False
_state = {'last_ok': 0, 'last_error': '', 'profile': None}


def _config():
    try:
        with open(CONFIG, encoding='utf-8') as f:
            c = json.load(f)
        return c if isinstance(c, dict) else {}
    except (OSError, ValueError):
        return {}


def enabled():
    return bool(_config().get('url'))


def _token(pid):
    return (_config().get('tokens') or {}).get(str(pid))


def _call(method, path, body=None, token=None, raw=None, headers=None):
    url = _config().get('url', '').rstrip('/')
    if not url:
        raise OSError('shared online is off')
    h = {'User-Agent': 'RLOnline-server'}          # Cloudflare refuses Python's default "Python-urllib" (403)
    h.update(headers or {})
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    if body is not None:
        h['Content-Type'] = 'application/json'
    if token:
        h['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request(url + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            b = r.read()
            return r.status, (json.loads(b) if 'json' in r.headers.get('Content-Type', '') else b)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read())
        except ValueError:
            return e.code, {}


# ---- what rdv.py reads ----
def is_cloud_pid(pid):
    return pid > CLOUD_PID_BASE and any(p.get('pid') == pid for p in CACHE.get('players', []))


def you():
    return CACHE.get('you')


def own_pids():
    """Lumline ids of every profile on this PC (cloud.json "cloud_pids", learned at sync) plus the active one: those
    players are already on the boards from their local copy, so their Lumline copy is left out (no double names)."""
    mine = {v for v in (_config().get('cloud_pids') or {}).values() if isinstance(v, int)}
    if isinstance(you(), int):
        mine.add(you())
    return mine


def players():
    """[(pid, name)] of shared players on other PCs."""
    mine = own_pids()
    return [(p['pid'], p['name']) for p in CACHE.get('players', []) if p.get('pid') not in mine and p.get('name')]


def player(pid):
    return next((p for p in CACHE.get('players', []) if p.get('pid') == pid), None)


def meta(pid):
    """Like rdv.profile_meta for a shared player: costume, country, status, local_cups."""
    p = player(pid)
    if not p:
        return {}
    return {k: p[k] for k in ('costume', 'country', 'status', 'local_cups') if k in p and p[k] not in ('', None)}


def scores_of(pid):
    """{str(cid): best} like a profile's scores.json."""
    return {str(s['cid']): s['score'] for s in CACHE.get('scores', []) if s.get('pid') == pid}


def board(cid):
    """[(pid, name, score)] of shared players other than you on a challenge."""
    mine, names = own_pids(), {p['pid']: p['name'] for p in CACHE.get('players', [])}
    return [(s['pid'], names[s['pid']], s['score']) for s in CACHE.get('scores', [])
            if s.get('cid') == cid and s.get('pid') not in mine and s.get('pid') in names]


def ghost_id(cid, pid):
    return GHOST_ID_BASE + (cid << 20) + (pid - CLOUD_PID_BASE)


def ghost(cid, pid):
    """Cloud ghost id of a shared player's best run if it is downloaded, else 0."""
    s = next((s for s in CACHE.get('scores', []) if s.get('cid') == cid and s.get('pid') == pid), None)
    if not s or not s.get('ghost'):
        return 0
    gid = ghost_id(cid, pid)
    return gid if os.path.exists(os.path.join(GHOST_DIR, f'{gid}.ghost')) else 0


def status():
    """For the overlay / control app."""
    if not enabled():
        return {'on': False}
    return {'on': True, 'players': len(CACHE.get('players', [])), 'linked': bool(_state['profile'] and _token(_state['profile'])),
            'last_sync': _state['last_ok'], 'error': _state['last_error']}


# ---- what rdv.py pushes (queued; the thread sends them) ----
def set_profile(pid):
    _state['profile'] = pid
    start()


def push_score(pid, cid, mode, score, flag):
    if enabled() and _token(pid):
        _q.put(('score', pid, {'cid': cid, 'mode': mode, 'score': float(score), 'flag': 1 if flag else 0}))
        start()


def push_ghost(pid, cid, score, path):
    if enabled() and _token(pid):
        _q.put(('ghost', pid, (cid, float(score), path, 0)))
        start()


def push_scores(pid, items):
    """Several results at once (results from before the profile joined Lumline)."""
    if enabled() and _token(pid) and items:
        _q.put(('scores', pid, {'items': items}))
        start()


def push_profile(pid, card):
    if enabled() and _token(pid):
        _q.put(('profile', pid, card))
        start()


# ---- the thread ----
def _send(kind, pid, item):
    tok = _token(pid)
    if not tok:
        return True
    if kind == 'score':
        s, r = _call('POST', '/v1/score', item, tok)
        return s in (200, 400, 403, 429)            # refused results are not retried
    if kind == 'scores':
        s, r = _call('POST', '/v1/scores', item, tok)
        return s in (200, 400, 403, 429)
    if kind == 'profile':
        s, r = _call('POST', '/v1/profile', item, tok)
        return s in (200, 400, 403)
    if kind == 'ghost':
        cid, score, path, tries = item
        if not os.path.exists(path):                # the game uploads the file around RegisterGhost: wait for it
            if tries < 5:
                _q.put(('ghost', pid, (cid, score, path, tries + 1)))
            return True
        with open(path, 'rb') as f:
            data = f.read()
        s, r = _call('PUT', f'/v1/ghost/{cid}', raw=data, token=tok,
                     headers={'X-Score': repr(score), 'Content-Type': 'application/octet-stream'})
        return s in (200, 403, 409, 413)            # 409: not the stored best (a slower run): nothing to share
    return True


def _pull():
    tok = _token(_state['profile']) or next(iter((_config().get('tokens') or {}).values()), None)
    if not tok:
        return
    s, r = _call('GET', '/v1/sync', token=tok)
    if s != 200 or not isinstance(r, dict) or not r.get('ok'):
        raise OSError(f'sync answered {s}')
    CACHE.clear(); CACHE.update(r)
    if tok == _token(_state['profile']) and isinstance(r.get('you'), int):    # remember this profile's Lumline id
        _remember_pid(_state['profile'], r['you'])
    try:
        with open(CACHE_FILE, 'w', encoding='utf-8') as f:
            json.dump(r, f)
    except OSError:
        pass
    os.makedirs(GHOST_DIR, exist_ok=True)
    got = 0
    for sc in r.get('scores', []):                  # others' best runs: download the ghosts not here yet
        if not sc.get('ghost') or sc.get('pid') in own_pids() or got >= 20:
            continue
        path = os.path.join(GHOST_DIR, f"{ghost_id(sc['cid'], sc['pid'])}.ghost")
        if os.path.exists(path):
            continue
        gs, data = _call('GET', f"/v1/ghost/{sc['cid']}/{sc['pid']}", token=tok)
        if gs == 200 and isinstance(data, bytes) and data:
            with open(path + '.part', 'wb') as f:
                f.write(data)
            os.replace(path + '.part', path)
            got += 1


def _loop():
    next_pull = 0
    while True:
        try:
            kind, pid, item = _q.get(timeout=max(0.5, next_pull - time.time()))
            if not _send(kind, pid, item):
                _q.put((kind, pid, item)); time.sleep(5)
            continue
        except queue.Empty:
            pass
        except (OSError, ValueError) as e:            # Worker unreachable: keep it for later
            _state['last_error'] = str(e)[:120]
            _q.put((kind, pid, item)); time.sleep(15)
            continue
        try:
            if enabled():
                _pull()
                _state['last_ok'], _state['last_error'] = int(time.time()), ''
        except (OSError, ValueError) as e:
            _state['last_error'] = str(e)[:120]
        next_pull = time.time() + SYNC_EVERY


# ---- game log for the Lumline admin page (TERMS.txt, Lumline section) ----
# Only the game's own online requests and this server's answers (the RDV lines: challenges, leaderboards, scores,
# ghosts, profile syncs), not the server's own workings; sent every 15 s while a
# profile is logged in with Lumline (logging in needs the current Terms, which say so). Connection noise is left out;
# folder paths, IP addresses, Steam ids, e-mail addresses and long codes are removed before anything leaves this PC.
_GAMELOG = collections.deque(maxlen=3000)
_NOISE = re.compile(r'--- TCP |recv \d+ bytes|API (GET|POST) /api/|^(GET|POST|PUT|HTTP/|Host:|User-Agent|Content-|Accept|'
                    r'Connection|Authorization)|HEX |player key|token|password', re.I)
_REDACT = [(re.compile(r'[A-Za-z]:\\[^\s"\',;)]*'), '<path>'),
           (re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b'), '<ip>'),
           (re.compile(r'\b7656119\d{10}\b'), '<steam id>'),
           (re.compile(r'[\w.+-]+@[\w-]+\.[\w.]+'), '<e-mail>'),
           (re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'), '<id>'),
           (re.compile(r'\b[0-9a-fA-F]{24,}\b'), '<code>')]


def clean_line(line):
    """The line as it may leave this PC, or None if it is connection noise or could hold a secret."""
    line = str(line).strip()
    if 'RDV' not in line[:20] or _NOISE.search(line):   # only the game's own online requests and the answers
        return None
    for rx, rep in _REDACT:
        line = rx.sub(rep, line)
    return line.replace('[secure] ', '')[:400]


def game_log(stamp, line):
    """logger.log() hands every line here; kept only while a profile is logged in with Lumline."""
    if not _started or not _token(_state.get('profile')):
        return
    c = clean_line(line)
    if c:
        _GAMELOG.append(f'{stamp} {c}')
        if not any(t.name == 'cloud-log' and t.is_alive() for t in threading.enumerate()):
            threading.Thread(target=_log_loop, name='cloud-log', daemon=True).start()


def _log_loop():
    while True:
        time.sleep(15)
        m = sys.modules.get(__name__)                    # the current cloud module (logger.py reloads it on edit)
        if m is None or not m._GAMELOG or not m.enabled():
            continue
        tok = m._token(m._state.get('profile'))
        if not tok:
            m._GAMELOG.clear(); continue
        batch = [m._GAMELOG.popleft() for _ in range(min(300, len(m._GAMELOG)))]
        try:
            s, _ = m._call('POST', '/v1/log', {'lines': batch}, token=tok)
            if s in (429, 500, 502, 503):
                m._GAMELOG.extendleft(reversed(batch))
        except (OSError, ValueError):
            m._GAMELOG.extendleft(reversed(batch))       # Worker unreachable: try again in 15 s


def unlink(pid, kind):
    """Log out of Steam / Discord: Lumline removes that sign-in from this profile. -> (ok, message or '')."""
    tok = _token(pid)
    if not tok or not enabled():
        return False, 'Not logged in to Lumline.'
    try:
        s, r = _call('POST', '/v1/me/unlink', {'kind': kind}, token=tok)
    except (OSError, ValueError):
        return False, 'Lumline could not be reached: try again later.'
    return s == 200, ('' if s == 200 else (r.get('message') or '') if isinstance(r, dict) else '')


def forget(pid):
    """Delete Account: Lumline deletes this profile's player, results, ghosts and log entries too."""
    tok = _token(pid)
    if not tok or not enabled():
        return False
    try:
        s, _ = _call('DELETE', '/v1/me', token=tok)
    except (OSError, ValueError):
        return False
    if s == 200:
        c = _config()
        (c.get('tokens') or {}).pop(str(pid), None); (c.get('cloud_pids') or {}).pop(str(pid), None)
        tmp = CONFIG + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(c, f, indent=1)
        os.replace(tmp, CONFIG)
    return s == 200


def start():
    global _started
    if _started or not enabled():
        return
    _started = True
    try:
        with open(CACHE_FILE, encoding='utf-8') as f:   # last known boards until the first sync
            CACHE.update(json.load(f))
    except (OSError, ValueError):
        pass
    threading.Thread(target=_loop, name='cloud-sync', daemon=True).start()


def linked(pid, name, folder, token):
    """A profile just signed in with Steam through Lumline (auth.py): keep its token and send its card at once, so the
    player shows on Lumline (website, other PCs' boards) right away instead of at the next game start."""
    _save_token(pid, token)
    _state['profile'] = pid
    card = {'name': name, 'costume': 0, 'country': '', 'status': 0, 'local_cups': [0, 0, 0, 0]}
    try:
        import rdv
        if rdv._PROFILE and rdv._PROFILE[0] == pid:          # the game is logged in with it: the full card,
            rdv.cloud_push_card(); rdv.cloud_backfill(); start(); return   # and its results from before
        with open(os.path.join(folder, 'meta.json'), encoding='utf-8') as f:
            m = json.load(f)
        card.update({'costume': m.get('costume', 0), 'country': rdv.shown_country(m.get('country')) if m.get('country') else '',
                     'local_cups': list(m.get('local_cups') or [0, 0, 0, 0])[:4]})
    except Exception:
        pass
    push_profile(pid, card)
    start()


# ---- the DLL owns the sign-in (CLOUD_PLAN section 8, step 1): it signs in with Lumline itself and hands the relay
# its token (POST /api/lumline/use, this PC only). The relay then plays as that Lumline player: no local profile. ----
DLL = globals().get('DLL', {'pid': None, 'name': '', 'folder': ''})     # kept when logger.py reloads this file


def use_token(token):
    """-> (ok, message). Checks the token with Lumline (GET /v1/me) and makes that player the one the game plays as."""
    if not isinstance(token, str) or not re.match(r'^[0-9a-f]{64}$', token):
        return False, 'Bad token.'
    s, me = _call('GET', '/v1/me', token=token)
    if s != 200 or not isinstance(me, dict) or not isinstance(me.get('pid'), int):
        return False, 'Lumline did not accept this sign-in.'
    pid = me['pid']
    folder = os.path.join(HERE, 'profiles', f'lumline_{pid}')        # ghost cache and card data of this player
    os.makedirs(folder, exist_ok=True)
    _save_token(pid, token)
    DLL.update(pid=pid, name=str(me.get('name') or ''), folder=folder)
    set_profile(pid)
    return True, DLL['name']


def forget_token():
    """POST /api/lumline/forget: the DLL logged out. The token is dropped here too."""
    pid = DLL['pid']
    DLL.update(pid=None, name='', folder='')
    if pid is not None:
        c = _config()
        if str(pid) in (c.get('tokens') or {}):
            del c['tokens'][str(pid)]
            tmp = CONFIG + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(c, f, indent=1)
            os.replace(tmp, CONFIG)
        if _state['profile'] == pid:
            _state['profile'] = None


def dll_profile():
    """(Lumline pid, name, folder) of the player the DLL signed in, or None."""
    return (DLL['pid'], DLL['name'] or 'Player', DLL['folder']) if DLL['pid'] is not None else None


# ---- control API for the overlay's Lumline section (logger.py routes /api/lumline/* here, this PC only) ----
_pending = {}                            # local pid -> (state, started)


def api(method, path, body, pid):
    """(status, reply). status: is shared online on, is this profile linked, how many players. start: a Steam
    sign-in page on the Worker for this profile. result: has the sign-in arrived (the token is saved here, never sent
    to the game). unlink: forget this profile's token (its results stay on the Worker)."""
    cfg = _config()
    if path == '/api/lumline/status':
        st = {'ok': True, 'on': bool(cfg.get('url')), 'linked': bool(pid and _token(pid)),
              'players': len(CACHE.get('players', [])), 'last_sync': _state['last_ok'], 'error': _state['last_error']}
        if st['on'] and pid and _token(pid):
            start()
        return 200, st
    if method != 'POST':
        return 404, {'ok': False, 'message': 'Not found.'}
    if path == '/api/lumline/use':                   # the DLL signed in with Lumline: play as that player
        try:
            tok = json.loads(body or b'{}').get('token')
        except ValueError:
            tok = None
        ok, m = use_token(tok) if cfg.get('url') else (False, 'Lumline is off.')
        return (200 if ok else 401), {'ok': ok, 'message': m if not ok else 'Playing as ' + (m or 'your Lumline profile') + '.'}
    if path == '/api/lumline/forget':
        forget_token()
        return 200, {'ok': True}
    if not cfg.get('url'):
        return 409, {'ok': False, 'message': 'Shared online (Lumline) is not set up on this server.'}
    if not pid:
        return 409, {'ok': False, 'message': 'Log in to the server first.'}
    if path == '/api/lumline/start':
        state = secrets.token_hex(16)
        _pending[pid] = (state, time.time())
        return 200, {'ok': True, 'url': cfg['url'].rstrip('/') + f'/auth/steam/start?state={state}'}
    if path == '/api/lumline/result':
        state, t0 = _pending.get(pid, (None, 0))
        if not state or time.time() - t0 > 900:
            _pending.pop(pid, None)
            return 200, {'ok': False, 'status': 'expired', 'message': 'The Lumline sign-in timed out. Try again.'}
        try:
            s, r = _call('GET', f'/auth/result?state={state}')
        except OSError:
            return 200, {'ok': False, 'status': 'waiting'}
        if s == 200 and isinstance(r, dict) and r.get('ok'):
            _pending.pop(pid, None)
            try:
                import accounts
                prof = next(((p, n, f) for _, p, n, f in accounts.all_profiles() if p == pid), None)
            except Exception:
                prof = None
            if prof:
                linked(prof[0], prof[1], prof[2], r['token'])
            else:
                _save_token(pid, r['token']); _state['profile'] = pid; start()
            return 200, {'ok': True, 'status': 'linked', 'message': 'Linked to Lumline: your results are shared now.'}
        return 200, {'ok': False, 'status': 'waiting'}
    if path == '/api/lumline/cancel':
        _pending.pop(pid, None)
        return 200, {'ok': True}
    if path == '/api/lumline/unlink':
        c = _config()
        (c.get('tokens') or {}).pop(str(pid), None)
        (c.get('cloud_pids') or {}).pop(str(pid), None)
        tmp = CONFIG + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(c, f, indent=1)
        os.replace(tmp, CONFIG)
        return 200, {'ok': True, 'message': 'Unlinked from Lumline: nothing more is shared from this PC.'}
    return 404, {'ok': False, 'message': 'Not found.'}


# ---- friends on Lumline (the overlay's friend list; the game's friend ids) ----
def _game_pid(cloud_pid):
    """The id the game knows a Lumline player by: this PC's own profiles by their local pid, others by Lumline pid."""
    import sys
    if getattr(sys.modules.get('rdv'), 'RELAY_ONLY', False):     # the relay: everyone by Lumline pid
        return cloud_pid
    back = {v: int(k) for k, v in (_config().get('cloud_pids') or {}).items() if isinstance(v, int)}
    return back.get(cloud_pid, cloud_pid)


def friends_view(pid):
    """{friends, incoming, outgoing: [names]} from Lumline for a linked profile, else None (use this PC's list)."""
    tok = enabled() and _token(pid)
    if not tok:
        return None
    s, r = _call('GET', '/v1/friends', token=tok)
    if s != 200 or not isinstance(r, dict) or not r.get('ok'):
        raise OSError(f'Lumline friends: HTTP {s}')
    return {k: [x['name'] for x in r.get(k, [])] for k in ('friends', 'incoming', 'outgoing')}


def friend_action(pid, action, name):
    """(ok, message) from Lumline for a linked profile, else None."""
    tok = enabled() and _token(pid)
    if not tok:
        return None
    s, r = _call('POST', '/v1/friend', {'action': action, 'name': name}, token=tok)
    if not isinstance(r, dict) or 'ok' not in r:
        return False, 'Lumline could not be reached. Try again.'
    return bool(r['ok']), str(r.get('message', ''))


def friend_ids(pid):
    """Friend ids for the game's Uplay friend list ('rlo:#<game pid>'; LookupPrincipalIds turns them into pids)."""
    tok = enabled() and _token(pid)
    if not tok:
        return None
    s, r = _call('GET', '/v1/friends', token=tok)
    if s != 200 or not isinstance(r, dict) or not r.get('ok'):
        raise OSError(f'Lumline friends: HTTP {s}')
    return [f'rlo:#{_game_pid(x["pid"])}' for x in r.get('friends', [])]


# ---- sign-in from the command line (the overlay uses api() above) ----
def link(pid, open_browser=True):
    state = secrets.token_hex(16)
    url = _config().get('url', '').rstrip('/')
    if not url:
        print('cloud.json has no url: shared online is off'); return False
    start_url = f'{url}/auth/steam/start?state={state}'
    if open_browser:
        import webbrowser; webbrowser.open(start_url)
    print('Sign in with Steam in the browser page that opened (waiting up to 5 minutes)...')
    for _ in range(150):
        time.sleep(2)
        s, r = _call('GET', f'/auth/result?state={state}')
        if s == 200 and isinstance(r, dict) and r.get('ok'):
            _save_token(pid, r['token'])
            print('Linked: this profile now shares its results.'); return True
    print('No sign-in arrived.'); return False


def _remember_pid(pid, cloud_pid):
    c = _config()
    if (c.get('cloud_pids') or {}).get(str(pid)) == cloud_pid:
        return
    c.setdefault('cloud_pids', {})[str(pid)] = cloud_pid
    tmp = CONFIG + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(c, f, indent=1)
    os.replace(tmp, CONFIG)


def _save_token(pid, token):
    c = _config()
    c.setdefault('tokens', {})[str(pid)] = token
    tmp = CONFIG + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(c, f, indent=1)
    os.replace(tmp, CONFIG)


def dev_link(pid, steam_id):
    """Local tests only (Worker with DEV_LOGIN=1): a token without Steam."""
    s, r = _call('POST', '/dev/login', {'steam_id': steam_id})
    if s != 200:
        raise OSError(f'dev login answered {s}')
    _save_token(pid, r['token'])
    return r['pid']


if __name__ == '__main__':
    if len(sys.argv) >= 3 and sys.argv[1] == 'link':
        sys.exit(0 if link(int(sys.argv[2], 0)) else 1)
    print(__doc__)
