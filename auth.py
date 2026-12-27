"""Steam and Discord login for the local server (used by logger.py).

The overlay asks POST /api/auth/start {provider, name, key, tos}; the reply has a URL it opens in the browser.
After the player logs in there, the browser comes back to http://127.0.0.1:47069/auth/<provider>/callback and this
module confirms the login with Steam or Discord itself, then calls accounts.link_login. The overlay waits on
POST /api/auth/result {state}.

Steam:   OpenID 2.0 (steamcommunity.com/openid/login), confirmed with check_authentication. No API key needed.
Discord: OAuth2 authorization code with PKCE (S256), public client, scope identify: the code is exchanged without a
         secret, then GET /oauth2/@me must name our application. Needs an application id: DISCORD_CLIENT_ID below or
         server.json {"discord_client_id": "..."}; its redirect URL must be http://127.0.0.1:47069/auth/discord/callback.
Lumline (shared online, cloud.json has a url): the Steam sign-in page comes from the Lumline Worker instead. It checks
the account with Steam, registers the player there and hands this server, once, its Lumline token and the checked
SteamID; this server then logs in exactly as after its own check. One sign-in: the player is on Lumline at once.
Nothing from Steam or Discord is kept but a SHA-256 of the account id (accounts.py); tokens are dropped at once.
Never log query strings or tokens of these requests.
"""
import base64, hashlib, json, os, re, secrets, threading, time, urllib.error, urllib.parse, urllib.request

import accounts

HERE = os.path.dirname(os.path.abspath(__file__))
DISCORD_CLIENT_ID = '1586448937491894325'   # the Discord application of this project (public value); empty = Discord login off
STEAM_LOGIN = 'https://steamcommunity.com/openid/login'
DISCORD_WEB = 'https://discord.com'
TEST_BASE = os.environ.get('RLONLINE_TEST_AUTH_BASE')     # tests only: a stand-in for Steam / Discord over http
if TEST_BASE:
    STEAM_LOGIN, DISCORD_WEB = TEST_BASE + '/openid/login', TEST_BASE
# The browser comes back on its own port: Chrome-based browsers (also Steam's overlay browser and Edge) refuse port 69
# (ERR_UNSAFE_PORT, TFTP on their blocked list). 47069 is not on that list; logger.py serves only /auth/ there.
AUTH_PORT = 47069
CALLBACK = f'http://127.0.0.1:{AUTH_PORT}/auth/%s/callback'
PENDING = {}                          # state -> {provider, name, key, tos, verifier, steam_id, made, status, message}
GAME_STEAM_ONLY = False               # publishing build (--accounts-only): a Steam link only for the Steam account that
                                      # runs the game and owns it (version.dll checks that and sends its SteamID)
WAIT = 600                            # seconds a login may take in the browser
OPENID = 'http://specs.openid.net/auth/2.0'


def discord_client_id():
    try:
        cfg = json.load(open(os.path.join(HERE, 'server.json'), encoding='utf-8'))
        cid = str(cfg.get('discord_client_id') or '')
    except (OSError, ValueError):
        cid = ''
    cid = cid or DISCORD_CLIENT_ID or (TEST_BASE and os.environ.get('RLONLINE_TEST_DISCORD_ID')) or ''   # tests only
    return cid if re.match(r'^\d{5,25}$', cid) else ''


def _drop_old():
    now = time.time()
    for s in [s for s, p in PENDING.items() if now - p['made'] > WAIT * 2]:
        del PENDING[s]


def start(req):
    """-> (http status, reply). reply['url'] is opened in the player's browser."""
    _drop_old()
    provider = req.get('provider')
    if req.get('tos') != accounts.TOS_VERSION:
        return 400, {'ok': False, 'message': 'Please accept the Terms first.'}
    if provider not in ('steam', 'discord'):
        return 400, {'ok': False, 'message': 'Unknown login.'}
    sid = str(req.get('steam_id') or '')
    if GAME_STEAM_ONLY and not re.match(r'^7656\d{13}$', sid):       # Discord too: the same licence check as Steam
        return 400, {'ok': False, 'message': ('Link Steam' if provider == 'steam' else 'Online') +
                     ' needs the Steam version of the game, on a Steam account that owns it.'}
    if len(PENDING) > 20:
        return 429, {'ok': False, 'message': 'Too many logins at once. Try again in a few minutes.'}
    state = secrets.token_urlsafe(24)
    p = {'provider': provider, 'name': str(req.get('name') or ''), 'key': req.get('key'), 'tos': req.get('tos'),
         'ubi': req.get('ubi'), 'made': time.time(), 'status': 'waiting', 'message': 'Waiting for the login in your browser...',
         'steam_id': sid if provider == 'steam' and re.match(r'^7656\d{13}$', sid) else None,
         'attach': accounts.current_key(),       # logged in already: the sign-in is added to this profile
         'steam_hint': sid if provider == 'discord' and re.match(r'^7656\d{13}$', sid) else None}
    back = CALLBACK % provider + '?state=' + state
    lum = _lumline_url() if not TEST_BASE or os.environ.get('RLONLINE_TEST_LUMLINE_HTTP') == '1' else ''
    if lum and provider == 'discord':            # Discord through Lumline: checked there, added to the Lumline profile
        state = secrets.token_hex(16)
        r = _lumline_begin(lum, state, 'web', p['attach'], sid)
        if not r.get('ok'):
            return 400, {'ok': False, 'message': r.get('message') or 'Lumline could not start the Discord sign-in.'}
        p['lumline'] = True
        p['message'] = 'Waiting for the Discord sign-in...'
        PENDING[state] = p
        threading.Thread(target=_lumline_wait, args=(state, lum), daemon=True).start()
        return 200, {'ok': True, 'url': r['url'], 'state': state}
    if lum:                                      # one sign-in for this server and Lumline
        state = secrets.token_hex(16)
        if p['attach']:                          # Link Steam while logged in (with Discord): Lumline adds it to this player
            r = _lumline_steam_attach(lum, state, p['attach'])
            if not r.get('ok'):
                return 400, {'ok': False, 'message': r.get('message') or 'Lumline could not start the Steam sign-in.'}
        p['lumline'] = True
        p['message'] = 'Waiting for the Steam sign-in...'
        PENDING[state] = p
        threading.Thread(target=_lumline_wait, args=(state, lum), daemon=True).start()
        return 200, {'ok': True, 'url': f'{lum}/auth/steam/start?state={state}', 'state': state}
    if provider == 'steam':
        url = STEAM_LOGIN + '?' + urllib.parse.urlencode({
            'openid.ns': OPENID, 'openid.mode': 'checkid_setup', 'openid.return_to': back,
            'openid.realm': f'http://127.0.0.1:{AUTH_PORT}/', 'openid.identity': OPENID + '/identifier_select',
            'openid.claimed_id': OPENID + '/identifier_select'})
    else:
        cid = discord_client_id()
        if not cid:
            return 400, {'ok': False, 'message': 'Discord login is not set up in this version yet.'}
        p['verifier'] = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(p['verifier'].encode()).digest()).rstrip(b'=').decode()
        url = DISCORD_WEB + '/oauth2/authorize?' + urllib.parse.urlencode({
            'response_type': 'code', 'client_id': cid, 'scope': 'identify', 'redirect_uri': CALLBACK % 'discord',
            'state': state, 'code_challenge': challenge, 'code_challenge_method': 'S256', 'prompt': 'consent'})
    PENDING[state] = p
    return 200, {'ok': True, 'url': url, 'state': state}


def _lumline_url():
    """The Lumline Worker's https address from cloud.json, or ''."""
    try:
        url = str(json.load(open(os.path.join(HERE, 'cloud.json'), encoding='utf-8')).get('url') or '').rstrip('/')
    except (OSError, ValueError, AttributeError):
        return ''
    if url.startswith('http://127.0.0.1:') and os.environ.get('RLONLINE_TEST_LUMLINE_HTTP') == '1':
        return url                                   # tests only: the local test Worker (wrangler dev)
    return url if url.startswith('https://') else ''


def ticket_login(req):
    """Log in with Steam, no browser: the game's own Steam auth ticket (the DLL got it from Steam) goes to Lumline, which
    checks it with Steam and says which Steam account it is. Then the same as a Steam sign-in (link_login), and the
    Lumline token is kept. The Terms: taken from req (the overlay's tick) or already accepted by this Steam account's
    profile here; if neither, nothing is sent to Lumline and the reply asks for them (need_terms)."""
    ticket, sid = str(req.get('ticket') or ''), str(req.get('steam_id') or '')
    if not re.match(r'^[0-9a-fA-F]{40,4096}$', ticket) or not re.match(r'^7656\d{13}$', sid):
        return 400, {'ok': False, 'message': 'No Steam ticket.'}
    tos = req.get('tos') if req.get('tos') == accounts.TOS_VERSION else None
    attach = accounts.current_key()
    if not tos:
        prof = accounts.steam_profile_terms(sid)                  # this Steam account's profile accepted them already?
        if attach and accounts.terms_ok(attach):
            tos = accounts.TOS_VERSION
        elif prof:
            tos = accounts.TOS_VERSION
        else:
            return 401, {'ok': False, 'need_terms': True, 'message': 'Accept the Terms, then Log in with Steam.'}
    lum = _lumline_url() if not TEST_BASE or os.environ.get('RLONLINE_TEST_LUMLINE_HTTP') == '1' else ''
    if not lum:
        return 503, {'ok': False, 'message': 'Lumline is off.'}
    headers = {'Content-Type': 'application/json'}
    try:
        import cloud
        prof = accounts.profile_of(attach) if attach else None
        tok = cloud._token(prof[0]) if prof else None
        if tok:
            headers['Authorization'] = 'Bearer ' + tok
    except Exception:
        pass
    try:
        r = json.loads(_http(f'{lum}/auth/steam/ticket', json.dumps({'ticket': ticket}).encode(), headers))
    except urllib.error.HTTPError as e:
        try:
            r = json.loads(e.read(4096).decode('utf-8', 'replace'))
        except ValueError:
            r = {}
        return 502 if e.code >= 500 else 401, {'ok': False, 'message': r.get('message') or 'Lumline refused the Steam ticket.'}
    except Exception:
        return 502, {'ok': False, 'message': 'Could not reach Lumline.'}
    got, token = str(r.get('steam_id') or ''), str(r.get('token') or '')
    if got != sid or not re.match(r'^[0-9a-f]{64}$', token):
        return 401, {'ok': False, 'message': 'Steam confirmed a different account than the one running the game.'}
    ok, msg, key = accounts.link_login('steam', sid, str(req.get('name') or ''), req.get('key'), tos, ubi=req.get('ubi'),
                                       attach=attach)
    if ok:
        try:
            import cloud
            prof = accounts.profile_of(key)
            if prof:
                cloud.linked(prof[0], prof[1], prof[2], token)
        except Exception:
            pass
    return (200 if ok else 401), {'ok': ok, 'message': msg}


def _lumline_steam_attach(base, state, attach):
    """POST /auth/steam/attach with the logged-in profile's Lumline token: the Steam sign-in of this state is added to it."""
    try:
        import cloud
        prof = accounts.profile_of(attach)
        tok = cloud._token(prof[0]) if prof else None
    except Exception:
        tok = None
    if not tok:
        return {'ok': True}                      # not on Lumline yet: a plain sign-in, joined here (link_login attach)
    try:
        return json.loads(_http(f'{base}/auth/steam/attach', json.dumps({'state': state}).encode(),
                                {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + tok}))
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read(4096).decode('utf-8', 'replace'))
        except ValueError:
            return {'ok': False}
    except Exception:
        return {'ok': False, 'message': 'Could not reach Lumline.'}


def _lumline_begin(base, state, mode, attach, steam_id=''):
    """POST /auth/discord/begin on the Worker; with the Lumline token of the logged-in profile when Discord is added
    to it. -> the Worker's reply (url, or qr_url / user_code / enter_url), or {'ok': False, 'message'}."""
    headers = {'Content-Type': 'application/json'}
    try:
        import cloud
        prof = accounts.profile_of(attach) if attach else None
        tok = cloud._token(prof[0]) if prof else None
        if tok:
            headers['Authorization'] = 'Bearer ' + tok
    except Exception:
        pass
    try:
        body = {'state': state, 'mode': mode}
        if re.match(r'^7656\d{13}$', steam_id or '') and not attach:
            body['steam_id'] = steam_id          # the game's Steam account: a later Steam sign-in joins this profile
        return json.loads(_http(f'{base}/auth/discord/begin', json.dumps(body).encode(), headers))
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read(4096).decode('utf-8', 'replace'))
        except ValueError:
            return {'ok': False}
    except Exception:
        return {'ok': False, 'message': 'Could not reach Lumline.'}


def _lumline_wait(state, base):
    """Polls the Worker until the Steam sign-in there is done, then logs in here with the SteamID it checked and keeps
    the Lumline token for that profile (cloud.json). Network only in this thread."""
    p = PENDING.get(state)
    while p and p['status'] == 'waiting' and time.time() - p['made'] < WAIT:
        time.sleep(2)
        try:
            r = json.loads(_http(f'{base}/auth/result?state={state}'))
        except Exception:
            continue                                 # Lumline unreachable for a moment: keep waiting
        if not r.get('ok'):
            if r.get('message') and not r.get('pending'):     # refused on Lumline (declined, expired, taken)
                p['status'], p['message'] = 'failed', str(r['message'])[:200]
                return
            continue
        prov = p['provider']
        sid = str(r.get('steam_id' if prov == 'steam' else 'discord_id') or ''); token = str(r.get('token') or '')
        if not re.match(r'^7656\d{13}$' if prov == 'steam' else r'^\d{5,25}$', sid) or not re.match(r'^[0-9a-f]{64}$', token):
            p['status'], p['message'] = 'failed', f'Lumline could not confirm the {prov.title()} sign-in.'
            return
        if prov == 'steam' and p.get('steam_id') and sid != p['steam_id']:
            p['status'], p['message'] = 'failed', 'That Steam account is not the one running the game. Log in to Steam with the account that owns the game.'
            return
        ok, msg, key = accounts.link_login(prov, sid, p['name'], p['key'], p['tos'], ubi=p.get('ubi'), attach=p.get('attach'),
                                           steam_hint=p.pop('steam_hint', None))
        sid = None
        if ok:
            try:
                import cloud
                prof = accounts.profile_of(key)
                if prof:
                    cloud.linked(prof[0], prof[1], prof[2], token)
                    msg += ' You are on Lumline now.'
            except Exception:
                pass
        p['status'], p['message'] = ('done' if ok else 'failed'), msg
        p.pop('key', None); p.pop('steam_id', None); p.pop('ubi', None)
        return
    if p and p['status'] == 'waiting':
        p['status'], p['message'] = 'failed', 'The login took too long. Please try again.'


def result(req):
    p = PENDING.get(str(req.get('state') or ''))
    if not p:
        return 404, {'ok': False, 'status': 'gone', 'message': 'This login has expired. Please try again.'}
    if p['status'] != 'waiting' and time.time() - p['made'] < WAIT * 2:
        PENDING.pop(req['state'], None)
    elif time.time() - p['made'] > WAIT:
        p['status'], p['message'] = 'failed', 'The login took too long. Please try again.'
    return 200, {'ok': p['status'] == 'done', 'status': p['status'], 'message': p['message']}


def _http(url, data=None, headers=None):
    if not (url.startswith('https://') or (TEST_BASE and url.startswith(TEST_BASE)) or
            (url.startswith('http://127.0.0.1:') and os.environ.get('RLONLINE_TEST_LUMLINE_HTTP') == '1')):
        raise ValueError('not https')
    req = urllib.request.Request(url, data=data, headers=dict({'User-Agent': 'RLOnline-server'}, **(headers or {})))
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.read(65536).decode('utf-8', 'replace')


def _steam_id(q, state):
    """Steam's answer, confirmed with Steam itself -> SteamID64, or None."""
    one = lambda k: (q.get(k) or [''])[0]
    claimed = one('openid.claimed_id')
    m = re.match(r'^https://steamcommunity\.com/openid/id/(7656\d{13})$', claimed)
    if (one('openid.mode') != 'id_res' or not m or one('openid.identity') != claimed or
            one('openid.op_endpoint') != STEAM_LOGIN.replace(TEST_BASE or '\0', 'https://steamcommunity.com') or
            one('openid.return_to') != CALLBACK % 'steam' + '?state=' + state):
        return None
    form = {k: v[0] for k, v in q.items() if k.startswith('openid.')}
    form['openid.mode'] = 'check_authentication'
    reply = _http(STEAM_LOGIN, urllib.parse.urlencode(form).encode(),
                  {'Content-Type': 'application/x-www-form-urlencoded'})
    return m.group(1) if re.search(r'(?m)^is_valid:true\s*$', reply) else None


def _discord_id(q, p):
    code = (q.get('code') or [''])[0]
    cid = discord_client_id()
    if not code or not cid:
        return None
    tok = json.loads(_http(DISCORD_WEB + '/api/oauth2/token', urllib.parse.urlencode({
        'grant_type': 'authorization_code', 'code': code, 'redirect_uri': CALLBACK % 'discord', 'client_id': cid,
        'code_verifier': p['verifier']}).encode(), {'Content-Type': 'application/x-www-form-urlencoded'}))
    return _discord_user(tok.get('access_token'), cid)


def _discord_user(access, cid):
    """Discord user id behind an access token, if the token is for our application; the token is then forgotten."""
    if not access:
        return None
    me = json.loads(_http(DISCORD_WEB + '/api/oauth2/@me', headers={'Authorization': 'Bearer ' + access}))
    access = None
    if str((me.get('application') or {}).get('id')) != cid:
        return None
    uid = str((me.get('user') or {}).get('id') or '')
    return uid if re.match(r'^\d{5,25}$', uid) else None


def _http_err(url, data):
    """POST form; -> (status, json reply) also for 4xx answers (the device flow answers 'pending' with 400)."""
    try:
        return 200, json.loads(_http(url, data, {'Content-Type': 'application/x-www-form-urlencoded'}))
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read(16384).decode('utf-8', 'replace'))
        except ValueError:
            return e.code, {}


def device_start(req):
    """QR code / code for another device (Discord's device sign-in). -> (status, reply with qr_url, user_code, state).
    No secret is sent (public client): if Discord wants one, the reply says this is not available."""
    _drop_old()
    if req.get('tos') != accounts.TOS_VERSION:
        return 400, {'ok': False, 'message': 'Please accept the Terms first.'}
    if GAME_STEAM_ONLY and not re.match(r'^7656\d{13}$', str(req.get('steam_id') or '')):
        return 400, {'ok': False, 'message': 'Online needs the Steam version of the game, on a Steam account that owns it.'}
    attach = accounts.current_key()
    lum = _lumline_url() if not TEST_BASE or os.environ.get('RLONLINE_TEST_LUMLINE_HTTP') == '1' else ''
    if lum:                                      # the QR code sign-in runs on Lumline; this server waits for it
        if len(PENDING) > 20:
            return 429, {'ok': False, 'message': 'Too many logins at once. Try again in a few minutes.'}
        state = secrets.token_hex(16)
        r = _lumline_begin(lum, state, 'device', attach, str(req.get('steam_id') or ''))
        if not r.get('ok') or not str(r.get('qr_url') or '').startswith(lum + '/'):      # a link to Lumline (Worker)
            return 502, {'ok': False, 'message': r.get('message') or 'Discord did not allow a QR code login for this game.'}
        PENDING[state] = {'provider': 'discord', 'name': str(req.get('name') or ''), 'key': req.get('key'), 'tos': req.get('tos'),
                          'ubi': req.get('ubi'), 'made': time.time(), 'status': 'waiting', 'lumline': True, 'attach': attach,
                          'message': 'Scan the QR code with your phone and sign in to Discord there.'}
        threading.Thread(target=_lumline_wait, args=(state, lum), daemon=True).start()
        return 200, {'ok': True, 'state': state, 'qr_url': r['qr_url'], 'user_code': str(r.get('user_code') or ''),
                     'enter_url': str(r.get('enter_url') or 'https://discord.com/activate'), 'expires_in': int(r.get('expires_in') or 300)}
    cid = discord_client_id()
    if not cid:
        return 400, {'ok': False, 'message': 'Discord login is not set up in this version yet.'}
    if len(PENDING) > 20:
        return 429, {'ok': False, 'message': 'Too many logins at once. Try again in a few minutes.'}
    try:
        st, r = _http_err(DISCORD_WEB + '/api/v10/oauth2/device/authorize',
                          urllib.parse.urlencode({'client_id': cid, 'scope': 'identify'}).encode())
    except Exception:
        return 502, {'ok': False, 'message': 'Could not reach Discord.'}
    code, user_code = r.get('device_code'), str(r.get('user_code') or '')
    qr = str(r.get('verification_uri_complete') or '')
    if st != 200 or not code or not re.match(r'^[A-Za-z0-9-]{4,16}$', user_code) or not qr.startswith(
            ('https://discord.com/', TEST_BASE or 'https://discord.com/')):
        return 502, {'ok': False, 'message': 'Discord did not allow a QR code login for this game.'}
    state = secrets.token_urlsafe(24)
    hint = str(req.get('steam_id') or '')
    p = {'provider': 'discord', 'name': str(req.get('name') or ''), 'key': req.get('key'), 'tos': req.get('tos'), 'attach': attach,
         'steam_hint': hint if re.match(r'^7656\d{13}$', hint) else None,
         'ubi': req.get('ubi'), 'made': time.time(), 'status': 'waiting', 'message': 'Scan the QR code with your phone and allow the login.'}
    PENDING[state] = p
    wait = min(int(r.get('expires_in') or 300), WAIT)
    threading.Thread(target=_device_poll, args=(p, code, cid, max(int(r.get('interval') or 5), 2), wait), daemon=True).start()
    return 200, {'ok': True, 'state': state, 'qr_url': qr, 'user_code': user_code,
                 'enter_url': str(r.get('verification_uri') or 'https://discord.com/activate'), 'expires_in': wait}


def _device_poll(p, device_code, cid, interval, wait):
    end = time.time() + wait
    try:
        while time.time() < end and p['status'] == 'waiting':
            time.sleep(interval)
            st, r = _http_err(DISCORD_WEB + '/api/v10/oauth2/token', urllib.parse.urlencode({
                'grant_type': 'urn:ietf:params:oauth:grant-type:device_code', 'device_code': device_code,
                'client_id': cid}).encode())
            err = r.get('error')
            if st == 200 and r.get('access_token'):
                uid = _discord_user(r['access_token'], cid)
                r = None
                if not uid:
                    p['status'], p['message'] = 'failed', 'The login could not be confirmed.'
                    break
                ok, msg, _ = accounts.link_login('discord', uid, p['name'], p['key'], p['tos'], ubi=p.get('ubi'), attach=p.get('attach'),
                                                 steam_hint=p.pop('steam_hint', None))
                p['status'], p['message'] = ('done' if ok else 'failed'), msg
                break
            if err == 'slow_down':
                interval += 5
            elif err in ('access_denied', 'expired_token') or (st != 400 and st != 200):
                p['status'], p['message'] = 'failed', ('The login was declined.' if err == 'access_denied'
                                                       else 'The QR code login did not work. Please try again.')
                break
        else:
            if p['status'] == 'waiting':
                p['status'], p['message'] = 'failed', 'The QR code expired. Please try again.'
    except Exception:
        p['status'], p['message'] = 'failed', 'Could not reach Discord to confirm the login.'
    p.pop('key', None)


def cancel(req):
    p = PENDING.get(str(req.get('state') or ''))
    if p and p['status'] == 'waiting':
        p['status'], p['message'] = 'failed', 'Login cancelled.'
    return 200, {'ok': True}


def callback(provider, query):
    """Browser came back from Steam / Discord. Blocking (network): run it in a thread. -> HTML page for the browser."""
    q = urllib.parse.parse_qs(query, keep_blank_values=True)
    state = (q.get('state') or [''])[0]
    p = PENDING.get(state)
    if not p or p['provider'] != provider or p['status'] != 'waiting' or time.time() - p['made'] > WAIT:
        return page('This login link is not valid any more. Start the login again in the game (F1).')
    p['status'] = 'checking'
    try:
        if (q.get('error') or [''])[0]:
            ext = None
        else:
            ext = _steam_id(q, state) if provider == 'steam' else _discord_id(q, p)
    except Exception as e:                   # network trouble: no detail (could hold a code) in the message
        ext, why = None, type(e).__name__
    else:
        why = ''
    if not ext:
        p['status'], p['message'] = 'failed', ('Could not reach ' + provider.title() + ' to confirm the login.' if why
                                               else 'The login was cancelled or could not be confirmed.')
        return page(p['message'] + ' You can close this page and try again in the game.')
    if provider == 'steam' and p.get('steam_id') and ext != p['steam_id']:
        p['status'], p['message'] = 'failed', 'That Steam account is not the one running the game. Log in to Steam with the account that owns the game.'
        p.pop('steam_id', None)
        return page(p['message'])
    ok, msg, _ = accounts.link_login(provider, ext, p['name'], p['key'], p['tos'], ubi=p.get('ubi'), attach=p.get('attach'),
                                     steam_hint=p.pop('steam_hint', None))
    p['status'], p['message'] = ('done' if ok else 'failed'), msg
    p.pop('verifier', None); p.pop('key', None); p.pop('steam_id', None); p.pop('ubi', None)
    return page(msg + (' You can close this page and go back to the game.' if ok else ''))


def page(text):
    t = text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    return ('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Lumline</title>'
            '<meta name="referrer" content="no-referrer"></head><body style="font-family:sans-serif;background:#1d2330;'
            'color:#eee;display:flex;align-items:center;justify-content:center;height:90vh"><div style="max-width:32em">'
            f'<h2>Lumline</h2><p>{t}</p></div></body></html>')
