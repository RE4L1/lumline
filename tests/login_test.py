"""Automatic login, end to end, on a throwaway copy of the server (ports 69/443/8080/22650/22651 must be free: no game running).

    python -I tests/login_test.py

Uses tests/playerkey/playerkey_test.exe (the DLL's key code) with a throwaway LOCALAPPDATA and USERPROFILE. Needs no real profile or key.
"""
import hashlib, base64, http.server as hs, json, os, re, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
EXE = os.path.join(HERE, 'playerkey', 'playerkey_test.exe')
FAILS = []


def check(name, ok, detail=''):
    print(('ok    ' if ok else 'FAIL  ') + name + (f'  ({detail})' if detail and not ok else ''))
    if not ok:
        FAILS.append(name)


PROOF_PATHS = ('/api/login/auto', '/api/auth/start', '/api/auth/device')


def with_proof(body):
    """Answer the server's challenge like the DLL does (integrity.py / version_proxy/integrity.cpp)."""
    import hashlib, hmac
    secret = bytes.fromhex(open(os.path.join(SRC, 'client_secret.txt')).read().strip())
    nonce = json.loads(get('/api/challenge')[1])['nonce']
    proof = hmac.new(secret, f'rlo1|{nonce}|{body.get("key") or ""}'.encode(), hashlib.sha256).hexdigest()
    return dict(body, nonce=nonce, proof=proof)


def http(path, body, hdr=True, split=False, timeout=10, proof=True):
    if proof and hdr and path in PROOF_PATHS and isinstance(body, dict) and 'nonce' not in body:
        body = with_proof(body)
    b = body if isinstance(body, bytes) else json.dumps(body).encode()
    head = (f'POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n' + ('X-RLOnline: 1\r\n' if hdr else '') +
            f'Content-Length: {len(b)}\r\n\r\n').encode()
    s = socket.create_connection(('127.0.0.1', 69), timeout=timeout)
    if split:                                    # header and body in separate packets
        s.sendall(head); time.sleep(0.3); s.sendall(b)
    else:
        s.sendall(head + b)
    out = b''
    while True:
        d = s.recv(65536)
        if not d:
            break
        out += d
    s.close()
    return int(out.split(b' ')[1]), out.partition(b'\r\n\r\n')[2]


CID = '123456789012345678'
STEAM_ID = '76561190000000001'
FAKE = 'http://127.0.0.1:8099'


class FakeProviders(threading.Thread):
    """Stand-in for steamcommunity.com (OpenID check_authentication) and discord.com (token, @me)."""
    def __init__(self):
        super().__init__(daemon=True)
        me = self
        self.checks, self.challenge, self.verifier_ok, self.app, self.last_verifier = 0, '', False, CID, None
        self.device, self.device_polls, self.device_secret_sent = 'pending', 0, False

        class H(hs.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, body, ctype='text/plain', status=200):
                b = body.encode(); self.send_response(status); self.send_header('Content-Type', ctype)
                self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)

            def do_POST(self):
                form = urllib.parse.parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
                if self.path == '/api/v10/oauth2/device/authorize':
                    me.device_secret_sent = me.device_secret_sent or 'client_secret' in form or 'Authorization' in self.headers
                    ok = form.get('client_id') == [CID] and form.get('scope') == ['identify']
                    self.reply(json.dumps({'device_code': 'dev-1', 'user_code': 'ABCD-EFGH', 'verification_uri': 'https://discord.com/activate',
                                           'verification_uri_complete': 'https://discord.com/activate?user_code=ABCD-EFGH',
                                           'expires_in': 300, 'interval': 1} if ok else {'error': 'invalid_client'}),
                               'application/json', 200 if ok else 401)
                elif self.path == '/api/v10/oauth2/token':
                    me.device_polls += 1
                    me.device_secret_sent = me.device_secret_sent or 'client_secret' in form or 'Authorization' in self.headers
                    good = form.get('grant_type') == ['urn:ietf:params:oauth:grant-type:device_code'] and form.get('device_code') == ['dev-1']
                    if good and me.device == 'approved' and me.device_polls >= 2:
                        self.reply(json.dumps({'access_token': 'tok', 'token_type': 'Bearer'}), 'application/json')
                    else:
                        err = 'access_denied' if me.device == 'denied' else 'authorization_pending'
                        self.reply(json.dumps({'error': err}), 'application/json', 400)
                elif self.path == '/openid/login':
                    me.checks += 1
                    ok = form.get('openid.mode') == ['check_authentication'] and form.get('openid.sig') == ['good']
                    self.reply('ns:http://specs.openid.net/auth/2.0\nis_valid:%s\n' % ('true' if ok else 'false'))
                elif self.path == '/api/oauth2/token':
                    v = form.get('code_verifier', [''])[0]; me.last_verifier = v
                    good = (form.get('code') == ['good'] and form.get('client_id') == [CID] and 'client_secret' not in form and
                            base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b'=').decode() == me.challenge)
                    me.verifier_ok = me.verifier_ok or good
                    self.reply(json.dumps({'access_token': 'tok', 'token_type': 'Bearer'} if good else {'error': 'invalid_grant'}),
                               'application/json')

            def do_GET(self):
                if self.path == '/api/oauth2/@me' and self.headers.get('Authorization') == 'Bearer tok':
                    self.reply(json.dumps({'application': {'id': me.app}, 'scopes': ['identify'],
                                           'user': {'id': '80351110224678912', 'username': 'x'}}), 'application/json')
                else:
                    self.send_response(401); self.end_headers()
        self.srv = hs.HTTPServer(('127.0.0.1', 8099), H)

    def run(self):
        self.srv.serve_forever()

    def shutdown(self):
        self.srv.shutdown()


def start_server(d, extra):
    p = subprocess.Popen([sys.executable, '-I', os.path.join(d, 'logger.py'), '--local'] + extra, cwd=d,
                         env=dict(os.environ, RLONLINE_TEST_AUTH_BASE=FAKE), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            socket.create_connection(('127.0.0.1', 69), timeout=1).close(); break
        except OSError:
            time.sleep(0.1)
    return p


def background(fn):
    t = threading.Thread(target=lambda: setattr(t, 'result', fn()), daemon=True)
    t.result = None; t.start()
    return t


def get(path, port=69):
    s = socket.create_connection(('127.0.0.1', port), timeout=10)
    s.sendall(f'GET {path} HTTP/1.1\r\nHost: x\r\nX-RLOnline: 1\r\n\r\n'.encode())
    out = b''
    while (d := s.recv(65536)):
        out += d
    s.close()
    return int(out.split(b' ')[1]), out.partition(b'\r\n\r\n')[2]


def browser(provider, query):
    """The player's browser coming back from Steam / Discord."""
    return get(f'/auth/{provider}/callback?{query}', port=47069)[1]   # browsers refuse port 69 (ERR_UNSAFE_PORT)


def result(state):
    for _ in range(40):
        r = json.loads(http('/api/auth/result', {'state': state})[1])
        if r.get('status') not in ('waiting', 'checking'):
            return r
        time.sleep(0.1)
    return r


def steam_start(key, tos):
    st, out = http('/api/auth/start', {'provider': 'steam', 'name': '3DM', 'key': key, 'tos': tos})
    q = urllib.parse.parse_qs(urllib.parse.urlparse(json.loads(out)['url']).query)
    back = q['openid.return_to'][0]
    return urllib.parse.parse_qs(urllib.parse.urlparse(back).query)['state'][0], back


def steam_answer(state, back, sig='good', claimed='https://steamcommunity.com/openid/id/' + STEAM_ID):
    return urllib.parse.urlencode({'state': state, 'openid.ns': 'http://specs.openid.net/auth/2.0', 'openid.mode': 'id_res',
                                   'openid.op_endpoint': 'https://steamcommunity.com/openid/login', 'openid.claimed_id': claimed,
                                   'openid.identity': claimed, 'openid.return_to': back, 'openid.response_nonce': 'n',
                                   'openid.assoc_handle': '1234567890', 'openid.signed': 'signed,op_endpoint,claimed_id,identity,return_to,response_nonce,assoc_handle',
                                   'openid.sig': sig})


def key_of(env):
    r = subprocess.run([EXE], env=env, capture_output=True, text=True)
    return r.stdout.split()[1] if r.stdout.startswith('1 ') else '', r.stderr


def spool(box, acc, game, when):
    d = os.path.join(box, 'Ubisoft Game Launcher', 'spool', acc); os.makedirs(d, exist_ok=True)
    p = os.path.join(d, game + '.spool'); open(p, 'w').close(); os.utime(p, (when, when))


def main():
    with socket.socket() as s:                   # never talk to a real server that is still running
        if s.connect_ex(('127.0.0.1', 69)) == 0:
            sys.exit('port 69 is in use (game or server running, or closed less than 15 s ago): not testing')
    box = tempfile.mkdtemp(prefix='rl_login_')
    srv = None
    try:
        # ---- the DLL's key: random per PC, nothing to do with the Ubisoft account ----
        uc = os.path.join(box, 'connect'); os.makedirs(os.path.join(uc, 'logs'))
        home = os.path.join(box, 'user'); os.mkdir(home)        # never the real user folder: the key lives in <it>\\.rl-server
        env = dict(os.environ, LOCALAPPDATA=box, USERPROFILE=home, RLONLINE_TEST_CONNECT=uc)
        A, B = '11111111-aaaa-4bbb-8ccc-222222222222', '33333333-AAAA-4bbb-8ccc-444444444444'
        os.makedirs(os.path.join(box, 'RLOnline')); open(os.path.join(box, 'RLOnline', 'account.bin'), 'wb').write(b'old')
        k0, e1 = key_of(env)
        k0b, e2 = key_of(env)
        check('key: made once, same after a restart', k0 and k0 == k0b and 'made' in e1 and 'loaded' in e2)
        check('key: old remembered Ubisoft account id removed', not os.path.exists(os.path.join(box, 'RLOnline', 'account.bin')) and 'removed' in e1)
        kf = os.path.join(home, '.rl-server', 'player.key')
        check('key: file is encrypted', len(open(kf, 'rb').read()) > 100)
        open(os.path.join(uc, 'logs', 'launcher_log.txt'), 'w').write(
            f'[ 1]  2026-12-16 19:55:17  [ 2]  INFO  AccountStartupLogin.cpp (321)      User: {A}\n')
        spool(box, B, '418', 9000)
        check('key: a Ubisoft account on the PC does not change it', key_of(env)[0] == k0 and key_of(dict(env, RLONLINE_TEST_FROM_CONNECT='1'))[0] == k0)
        kp2 = key_of(dict(env, RLONLINE_TEST_SAVE_NAME='Player2'))[0]
        check('key: another save profile on the same Windows account -> another key', kp2 and kp2 != k0)
        check('key: save name in other letter case -> same key', key_of(dict(env, RLONLINE_TEST_SAVE_NAME='3dm'))[0] == k0)
        r = subprocess.run([EXE], env=dict(env, RLONLINE_TEST_SAVE_NAME='-'), capture_output=True, text=True)
        check('key: no save profile yet -> no key', r.stdout.startswith('0'))
        # moving from the old places (until 2026-12-22): %LOCALAPPDATA%\\RLOnline\\player.key and %LOCALAPPDATA%\\_rl-server
        la2, home2 = os.path.join(box, 'la2'), os.path.join(box, 'home2')
        os.makedirs(os.path.join(la2, 'RLOnline')); os.makedirs(os.path.join(la2, '_rl-server', 'profiles')); os.mkdir(home2)
        shutil.copy(kf, os.path.join(la2, 'RLOnline', 'player.key'))
        open(os.path.join(la2, '_rl-server', 'accounts.json'), 'w').write('{}')
        km, em = key_of(dict(env, LOCALAPPDATA=la2, USERPROFILE=home2))
        check('move: old key moved into .rl-server, same key', km == k0 and os.path.exists(os.path.join(home2, '.rl-server', 'player.key'))
              and not os.path.exists(os.path.join(la2, 'RLOnline')), em)
        check('move: old server folder moved whole into .rl-server', os.path.exists(os.path.join(home2, '.rl-server', 'accounts.json'))
              and os.path.isdir(os.path.join(home2, '.rl-server', 'profiles')) and not os.path.exists(os.path.join(la2, '_rl-server')), em)
        la3, home3 = os.path.join(box, 'la3'), os.path.join(box, 'home3')
        os.makedirs(os.path.join(la3, '_rl-server')); os.makedirs(os.path.join(home3, '.rl-server'))
        open(os.path.join(la3, '_rl-server', 'accounts.json'), 'w').write('{}')
        key_of(dict(env, LOCALAPPDATA=la3, USERPROFILE=home3))
        check('move: into an existing .rl-server entry by entry', os.path.exists(os.path.join(home3, '.rl-server', 'accounts.json'))
              and not os.path.exists(os.path.join(la3, '_rl-server')) and not os.path.exists(os.path.join(la3, '_rl-server.moving')))
        st1 = dict(env, RLONLINE_TEST_BUILD='steam', RLONLINE_TEST_STEAM_ID='76561190000000011')
        ks1 = key_of(st1)[0]
        ks2 = key_of(dict(st1, RLONLINE_TEST_STEAM_ID='76561190000000022'))[0]
        check('key: Steam exe -> one key per Steam account', ks1 and ks2 and ks1 != ks2 and ks1 != k0)
        check('key: Steam exe -> the save name does not change it', key_of(dict(st1, RLONLINE_TEST_SAVE_NAME='Player2'))[0] == ks1)
        r = subprocess.run([EXE], env=dict(env, RLONLINE_TEST_BUILD='steam'), capture_output=True, text=True, timeout=60)
        check('key: Steam exe without a signed-in Steam account -> no key', r.stdout.startswith('0'))
        pc2 = os.path.join(box, 'pc2'); os.mkdir(pc2); spool(pc2, A, '418', 5)
        k2 = key_of(dict(env, LOCALAPPDATA=pc2, USERPROFILE=pc2))[0]
        check('key: another PC (same Ubisoft account) gets its own key', k2 and k2 != k0)
        open(kf, 'wb').write(b'damaged')
        c, e3 = key_of(env)
        check('key: damaged file -> new key, old file kept', c and c != k0 and os.path.exists(kf + '.old'), e3)
        a = [k0, c, k2]
        check('key: right form', all(re.match(r'^RLK-[A-Z2-7]{26}$', k) for k in a))
        check('key: no Ubisoft account id or key logged', not any(i in (e1 + e2 + e3).lower() for i in (A, B.lower(), k0.lower())))

        # ---- the server, with a stand-in for Steam and Discord ----
        d = os.path.join(box, 'srv'); os.mkdir(d)
        for f in ('logger.py', 'rdv.py', 'accounts.py', 'auth.py', 'integrity.py', 'client_secret.txt', 'prudp.py', 'room.py',
                  'lockstep.py', 'rival_anchors.json', 'rival_scores.json'):
            shutil.copy(os.path.join(SRC, f), d)
        json.dump({'discord_client_id': CID}, open(os.path.join(d, 'server.json'), 'w'))
        fake = FakeProviders(); fake.start()
        sys.path.insert(0, d)
        import accounts
        accounts.create('3DM', 'old-password')           # existing profile, like a player who used the old overlay
        x = accounts._load(); x['profiles']['3dm']['keys'] = ['0' * 64]; x.pop('key_scheme'); accounts._save(x)
        check('server: keys from the old Ubisoft-id scheme are dropped once', 'keys' not in accounts._load()['profiles']['3dm']
              and accounts._load()['key_scheme'] == accounts.KEY_SCHEME)
        x = accounts._load(); x['session'] = {'name': '3dm', 'token': 'x'}; accounts._save(x)
        srv = start_server(d, [])
        db = lambda: json.load(open(os.path.join(d, 'accounts.json'), encoding='utf-8'))
        url = '/steam/PublicSignupService.svc/REST/LogInAndGet'
        game = lambda n, k: {'userName': n, 'password': k, 'genomeId': 'x'}
        tos = json.loads(get('/api/status')[1])['tos']
        waiting = background(lambda: http(url, game('3DM', a[0]), hdr=False, timeout=90))
        time.sleep(1)
        check('no Steam / Discord login yet: the game waits, nobody logged in', waiting.is_alive() and json.loads(get('/api/status')[1])['user'] is None)
        check('no login yet: the overlay\'s key login is refused', http('/api/login/auto', {'name': '3DM', 'key': a[0]})[0] == 401)
        check('password logins are gone', all(http(p, {'name': '3DM', 'password': 'old-password'})[0] == 410
              for p in ('/api/login', '/api/login/remembered', '/api/profile')))
        st, out = http('/api/auth/start', {'provider': 'steam', 'name': '3DM', 'key': a[0], 'tos': ''})
        check('login without accepting the Terms is refused', st == 400 and b'Terms' in out)
        check('unknown login kind refused', http('/api/auth/start', {'provider': 'x', 'tos': tos})[0] == 400)
        check('auth start needs our header', http('/api/auth/start', {'provider': 'steam', 'tos': tos}, hdr=False)[0] == 403)
        check('sign-in port 47069 answers nothing but sign-in answers', get('/api/status', port=47069)[0] == 404)
        # challenge check (integrity.py): no answer, a wrong one, a reused one, one for another key
        body = {'provider': 'steam', 'name': '3DM', 'key': a[0], 'tos': tos}
        check('login without the challenge answer refused', http('/api/auth/start', body, proof=False)[0] == 403)
        check('wrong challenge answer refused', http('/api/auth/start', dict(body, nonce='00' * 16, proof='11' * 32))[0] == 403)
        good = with_proof(body)
        http('/api/auth/start', good)
        check('a challenge works only once', http('/api/auth/start', good)[0] == 403)
        other = with_proof(dict(body, key=a[1]))
        check('an answer for another key refused', http('/api/auth/start', dict(body, nonce=other['nonce'], proof=other['proof']))[0] == 403)
        check('key login without the answer refused', http('/api/login/auto', {'name': '3DM', 'key': a[0]}, proof=False)[0] == 403)
        check('QR login without the answer refused', http('/api/auth/device', {'name': 'X', 'key': a[0], 'tos': tos}, proof=False)[0] == 403)

        # Steam: forged answers first
        state, back = steam_start(a[0], tos)
        check('steam: forged answer refused by Steam', b'could not be confirmed' in browser('steam', steam_answer(state, back, sig='bad'))
              and result(state)['status'] == 'failed' and json.loads(get('/api/status')[1])['user'] is None)
        state, back = steam_start(a[0], tos)
        page = browser('steam', steam_answer(state, back, claimed='https://evil.example/openid/id/76561190000000001'))
        check('steam: answer for another site refused', b'could not be confirmed' in page and fake.checks == 1)
        state, back = steam_start(a[0], tos)
        check('steam: wrong state refused', b'not valid' in browser('steam', steam_answer('nope', back)))
        page = browser('steam', steam_answer(state, back))
        r = result(state)
        check('steam: login confirmed by Steam -> old 3DM profile linked', r['status'] == 'done' and list(db()['profiles']) == ['3dm']
              and json.loads(get('/api/status')[1])['user'] == '3DM' and b'linked' in page, (r, page[-200:]))
        waiting.join(10)
        check('the waiting game logs in as soon as the Steam login is done', waiting.result and waiting.result[0] == 200, waiting.result)
        check('steam: same link cannot be used twice', b'not valid' in browser('steam', steam_answer(state, back)))
        p3 = db()['profiles']['3dm']
        check('only hashes of the Steam id and key are kept', len(p3['links']) == 1 and STEAM_ID not in json.dumps(db())
              and a[0] not in json.dumps(db()) and p3['tos'] == tos)
        st, out = http(url, game('3DM', a[0]), hdr=False)
        check('later starts: the game logs in with the PC key', st == 200 and b'Token' in out)
        st, out = http(url, game('SteamName', a[0]), hdr=False)
        check('other save name, same key: same profile', st == 200 and list(db()['profiles']) == ['3dm'])
        st, _ = http('/api/login/auto', {'name': '3DM', 'key': a[0]})
        check('overlay key login works after the Steam login', st == 200)
        st, _ = http('/api/login/auto', {'name': 'Someone', 'key': a[2]})
        check('another person at this PC (unlinked key): refused and the previous player is logged out',
              st == 401 and json.loads(get('/api/status')[1])['user'] is None)
        st, _ = http('/api/login/auto', {'name': '3DM', 'key': a[0]})
        check('the first player logs in again by key', st == 200)

        # Discord: second player on this PC
        st, out = http('/api/auth/start', {'provider': 'discord', 'name': 'Newbie', 'key': a[2], 'tos': tos})
        q = urllib.parse.parse_qs(urllib.parse.urlparse(json.loads(out)['url']).query)
        state = q['state'][0]
        check('discord: asks only for identify, with PKCE', q['scope'] == ['identify'] and q['code_challenge_method'] == ['S256']
              and q['client_id'] == [CID] and 'client_secret' not in out.decode())
        fake.challenge = q['code_challenge'][0]
        x = db(); x['session'] = None; open(os.path.join(d, 'accounts.json'), 'w').write(json.dumps(x))
        browser('discord', urllib.parse.urlencode({'state': state, 'code': 'good'}))
        r = result(state)
        check('discord: code exchanged with PKCE, no secret -> new profile', r['status'] == 'done' and 'newbie' in db()['profiles']
              and fake.verifier_ok and json.loads(get('/api/status')[1])['user'] == 'Newbie', r)
        st, out = http('/api/auth/start', {'provider': 'discord', 'name': 'X', 'key': a[1], 'tos': tos})
        s2 = json.loads(out)['state']; fake.challenge = 'other'
        browser('discord', urllib.parse.urlencode({'state': s2, 'code': 'good'}))
        check('discord: wrong PKCE verifier refused', result(s2)['status'] == 'failed' and 'x' not in db()['profiles'])
        st, out = http('/api/auth/start', {'provider': 'discord', 'name': 'X', 'key': a[1], 'tos': tos})
        s3 = json.loads(out)['state']
        browser('discord', urllib.parse.urlencode({'state': s3, 'error': 'access_denied'}))
        check('discord: cancelled in the browser', result(s3)['status'] == 'failed')
        st, out = http('/api/auth/start', {'provider': 'discord', 'name': 'X', 'key': a[1], 'tos': tos})
        s4 = json.loads(out)['state']; fake.challenge = json.loads(out)['url'].split('code_challenge=')[1].split('&')[0]; fake.app = '999999'
        browser('discord', urllib.parse.urlencode({'state': s4, 'code': 'good'}))
        check('discord: token of another application refused', result(s4)['status'] == 'failed')
        fake.app = CID

        # QR code: Discord's device sign-in on another device
        st, out = http('/api/auth/device', {'name': 'Newbie', 'key': a[2], 'tos': ''})
        check('QR: Terms must be accepted first', st == 400 and b'Terms' in out)
        fake.device, fake.device_polls = 'approved', 0
        x = db(); x['session'] = None; open(os.path.join(d, 'accounts.json'), 'w').write(json.dumps(x))
        st, out = http('/api/auth/device', {'name': 'Newbie', 'key': a[2], 'tos': tos})
        rep = json.loads(out)
        check('QR: code and QR link from Discord, no secret sent', st == 200 and rep['user_code'] == 'ABCD-EFGH'
              and rep['qr_url'].startswith('https://discord.com/activate') and not fake.device_secret_sent, out)
        t = time.time(); r = {'status': 'waiting'}
        while time.time() - t < 20 and r['status'] in ('waiting', 'checking'):
            time.sleep(0.5); r = json.loads(http('/api/auth/result', {'state': rep['state']})[1])
        check('QR: waits while pending, then logs in after approval on the phone', r['status'] == 'done' and fake.device_polls >= 2
              and json.loads(get('/api/status')[1])['user'] == 'Newbie' and len(db()['profiles']) == 2, (r, fake.device_polls))
        fake.device, fake.device_polls = 'denied', 0
        rep = json.loads(http('/api/auth/device', {'name': 'X', 'key': a[1], 'tos': tos})[1])
        t = time.time(); r = {'status': 'waiting'}
        while time.time() - t < 20 and r['status'] == 'waiting':
            time.sleep(0.5); r = json.loads(http('/api/auth/result', {'state': rep['state']})[1])
        check('QR: declined on the phone', r['status'] == 'failed' and 'declined' in r['message'] and 'x' not in db()['profiles'], r)
        fake.device = 'pending'
        rep = json.loads(http('/api/auth/device', {'name': 'X', 'key': a[1], 'tos': tos})[1])
        http('/api/auth/cancel', {'state': rep['state']})
        check('QR: cancel in the game', json.loads(http('/api/auth/result', {'state': rep['state']})[1])['status'] == 'failed')

        # Terms change -> asked again
        x = db(); x['profiles']['3dm']['tos'] = '2000-01-01'; x['session'] = None; open(os.path.join(d, 'accounts.json'), 'w').write(json.dumps(x))
        st, out = http('/api/login/auto', {'name': '3DM', 'key': a[0]})
        check('new Terms version: key login asks to accept again', st == 401 and b'changed' in out)
        waiting = background(lambda: http(url, game('3DM', a[0]), hdr=False, timeout=90))
        time.sleep(1)
        check('new Terms version: the game waits, not logged in', waiting.is_alive() and json.loads(get('/api/status')[1])['user'] is None)
        state, back = steam_start(a[0], tos); browser('steam', steam_answer(state, back))
        waiting.join(10)
        check('accepting again logs in, no new profile', result(state)['status'] == 'done' and len(db()['profiles']) == 2
              and db()['profiles']['3dm']['tos'] == tos)
        log = open(os.path.join(d, 'capture.log'), encoding='utf-8').read() + json.dumps(db())
        check('no key, password, Steam id, code or verifier in log or accounts.json',
              not any(k in log for k in (*a, 'old-password', STEAM_ID, 'code=good', 'openid.sig', fake.last_verifier or 'zz')))
        st, _ = http(url, b'not json', hdr=False)
        check('broken body does no harm', st in (200, 401))

        # ---- Delete Account (Newbie, logged in on this PC) ----
        x = db(); x['session'] = {'name': 'newbie', 'token': 't'}; x['profiles']['3dm']['friends'] = ['newbie']
        x['profiles']['newbie']['friends'] = ['3dm']; open(os.path.join(d, 'accounts.json'), 'w').write(json.dumps(x))
        gd = os.path.join(d, 'ghosts'); os.makedirs(gd, exist_ok=True)
        npid, opid = x['profiles']['newbie']['pid'], x['profiles']['3dm']['pid']
        json.dump({'5': [{'id': 11, 'score': 1, 'pid': npid}, {'id': 12, 'score': 2, 'pid': opid}]}, open(os.path.join(gd, 'index.json'), 'w'))
        for g in (11, 12):
            open(os.path.join(gd, f'{g}.ghost'), 'wb').write(b'g')
        check('delete: wrong name refused', http('/api/account/delete', {'name': '3DM'})[0] == 400 and 'newbie' in db()['profiles'])
        check('delete: needs our header', http('/api/account/delete', {'name': 'Newbie'}, hdr=False)[0] == 403)
        st, out = http('/api/account/delete', {'name': 'Newbie'})
        x = db()
        check('delete: profile, folder, friend links and ghosts gone; others kept', st == 200 and 'newbie' not in x['profiles']
              and x['session'] is None and not os.path.exists(os.path.join(d, 'profiles', 'newbie'))
              and x['profiles']['3dm'].get('friends') == [] and not os.path.exists(os.path.join(gd, '11.ghost'))
              and os.path.exists(os.path.join(gd, '12.ghost')) and os.path.isdir(os.path.join(d, 'profiles', '3dm')), (st, out))
        check('delete: nothing to delete when logged out', http('/api/account/delete', {'name': 'Newbie'})[0] == 400)

        # ---- publishing build: --accounts-only ----
        srv.kill(); srv.wait()
        srv = start_server(d, ['--accounts-only'])
        check('accounts-only: last session is closed at start', db()['session'] is None)
        for pw in ('offline', '3DM', ''):
            st, out = http(url, game('3DM', pw), hdr=False)
            check(f'accounts-only: emulated Uplay refused ({pw or "empty"})', st == 401 and db()['session'] is None)
        st, out = http(url, game('3DM', a[0]), hdr=False)
        check('accounts-only: real account with a linked key logs in', st == 200 and db()['session']['name'] == '3dm')

        # publishing build: Link Steam only for the Steam account that runs the game (version.dll sends its SteamID)
        st, out = http('/api/auth/start', {'provider': 'steam', 'name': '3DM', 'key': a[0], 'tos': tos})
        check('accounts-only: Steam link without the game\'s Steam account refused', st == 400 and b'Steam version' in out, (st, out))
        st, out = http('/api/auth/start', {'provider': 'steam', 'name': '3DM', 'key': a[0], 'tos': tos, 'steam_id': '76561190000000999'})
        q = urllib.parse.parse_qs(urllib.parse.urlparse(json.loads(out)['url']).query); back = q['openid.return_to'][0]
        state = urllib.parse.parse_qs(urllib.parse.urlparse(back).query)['state'][0]
        page = browser('steam', steam_answer(state, back))
        check('accounts-only: another Steam account than the game\'s is refused', result(state)['status'] == 'failed' and b'not the one' in page)
        st, out = http('/api/auth/start', {'provider': 'steam', 'name': '3DM', 'key': a[0], 'tos': tos, 'steam_id': STEAM_ID})
        q = urllib.parse.parse_qs(urllib.parse.urlparse(json.loads(out)['url']).query); back = q['openid.return_to'][0]
        state = urllib.parse.parse_qs(urllib.parse.urlparse(back).query)['state'][0]
        browser('steam', steam_answer(state, back))
        check('accounts-only: the game\'s own Steam account links', result(state)['status'] == 'done')
        check('accounts-only: Steam id not kept', STEAM_ID not in json.dumps(db()) and STEAM_ID not in open(os.path.join(d, 'capture.log'), encoding='utf-8').read())

        # ---- other PCs on a shared server (called directly: no second PC here) ----
        import logger
        sess = accounts._load()['session']
        ok, msg = logger.key_login('3DM', 'RLK-' + 'B' * 26, '10.0.0.5')
        check('other PC: unknown key refused (no Steam / Discord login)', not ok and len(accounts.all_profiles()) == 1, msg)
        ok, _ = logger.key_login('whatever', a[0], '10.0.0.7')
        check('other PC: linked key -> its profile', ok and logger.REMOTE['10.0.0.7'] == '3dm')
        check('other PC: this PC stays logged in as itself', accounts._load()['session'] == sess)
        st, rep = logger.remote_api('POST', '/api/login/auto', json.dumps({'name': '3DM', 'key': a[0]}).encode(), '10.0.0.8')
        check('other PC: key login without the challenge answer refused', st == 403)
        import integrity, hashlib, hmac
        st, rep = logger.remote_api('GET', '/api/challenge', b'', '10.0.0.8')
        secret = bytes.fromhex(open(os.path.join(SRC, 'client_secret.txt')).read().strip())
        pr = hmac.new(secret, f'rlo1|{rep["nonce"]}|{a[0]}'.encode(), hashlib.sha256).hexdigest()
        st, rep = logger.remote_api('POST', '/api/login/auto', json.dumps({'name': '3DM', 'key': a[0], 'nonce': rep['nonce'], 'proof': pr}).encode(), '10.0.0.8')
        check('other PC: challenge from the shared server answered -> logged in', st == 200, rep)
        check('odd save names become valid profile names', all(accounts.NAME_RE.match(accounts._auto_name(n)) for n in ('', 'a', 'J\u00fcrgen M.', 'x' * 40)))
        fake.shutdown()
    finally:
        if srv:
            srv.kill(); srv.wait()
        shutil.rmtree(box, ignore_errors=True)
    print(f'{len(FAILS)} failed' if FAILS else 'all passed')
    sys.exit(1 if FAILS else 0)


if __name__ == '__main__':
    main()
