"""Tests the in-DLL relay (version_proxy/lumrelay.cpp) outside the game: relay_host.exe runs it against the local
Worker (npm run dev, DEV_LOGIN=1) and this script plays the game's side of the protocol (prudp.py's packet format).
Checks: HTTP login / config / ghost files, the PRUDP handshake, sign-in on both ports, and every recorded game call
(golden/*.jsonl) answered exactly as the Worker answers it directly (compression and fragments included).
usage: python -I tests/lumrelay/relay_test.py <online_emu folder> <golden .jsonl> <scratch folder> [worker url]"""
import json, os, shutil, socket, struct, subprocess, sys, time, urllib.request, zlib

SRC, GOLDEN, TMP = sys.argv[1], sys.argv[2], sys.argv[3]
URL = sys.argv[4] if len(sys.argv) > 4 else 'http://127.0.0.1:8787'
HTTP, AUTH, SECURE = 18069, 32650, 32651
sys.path.insert(0, SRC)
import prudp
ok = fails = 0


def check(name, cond, extra=''):
    global ok, fails
    print(('PASS ' if cond else 'FAIL ') + name + (f'  ({extra})' if extra and not cond else '')); ok += bool(cond); fails += (not cond)


def worker(method, path, body=None, token=None):
    h = {'Content-Type': 'application/json'}
    if token: h['Authorization'] = 'Bearer ' + token
    r = urllib.request.Request(URL + path, data=json.dumps(body).encode() if body is not None else None, method=method, headers=h)
    with urllib.request.urlopen(r, timeout=20) as x:
        return json.loads(x.read())


def http(method, path, data=None):
    r = urllib.request.Request(f'http://127.0.0.1:{HTTP}{path}', data=data, method=method)
    try:
        with urllib.request.urlopen(r, timeout=70) as x:
            return x.status, x.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


class Client:
    """The game's side: SYN, CONNECT, then DATA calls; replies reassembled from fragments and unzipped."""
    def __init__(self, port):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.s.settimeout(10)
        self.addr, self.seq, self.sig = ('127.0.0.1', port), 1, b'\x11\x22\x33\x44'
        self.s.sendto(prudp.build(0x3f, 0x31, prudp.SYN, prudp.F_NEED_ACK, 0, b'\0' * 4, 0, conn_sig=b'\0' * 4), self.addr)
        p = prudp.parse(self.s.recv(4096))
        self.server_sig = p['conn_sig'] if p else None
        self.s.sendto(prudp.build(0x3f, 0x31, prudp.CONNECT, prudp.F_RELIABLE | prudp.F_NEED_ACK, 41, self.server_sig, 1, conn_sig=self.sig), self.addr)
        self.connect_ack = prudp.parse(self.s.recv(4096))

    def call(self, plain):
        self.seq += 1
        self.s.sendto(prudp.build(0x3f, 0x31, prudp.DATA, prudp.F_RELIABLE | prudp.F_NEED_ACK, 41, self.server_sig, self.seq,
                                  frag=0, payload=prudp.RC4(prudp.RC4_KEY).crypt(plain)), self.addr)
        parts = []
        while True:
            p = prudp.parse(self.s.recv(8192))
            if not p or p['type'] != prudp.DATA or p['flags'] & prudp.F_ACK:
                continue
            parts.append(prudp.RC4(prudp.RC4_KEY).crypt(p['payload']))
            if p['frag'] == 0:
                break
        r = b''.join(parts)
        self.fragments, self.compressed = len(parts), r[:1] != b'\0'
        return b'\0' + zlib.decompress(r[1:]) if r[:1] != b'\0' else r


def w_string(s):
    b = s.encode() + b'\0'
    return struct.pack('<H', len(b)) + b


def rmc(proto, call, method, args):
    head = bytes([0x80 | proto]) if proto < 0x7F else b'\xff' + struct.pack('<H', proto)
    body = head + struct.pack('<II', call, method) + args
    return b'\0' + struct.pack('<I', len(body)) + body


# ---- set up: a made-up player on the local Worker, the relay host in a scratch folder ----
shutil.rmtree(TMP, ignore_errors=True); os.makedirs(TMP)
login = worker('POST', '/dev/login', {'steam_id': '76561190000000041'})
tok, pid = login['token'], login['pid']
worker('POST', '/v1/profile', {'name': 'RelayTest'}, tok)
host = subprocess.Popen([os.path.join(os.path.dirname(os.path.abspath(__file__)), 'relay_host.exe'), URL, tok, TMP,
                         str(HTTP), str(AUTH), str(SECURE)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
time.sleep(1.5)
try:
    # ---- HTTP (logger.py's part) ----
    s, b = http('GET', '/OnlineConfigService.svc/GetOnlineConfig')
    check('online config points the game at this PC', s == 200 and f'address=127.0.0.1;port={AUTH}'.encode() in b, b[:120])
    s, b = http('POST', '/steam/PublicSignupService.svc/REST/LogInAndGet', b'{}')
    check('game login answered with a token', s == 200 and b'LogInAndGetResult' in b, s)
    g = b'\x0c\xfe\xed\xba' + os.urandom(3000)
    check('ghost upload stored', http('PUT', '/ghost/12345', g)[0] == 200)
    check('ghost download gives it back', http('GET', '/ghost/12345') == (200, g))
    check('unknown ghost: 404', http('GET', '/ghost/999')[0] == 404)
    check('anything else: 404', http('GET', '/whatever')[0] == 404)

    # ---- PRUDP handshake and sign-in ----
    a = Client(AUTH)
    check('SYN answered with a connection signature', a.server_sig and len(a.server_sig) == 4)
    check('CONNECT acknowledged', a.connect_ack and a.connect_ack['flags'] & prudp.F_ACK)
    r = a.call(rmc(0x10, 1, 4, w_string('Player')))
    ok_code, got_pid = struct.unpack_from('<II', r, 15)
    check('Login on the auth port: OK, our Lumline pid', ok_code == 0x10001 and got_pid == pid, (hex(ok_code), got_pid, pid))
    check('Login gives the secure address', f'port={SECURE}'.encode() in r)
    sc = Client(SECURE)
    r = sc.call(rmc(0x10, 2, 4, w_string('Player')))
    check('Login on the secure port: no address', struct.unpack_from('<II', r, 15)[1] == pid and struct.unpack_from('<H', r, 23)[0] == 1)
    r = sc.call(rmc(0x0B, 3, 4, struct.pack('<I', 1) + w_string('prudp:/address=10.1.2.3;port=3074')))
    check('secure Register echoes the address', b'10.1.2.3' in r and struct.unpack_from('<I', r, 19)[0] == 0x2000)
    r = sc.call(rmc(0x35, 4, 9, struct.pack('<IQ', 0x80000001, 777)))
    check('UserStorage GetContentURL: a local ghost URL', b'/ghost/777' in r and b'127.0.0.1' in r)
    r = sc.call(rmc(0x35, 5, 8, struct.pack('<IQ', 0x80000001, 12345)))
    check('UserStorage GetContentDB: the 3 KB ghost, split into fragments', r[15:19] == struct.pack('<I', len(g)) and r[19:] == g and sc.fragments > 1,
          (sc.fragments, len(r)))

    # ---- the relay's zlib, on the real replies recorded from the game's sessions ----
    exe = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'relay_host.exe')
    zn = zok = 0; zsizes = []
    for line in open(GOLDEN, encoding='utf-8'):
        try:
            rep = bytes.fromhex(json.loads(line)['reply'])
        except (ValueError, KeyError):
            continue
        if len(rep) <= 400 or zn >= 60:
            continue
        zn += 1
        open(os.path.join(TMP, 'z.in'), 'wb').write(rep[1:])
        subprocess.run([exe, 'zlib', os.path.join(TMP, 'z.in'), os.path.join(TMP, 'z.out')], check=True)
        z = open(os.path.join(TMP, 'z.out'), 'rb').read()
        try:
            zok += zlib.decompress(z) == rep[1:]
        except zlib.error:
            pass
        zsizes.append((len(rep), len(z), len(zlib.compress(rep[1:], 9))))
    check(f'zlib: the game\'s large replies unpack exactly ({zok}/{zn})', zn and zok == zn)
    # the relay's inflate, on what Python's zlib makes at every level (the game compresses some requests)
    un = unn = 0
    for line in open(GOLDEN, encoding='utf-8'):
        try:
            rep = bytes.fromhex(json.loads(line)['req'])
        except (ValueError, KeyError):
            continue
        if un >= 40: break
        for lvl in (1, 6, 9):
            un += 1
            open(os.path.join(TMP, 'u.in'), 'wb').write(zlib.compress(rep * 3, lvl))
            r = subprocess.run([exe, 'unzlib', os.path.join(TMP, 'u.in'), os.path.join(TMP, 'u.out')])
            unn += r.returncode == 0 and open(os.path.join(TMP, 'u.out'), 'rb').read() == rep * 3
    check(f'inflate: zlib data unpacks exactly ({unn}/{un})', un and unn == un)
    r = sc.call(b'\x02' + zlib.compress(rmc(0x35, 6, 9, struct.pack('<IQ', 0x80000001, 778))[1:]))
    check('a compressed request is answered', b'/ghost/778' in r)
    print('     sizes (raw, ours, Python level 9):', zsizes[:4])

    # ---- every recorded game call, as the Worker answers it directly ----
    seen, n, same, big, frags = set(), 0, 0, 0, 0
    bad, skipped = [], []
    for line in open(GOLDEN, encoding='utf-8'):
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        req = bytes.fromhex(rec['req'])
        if len(req) < 14 or req[5] & 0x7F != 0x7F:              # the OLS calls (proto 200) go to Lumline
            continue
        proto, call, method = struct.unpack_from('<H', req, 6)[0], *struct.unpack_from('<II', req, 8)
        args = req[16:]
        if method in (2, 3, 7, 8, 11, 12, 13, 17) or (method, args) in seen:   # calls that write: not repeatable
            continue
        seen.add((method, args))
        try:
            direct = worker('POST', '/v2/rmc', {'proto': proto, 'method': method, 'args': args.hex(),
                                                'ctx': {'pid': pid, 'name': 'RelayTest', 'rivals': True, 'own': [], 'local': []}}, tok)
        except urllib.error.HTTPError as e:
            skipped.append((method, e.code)); continue
        body = b'\x7f' + struct.pack('<H', proto) + b'\x01' + struct.pack('<II', call, method | 0x8000) + bytes.fromhex(direct.get('reply', ''))
        want = b'\0' + struct.pack('<I', len(body)) + body
        got = sc.call(req)
        n += 1
        diff = sum(x != y for x, y in zip(got, want)) + abs(len(got) - len(want))
        if diff <= 4:                                            # a seconds-left counter may tick between the two calls
            same += 1
        else:
            bad.append((method, len(got), len(want), diff))
        big += sc.compressed; frags += sc.fragments > 1
    check(f'recorded calls answered as the Worker does ({same}/{n})', n and same == n, bad[:5])
    print(f'     ({big} compressed replies, {frags} in several fragments; skipped, the local Worker failed: {skipped})')
finally:
    host.kill()
    out = host.stdout.read()
    print('--- relay log (last lines) ---'); print('\n'.join(out.splitlines()[-8:]))
    try:
        urllib.request.urlopen(urllib.request.Request(URL + '/v1/me', method='DELETE', headers={'Authorization': 'Bearer ' + tok}), timeout=20)
    except Exception:
        pass
print(f'{ok} passed, {fails} failed'); sys.exit(1 if fails else 0)
