"""The DLL owns the sign-in (CLOUD_PLAN section 8, step 1): it hands the relay a Lumline token (cloud.use_token,
POST /api/lumline/use) and the relay plays as that Lumline player, with no local profile.
Runs in a scratch copy of the server files against the local Worker (npm run dev, DEV_LOGIN=1). Made-up account only.
usage: python -I tests/dll_token_test.py <online_emu folder> <scratch folder> [worker url]"""
import json, os, shutil, struct, sys, urllib.request

SRC, TMP = sys.argv[1], sys.argv[2]
URL = sys.argv[3] if len(sys.argv) > 3 else 'http://127.0.0.1:8787'
ok = fails = 0


def check(name, cond):
    global ok, fails
    print(('PASS ' if cond else 'FAIL ') + name); ok += bool(cond); fails += (not cond)


shutil.rmtree(TMP, ignore_errors=True); os.makedirs(TMP)
for f in ('relay.py', 'cloud.py', 'accounts.py', 'prudp.py', 'auth.py', 'integrity.py'):
    shutil.copy(os.path.join(SRC, f), TMP)
json.dump({'url': URL, 'tokens': {}}, open(os.path.join(TMP, 'cloud.json'), 'w'))
sys.path.insert(0, TMP); os.chdir(TMP)
import cloud, relay
sys.modules['rdv'] = relay

req = urllib.request.Request(URL + '/dev/login', data=json.dumps({'steam_id': '76561190000000031'}).encode(),
                             headers={'Content-Type': 'application/json'}, method='POST')
login = json.loads(urllib.request.urlopen(req, timeout=20).read())
tok, pid = login['token'], login['pid']

check('bad token refused', cloud.use_token('nope')[0] is False)
check('unknown token refused', cloud.use_token('0' * 64)[0] is False)
okay, _ = cloud.use_token(tok)
check('token taken', okay)
check('the relay plays as that Lumline player', cloud.dll_profile() and cloud.dll_profile()[0] == pid)
check('token kept for the relay calls', cloud._token(pid) == tok)


class Transport:
    def get_extra_info(self, k): return ('127.0.0.1', 22650)


class Server:
    transport = Transport()


def game_login():
    method = next(iter(relay.AUTH_METHODS))
    plain = bytes([0, 0, 0, 0, 0, 0x80 | relay.AUTH_PROTO]) + struct.pack('<II', 7, method) + relay.w_string('Player')
    return relay.handle(Server(), ('127.0.0.1', 50000), None, plain, lambda *a: None)


r = game_login()
check('game login answered', bool(r))
check('game login gets the Lumline pid', bool(r) and struct.pack('<I', pid) in r)

cloud.forget_token()
check('forget: no player', cloud.dll_profile() is None)
check('forget: token dropped', cloud._token(pid) is None)
check('forget: the game gets no online answers', game_login() is None)

urllib.request.urlopen(urllib.request.Request(URL + '/v1/me', method='DELETE', headers={'Authorization': 'Bearer ' + tok}), timeout=20)
print(f'{ok} passed, {fails} failed'); sys.exit(1 if fails else 0)
