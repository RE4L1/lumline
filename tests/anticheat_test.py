"""Checks for the result checks, bans and the name rule (run: python -I tests/anticheat_test.py)."""
import hashlib, os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
box = tempfile.mkdtemp(prefix='rl_ac_')
for n in ('accounts.py', 'rdv.py', 'challenges.py', 'gameconfig_challenges.json', 'rival_anchors.json'):
    if os.path.exists(os.path.join(HERE, n)):
        shutil.copy2(os.path.join(HERE, n), box)
sys.path.insert(0, box)
os.chdir(box)
import accounts, rdv
accounts.ACCOUNTS_FILE = os.path.join(box, 'accounts.json') if hasattr(accounts, 'ACCOUNTS_FILE') else None
fails = []
def check(what, ok):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok: fails.append(what)
T = accounts.TOS_VERSION
ubi = lambda s: hashlib.sha256(s.encode()).hexdigest()
K1, K2, K3 = 'RLK-' + 'A' * 26, 'RLK-' + 'B' * 26, 'RLK-' + 'C' * 26
try:
    # --- names follow the game's (Ubisoft) name, first claim of a Ubisoft account wins
    ok, m, k1 = accounts.link_login('steam', '76561190000000001', 'Rayman', K1, T, ubi=ubi('acc1'))
    check('first link makes profile Rayman', ok and accounts._load()['profiles'][k1]['name'] == 'Rayman')
    ok, m, _ = accounts.login_key('RaymanNew', K1, local=True, ubi=ubi('acc1'))
    check('rename of the Ubisoft account shows up', ok and accounts._load()['profiles'][k1]['name'] == 'RaymanNew')
    ok, m, k2 = accounts.link_login('discord', '200000000000000002', 'RaymanNew', K2, T, ubi=ubi('acc2'))
    p2 = accounts._load()['profiles'][k2]
    check('someone else with the same name gets _2', ok and p2['name'] == 'RaymanNew_2')
    ok, m, k3 = accounts.link_login('discord', '300000000000000003', 'RaymanNew', K3, T, ubi=ubi('acc1'))
    db = accounts._load()
    check('copied Ubisoft account: profile made but not bound, name not taken',
          ok and k3 != k1 and not db['profiles'][k3].get('ubi') and db['profiles'][k1]['name'] == 'RaymanNew')
    ok, m, _ = accounts.login_key('Globox', K1, local=True, ubi=ubi('acc2'))
    check('bound profile ignores a different Ubisoft account', ok and accounts._load()['profiles'][k1]['name'] == 'RaymanNew')
    ok, m, _ = accounts.login_key('Globox', K1, local=True)
    check('bound profile ignores a name without its Ubisoft account', ok and accounts._load()['profiles'][k1]['name'] == 'RaymanNew')
    raw = open(os.path.join(box, 'accounts.json')).read() if os.path.exists(os.path.join(box, 'accounts.json')) else str(accounts._load())
    check('stored tag is keyed, not the sent hash', ubi('acc1') not in raw and accounts._load()['profiles'][k1]['ubi'])
    # --- bans
    ok, m = accounts.ban('RaymanNew_2')
    check('ban by name', ok)
    ok, m, _ = accounts.login_key('RaymanNew', K2, local=True)
    check('banned profile cannot log in with its key', not ok and 'banned' in m)
    ok, m, _ = accounts.link_login('discord', '200000000000000002', 'Other', 'RLK-' + 'D' * 26, T)
    check('banned Discord account cannot make a new profile', not ok and 'banned' in m)
    ok, m = accounts.ban('RaymanNew_2', on=False)
    ok2, m, _ = accounts.login_key('RaymanNew', K2, local=True)
    check('unban works', ok and ok2)
    # --- result checks
    rdv.PLAYER_PID = 0x1234
    timed = next((c for c in (2959856, 2959852) if rdv.challenge_mode(c) in rdv.TIME_MODES), None)
    check('found a timed challenge', timed is not None)
    check('NaN refused', rdv.check_result(timed, 1, float('nan')) != '')
    check('negative refused', rdv.check_result(timed, 1, -5.0) != '')
    check('timed under 1 s refused', rdv.check_result(timed, 1, 0.3) != '')
    check('timed quit at 0.3 s allowed (not kept anyway)', rdv.check_result(timed, 0, 0.3) == '')
    check('normal time allowed', rdv.check_result(timed, 1, 9.5) == '')
    check('distance 0 allowed', rdv.check_result(1113677644, 1, 0.0) == '')
    check('distance 10^6 refused', rdv.check_result(1113677644, 1, 1e6) != '')
    rdv._SUBMITS.clear()
    res = [rdv.check_result(timed, 1, 9.5) for _ in range(rdv.SUBMIT_LIMIT[0] + 1)]
    check('rate limit after %d results' % rdv.SUBMIT_LIMIT[0], all(r == '' for r in res[:-1]) and res[-1] != '')
finally:
    os.chdir(HERE)
    shutil.rmtree(box, ignore_errors=True)
print('all passed' if not fails else f'{len(fails)} FAILED')
sys.exit(1 if fails else 0)
