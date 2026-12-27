"""Player profiles for the local Rayman Legends server (our own accounts, not Ubisoft's).

accounts.json (next to this file):
  {"next_pid": int, "profiles": {"<name lower>": {"name", "pid", "salt", "hash", "created"}},
   "session": {"name": "<name lower>", "token": "<hex>"} | null}
Passwords are stored only as PBKDF2-SHA256 hashes. Each profile keeps its own data in profiles/<name lower>/.
Automatic login: version.dll makes every player's key from the Ubisoft account id (so the same one on every PC and from every
launcher; without a Ubisoft account: from random data made once per Windows user) and the game sends it as its password. Only the key's SHA-256 is stored ("keys"), see login_key().
The "session" is the profile currently logged in on this server: the game plays as that profile at its next login.
"""
import datetime, hashlib, hmac, json, os, re, secrets, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
FILE = os.path.join(HERE, 'accounts.json')
PROFILE_DIR = os.path.join(HERE, 'profiles')
FIRST_PID = 0x10000                  # player pids; rivals use 0x1100.., Uplay friend placeholders 0x1001..
NAME_RE = re.compile(r'^[A-Za-z0-9_\-]{3,16}$')
ITERATIONS = 200_000


KEY_SCHEME = 2      # 2 = random per-PC keys (version.dll 2026-12-22); keys of scheme 1 came from the Ubisoft account id


def _load():
    try:
        with open(FILE, encoding='utf-8') as f:
            db = json.load(f)
    except (OSError, ValueError):
        return {'next_pid': FIRST_PID, 'profiles': {}, 'session': None, 'key_scheme': KEY_SCHEME}
    if db.get('key_scheme') != KEY_SCHEME:
        # keys worked out from a Ubisoft account id can be worked out by others too: drop them once; each PC links again
        for p in db.get('profiles', {}).values():
            p.pop('keys', None)
        db['key_scheme'] = KEY_SCHEME
        _save(db)
    return db


def _save(db):
    tmp = FILE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(db, f, indent=1)
    os.replace(tmp, FILE)


def _hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt), ITERATIONS).hex()


def profile_dir(key):
    return os.path.join(PROFILE_DIR, key)


def _add_profile(db, name, pw_hash, salt, legacy=True):
    """Add a profile to db (not saved yet) and make its folder. An empty hash never matches a password."""
    key, first = name.lower(), not db['profiles']
    db['profiles'][key] = {'name': name, 'pid': db['next_pid'], 'salt': salt, 'hash': pw_hash,
                           'created': datetime.datetime.now().isoformat(timespec='seconds')}
    db['next_pid'] += 1
    os.makedirs(profile_dir(key), exist_ok=True)
    old = os.path.join(HERE, 'scores.json')
    if legacy and first and os.path.exists(old):         # keep the pre-profile scores (copy; original stays)
        shutil.copyfile(old, os.path.join(profile_dir(key), 'scores.json'))
    return key


def create(name, password):
    """New profile. The first profile ever created takes over the progress kept before profiles existed."""
    name = (name or '').strip()
    if not NAME_RE.match(name):
        return False, 'Name must be 3-16 letters, digits, _ or -.'
    if len(password or '') < 4:
        return False, 'Password must be at least 4 characters.'
    db = _load()
    key = name.lower()
    if key in db['profiles']:
        return False, 'That name is taken.'
    salt = secrets.token_hex(16)
    first = not db['profiles']
    legacy = os.path.join(HERE, 'scores.json')
    _add_profile(db, name, _hash(password, salt), salt)
    _save(db)
    return True, f'Profile {name} created.' + (' Your earlier challenge scores were copied into it.' if first and
                                               os.path.exists(legacy) else '')


REMEMBER_KEEP = 5                    # remembered-login tokens kept per profile (one per PC / overlay)


def login(name, password, remember=False):
    """Password login. remember=True also returns a long-lived token for one-click login (only its hash is stored)."""
    db = _load()
    key = (name or '').strip().lower()
    p = db['profiles'].get(key)
    if not p or not hmac.compare_digest(p['hash'], _hash(password or '', p['salt'])):
        return False, 'Wrong name or password.', None, None
    token = secrets.token_hex(16)
    db['session'] = {'name': key, 'token': token}
    keep = None
    if remember:
        keep = secrets.token_urlsafe(32)
        p['remember'] = (p.get('remember', []) + [hashlib.sha256(keep.encode()).hexdigest()])[-REMEMBER_KEEP:]
    _save(db)
    return True, f'Logged in as {p["name"]}.', token, keep


def login_remembered(name, keep):
    """One-click login with a token from login(remember=True)."""
    db = _load()
    key = (name or '').strip().lower()
    p = db['profiles'].get(key)
    h = hashlib.sha256((keep or '').encode()).hexdigest()
    if not p or not keep or not any(hmac.compare_digest(h, x) for x in p.get('remember', [])):
        return False, 'Saved login not accepted. Log in with your password once.', None
    token = secrets.token_hex(16)
    db['session'] = {'name': key, 'token': token}
    _save(db)
    return True, f'Logged in as {p["name"]}.', token


KEY_RE = re.compile(r'^RLK-[A-Z2-7]{26}$')     # player key from version.dll (playerkey.c); anything else is not a key
KEYS_KEEP = 5                        # player keys kept per profile (one per PC / Windows user)


def _auto_name(name):
    """Save name -> a valid profile name (Uplay names may hold other characters or be short)."""
    return (re.sub(r'[^A-Za-z0-9_\-]', '_', (name or '').strip())[:16] or 'Player').ljust(3, '_')


TOS_VERSION = '2026-12-25.3'         # TERMS.txt (Terms of Service + Privacy Policy) version to accept before logging in


def _link_hash(provider, ext_id):
    return hashlib.sha256(f'{provider}:{ext_id}'.encode()).hexdigest()


# ---- names: always the game's user name (= the Ubisoft Connect name in the publishing build), kept up to date ----
UBI_RE = re.compile(r'^[0-9a-f]{64}$')


def _ubi_tag(db, ubi):
    """The DLL sends SHA-256("RLOnline ubisoft:" + Ubisoft account id) (publishing build). Kept only keyed with this
    server's own secret, so the stored value can't be compared with ids from elsewhere."""
    if not isinstance(ubi, str) or not UBI_RE.match(ubi):
        return None
    if not db.get('secret'):
        db['secret'] = secrets.token_hex(32)
    return hmac.new(bytes.fromhex(db['secret']), ubi.encode(), hashlib.sha256).hexdigest()


def _name_taken(db, name, but=None):
    low = name.lower()
    return any(k != but and (k == low or p['name'].lower() == low) for k, p in db['profiles'].items())


def _free_name(db, name, but=None):
    base, n = name, 2
    while _name_taken(db, name, but):
        name = base[:16 - len(str(n)) - 1] + f'_{n}'
        n += 1
    return name


def _set_name(db, key, name, ubi):
    """Name of a profile = the name the game reports at each login, so a rename (e.g. of the Ubisoft account) shows up.
    With a Ubisoft account tag: one Ubisoft account belongs to one profile, the first that logged in with it; a profile
    bound to one keeps its name unless the same account reports it. A name shown by another profile gets "_2".
    Returns True if something changed."""
    p = db['profiles'][key]
    tag = _ubi_tag(db, ubi)
    changed = False
    if tag:
        owner = next((k for k, q in db['profiles'].items() if q.get('ubi') == tag), None)
        if (owner and owner != key) or (p.get('ubi') and p['ubi'] != tag):
            return False                                       # that Ubisoft account belongs to another profile
        if not p.get('ubi'):
            p['ubi'], changed = tag, True
    elif p.get('ubi'):
        return False                                           # names of a bound profile come with its Ubisoft account
    if not isinstance(name, str) or not name.strip():
        return changed
    new = _auto_name(name)
    if new.lower() == p['name'].lower():
        return changed
    p['name'] = _free_name(db, new, key)
    return True


# ---- bans (whoever runs the server): by Steam / Discord link, so a new profile with the same login stays out ----
def _banned(db, p):
    bans = set(db.get('bans', []))
    return bool(p and bans and bans & set(p.get('links', [])))


def ban(name, on=True):
    db = _load()
    key = (name or '').strip().lower()
    key = key if key in db['profiles'] else next((k for k, p in db['profiles'].items() if p['name'].lower() == key), None)
    if not key:
        return False, 'No such profile.'
    links = db['profiles'][key].get('links', [])
    if not links:
        return False, 'That profile has no Steam / Discord link to ban.'
    bans = set(db.get('bans', []))
    bans = bans | set(links) if on else bans - set(links)
    db['bans'] = sorted(bans)
    if on and (db.get('session') or {}).get('name') == key:
        db['session'] = None
    _save(db)
    return True, f'{db["profiles"][key]["name"]} {"banned" if on else "unbanned"}.'


def _kinds(p):
    """{link hash: 'steam' | 'discord'} of a profile. Recorded since 2026-12-26 ('kinds'); a link from before is worked out
    from the others (the profile's flags), so older profiles show and unlink right too."""
    links, tags = p.get('links', []), dict(p.get('kinds') or {})
    out = {h: tags[h] for h in links if tags.get(h) in ('steam', 'discord')}
    rest = [h for h in links if h not in out]
    if len(rest) == 1:
        have = set(out.values())
        if p.get('discord') and 'discord' not in have:
            out[rest[0]] = 'discord'
        elif 'steam' not in have:
            out[rest[0]] = 'steam'
        else:
            out[rest[0]] = 'discord'
    elif rest:          # several from before: Discord (added later, if any) is the newest, the others Steam
        for h in rest:
            out[h] = 'steam'
        if p.get('discord') and 'discord' not in out.values():
            out[rest[-1]] = 'discord'
    return out


def _steam_linked(p):
    """Has the profile a Steam login?"""
    return 'steam' in _kinds(p).values()


def _discord_linked(p):
    return 'discord' in _kinds(p).values()


def unlink(kind):
    """Unlink Steam or Discord (the overlay's Unlink button, Options tab): that sign-in is removed from the logged-in profile, here
    and on Lumline; the other one still logs in. The only sign-in left can't be removed. Returns (ok, message)."""
    if kind not in ('steam', 'discord'):
        return False, 'Unknown sign-in.'
    db = _load()
    me = _me(db)
    if not me:
        return False, 'Not logged in.'
    p = db['profiles'][me]
    k = _kinds(p)
    gone = [h for h, v in k.items() if v == kind]
    other = 'Discord' if kind == 'steam' else 'Steam'
    if not gone:
        return False, f'{kind.title()} is not linked to this profile.'
    if not any(v != kind for v in k.values()):
        return False, f'{kind.title()} is your only way in: link {other} first.'
    try:
        import cloud
        if cloud.enabled() and cloud._token(p['pid']):
            ok, why = cloud.unlink(p['pid'], kind)
            if not ok:
                return False, why or 'Lumline could not be reached: try again later.'
    except ImportError:
        pass
    db = _load()                                  # again: cloud may have saved meanwhile
    p = db['profiles'][me]
    k = _kinds(p)
    p['links'] = [h for h in p.get('links', []) if k.get(h) != kind]
    p['kinds'] = {h: v for h, v in k.items() if v != kind}
    p[kind] = False
    if kind == 'steam':
        p.pop('steam_hint', None)
    _save(db)
    return True, f'{kind.title()} unlinked. {other} still logs you in.'


def current_key():
    """Profile key of the logged-in profile (linked, Terms accepted, not banned), or None."""
    db = _load()
    s = db.get('session')
    p = s and db['profiles'].get(s['name'])
    if not p or not p.get('links') or p.get('tos') != TOS_VERSION or _banned(db, p):
        return None
    return s['name']


def link_login(provider, ext_id, name, player_key, tos, local=True, ubi=None, attach=None, steam_hint=None):
    """Login through Steam or Discord (auth.py checked it with them). Returns (ok, message, profile key or None).
    The Steam / Discord id is stored only as a SHA-256 ("links"). Known link -> its profile. Unknown: on this PC the profile
    in use now, or the only one, or the one named like the save, if it isn't linked to another login yet; else a new profile.
    The player key of this PC is bound to the profile, so later starts log in by themselves (login_key).
    attach: a profile key (the logged-in one): the login is added to it as one more way in (Link Discord while logged
    in with Steam); refused if that login already belongs to another profile.
    steam_hint: a Discord login from the game running on this Steam account (the DLL's licence check): a later Steam
    login of that account joins this profile (kept as a SHA-256, dropped once Steam is linked)."""
    if tos != TOS_VERSION:
        return False, 'Please accept the Terms first.', None
    if provider not in ('steam', 'discord') or not re.match(r'^\d{5,20}$', str(ext_id or '')):
        return False, 'Login not confirmed.', None
    link = _link_hash(provider, ext_id)
    db = _load()
    if link in db.get('bans', []):
        return False, 'This Steam / Discord account is banned from this server.', None
    key = next((k for k, p in db['profiles'].items() if link in p.get('links', [])), None)
    how = ''
    if attach and attach in db['profiles']:
        if key and key != attach:
            return False, f'This {provider.title()} account is already linked to another profile.', None
        if not key:
            db['profiles'][attach]['links'] = db['profiles'][attach].get('links', []) + [link]
            how = f' {provider.title()} is now linked to your profile.'
        key = attach
    if not key and provider == 'steam':              # made with Discord first, from the game on this Steam account
        key = next((k for k, q in db['profiles'].items() if q.get('steam_hint') == link), None)
        if key:
            db['profiles'][key].pop('steam_hint', None)
            db['profiles'][key]['links'] = db['profiles'][key].get('links', []) + [link]
            how = ' Steam is now linked to your profile.'
    if not key:
        free = [k for k, p in db['profiles'].items() if not p.get('links')]
        s = (db.get('session') or {}).get('name')
        name = _auto_name(name)
        if local:
            key = (s if s in free else free[0] if len(db['profiles']) == 1 and free else
                   name.lower() if name.lower() in free else None)
        if key:
            how = ' Your profile is now linked to this login.'
        else:
            key = _add_profile(db, _free_name(db, name), '', secrets.token_hex(16), legacy=local)
            how = ' New profile.'
        db['profiles'][key]['links'] = db['profiles'][key].get('links', []) + [link]
    p = db['profiles'][key]
    if _banned(db, p):
        return False, 'This profile is banned from this server.', None
    if link in p.get('links', []):
        p['kinds'] = {**_kinds(p), link: provider}   # which sign-in each link is (Log out of Steam / Discord)
    if provider == 'steam':
        p['steam'] = True                        # the Online tab: "Logged in with Steam"
    if provider == 'discord':
        p['discord'] = True                      # the Online tab then shows Discord as linked
        if steam_hint and re.match(r'^7656\d{13}$', str(steam_hint)):
            sl = _link_hash('steam', steam_hint)
            if not any(sl in q.get('links', []) for q in db['profiles'].values()):
                p['steam_hint'] = sl
    p['tos'] = tos
    _set_name(db, key, name, ubi)
    if isinstance(player_key, str) and KEY_RE.match(player_key):
        h = hashlib.sha256(player_key.encode()).hexdigest()
        for q in db['profiles'].values():                      # a PC's key belongs to one profile only
            if h in q.get('keys', []):
                q['keys'].remove(h)
        p['keys'] = (p.get('keys', []) + [h])[-KEYS_KEEP:]
    if local:
        db['session'] = {'name': key, 'token': secrets.token_hex(16)}
    _save(db)
    return True, f'Logged in as {p["name"]}.{how}', key


# Development DLL logging in as this PC's Steam-linked profile from a non-Steam copy: its overlay login says
# "keep_name" (the copy's save name is not the player's); the game's own login right after it comes with the same key
# and no such flag, so the key is remembered here (hashes, this server run only) and that login keeps the name too.
KEEP_NAME = set()


def keep_name(player_key):
    if isinstance(player_key, str) and KEY_RE.match(player_key):
        KEEP_NAME.add(hashlib.sha256(player_key.encode()).hexdigest())


def keeps_name(player_key):
    return isinstance(player_key, str) and hashlib.sha256(player_key.encode()).hexdigest() in KEEP_NAME


def login_key(name, player_key, local, may_create=True, ubi=None):
    """Automatic login with a player key (the game's own login, or the overlay at start). Returns (ok, message, profile key).
    Only a key that a Steam / Discord login bound to a profile (link_login) counts, and only if that profile has accepted
    the current Terms; anything else has to log in through Steam or Discord first. Changes the session only if local."""
    if not isinstance(player_key, str) or not KEY_RE.match(player_key):
        return False, 'No player key.', None
    h = hashlib.sha256(player_key.encode()).hexdigest()
    db = _load()
    key = next((k for k, p in db['profiles'].items() if any(hmac.compare_digest(h, x) for x in p.get('keys', []))), None)
    p = key and db['profiles'][key]
    if not p or not p.get('links'):
        return False, 'Link Steam or Discord first (F1).', None
    if p.get('tos') != TOS_VERSION:
        return False, 'The Terms changed: please accept them and log in again.', None
    if _banned(db, p):
        return False, 'This profile is banned from this server.', None
    changed = _set_name(db, key, name, ubi)
    if local:
        s = db.get('session')
        if not s or s['name'] != key:
            db['session'] = {'name': key, 'token': secrets.token_hex(16)}
            changed = True
    if changed:
        _save(db)
    return True, f'Logged in as {p["name"]}.', key


def login_steam_session(steam_id, player_key, take_terms=True):
    """Log in as the profile linked with a Steam account, by its SteamID64 from the DLL: the development DLL's cached Steam
    login (take_terms: it takes the current Terms), or Log in with Steam (the game's own Steam account; the publishing
    DLL only gives a licensed one). Only a profile already linked with that Steam account, not banned. Binds this PC's
    key to it. Returns (ok, message, profile key)."""
    if not re.match(r'^7656\d{13}$', str(steam_id or '')):
        return False, 'No cached Steam login.', None
    link = _link_hash('steam', steam_id)
    db = _load()
    key = next((k for k, p in db['profiles'].items() if link in p.get('links', [])), None)
    if not key:
        return False, 'No profile is linked with this Steam account yet: start the game from Steam and Link Steam once.', None
    p = db['profiles'][key]
    if _banned(db, p):
        return False, 'This profile is banned from this server.', None
    if p.get('tos') != TOS_VERSION:          # development DLL only (its own secret): the developer's profile takes the
        if not take_terms:                   # current Terms here; every other login still has to accept them itself
            return False, 'The Terms changed: please accept them and log in again.', None
        p['tos'] = TOS_VERSION
    p['steam'] = True
    p['kinds'] = {**_kinds(p), link: 'steam'}
    if isinstance(player_key, str) and KEY_RE.match(player_key):
        h = hashlib.sha256(player_key.encode()).hexdigest()
        for q in db['profiles'].values():
            if h in q.get('keys', []):
                q['keys'].remove(h)
        p['keys'] = (p.get('keys', []) + [h])[-KEYS_KEEP:]
    db['session'] = {'name': key, 'token': secrets.token_hex(16)}
    _save(db)
    return True, f'Logged in as {p["name"]}.', key


def steam_profile_terms(steam_id):
    """Has the profile linked with this Steam account here accepted the current Terms? (ticket login: no tick needed)"""
    if not re.match(r'^7656\d{13}$', str(steam_id or '')):
        return False
    link = _link_hash('steam', steam_id)
    db = _load()
    p = next((q for q in db['profiles'].values() if link in q.get('links', [])), None)
    return bool(p and p.get('tos') == TOS_VERSION and not _banned(db, p))


def terms_ok(key):
    p = _load()['profiles'].get(key or '')
    return bool(p and p.get('tos') == TOS_VERSION)


def known_key(player_key, steam_id=None):
    """Logged out: which sign-ins this PC's profile has, so the overlay offers "Log in with Steam / Discord" that logs in
    at once instead of a new browser sign-in. The profile: the one linked with the game's Steam account (steam_id, then
    by_steam_id), else the one this PC's key is bound to. -> {'steam', 'discord', 'by_steam_id'} flags."""
    db = _load()
    if re.match(r'^7656\d{13}$', str(steam_id or '')):
        link = _link_hash('steam', steam_id)
        p = next((q for q in db['profiles'].values() if link in q.get('links', [])), None)
        if p and not _banned(db, p):
            return {'steam': True, 'discord': 'discord' in _kinds(p).values(), 'by_steam_id': True}
    if not isinstance(player_key, str) or not KEY_RE.match(player_key):
        return {'steam': False, 'discord': False}
    h = hashlib.sha256(player_key.encode()).hexdigest()
    p = next((q for q in db['profiles'].values() if h in q.get('keys', [])), None)
    if not p or not p.get('links') or _banned(db, p):
        return {'steam': False, 'discord': False}
    k = set(_kinds(p).values())
    return {'steam': 'steam' in k, 'discord': 'discord' in k}


def delete_account(confirm_name):
    """Delete the logged-in profile for good: its entry (Steam / Discord link hashes, PC keys, Terms), its folder
    (scores, settings) and every friend link to it. confirm_name must be its name (the overlay asks to type it).
    Returns (ok, message, pid or None); the caller removes the ghosts (rdv.delete_ghosts)."""
    db = _load()
    me = _me(db)
    if not me:
        return False, 'Not logged in.', None
    p = db['profiles'][me]
    if not isinstance(confirm_name, str) or confirm_name.strip().lower() != p['name'].lower():
        return False, 'Type your profile name to confirm.', None
    for q in db['profiles'].values():
        for field in ('friends', 'incoming'):
            if me in q.get(field, []):
                q[field] = [k for k in q[field] if k != me]
    del db['profiles'][me]
    db['session'] = None
    _save(db)
    folder = os.path.realpath(profile_dir(me))
    if os.path.dirname(folder) == os.path.realpath(PROFILE_DIR) and os.path.isdir(folder):
        shutil.rmtree(folder, ignore_errors=True)
    return True, f'Profile {p["name"]} deleted.', p['pid']


def logout():
    db = _load()
    was = db.get('session')
    db['session'] = None
    _save(db)
    return True, 'Logged out.' if was else 'Nobody was logged in.'


def current():
    """(pid, display name, data folder) of the logged-in profile, or None."""
    if AS_KEY:
        return profile_of(AS_KEY)
    db = _load()
    s = db.get('session')
    p = s and db['profiles'].get(s['name'])
    if not p or not p.get('links') or p.get('tos') != TOS_VERSION or _banned(db, p):   # not linked / Terms / banned
        return None
    return p['pid'], p['name'], profile_dir(s['name'])


# ---- friends ----
# profiles[key]["friends"] = [keys], ["incoming"] = [keys of players who sent you a request]
FRIEND_ID_PREFIX = 'rlo:'            # friend id handed to the game in place of a Ubisoft account id


AS_KEY = None        # shared server: logger.py sets this while running a remote PC's API call as that PC's profile


def _me(db):
    if AS_KEY:
        return AS_KEY in db['profiles'] and AS_KEY
    s = db.get('session')
    return s and s['name'] in db['profiles'] and s['name']


def check_password(name, password):
    """Profile key if the password is right, else None. Changes nothing (remote PCs log in with this)."""
    db = _load()
    key = (name or '').strip().lower()
    p = db['profiles'].get(key)
    if p and hmac.compare_digest(p['hash'], _hash(password or '', p['salt'])):
        return key
    return None


def profile_of(key):
    """(pid, display name, data folder) of a profile key, or None."""
    p = _load()['profiles'].get(key or '')
    return (p['pid'], p['name'], profile_dir(key)) if p else None


def _key_of(db, who):
    """Profile key from a name, an 'rlo:<key>' friend id, or a pid (int / decimal / 0x hex string)."""
    who = str(who or '').strip()
    if who.lower().startswith(FRIEND_ID_PREFIX):
        who = who[len(FRIEND_ID_PREFIX):]
    if who.lower() in db['profiles']:
        return who.lower()
    m = re.match(r'^0{8}-0{4}-0{4}-0{4}-([0-9a-fA-F]{12})$', who)   # account id the server gives the game
    if m:
        who = '0x' + m.group(1)
    try:
        pid = int(who, 0)
    except ValueError:
        return None
    return next((k for k, p in db['profiles'].items() if p['pid'] == pid), None)


def friends_of(key, db=None):
    db = db or _load()
    p = db['profiles'].get(key) or {}
    return list(p.get('friends', [])), list(p.get('incoming', []))


def _lumline_pid(db, me):
    """The logged-in profile's pid when it is linked to Lumline (friends then live there), else None."""
    try:
        import cloud
        pid = db['profiles'][me]['pid']
        return pid if cloud.enabled() and cloud._token(pid) else None
    except Exception:
        return None


def friend_view():
    """For the control app: your friends, requests to you, requests you sent (from Lumline when linked)."""
    db = _load()
    me = _me(db)
    if not me:
        return None
    if _lumline_pid(db, me):
        import cloud
        try:
            return cloud.friends_view(_lumline_pid(db, me))
        except OSError:
            return {'friends': [], 'incoming': [], 'outgoing': []}
    friends, incoming = friends_of(me, db)
    outgoing = [k for k, p in db['profiles'].items() if me in p.get('incoming', [])]
    name = lambda k: db['profiles'][k]['name']
    return {'friends': [name(k) for k in friends], 'incoming': [name(k) for k in incoming],
            'outgoing': [name(k) for k in outgoing]}


def friend_add(who):
    """Send a friend request (or accept theirs if they already asked you)."""
    db = _load()
    me = _me(db)
    if not me:
        return False, 'Log in first.'
    other = _key_of(db, who)
    if not other:
        return False, f'No profile called {who}.'
    if other == me:
        return False, 'That is you.'
    mine, theirs = db['profiles'][me], db['profiles'][other]
    if other in mine.get('friends', []):
        return False, f'{theirs["name"]} is already your friend.'
    if other in mine.get('incoming', []):
        return friend_accept(other)
    inc = theirs.setdefault('incoming', [])
    if me in inc:
        return False, f'Request to {theirs["name"]} already sent.'
    inc.append(me)
    _save(db)
    return True, f'Friend request sent to {theirs["name"]}.'


def friend_accept(who):
    db = _load()
    me = _me(db)
    other = me and _key_of(db, who)
    if not other or other not in db['profiles'][me].get('incoming', []):
        return False, 'No such friend request.'
    db['profiles'][me]['incoming'].remove(other)
    for a, b in ((me, other), (other, me)):
        f = db['profiles'][a].setdefault('friends', [])
        if b not in f:
            f.append(b)
    if me in db['profiles'][other].get('incoming', []):      # both had asked: drop the other request too
        db['profiles'][other]['incoming'].remove(me)
    _save(db)
    return True, f'You and {db["profiles"][other]["name"]} are now friends.'


def friend_remove(who):
    """Remove a friend, decline a request to you, or cancel one you sent."""
    db = _load()
    me = _me(db)
    other = me and _key_of(db, who)
    if not other:
        return False, 'No such player.'
    changed = False
    for a, b in ((me, other), (other, me)):
        p = db['profiles'][a]
        for field in ('friends', 'incoming'):
            if b in p.get(field, []):
                p[field].remove(b); changed = True
    _save(db)
    return changed, (f'{db["profiles"][other]["name"]} removed.' if changed else 'Nothing to remove.')


def all_profiles():
    """[(key, pid, name, folder)] of every profile on this server."""
    db = _load()
    return [(k, p['pid'], p['name'], profile_dir(k)) for k, p in db['profiles'].items()]


def api(method, path, body):
    """Control-app HTTP API. Returns (http status, dict)."""
    try:
        req = json.loads(body.decode('utf-8') or '{}') if body else {}
    except ValueError:
        return 400, {'ok': False, 'message': 'Bad request.'}
    if method == 'GET' and path == '/api/status':
        cur = current()
        import auth
        return 200, {'ok': True, 'server': 'running', 'user': cur[1] if cur else None, 'tos': TOS_VERSION,
                     'steam': True, 'discord': bool(auth.discord_client_id()),
                     'discord_linked': bool(cur and _discord_linked(_load()['profiles'].get(current_key() or '', {}))),
                     'steam_linked': bool(cur and _steam_linked(_load()['profiles'].get(current_key() or '', {}))),
                     'profiles': len(_load()['profiles'])}
    if method == 'POST' and path == '/api/profile':
        ok, msg = create(req.get('name'), req.get('password'))
        return (200 if ok else 400), {'ok': ok, 'message': msg}
    if method == 'POST' and path == '/api/login':
        ok, msg, token, keep = login(req.get('name'), req.get('password'), bool(req.get('remember')))
        reply = {'ok': ok, 'message': msg, 'token': token}
        if keep:
            reply['remember_token'] = keep
        return (200 if ok else 401), reply
    if method == 'POST' and path == '/api/login/remembered':
        ok, msg, token = login_remembered(req.get('name'), req.get('remember_token'))
        return (200 if ok else 401), {'ok': ok, 'message': msg, 'token': token}
    if method == 'POST' and path == '/api/login/auto':     # the overlay, with this PC's player key
        import integrity
        build = integrity.verify(req)
        if not build:
            return integrity.REFUSED
        if req.get('steam_session') is not None:      # the cached Steam login: the development DLL only
            if build != 'dev':
                return 403, {'ok': False, 'message': 'This DLL must log in the official way: start the game from Steam.'}
            keep_name(req.get('key'))
            ok, msg, _ = login_steam_session(req.get('steam_session'), req.get('key'))
            if not ok and msg.startswith('No profile is linked'):     # Steam unlinked: the PC's key (Discord) as usual
                ok, msg, _ = login_key(None, req.get('key'), local=True, ubi=req.get('ubi'))
            if not ok:
                logout()
            return (200 if ok else 401), {'ok': ok, 'message': msg}
        if req.get('keep_name'):                                     # development DLL: see KEEP_NAME
            keep_name(req.get('key'))
        name = None if req.get('keep_name') else req.get('name')
        ok, msg, _ = login_key(name, req.get('key'), local=True, ubi=req.get('ubi'))
        if not ok:                       # someone else at this PC (other save / Ubisoft account), or Terms changed:
            logout()                     # never keep playing as the previous player
        return (200 if ok else 401), {'ok': ok, 'message': msg}
    if method == 'POST' and path in ('/api/ban', '/api/unban'):       # this PC only (not in REMOTE_API)
        ok, msg = ban(req.get('name'), on=path == '/api/ban')
        return (200 if ok else 400), {'ok': ok, 'message': msg}
    if method == 'POST' and path == '/api/account/delete':
        ok, msg, pid = delete_account(req.get('name'))
        if ok and pid:
            try:
                import cloud                              # Lumline (TERMS.txt): delete the shared copy too
                if cloud.enabled() and cloud._token(pid):
                    msg += ' Also deleted from Lumline.' if cloud.forget(pid) else \
                        ' Lumline could not be reached: ask us to delete your Lumline data (Terms, section 19).'
            except Exception:
                pass
        return (200 if ok else 400), {'ok': ok, 'message': msg}
    if method == 'POST' and path == '/api/logout':
        ok, msg = logout()
        return 200, {'ok': ok, 'message': msg}
    if method == 'POST' and path == '/api/login/known':             # the overlay, logged out (this PC only)
        import integrity
        if not integrity.verify(req):
            return integrity.REFUSED
        return 200, {'ok': True, **known_key(req.get('key'), req.get('steam_id'))}
    if method == 'POST' and path == '/api/login/steam':             # Log in with Steam by the game's Steam account
        import integrity
        build = integrity.verify(req)
        if not build:
            return integrity.REFUSED
        ok, msg, _ = login_steam_session(req.get('steam_id'), req.get('key'), take_terms=build == 'dev')
        return (200 if ok else 401), {'ok': ok, 'message': msg}
    if method == 'POST' and path == '/api/unlink':                  # this PC only (not in REMOTE_API)
        ok, msg = unlink(req.get('kind'))
        return (200 if ok else 400), {'ok': ok, 'message': msg}
    if method == 'GET' and path == '/api/friends':
        v = friend_view()
        return (200, dict(ok=True, **v)) if v is not None else (401, {'ok': False, 'message': 'Log in first.'})
    if method == 'GET' and path == '/api/friendids':      # for version.dll: the game's Uplay friend list
        db = _load()
        me = _me(db)
        ids = [FRIEND_ID_PREFIX + k for k in friends_of(me, db)[0]] if me else []
        if me and _lumline_pid(db, me):
            import cloud
            try:
                ids = cloud.friend_ids(_lumline_pid(db, me))
            except OSError:
                pass
        return 200, {'ok': True, 'ids': ids}
    if method == 'POST' and path in ('/api/friend/add', '/api/friend/accept', '/api/friend/remove'):
        action = path.rsplit('/', 1)[1]
        db = _load(); me = _me(db)
        if me and _lumline_pid(db, me):
            import cloud
            ok, msg = cloud.friend_action(_lumline_pid(db, me), action, req.get('name'))
            return (200 if ok else 400), {'ok': ok, 'message': msg}
        fn = {'add': friend_add, 'accept': friend_accept, 'remove': friend_remove}[action]
        ok, msg = fn(req.get('name'))
        return (200 if ok else 400), {'ok': ok, 'message': msg}
    return 404, {'ok': False, 'message': 'Unknown request.'}
