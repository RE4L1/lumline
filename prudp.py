"""Minimal Quazal PRUDP v0 server for Rayman Legends (Rendez-Vous emulator, stage 1).

Packet layout (v0, as sent by the game):
  src(1) dst(1) type_flags(1) session(1) packet_sig(4 LE) seq(2 LE)
  SYN/CONNECT: conn_sig(4)        DATA: fragment(1) [+ size(2) if HAS_SIZE]
  payload ... checksum(4 LE) = sum(LE u32 words) + sum(trailing bytes) + KEY_SUM
type = type_flags & 7, flags = type_flags >> 3.
"""
import asyncio, os, struct, zlib

SYN, CONNECT, DATA, DISCONNECT, PING = range(5)
TYPE_NAMES = {0: 'SYN', 1: 'CONNECT', 2: 'DATA', 3: 'DISCONNECT', 4: 'PING'}
F_ACK, F_RELIABLE, F_NEED_ACK, F_HAS_SIZE = 1, 2, 4, 8
COMPRESS_OVER = 400     # zlib-compress replies larger than this (game accepts compressed payloads)
MAX_FRAGMENT = 900      # split anything still larger into PRUDP fragments
KEY_SUM = 0x79          # measured from the game's SYN packets
RC4_KEY = b'CD&ML'      # verified; NOTE: a FRESH RC4 stream per packet (not continuous)


def checksum(data):
    # verified on real CONNECT packets: zero-pad to a multiple of 4, sum LE u32 words, + KEY_SUM
    data = data + b'\0' * (-len(data) % 4)
    return (sum(struct.unpack('<%dI' % (len(data) // 4), data)) + KEY_SUM) & 0xFFFFFFFF


class RC4:
    def __init__(self, key):
        s = list(range(256)); j = 0
        for i in range(256):
            j = (j + s[i] + key[i % len(key)]) & 0xFF
            s[i], s[j] = s[j], s[i]
        self.s, self.i, self.j = s, 0, 0

    def crypt(self, data):
        s, i, j, out = self.s, self.i, self.j, bytearray()
        for b in data:
            i = (i + 1) & 0xFF; j = (j + s[i]) & 0xFF
            s[i], s[j] = s[j], s[i]
            out.append(b ^ s[(s[i] + s[j]) & 0xFF])
        self.i, self.j = i, j
        return bytes(out)


def parse(d):
    if len(d) < 14 or checksum(d[:-4]) != struct.unpack_from('<I', d, len(d) - 4)[0]:
        return None
    p = dict(src=d[0], dst=d[1], type=d[2] & 7, flags=d[2] >> 3, session=d[3],
             sig=d[4:8], seq=struct.unpack_from('<H', d, 8)[0])
    o, end = 10, len(d) - 4
    if p['type'] in (SYN, CONNECT):
        p['conn_sig'] = d[o:o + 4]; o += 4
    if p['type'] == DATA:
        p['frag'] = d[o]; o += 1
    if p['flags'] & F_HAS_SIZE:
        o += 2
    p['payload'] = d[o:end]
    return p


def build(src, dst, typ, flags, session, sig, seq, conn_sig=None, frag=None, payload=b''):
    d = bytes([src, dst, typ | (flags << 3), session]) + sig + struct.pack('<H', seq)
    if conn_sig is not None:
        d += conn_sig
    if frag is not None:
        d += bytes([frag])
    d += payload
    return d + struct.pack('<I', checksum(d))


class Connection:
    def __init__(self):
        self.server_sig = os.urandom(2) + b"\0\0"  # upper bytes 0: checksum tail is unambiguous
        self.client_sig = b'\0' * 4       # learned from CONNECT
        self.session = 0
        self.rx = RC4(RC4_KEY)            # client -> server stream
        self.tx = RC4(RC4_KEY)            # server -> client stream
        self.out_seq = 1
        self.seen = set()                 # DATA seqs already processed (retransmits)


ALL_SERVERS = []   # live PRUDP servers (auth + secure)


class PRUDPServer(asyncio.DatagramProtocol):
    """asyncio DatagramProtocol; `log` is a function(str)."""
    def __init__(self, log, on_data=None):
        self.log, self.on_data, self.conns = log, on_data, {}

    def connection_made(self, transport):
        self.transport = transport
        ALL_SERVERS.append(self)

    def kick_all(self):
        """Server-side DISCONNECT to every connected game (used when the logged-in profile changes)."""
        n = 0
        for (addr, src), c in list(self.conns.items()):
            self.send(addr, build(getattr(c, 'me', 0x31), src, DISCONNECT, F_RELIABLE | F_NEED_ACK, c.session, c.client_sig, c.out_seq))
            c.out_seq += 1
            n += 1
        self.conns.clear()
        return n

    def error_received(self, exc):
        self.log(f'PRUDP socket error (ignored): {exc}')

    def connection_lost(self, exc):
        pass

    def send(self, addr, pkt):
        self.transport.sendto(pkt, addr)

    def datagram_received(self, d, addr):
        p = parse(d)
        if p is None:
            self.log(f'PRUDP bad/unknown packet from {addr}: {d.hex()}')
            return
        key = (addr, p['src'])
        name = TYPE_NAMES.get(p['type'], p['type'])
        self.log(f'PRUDP <- {name} flags={p["flags"]:#x} src={p["src"]:#x} dst={p["dst"]:#x} '
                 f'sess={p["session"]} seq={p["seq"]} sig={p["sig"].hex()} payload={len(p["payload"])}B')
        if p['flags'] & F_ACK:
            return                                    # client acknowledging us
        c = self.conns.get(key)
        me, them = p['dst'], p['src']

        if p['type'] == SYN:
            c = self.conns[key] = Connection()
            c.me = me
            self.send(addr, build(me, them, SYN, F_ACK, 0, b'\0' * 4, p['seq'], conn_sig=c.server_sig))
            self.log(f'PRUDP -> SYN/ACK conn_sig={c.server_sig.hex()}')
        elif c is None:
            self.log('PRUDP   (no connection for this packet; ignored)')
        elif p['type'] == CONNECT:
            c.client_sig, c.session = p['conn_sig'], p['session']
            if p['payload']:
                self.log(f'PRUDP   CONNECT payload: {p["payload"].hex()}')
            self.send(addr, build(me, them, CONNECT, F_ACK, c.session, c.client_sig, p['seq'],
                                  conn_sig=b'\0' * 4))
            self.log(f'PRUDP -> CONNECT/ACK (client sig {c.client_sig.hex()})')
        elif p['type'] == DATA:
            if p['flags'] & F_NEED_ACK:
                self.send(addr, build(me, them, DATA, F_ACK, c.session, c.client_sig, p['seq'], frag=0))
            if p['seq'] in c.seen:
                self.log('PRUDP   (retransmit, already handled)')
                return
            c.seen.add(p['seq'])
            plain = RC4(RC4_KEY).crypt(p['payload'])
            if plain and plain[0] != 0:                # first byte = compression ratio, 0 = none
                try:
                    plain = b'\0' + zlib.decompress(plain[1:])
                except zlib.error as e:
                    self.log(f'PRUDP   zlib failed ({e})')
            self.log(f'PRUDP   DATA frag={p["frag"]} decrypted {len(plain)}B: {plain[:512].hex()}')
            # Ubisoft payload = 1-byte compression flag (0 = none) + RMC message
            if len(plain) >= 9 and plain[0] == 0:
                size, proto = struct.unpack_from('<IB', plain, 1)
                call, method = struct.unpack_from('<II', plain, 6)
                self.log(f'PRUDP   RMC size={size} ({"OK" if size == len(plain) - 5 else "MISMATCH"}) '
                         f'proto={proto & 0x7f:#x} {"request" if proto & 0x80 else "response"} '
                         f'call={call} method={method} args={plain[14:].hex()}')
            if self.on_data:
                reply = self.on_data(self, addr, c, plain, self.log)
                if reply:
                    raw_len = len(reply)
                    if raw_len > COMPRESS_OVER and reply[0] == 0:
                        packed = zlib.compress(reply[1:], 9)
                        if len(packed) + 1 < raw_len:   # first byte = compression ratio (rounded up)
                            ratio = min(255, -(-(raw_len - 1) // len(packed)))
                            reply = bytes([ratio]) + packed
                    chunks = [reply[i:i + MAX_FRAGMENT] for i in range(0, len(reply), MAX_FRAGMENT)] or [b'']
                    for n, chunk in enumerate(chunks):  # fragment ids 1, 2, ... and 0 on the last one
                        frag = 0 if n == len(chunks) - 1 else n + 1
                        pkt = build(me, them, DATA, F_RELIABLE | F_NEED_ACK, c.session, c.client_sig,
                                    c.out_seq, frag=frag, payload=RC4(RC4_KEY).crypt(chunk))
                        c.out_seq += 1
                        self.send(addr, pkt)
                    self.log(f'PRUDP -> DATA seq={c.out_seq - len(chunks)} {raw_len}B'
                             + (f' (zlib {len(reply)}B)' if len(reply) != raw_len else '')
                             + (f' in {len(chunks)} fragments' if len(chunks) > 1 else '')
                             + f': {reply[:200].hex()}')
        elif p['type'] == PING:
            if p['flags'] & F_NEED_ACK:
                self.send(addr, build(me, them, PING, F_ACK, c.session, c.client_sig, p['seq']))
        elif p['type'] == DISCONNECT:
            self.send(addr, build(me, them, DISCONNECT, F_ACK, c.session, c.client_sig, p['seq']))
            self.conns.pop(key, None)
            self.log('PRUDP   client disconnected')
