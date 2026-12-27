"""Gives the .rl-server folder (in the user folder: %USERPROFILE%/.rl-server) the game's own yellow "online" face as its icon.

Run by version.dll once, only when the player says yes to the Merged Pack prompt:
    python -I folder_icon.py <game folder> <.rl-server folder>
Reads world/common/ui/trc/saveicon/animation/saveicon_pack_loading_001_0.tga from the player's own Bundle_PC.ipk
(or the Merged Pack's stock backup of it), decodes the DXT texture and writes <folder>\\rl-server.ico (32-bit,
16..128 px) plus desktop.ini. Nothing from the game is shipped with version.dll. Exit 0 = done, 1 = skipped.
"""
import os, struct, sys, zlib

ENTRY = 'cache/itf_cooked/pc/world/common/ui/trc/saveicon/animation/saveicon_pack_loading_001_0.tga.ckd'
SIZES = (128, 64, 48, 32, 24, 16)


def read_entry(ipk, want):
    with open(ipk, 'rb') as f:
        hdr = f.read(0x30)
        magic, ver = struct.unpack_from('>II', hdr)
        if magic != 0x50EC12BA:
            return None
        nf_off = 0x2C if ver == 5 else 0x34
        base = struct.unpack_from('>I', hdr, 0x0C)[0]
        f.seek(nf_off)
        n = struct.unpack('>I', f.read(4))[0]
        tab = f.read(base - nf_off - 4)
        p = 0
        for _ in range(n):
            no, size, csize, _ts = struct.unpack_from('>IIIQ', tab, p); p += 20
            offs = struct.unpack_from('>%dQ' % no, tab, p); p += 8 * no
            dl = struct.unpack_from('>I', tab, p)[0]; d = tab[p + 4:p + 4 + dl]; p += 4 + dl
            nl = struct.unpack_from('>I', tab, p)[0]; nm = tab[p + 4:p + 4 + nl]; p += 4 + nl
            p += 8                                          # crc, flags
            if (d + nm).decode('utf-8', 'replace') == want and offs:
                f.seek(base + offs[0])
                raw = f.read(csize or size)
                return zlib.decompress(raw) if csize else raw
    return None


def rgb565(c):
    return (((c >> 11) & 31) * 255 // 31, ((c >> 5) & 63) * 255 // 63, (c & 31) * 255 // 31)


def decode_dds(dds):
    """DXT1/3/5 -> (w, h, RGBA bytes)."""
    h, w = struct.unpack_from('<II', dds, 12)
    four = dds[84:88]
    data = dds[128:]
    bs = 8 if four == b'DXT1' else 16
    out = bytearray(w * h * 4)
    i = 0
    for by in range(0, h, 4):
        for bx in range(0, w, 4):
            blk = data[i:i + bs]; i += bs
            cb = blk[bs - 8:]
            c0, c1, bits = struct.unpack_from('<HHI', cb)
            p0, p1 = rgb565(c0), rgb565(c1)
            if c0 > c1 or four != b'DXT1':
                pal = [p0, p1, tuple((2 * a + b) // 3 for a, b in zip(p0, p1)), tuple((a + 2 * b) // 3 for a, b in zip(p0, p1))]
            else:
                pal = [p0, p1, tuple((a + b) // 2 for a, b in zip(p0, p1)), (0, 0, 0)]
            if four == b'DXT3':
                alpha = [((int.from_bytes(blk[:8], 'little') >> (4 * k)) & 15) * 17 for k in range(16)]
            elif four == b'DXT5':
                a0, a1 = blk[0], blk[1]; ab = int.from_bytes(blk[2:8], 'little')
                ap = [a0, a1] + ([((6 - k) * a0 + (k + 1) * a1) // 7 for k in range(6)] if a0 > a1
                                 else [((4 - k) * a0 + (k + 1) * a1) // 5 for k in range(4)] + [0, 255])
                alpha = [ap[(ab >> (3 * k)) & 7] for k in range(16)]
            else:
                alpha = [0 if (c0 <= c1 and ((bits >> (2 * k)) & 3) == 3) else 255 for k in range(16)]
            for k in range(16):
                x, y = bx + (k & 3), by + (k >> 2)
                if x < w and y < h:
                    r, g, b = pal[(bits >> (2 * k)) & 3]
                    o = (y * w + x) * 4
                    out[o:o + 4] = bytes((r, g, b, alpha[k]))
    return w, h, bytes(out)


def resize(w, h, px, n):
    """Area-average down-scale (premultiplied, so transparent edges stay clean)."""
    out = bytearray(n * n * 4)
    for y in range(n):
        y0, y1 = y * h / n, (y + 1) * h / n
        for x in range(n):
            x0, x1 = x * w / n, (x + 1) * w / n
            acc = [0.0] * 4; tot = 0.0
            for sy in range(int(y0), min(h, int(y1 + 0.9999))):
                wy = min(y1, sy + 1) - max(y0, sy)
                for sx in range(int(x0), min(w, int(x1 + 0.9999))):
                    wt = wy * (min(x1, sx + 1) - max(x0, sx))
                    o = (sy * w + sx) * 4; a = px[o + 3] / 255.0
                    acc[0] += px[o] * a * wt; acc[1] += px[o + 1] * a * wt; acc[2] += px[o + 2] * a * wt
                    acc[3] += a * wt; tot += wt
            a = acc[3] / tot if tot else 0
            o = (y * n + x) * 4
            if a > 0:
                out[o:o + 3] = bytes(min(255, int(c / acc[3] + 0.5)) for c in acc[:3])
            out[o + 3] = min(255, int(a * 255 + 0.5))
    return bytes(out)



def dib(n, px):
    """Classic 32-bit icon entry: BITMAPINFOHEADER (double height), bottom-up BGRA rows, 1-bit AND mask."""
    hdr = struct.pack('<IiiHHIIiiII', 40, n, 2 * n, 1, 32, 0, 0, 0, 0, 0, 0)
    rows = b''.join(bytes(c for o in range(y * n * 4, (y + 1) * n * 4, 4) for c in (px[o + 2], px[o + 1], px[o], px[o + 3]))
                    for y in range(n - 1, -1, -1))
    stride = ((n + 31) // 32) * 4
    mask = b''
    for y in range(n - 1, -1, -1):
        bits = bytearray(stride)
        for x in range(n):
            if px[(y * n + x) * 4 + 3] == 0: bits[x >> 3] |= 0x80 >> (x & 7)
        mask += bytes(bits)
    return hdr + rows + mask


def ico(images):
    head = struct.pack('<HHH', 0, 1, len(images))
    off = 6 + 16 * len(images); dirs = b''; blobs = b''
    for n, data in images:
        dirs += struct.pack('<BBBBHHII', n % 256, n % 256, 0, 0, 1, 32, len(data), off)
        off += len(data); blobs += data
    return head + dirs + blobs


def main():
    game, folder = sys.argv[1], sys.argv[2]
    tex = None
    for ipk in (os.path.join(game, 'Bundle_PC.ipk'), os.path.join(game, '_RLMergedPack_stock', 'Bundle_PC.ipk')):
        try:
            tex = read_entry(ipk, ENTRY)
        except (OSError, struct.error, zlib.error):
            tex = None
        if tex:
            break
    if not tex or tex.find(b'DDS ') < 0:
        print('folder icon: texture not found'); return 1
    w, h, px = decode_dds(tex[tex.find(b'DDS '):])
    icon = os.path.join(folder, 'rl-server.ico')
    ini = os.path.join(folder, 'desktop.ini')
    import ctypes
    k32 = ctypes.windll.kernel32
    for p in (icon, ini):                                   # hidden/system files cannot be overwritten as they are
        if os.path.exists(p):
            k32.SetFileAttributesW(p, 0x80)
    with open(icon, 'wb') as f:
        f.write(ico([(n, dib(n, px if n == w else resize(w, h, px, n))) for n in SIZES]))
    with open(ini, 'w', encoding='mbcs', newline='\r\n') as f:
        f.write('[.ShellClassInfo]\nIconResource=rl-server.ico,0\nIconFile=rl-server.ico\nIconIndex=0\n'
                'InfoTip=Lumline local server (Legends Enhanced)\n')
    k32.SetFileAttributesW(icon, 0x02)                      # hidden
    k32.SetFileAttributesW(ini, 0x02 | 0x04)                # hidden + system
    attrs = k32.GetFileAttributesW(folder)
    if attrs != 0xFFFFFFFF:
        k32.SetFileAttributesW(folder, attrs | 0x01)        # read-only flag on a folder = "read desktop.ini"
    ctypes.windll.shell32.SHChangeNotify(0x00002000, 0x0005, ctypes.c_wchar_p(folder), None)   # SHCNE_UPDATEITEM
    print('folder icon: set from', ENTRY.rsplit('/', 1)[1]); return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:                                  # an icon is never worth a failed start
        print('folder icon: skipped (%s)' % e); sys.exit(1)
