/* lumrelay.cpp - Lumline inside version.dll: no local server (CLOUD_PLAN section 8, steps 2 and 3).
 *
 * What the Python server (logger.py + relay.py + prudp.py) did for the game, done in the game's own process:
 *   - HTTP on 127.0.0.1:69 (the DLL already sends the game's port-80 connections there): the fake Ubisoft login
 *     (LogInAndGet, answered once this PC is signed in with Lumline), the online config (the game's network address =
 *     this PC) and ghost files (GET / PUT /ghost/<id>, cached in <dir>\ghosts).
 *   - PRUDP v0 on UDP 127.0.0.1:22650 (sign-in) and 22651 (secure connection): the game's own protocol, as prudp.py
 *     (checksum, RC4 with a fresh stream per packet, SYN / CONNECT / DATA / PING / DISCONNECT, acks, fragments, zlib
 *     for replies over 400 bytes). The calls, as relay.py: sign-in and secure connection answered here, UserStorage
 *     ghost URLs here, RegisterGhost uploads the run to Lumline, every other call goes to Lumline (POST /v2/rmc) with
 *     a read-only reply cache for when Lumline can't be reached.
 * It has no overlay dependencies: the host gives it the Lumline calls, the signed-in player and a log
 * (overlay.cpp in the DLL, tests/lumrelay/relay_host.cpp in the test).
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <deque>
#include <mutex>
#include <thread>
#include <functional>
#include <stdio.h>
#pragma comment(lib, "ws2_32.lib")

struct LumRelayHost {
    /* a Lumline call with this PC's token: (method, path, body, extra header lines "Name: value\r\n", timeout ms,
       status out) -> reply body; status 0 = not signed in / not reachable */
    std::function<std::string(const char *, const std::string &, const std::string &, const std::string &, unsigned, int *)> lumline;
    std::function<bool(unsigned *pid, std::string *name)> player;    /* the signed-in Lumline player, or false */
    std::function<void(const std::string &)> log;
    std::wstring dir;                                                /* cache folder (ghosts, relay_cache.txt) */
    int http_port = 69, auth_port = 22650, secure_port = 22651;
};

namespace lumrelay {

static LumRelayHost H;
static std::mutex g_mx;                                   /* guards the maps below */

/* ---------- little helpers ---------- */
static void put16(std::string &o, unsigned v) { o += (char)(v & 0xFF); o += (char)((v >> 8) & 0xFF); }
static void put32(std::string &o, unsigned v) { for (int i = 0; i < 4; i++) o += (char)((v >> (8 * i)) & 0xFF); }
static void put64(std::string &o, unsigned long long v) { for (int i = 0; i < 8; i++) o += (char)((v >> (8 * i)) & 0xFF); }
static unsigned get16(const std::string &s, size_t o) { return o + 2 <= s.size() ? (unsigned char)s[o] | (unsigned char)s[o + 1] << 8 : 0; }
static unsigned get32(const std::string &s, size_t o)
{
    if (o + 4 > s.size()) return 0;
    return (unsigned)(unsigned char)s[o] | (unsigned)(unsigned char)s[o + 1] << 8 | (unsigned)(unsigned char)s[o + 2] << 16 | (unsigned)(unsigned char)s[o + 3] << 24;
}
static unsigned long long get64(const std::string &s, size_t o) { return get32(s, o) | (unsigned long long)get32(s, o + 4) << 32; }
static std::string w_string(const std::string &s) { std::string o; put16(o, (unsigned)s.size() + 1); o += s; o += '\0'; return o; }
static std::string r_string(const std::string &b, size_t o)
{
    unsigned n = get16(b, o);
    if (o + 2 + n > b.size()) return "";
    std::string v = b.substr(o + 2, n);
    while (!v.empty() && v.back() == '\0') v.pop_back();
    return v;
}
static std::string hex(const std::string &b)
{
    static const char *d = "0123456789abcdef"; std::string o; o.reserve(b.size() * 2);
    for (unsigned char c : b) { o += d[c >> 4]; o += d[c & 15]; }
    return o;
}
static std::string unhex(const std::string &h)
{
    std::string o;
    for (size_t i = 0; i + 1 < h.size(); i += 2) {
        auto v = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : 0; };
        o += (char)(v(h[i]) << 4 | v(h[i + 1]));
    }
    return o;
}
static std::string jesc(const std::string &s)
{
    std::string o;
    for (unsigned char c : s) { if (c == '"' || c == '\\') o += '\\'; if (c >= 0x20) o += (char)c; }
    return o;
}
static std::string jfield(const std::string &j, const char *key)    /* "key":"value" (compact or spaced JSON) */
{
    size_t p = j.find(std::string("\"") + key + "\"");
    if (p == std::string::npos) return "";
    p = j.find(':', p);
    if (p == std::string::npos) return "";
    while (++p < j.size() && j[p] == ' ') {}
    if (p >= j.size() || j[p] != '"') return "";
    size_t e = j.find('"', p + 1);
    return e == std::string::npos ? "" : j.substr(p + 1, e - p - 1);
}
static void logf(const char *fmt, ...)
{
    char b[600]; va_list a; va_start(a, fmt); vsnprintf(b, sizeof b, fmt, a); va_end(a);
    if (H.log) H.log(b);
}
static std::wstring path_of(const wchar_t *name) { return H.dir + L"\\" + name; }
static bool read_file(const std::wstring &p, std::string *out)
{
    FILE *f = NULL;
    if (_wfopen_s(&f, p.c_str(), L"rb") || !f) return false;
    out->clear(); char b[65536]; size_t n;
    while ((n = fread(b, 1, sizeof b, f)) > 0) out->append(b, n);
    fclose(f);
    return true;
}
static bool write_file(const std::wstring &p, const std::string &data)       /* via .part, so a reader never sees half */
{
    std::wstring t = p + L".part"; FILE *f = NULL;
    if (_wfopen_s(&f, t.c_str(), L"wb") || !f) return false;
    bool ok = fwrite(data.data(), 1, data.size(), f) == data.size();
    fclose(f);
    return ok && MoveFileExW(t.c_str(), p.c_str(), MOVEFILE_REPLACE_EXISTING);
}

/* ---------- zlib (RFC 1950/1951): fixed-Huffman deflate with a simple LZ77, enough for the game's replies ---------- */
struct Bits { std::string out; unsigned acc = 0; int n = 0;
    void put(unsigned v, int bits) { acc |= v << n; n += bits; while (n >= 8) { out += (char)(acc & 0xFF); acc >>= 8; n -= 8; } }
    void putrev(unsigned code, int bits) { unsigned r = 0; for (int i = 0; i < bits; i++) r |= ((code >> i) & 1) << (bits - 1 - i); put(r, bits); }
    void flush() { if (n) { out += (char)(acc & 0xFF); acc = 0; n = 0; } } };
static void lit(Bits &b, unsigned v)
{
    if (v < 144) b.putrev(0x30 + v, 8);
    else if (v < 256) b.putrev(0x190 + v - 144, 9);
    else if (v < 280) b.putrev(v - 256, 7);
    else b.putrev(0xC0 + v - 280, 8);
}
/* zlib inflate (stored, fixed and dynamic Huffman blocks): the game compresses some of its requests.
   false on bad data or output over 1 MB. */
struct Inflate {
    const unsigned char *p, *end; unsigned bits = 0, nb = 0; bool bad = false;
    int bit() { if (!nb) { if (p >= end) { bad = true; return 0; } bits = *p++; nb = 8; } int b = bits & 1; bits >>= 1; nb--; return b; }
    unsigned get(int n) { unsigned v = 0; for (int i = 0; i < n; i++) v |= (unsigned)bit() << i; return v; }
    struct Huff { unsigned short count[16], sym[320]; };
    static void build(Huff &h, const unsigned char *len, int n) {
        unsigned short offs[16]; memset(h.count, 0, sizeof h.count);
        for (int i = 0; i < n; i++) h.count[len[i]]++;
        h.count[0] = 0; offs[1] = 0;
        for (int i = 1; i < 15; i++) offs[i + 1] = offs[i] + h.count[i];
        for (int i = 0; i < n; i++) if (len[i]) h.sym[offs[len[i]]++] = (unsigned short)i;
    }
    int decode(const Huff &h) {
        int code = 0, first = 0, index = 0;
        for (int l = 1; l < 16; l++) {
            code |= bit(); int c = h.count[l];
            if (code - c < first) return h.sym[index + (code - first)];
            index += c; first += c; first <<= 1; code <<= 1;
            if (bad) return -1;
        }
        bad = true; return -1;
    }
};
static bool zlib_inflate(const std::string &in, std::string &out)
{
    static const unsigned short lbase[29] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
    static const unsigned char lext[29] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
    static const unsigned short dbase[30] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
    static const unsigned char dext[30] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
    static const unsigned char clord[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    out.clear();
    if (in.size() < 6 || (in[0] & 0x0F) != 8) return false;
    Inflate z; z.p = (const unsigned char *)in.data() + 2; z.end = (const unsigned char *)in.data() + in.size();
    int last;
    do {
        last = z.bit(); int type = (int)z.get(2);
        if (type == 0) {
            z.nb = 0;
            if (z.end - z.p < 4) return false;
            unsigned len = z.p[0] | z.p[1] << 8; z.p += 4;
            if ((size_t)(z.end - z.p) < len) return false;
            out.append((const char *)z.p, len); z.p += len;
        } else if (type == 1 || type == 2) {
            Inflate::Huff lt, dt; unsigned char len[320];
            if (type == 1) {
                for (int i = 0; i < 288; i++) len[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
                Inflate::build(lt, len, 288);
                for (int i = 0; i < 30; i++) len[i] = 5;
                Inflate::build(dt, len, 30);
            } else {
                int hl = (int)z.get(5) + 257, hd = (int)z.get(5) + 1, hc = (int)z.get(4) + 4;
                unsigned char cl[19] = {0};
                for (int i = 0; i < hc; i++) cl[clord[i]] = (unsigned char)z.get(3);
                Inflate::Huff ct; Inflate::build(ct, cl, 19);
                for (int i = 0; i < hl + hd;) {
                    int sym = z.decode(ct); if (sym < 0) return false;
                    if (sym < 16) len[i++] = (unsigned char)sym;
                    else {
                        int rep, v = 0;
                        if (sym == 16) { if (!i) return false; v = len[i - 1]; rep = 3 + (int)z.get(2); }
                        else if (sym == 17) rep = 3 + (int)z.get(3);
                        else rep = 11 + (int)z.get(7);
                        if (i + rep > hl + hd) return false;
                        while (rep--) len[i++] = (unsigned char)v;
                    }
                }
                Inflate::build(lt, len, hl);
                Inflate::build(dt, len + hl, hd);
            }
            for (;;) {
                int sym = z.decode(lt); if (sym < 0) return false;
                if (sym < 256) out += (char)sym;
                else if (sym == 256) break;
                else {
                    sym -= 257; if (sym >= 29) return false;
                    unsigned l = lbase[sym] + z.get(lext[sym]);
                    int d = z.decode(dt); if (d < 0 || d >= 30) return false;
                    size_t dist = dbase[d] + z.get(dext[d]);
                    if (dist > out.size()) return false;
                    size_t from = out.size() - dist;
                    for (unsigned k = 0; k < l; k++) out += out[from + k];
                }
                if (out.size() > (1u << 20) || z.bad) return false;
            }
        } else return false;
        if (z.bad) return false;
    } while (!last);
    return true;
}

static std::string zlib_compress(const std::string &in)
{
    static const unsigned lbase[29] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
    static const unsigned lext[29] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
    static const unsigned dbase[30] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
    static const unsigned dext[30] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
    Bits b;
    b.out += (char)0x78; b.out += (char)0x01;                /* zlib header: deflate, 32K window, no dictionary */
    b.put(1, 1); b.put(1, 2);                                  /* last block, fixed Huffman */
    const unsigned char *s = (const unsigned char *)in.data(); size_t n = in.size(), i = 0;
    while (i < n) {
        size_t best = 0, dist = 0;
        size_t lo = i > 4096 ? i - 4096 : 0;
        for (size_t j = lo; j < i; j++) {                      /* longest match in the last 4 KB (replies are small) */
            size_t k = 0;
            while (k < 258 && i + k < n && s[j + k] == s[i + k]) k++;
            if (k > best) { best = k; dist = i - j; if (k == 258) break; }
        }
        if (best >= 3) {
            int c = 0; while (c < 28 && lbase[c + 1] <= best) c++;
            lit(b, 257 + c); if (lext[c]) b.put((unsigned)(best - lbase[c]), lext[c]);
            int d = 0; while (d < 29 && dbase[d + 1] <= dist) d++;
            b.putrev(d, 5); if (dext[d]) b.put((unsigned)(dist - dbase[d]), dext[d]);
            i += best;
        } else lit(b, s[i++]);
    }
    lit(b, 256);
    b.flush();
    unsigned a = 1, c2 = 0;                                    /* Adler-32, big-endian */
    for (size_t k = 0; k < n; k++) { a = (a + s[k]) % 65521; c2 = (c2 + a) % 65521; }
    unsigned ad = c2 << 16 | a;
    for (int k = 3; k >= 0; k--) b.out += (char)((ad >> (8 * k)) & 0xFF);
    return b.out;
}

/* ---------- RMC framing (relay.py) ---------- */
enum { QRESULT_OK = 0x00010001, CONNECTION_ID = 0x2000, AUTH_PROTO = 0x10, SECCONN_PROTO = 0x0B, USERSTORAGE_PROTO = 0x35,
       OLS_PROTO = 200, REGISTER_GHOST = 13, CACHE_MAX = 400 };
static const unsigned long long GHOST_ID_MIN = 0x4000000000000000ULL;
static std::string proto_header(unsigned proto)
{
    std::string o;
    if (proto < 0x7F) o += (char)proto; else { o += (char)0x7F; put16(o, proto); }
    return o;
}
static std::string rmc_response(unsigned proto, unsigned call, unsigned method, const std::string &data)
{
    std::string body = proto_header(proto) + '\x01';
    put32(body, call); put32(body, method | 0x8000); body += data;
    std::string o(1, '\0'); put32(o, (unsigned)body.size()); return o + body;
}
static std::string rmc_error(unsigned proto, unsigned call)
{
    std::string body = proto_header(proto) + '\0';
    put32(body, 0x80010002); put32(body, call);
    std::string o(1, '\0'); put32(o, (unsigned)body.size()); return o + body;
}
static bool read_only(unsigned proto, unsigned m)
{
    if (proto == OLS_PROTO) return m == 1 || m == 4 || m == 5 || m == 6 || m == 9 || m == 10 || m == 14 || m == 15 || m == 16;
    return (proto == 0x1D && (m == 3 || m == 11)) || (proto == 0x23 && m == 1) || (proto == 0x31 && m >= 1 && m <= 7) ||
           (proto == 0x24 && (m == 3 || m == 4));
}

/* ---------- the read-only reply cache (relay_cache.txt: key TAB reply hex, newest last) ---------- */
static std::map<std::string, std::string> g_cache;
static std::deque<std::string> g_cache_order;
static bool g_cache_loaded;
static void cache_load()
{
    if (g_cache_loaded) return;
    g_cache_loaded = true;
    std::string t;
    if (!read_file(path_of(L"relay_cache.txt"), &t)) return;
    size_t p = 0;
    while (p < t.size()) {
        size_t e = t.find('\n', p); if (e == std::string::npos) e = t.size();
        std::string line = t.substr(p, e - p); p = e + 1;
        size_t tab = line.find('\t');
        if (tab != std::string::npos && !g_cache.count(line.substr(0, tab))) { g_cache[line.substr(0, tab)] = line.substr(tab + 1); g_cache_order.push_back(line.substr(0, tab)); }
    }
}
static void cache_put(const std::string &key, const std::string &reply_hex)
{
    cache_load();
    if (g_cache.count(key)) for (auto it = g_cache_order.begin(); it != g_cache_order.end(); ++it) if (*it == key) { g_cache_order.erase(it); break; }
    g_cache[key] = reply_hex; g_cache_order.push_back(key);
    while (g_cache_order.size() > CACHE_MAX) { g_cache.erase(g_cache_order.front()); g_cache_order.pop_front(); }
    std::string t;
    for (auto &k : g_cache_order) t += k + "\t" + g_cache[k] + "\n";
    write_file(path_of(L"relay_cache.txt"), t);
}

/* ---------- ghosts ---------- */
static std::map<unsigned long long, std::pair<unsigned, unsigned long long>> g_pending;   /* upload id -> (type, id) */
static std::wstring ghost_path(unsigned long long id)
{
    wchar_t n[64]; swprintf_s(n, 64, L"ghosts\\%llu.ghost", id); return path_of(n);
}
static std::string content_url(unsigned long long id)
{
    char p[64]; sprintf_s(p, sizeof p, "/ghost/%llu", id);
    return w_string("http://") + w_string("127.0.0.1") + w_string(p);
}
static bool fetch_ghost(unsigned long long gid)
{
    std::wstring p = ghost_path(gid);
    if (GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    int st = 0; char path[64]; sprintf_s(path, sizeof path, "/v1/ghostid/%llu", gid);
    std::string d = H.lumline("GET", path, "", "", 10000, &st);
    if (st == 200 && d.size() >= 4 && d.compare(0, 4, "\x0c\xfe\xed\xba", 4) == 0) return write_file(p, d);
    logf("ghost %llu not available (%d)", gid, st);
    return false;
}
static std::vector<unsigned long long> board_ghost_ids(unsigned method, const std::string &d)
{   /* relay.py _board_ghost_ids: 10 = one list of rows, 14 = four paintings with a list each; a row = u32 pid,
       string name, u64 ghost, 28 more bytes */
    std::vector<unsigned long long> ids; std::vector<size_t> lists; size_t o = 0;
    if (method == 10) lists.push_back(0);
    else {
        o = 4;
        for (unsigned p = 0, np = get32(d, 0); p < np && p < 16 && o < d.size(); p++) {
            o += 28; lists.push_back(o);
            unsigned n = get32(d, o); o += 4;
            for (unsigned r = 0; r < n && r < 1000 && o < d.size(); r++) o += 4 + 2 + get16(d, o + 4) + 28;
            o += 4;
        }
    }
    for (size_t start : lists) {
        o = start;
        unsigned n = get32(d, o); o += 4;
        for (unsigned r = 0; r < n && r < 1000 && o + 6 <= d.size(); r++) {
            o += 4 + 2 + get16(d, o + 4);
            if (o + 8 > d.size()) break;
            ids.push_back(get64(d, o));
            o += 28;
        }
    }
    std::vector<unsigned long long> out;
    for (auto g : ids) if (g >= GHOST_ID_MIN) out.push_back(g);
    return out;
}
static std::string userstorage_reply(unsigned method, const std::string &args)
{
    std::lock_guard<std::mutex> lk(g_mx);
    std::string o;
    if (method == 6) {                                         /* SaveContentAndGetUploadInfo -> URL, pending id, headers */
        if (args.size() < 16) return o;
        size_t b = args.size() - 16;
        unsigned type = get32(args, b + 4); unsigned long long id = get64(args, b + 8);
        if (!id) id = GetTickCount64() + 1700000000000ULL;
        g_pending[id] = { type, id };
        o = content_url(id); put64(o, id); put32(o, 0);
        return o;
    }
    if (method == 7) {                                         /* UploadEnd -> content key */
        unsigned long long pend = get64(args, 0);
        auto it = g_pending.find(pend);
        std::pair<unsigned, unsigned long long> k = it != g_pending.end() ? it->second : std::make_pair(0x80000001u, pend);
        if (it != g_pending.end()) g_pending.erase(it);
        put32(o, k.first); put64(o, k.second);
        return o;
    }
    unsigned long long id = get64(args, 4);
    if (id >= GHOST_ID_MIN) fetch_ghost(id);
    if (method == 9) return content_url(id);                   /* GetContentURL */
    std::string data; read_file(ghost_path(id), &data);        /* GetContentDB */
    put32(o, (unsigned)data.size()); return o + data;
}
static void register_ghost(const std::string &args)          /* the run just uploaded: to Lumline with its score */
{
    unsigned long long gid = get64(args, 0); unsigned cid = get32(args, 8);
    unsigned raw = get32(args, 16); float score; memcpy(&score, &raw, 4);
    std::thread([gid, cid, score] {
        std::string data;
        for (int i = 0; i < 20 && !read_file(ghost_path(gid), &data); i++) Sleep(500);   /* uploaded around this call */
        if (data.empty()) { logf("ghost %llu: file never arrived", gid); return; }
        char path[48], hdr[64];
        sprintf_s(path, sizeof path, "/v1/ghost/%u", cid);
        sprintf_s(hdr, sizeof hdr, "X-Score: %.6f\r\n", (double)score);
        int st = 0;
        H.lumline("PUT", path, data, hdr, 15000, &st);
        logf("ghost %llu of challenge %u (%.2f) sent to Lumline: %d", gid, cid, (double)score, st);
    }).detach();
}

/* ---------- one game call (relay.py handle) ---------- */
static std::string handle(int local_port, const std::string &plain)
{
    if (plain.size() < 14 || plain[0] != 0 || !((unsigned char)plain[5] & 0x80)) return "";
    unsigned proto = (unsigned char)plain[5] & 0x7F; size_t o = 6;
    if (proto == 0x7F) { proto = get16(plain, 6); o = 8; }
    unsigned call = get32(plain, o), method = get32(plain, o + 4);
    std::string args = plain.substr(o + 8);
    unsigned pid = 0; std::string name;
    if (!H.player(&pid, &name)) return "";                     /* not signed in: no online answers (as relay.py) */

    if (proto == AUTH_PROTO && method >= 1 && method <= 4) {   /* Authenticate / LoginWithToken(Ex) / Login */
        bool secure = local_port == H.secure_port;
        char url[96]; sprintf_s(url, sizeof url, "prudp:/address=127.0.0.1;port=%d;sid=1;stream=3", H.secure_port);
        std::string d; put32(d, QRESULT_OK); put32(d, pid);
        d += w_string(secure ? "" : url); put32(d, 0); d += w_string(""); d += w_string("Welcome to Lumline");
        logf("login (%s) -> pid %#x", secure ? "secure" : "auth", pid);
        return rmc_response(proto, call, method, d);
    }
    if ((proto == SECCONN_PROTO && (method == 1 || method == 4)) || (proto == AUTH_PROTO && (method == 6 || method == 7))) {
        std::string pub = get32(args, 0) ? r_string(args, 4) : "prudp:/address=127.0.0.1;port=3074";
        std::string d; put32(d, QRESULT_OK); put32(d, CONNECTION_ID); d += w_string(pub);
        return rmc_response(proto, call, method, d);
    }
    if (proto == USERSTORAGE_PROTO)
        return method >= 6 && method <= 9 ? rmc_response(proto, call, method, userstorage_reply(method, args)) : rmc_error(proto, call);
    if (proto == OLS_PROTO && method == REGISTER_GHOST && args.size() >= 20) {
        register_ghost(args);
        return rmc_response(proto, call, method, "");
    }
    /* everything else: Lumline */
    char key0[48]; sprintf_s(key0, sizeof key0, "%u|%u|%u|", pid, proto, method);
    std::string key = key0 + hex(args);
    char head[64]; sprintf_s(head, sizeof head, "{\"proto\": %u, \"method\": %u, \"args\": \"", proto, method);
    char pidtxt[16]; sprintf_s(pidtxt, sizeof pidtxt, "%u", pid);
    std::string body = head + hex(args) + "\", \"ctx\": {\"pid\": " + pidtxt + ", \"name\": \"" + jesc(name) +
                       "\", \"rivals\": true, \"own\": [], \"local\": []}}";
    int st = 0;
    std::string r = H.lumline("POST", "/v2/rmc", body, "", 6000, &st);
    if (st == 200 && (r.find("\"ok\":true") != std::string::npos || r.find("\"ok\": true") != std::string::npos)) {
        std::string data = unhex(jfield(r, "reply"));
        if (read_only(proto, method)) { std::lock_guard<std::mutex> lk(g_mx); cache_put(key, hex(data)); }
        if (proto == OLS_PROTO && (method == 10 || method == 14)) {         /* the runs on this board, before the run */
            std::vector<unsigned long long> ids = board_ghost_ids(method, data);
            if (!ids.empty()) std::thread([ids] { for (auto g : ids) fetch_ghost(g); }).detach();
        }
        return rmc_response(proto, call, method, data);
    }
    logf("call %u/%u: Lumline did not answer (%d)", proto, method, st);
    std::lock_guard<std::mutex> lk(g_mx);
    cache_load();
    if (read_only(proto, method) && g_cache.count(key)) return rmc_response(proto, call, method, unhex(g_cache[key]));
    return rmc_error(proto, call);
}

/* ---------- PRUDP v0 (prudp.py) ---------- */
enum { SYN, CONNECT, DATA, DISCONNECT, PING };
enum { F_ACK = 1, F_RELIABLE = 2, F_NEED_ACK = 4, F_HAS_SIZE = 8 };
static unsigned checksum(const std::string &d)
{
    unsigned s = 0; size_t i = 0;
    for (; i + 4 <= d.size(); i += 4) s += get32(d, i);
    unsigned w = 0; for (size_t k = 0; i + k < d.size(); k++) w |= (unsigned)(unsigned char)d[i + k] << (8 * k);
    return s + w + 0x79;
}
static std::string rc4(const std::string &in)                 /* key "CD&ML", a fresh stream for every packet */
{
    static const char key[] = "CD&ML"; unsigned char S[256]; int i, j = 0;
    for (i = 0; i < 256; i++) S[i] = (unsigned char)i;
    for (i = 0; i < 256; i++) { j = (j + S[i] + (unsigned char)key[i % 5]) & 0xFF; std::swap(S[i], S[j]); }
    std::string o(in); i = j = 0;
    for (size_t k = 0; k < o.size(); k++) {
        i = (i + 1) & 0xFF; j = (j + S[i]) & 0xFF; std::swap(S[i], S[j]);
        o[k] = (char)(o[k] ^ S[(S[i] + S[j]) & 0xFF]);
    }
    return o;
}
static std::string build(int src, int dst, int type, int flags, int session, const std::string &sig, unsigned seq,
                         const std::string *conn_sig, int frag, const std::string &payload)
{
    std::string d; d += (char)src; d += (char)dst; d += (char)(type | flags << 3); d += (char)session;
    d += sig; put16(d, seq);
    if (conn_sig) d += *conn_sig;
    if (frag >= 0) d += (char)frag;
    d += payload;
    put32(d, checksum(d));
    return d;
}
/* a socket bound to 127.0.0.1:port that child processes don't inherit (the Steam exe starts the game a second time:
   an inherited socket would keep the port busy with nobody reading it). Busy: try again every 2 s. */
static SOCKET bound_socket(int type, int port)
{
    for (int tries = 0;; tries++) {
        SOCKET s = WSASocketW(AF_INET, type, type == SOCK_DGRAM ? IPPROTO_UDP : IPPROTO_TCP, NULL, 0, 0x80 /* WSA_FLAG_NO_HANDLE_INHERIT */);
        if (s == INVALID_SOCKET) s = socket(AF_INET, type, type == SOCK_DGRAM ? IPPROTO_UDP : IPPROTO_TCP);
        if (s != INVALID_SOCKET) {
            SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
            BOOL ex = TRUE; setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&ex, sizeof ex);
            sockaddr_in a = {}; a.sin_family = AF_INET; a.sin_port = htons((u_short)port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (!bind(s, (sockaddr *)&a, sizeof a) && (type == SOCK_DGRAM || !listen(s, 16))) {
                logf("listening on %s 127.0.0.1:%d%s", type == SOCK_DGRAM ? "UDP" : "TCP", port, tries ? " (it was busy, now free)" : "");
                return s;
            }
            closesocket(s);
        }
        if (tries == 0) logf("%s %d is busy: trying again every 2 s", type == SOCK_DGRAM ? "UDP" : "TCP", port);
        Sleep(2000);
    }
}
struct Conn { int me = 0x31; std::string server_sig, client_sig = std::string(4, '\0'); int session = 0; unsigned out_seq = 1; std::set<unsigned> seen; };

static void udp_server(int port)
{
    SOCKET s = bound_socket(SOCK_DGRAM, port);
    std::map<std::string, Conn> conns;
    const std::string zero4(4, '\0');
    for (;;) {
        char buf[4096]; sockaddr_in from = {}; int fl = sizeof from;
        int n = recvfrom(s, buf, sizeof buf, 0, (sockaddr *)&from, &fl);
        if (n == SOCKET_ERROR) { if (WSAGetLastError() == WSAECONNRESET) continue; Sleep(10); continue; }
        std::string d(buf, n);
        if (n < 14 || checksum(d.substr(0, n - 4)) != get32(d, n - 4)) continue;
        int src = (unsigned char)d[0], dst = (unsigned char)d[1], type = d[2] & 7, flags = (unsigned char)d[2] >> 3, session = (unsigned char)d[3];
        unsigned seq = get16(d, 8); size_t o = 10;
        std::string conn_sig;
        if (type == SYN || type == CONNECT) { conn_sig = d.substr(o, 4); o += 4; }
        if (type == DATA) o += 1;
        if (flags & F_HAS_SIZE) o += 2;
        std::string payload = o <= (size_t)n - 4 ? d.substr(o, n - 4 - o) : "";
        if (flags & F_ACK) continue;                           /* the game acknowledging us */
        char kb[40]; sprintf_s(kb, sizeof kb, "%08x:%u:%d", from.sin_addr.s_addr, from.sin_port, src);
        auto send = [&](const std::string &p) { sendto(s, p.data(), (int)p.size(), 0, (sockaddr *)&from, fl); };
        auto it = conns.find(kb);
        if (type == SYN) {
            Conn c; c.me = dst;
            unsigned r = GetTickCount() * 2654435761u; c.server_sig = std::string(1, (char)(r >> 8)) + (char)(r >> 16) + std::string(2, '\0');
            conns[kb] = c;
            send(build(dst, src, SYN, F_ACK, 0, zero4, seq, &c.server_sig, -1, ""));
            continue;
        }
        if (it == conns.end()) continue;
        Conn &c = it->second;
        if (type == CONNECT) {
            c.client_sig = conn_sig; c.session = session;
            send(build(c.me, src, CONNECT, F_ACK, c.session, c.client_sig, seq, &zero4, -1, ""));
        } else if (type == DATA) {
            if (flags & F_NEED_ACK) send(build(c.me, src, DATA, F_ACK, c.session, c.client_sig, seq, NULL, 0, ""));
            if (c.seen.count(seq)) continue;                    /* a retransmit, already answered */
            c.seen.insert(seq);
            std::string plain = rc4(payload);
            if (!plain.empty() && plain[0] != 0) {             /* first byte = compression ratio: zlib follows */
                std::string un;
                if (!zlib_inflate(plain.substr(1), un)) { logf("a compressed request that does not unpack: ignored"); continue; }
                plain = std::string(1, (char)0) + un;
            }
            std::string reply;
            try { reply = handle(port, plain); } catch (...) { reply.clear(); }
            if (reply.empty()) continue;
            size_t raw = reply.size();
            if (raw > 400 && reply[0] == 0) {                  /* zlib, first byte = compression ratio (rounded up) */
                std::string z = zlib_compress(reply.substr(1));
                if (z.size() + 1 < raw) { size_t ratio = (raw - 1 + z.size() - 1) / z.size(); reply = std::string(1, (char)(ratio > 255 ? 255 : ratio)) + z; }
            }
            size_t chunks = (reply.size() + 899) / 900; if (!chunks) chunks = 1;
            for (size_t k = 0; k < chunks; k++)                 /* fragments 1, 2, ... and 0 on the last one */
                send(build(c.me, src, DATA, F_RELIABLE | F_NEED_ACK, c.session, c.client_sig, c.out_seq++, NULL,
                           k == chunks - 1 ? 0 : (int)k + 1, rc4(reply.substr(k * 900, 900))));
        } else if (type == PING) {
            if (flags & F_NEED_ACK) send(build(c.me, src, PING, F_ACK, c.session, c.client_sig, seq, NULL, -1, ""));
        } else if (type == DISCONNECT) {
            send(build(c.me, src, DISCONNECT, F_ACK, c.session, c.client_sig, seq, NULL, -1, ""));
            conns.erase(it);
        }
    }
}

/* ---------- HTTP (logger.py): login, online config, ghost files ---------- */
static void http_reply(SOCKET c, const char *status, const std::string &body, const char *type)
{
    char h[256];
    sprintf_s(h, sizeof h, "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %u\r\nConnection: close\r\n\r\n", status, type, (unsigned)body.size());
    std::string out = h + body;
    send(c, out.data(), (int)out.size(), 0);
}
static void http_conn(SOCKET c)
{
    DWORD tmo = 15000; setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
    std::string d; char b[65536]; size_t he;
    while ((he = d.find("\r\n\r\n")) == std::string::npos && d.size() < 65536) {
        int n = recv(c, b, sizeof b, 0); if (n <= 0) { closesocket(c); return; } d.append(b, n);
    }
    if (he == std::string::npos) { closesocket(c); return; }
    std::string head = d.substr(0, he), body = d.substr(he + 4);
    size_t sp = head.find(' '), sp2 = head.find(' ', sp + 1);
    std::string method = head.substr(0, sp), path = sp2 != std::string::npos ? head.substr(sp + 1, sp2 - sp - 1) : "";
    if (path.find("/REST/LogInAndGet") != std::string::npos) {
        unsigned pid = 0; std::string name;
        for (int i = 0; i < 120 && !H.player(&pid, &name); i++) Sleep(500);    /* up to 60 s for the sign-in */
        if (!H.player(&pid, &name)) { http_reply(c, "401 Unauthorized", "", "text/plain"); logf("game login refused: not signed in with Lumline"); }
        else {
            std::string t = "{\"LogInAndGetResult\": {\"Token\": [";      /* any non-empty bytes: the game only stores them */
            for (int i = 1; i <= 32; i++) { char x[8]; sprintf_s(x, sizeof x, i < 32 ? "%d," : "%d", i); t += x; }
            http_reply(c, "200 OK", t + "]}}", "application/json; charset=utf-8");
            logf("game login answered (pid %#x)", pid);
        }
    } else if (path.find("/OnlineConfigService.svc/GetOnlineConfig") != std::string::npos) {
        char cfg[256];
        sprintf_s(cfg, sizeof cfg, "[{\"Name\":\"SandboxUrl\",\"Values\":[\"prudp:\\/address=127.0.0.1;port=%d\"]},"
                                   "{\"Name\":\"SandboxUrlWS\",\"Values\":[\"127.0.0.1:%d\"]}]", H.auth_port, H.auth_port);
        http_reply(c, "200 OK", cfg, "application/json; charset=utf-8");
    } else if (path.compare(0, 7, "/ghost/") == 0 && path.size() > 7 && path.size() < 30) {
        unsigned long long id = _strtoui64(path.c_str() + 7, NULL, 10);
        if (method == "GET") {
            std::string g;
            if (read_file(ghost_path(id), &g)) http_reply(c, "200 OK", g, "application/octet-stream");
            else http_reply(c, "404 Not Found", "", "text/plain");
        } else {
            size_t cl = 0, p = head.find("ontent-Length:"); if (p == std::string::npos) p = head.find("ontent-length:");
            if (p != std::string::npos) cl = strtoul(head.c_str() + p + 14, NULL, 10);
            while (body.size() < cl && body.size() < (8u << 20)) { int n = recv(c, b, sizeof b, 0); if (n <= 0) break; body.append(b, n); }
            CreateDirectoryW(path_of(L"ghosts").c_str(), NULL);
            write_file(ghost_path(id), body);
            http_reply(c, "200 OK", "", "text/plain");
            logf("ghost %llu stored (%u bytes)", id, (unsigned)body.size());
        }
    } else http_reply(c, "404 Not Found", "", "text/plain");
    shutdown(c, SD_SEND); closesocket(c);
}
static void http_server()
{
    SOCKET s = bound_socket(SOCK_STREAM, H.http_port);
    for (;;) {
        SOCKET c = accept(s, NULL, NULL);
        if (c == INVALID_SOCKET) { Sleep(50); continue; }
        std::thread(http_conn, c).detach();
    }
}

}   /* namespace lumrelay */

/* start the three servers (each on its own thread); call once */
static void lumrelay_start(const LumRelayHost &h)
{
    WSADATA w; WSAStartup(MAKEWORD(2, 2), &w);
    lumrelay::H = h;
    CreateDirectoryW(h.dir.c_str(), NULL);
    CreateDirectoryW((h.dir + L"\\ghosts").c_str(), NULL);
    std::thread(lumrelay::http_server).detach();
    std::thread(lumrelay::udp_server, h.auth_port).detach();
    std::thread(lumrelay::udp_server, h.secure_port).detach();
}
