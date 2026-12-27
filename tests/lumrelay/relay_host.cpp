/* Test host for version_proxy/lumrelay.cpp: runs the in-DLL relay as a console program against a Lumline Worker.
   usage: relay_host.exe <worker url> <token> <cache folder> <http port> <auth port> <secure port>
   Prints the relay's log. Made-up test accounts only (the local Worker's /dev/login). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#pragma comment(lib, "winhttp.lib")
#if __has_include("../../version_proxy/lumrelay.cpp")      /* the development tree */
#include "../../version_proxy/lumrelay.cpp"
#else                                                       /* RE4L1/lumline */
#include "../../lumrelay.cpp"
#endif
#include <iostream>

static std::wstring g_base; static std::string g_token; static std::mutex g_out;

static std::string call(const char *method, const std::string &path, const std::string &body, const std::string &extra, unsigned tmo, int *status)
{
    std::string out; *status = 0;
    URL_COMPONENTS uc = { sizeof uc }; wchar_t host[128];
    uc.lpszHostName = host; uc.dwHostNameLength = 128; uc.dwSchemeLength = (DWORD)-1;
    if (!WinHttpCrackUrl(g_base.c_str(), 0, 0, &uc)) return out;
    HINTERNET ses = WinHttpOpen(L"relay-test", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    WinHttpSetTimeouts(ses, tmo, tmo, tmo, tmo);
    HINTERNET con = WinHttpConnect(ses, host, uc.nPort, 0);
    std::wstring m(method, method + strlen(method)), p(path.begin(), path.end());
    HINTERNET req = WinHttpOpenRequest(con, m.c_str(), p.c_str(), NULL, NULL, NULL, uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0);
    std::string h = "Content-Type: application/json\r\nAuthorization: Bearer " + g_token + "\r\n" + extra;
    std::wstring wh(h.begin(), h.end());
    if (req && WinHttpSendRequest(req, wh.c_str(), (DWORD)-1L, (LPVOID)(body.empty() ? NULL : body.data()), (DWORD)body.size(), (DWORD)body.size(), 0)
        && WinHttpReceiveResponse(req, NULL)) {
        DWORD code = 0, sz = sizeof code, n = 0, got = 0;
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &code, &sz, NULL);
        *status = (int)code;
        while (WinHttpQueryDataAvailable(req, &n) && n) { std::string c(n, '\0'); if (!WinHttpReadData(req, &c[0], n, &got) || !got) break; out.append(c, 0, got); }
    }
    if (req) WinHttpCloseHandle(req); if (con) WinHttpCloseHandle(con); WinHttpCloseHandle(ses);
    return out;
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "zlib")) {          /* relay_host zlib <in> <out>: the relay's compressor */
        std::string in; FILE *f = fopen(argv[2], "rb"); char b[65536]; size_t n;
        if (!f) return 1; while ((n = fread(b, 1, sizeof b, f)) > 0) in.append(b, n); fclose(f);
        std::string z = lumrelay::zlib_compress(in); f = fopen(argv[3], "wb"); fwrite(z.data(), 1, z.size(), f); fclose(f);
        return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "unzlib")) {        /* relay_host unzlib <in> <out>: the relay's inflate */
        std::string in, out; FILE *f = fopen(argv[2], "rb"); char b[65536]; size_t n;
        if (!f) return 1; while ((n = fread(b, 1, sizeof b, f)) > 0) in.append(b, n); fclose(f);
        if (!lumrelay::zlib_inflate(in, out)) return 3;
        f = fopen(argv[3], "wb"); fwrite(out.data(), 1, out.size(), f); fclose(f);
        return 0;
    }
    if (argc < 7) { printf("usage: relay_host <url> <token> <dir> <http> <auth> <secure>\n"); return 2; }
    std::string u = argv[1]; g_base.assign(u.begin(), u.end()); g_token = argv[2];
    std::string d = argv[3];
    int st = 0; std::string me = call("GET", "/v1/me", "", "", 10000, &st);
    unsigned pid = 0; size_t p = me.find("\"pid\":"); if (p != std::string::npos) pid = strtoul(me.c_str() + p + 6, NULL, 10);
    std::string name = lumrelay::jfield(me, "name"); if (name.empty()) name = "Player";
    LumRelayHost h;
    h.lumline = call;
    h.player = [pid, name](unsigned *p2, std::string *n) { if (!pid) return false; *p2 = pid; *n = name; return true; };
    h.log = [](const std::string &s) { std::lock_guard<std::mutex> lk(g_out); std::cout << s << std::endl; };
    h.dir.assign(d.begin(), d.end());
    h.http_port = atoi(argv[4]); h.auth_port = atoi(argv[5]); h.secure_port = atoi(argv[6]);
    printf("player pid %u (%d)\n", pid, st); fflush(stdout);
    lumrelay_start(h);
    for (;;) Sleep(1000);
}
