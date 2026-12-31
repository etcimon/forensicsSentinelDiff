// Copyright (c) 2026 Etienne Cimon — MIT License. See LICENSE file.
// sd-kernel-events.cpp — SentinelDiff lightweight kernel-privileged event generator (Windows)
//
// Emits JSONL backend events for activities user-mode Python polling cannot
// reach efficiently, using documented Windows APIs only:
//
//   1. WFP net event polling (FwpmNetEventEnum1): the kernel filtering engine
//      keeps a circular buffer of network events — classify allow/drop,
//      capability allow/drop (capability checks are the closest documented
//      surface to raw-traffic manipulation), with per-application attribution
//      (appId device path) and protocol/endpoint detail.
//   2. High-frequency TCP/UDP endpoint table diffing (GetExtendedTcpTable/
//      GetExtendedUdpTable owner-pid variants): catches short-lived
//      connections that the collector's slower scan interval misses.
//
// Output: newline-delimited JSON appended to <spooldir>\sd-kernel-events-YYYYMMDD.jsonl
// which the SentinelDiff collector tails through its standard spool ingestion.
// Requires elevation (WFP engine access + owner-pid tables). Read-only against
// all system state; the only writes are its own spool file.
//
// Build: see build-kernel-events.bat — MSVC (VS2022 BuildTools), no dependencies.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <winsock2.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>
#include <cwctype>

#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "rpcrt4.lib")

static FILE* g_out = nullptr;
static std::string g_spooldir;
static int g_outday = -1;

// ---------------------------------------------------------------- utilities

static void json_escape(FILE* f, const std::wstring& ws) {
    for (wchar_t c : ws) {
        if (c == L'\\') fputs("\\\\", f);
        else if (c == L'"') fputs("\\\"", f);
        else if (c < 0x20) fprintf(f, "\\u%04x", (int)c);
        else if (c < 0x7f) fputc((char)c, f);
        else fprintf(f, "\\u%04x", (int)c);
    }
}
static void json_escape(FILE* f, const std::string& s) {
    for (char c : s) {
        if (c == '\\') fputs("\\\\", f);
        else if (c == '"') fputs("\\\"", f);
        else if ((unsigned char)c < 0x20) fprintf(f, "\\u%04x", (int)(unsigned char)c);
        else fputc(c, f);
    }
}

static void utc_now_iso(char* buf, size_t n, int* out_day = nullptr) {
    SYSTEMTIME st; GetSystemTime(&st);
    snprintf(buf, n, "%04d-%02d-%02dT%02d:%02d:%02dZ",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    if (out_day) *out_day = st.wDay;
}
static int utc_day_num() {
    SYSTEMTIME st; GetSystemTime(&st);
    return st.wYear * 10000 + st.wMonth * 100 + st.wDay;
}

static bool rotate_output() {
    int day = utc_day_num();
    if (g_out && day == g_outday) return true;
    if (g_out) { fclose(g_out); g_out = nullptr; }
    SYSTEMTIME st; GetSystemTime(&st);
    char path[MAX_PATH * 2];
    snprintf(path, sizeof(path), "%s\\sd-kernel-events-%04d%02d%02d.jsonl",
             g_spooldir.c_str(), st.wYear, st.wMonth, st.wDay);
    g_out = fopen(path, "ab");
    if (!g_out) return false;
    g_outday = day;
    return true;
}

static uint64_t fnv1a(const void* data, size_t len) {
    const unsigned char* p = (const unsigned char*)data;
    uint64_t h = 14695981039346656037ull;
    for (size_t i = 0; i < len; i++) { h ^= p[i]; h *= 1099511628211ull; }
    return h;
}

// dedupe rolling hash set (bounded)
static std::unordered_set<uint64_t> g_seen;
static std::vector<uint64_t> g_seen_order;
static bool seen_before(uint64_t h) {
    if (g_seen.count(h)) return true;
    g_seen.insert(h);
    g_seen_order.push_back(h);
    if (g_seen_order.size() > 8192) {
        for (size_t i = 0; i < 4096; i++) g_seen.erase(g_seen_order[i]);
        g_seen_order.erase(g_seen_order.begin(), g_seen_order.begin() + 4096);
    }
    return false;
}

static void emit_common_prefix(const char* event_type) {
    char ts[32]; utc_now_iso(ts, sizeof(ts));
    fprintf(g_out, "{\"source\":\"sd-kernel-events\",\"event_type\":\"");
    fputs(event_type, g_out);
    fprintf(g_out, "\",\"ts\":\"%s\",", ts);
}

// ------------------------------------------------------- WFP net events

static const wchar_t* appid_path(const FWP_BYTE_BLOB* blob, std::wstring& out) {
    out.clear();
    if (!blob || !blob->data || blob->size < 4) return out.c_str();
    // appId blobs are UTF-16 device paths, sometimes not null-terminated
    size_t chars = blob->size / 2;
    const wchar_t* w = (const wchar_t*)blob->data;
    size_t len = 0;
    while (len < chars && w[len]) len++;
    out.assign(w, len);
    return out.c_str();
}

static void ipv4_str(uint32_t addr_network_order, char* buf, size_t n) {
    unsigned char* b = (unsigned char*)&addr_network_order;
    snprintf(buf, n, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static void poll_wfp_events(HANDLE engine) {
    HANDLE enumHandle = nullptr;
    if (FwpmNetEventCreateEnumHandle0(engine, nullptr, &enumHandle) != ERROR_SUCCESS) return;
    FWPM_NET_EVENT1** entries = nullptr;
    UINT32 count = 0;
    // drain in pages; the circular buffer re-serves old events so dedupe is mandatory
    while (FwpmNetEventEnum1(engine, enumHandle, 64, &entries, &count) == ERROR_SUCCESS && count > 0) {
        for (UINT32 i = 0; i < count; i++) {
            FWPM_NET_EVENT1* ev = entries[i];
            FWPM_NET_EVENT_HEADER1* h = &ev->header;
            uint64_t hash = fnv1a(&h->timeStamp, sizeof(h->timeStamp))
                          ^ fnv1a(&h->ipProtocol, sizeof(h->ipProtocol))
                          ^ fnv1a(&h->localAddrV4, sizeof(h->localAddrV4))
                          ^ fnv1a(&h->remoteAddrV4, sizeof(h->remoteAddrV4))
                          ^ fnv1a(&h->localPort, sizeof(h->localPort))
                          ^ fnv1a(&h->remotePort, sizeof(h->remotePort))
                          ^ fnv1a(&ev->type, sizeof(ev->type));
            if (h->appId.data && h->appId.size)
                hash ^= fnv1a(h->appId.data, h->appId.size);
            if (seen_before(hash)) continue;

            std::wstring app;
            appid_path(&h->appId, app);
            char lip[48] = "", rip[48] = "";
            if (h->ipVersion == FWP_IP_VERSION_V4) {
                ipv4_str(h->localAddrV4, lip, sizeof(lip));
                ipv4_str(h->remoteAddrV4, rip, sizeof(rip));
            } else {
                strcpy(lip, "v6"); strcpy(rip, "v6");  // v6 detail omitted; presence still recorded
            }
            emit_common_prefix("wfp_net_event");
            fprintf(g_out, "\"wfp\":{\"event_subtype\":%d,\"ip_protocol\":%u,\"ip_version\":%s,",
                    (int)ev->type, h->ipProtocol, h->ipVersion == FWP_IP_VERSION_V4 ? "4" : "6");
            fprintf(g_out, "\"socket\":{\"protocol\":\"ip%u\",\"source_ip\":\"", h->ipProtocol);
            json_escape(g_out, lip);
            fprintf(g_out, "\",\"source_port\":%u,\"destination_ip\":\"", h->localPort);
            json_escape(g_out, rip);
            fprintf(g_out, "\",\"destination_port\":%u},\"process\":{\"exe\":\"", h->remotePort);
            json_escape(g_out, app);
            fprintf(g_out, "\"},\"kernel_mechanism\":\"wfp-netevent-enum\"}\n");
        }
        FwpmFreeMemory0((void**)&entries);
        if (count < 64) break;
    }
    if (enumHandle) FwpmNetEventDestroyEnumHandle0(engine, enumHandle);
}

// --------------------------------------------- endpoint table diffing

struct EndpointKey {
    uint32_t pid, proto, lport, rport, laddr, raddr;
};
static std::unordered_set<uint64_t> g_endpoints;
static bool g_first_cycle = true;

static void emit_endpoint(uint32_t proto_tcp, DWORD pid, uint32_t laddr, uint32_t lport_net,
                          uint32_t raddr, uint32_t rport_net, bool v6) {
    char lip[48] = "", rip[48] = "";
    if (!v6) { ipv4_str(laddr, lip, sizeof(lip)); ipv4_str(raddr, rip, sizeof(rip)); }
    else { strcpy(lip, "v6"); strcpy(rip, "v6"); }
    emit_common_prefix("kernel_endpoint_observed");
    char pname[64] = "";
    // best-effort process name resolution
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hp) {
        char full[MAX_PATH]; DWORD sz = sizeof(full);
        if (QueryFullProcessImageNameA(hp, 0, full, &sz)) {
            const char* base = strrchr(full, '\\');
            snprintf(pname, sizeof(pname), "%s", base ? base + 1 : full);
        }
        CloseHandle(hp);
    }
    fprintf(g_out, "\"pid\":%u,\"process\":{\"name\":\"", pid);
    json_escape(g_out, pname);
    fprintf(g_out, "\"},\"socket\":{\"protocol\":\"%s\",\"source_ip\":\"", proto_tcp ? "tcp" : "udp");
    json_escape(g_out, lip);
    fprintf(g_out, "\",\"source_port\":%u,\"destination_ip\":\"", ntohs((u_short)lport_net));
    json_escape(g_out, rip);
    fprintf(g_out, "\",\"destination_port\":%u},\"kernel_mechanism\":\"owner-pid-table-diff\"}\n",
            ntohs((u_short)rport_net));
}

static void diff_tcp_table() {
    DWORD size = 0;
    GetExtendedTcpTable(nullptr, &size, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    std::vector<unsigned char> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) return;
    MIB_TCPTABLE_OWNER_PID* t = (MIB_TCPTABLE_OWNER_PID*)buf.data();
    for (DWORD i = 0; i < t->dwNumEntries; i++) {
        MIB_TCPROW_OWNER_PID* r = &t->table[i];
        if (r->dwState != MIB_TCP_STATE_ESTAB && r->dwState != MIB_TCP_STATE_SYN_SENT) continue;
        EndpointKey k{ r->dwOwningPid, 6, r->dwLocalPort, r->dwRemotePort, r->dwLocalAddr, r->dwRemoteAddr };
        uint64_t h = fnv1a(&k, sizeof(k));
        if (g_endpoints.count(h)) continue;
        g_endpoints.insert(h);
        if (!g_first_cycle)
            emit_endpoint(1, r->dwOwningPid, r->dwLocalAddr, r->dwLocalPort, r->dwRemoteAddr, r->dwRemotePort, false);
    }
}

static void diff_udp_table() {
    DWORD size = 0;
    GetExtendedUdpTable(nullptr, &size, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    std::vector<unsigned char> buf(size);
    if (GetExtendedUdpTable(buf.data(), &size, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0) != NO_ERROR) return;
    MIB_UDPTABLE_OWNER_PID* t = (MIB_UDPTABLE_OWNER_PID*)buf.data();
    for (DWORD i = 0; i < t->dwNumEntries; i++) {
        MIB_UDPROW_OWNER_PID* r = &t->table[i];
        EndpointKey k{ r->dwOwningPid, 17, r->dwLocalPort, 0, r->dwLocalAddr, 0 };
        uint64_t h = fnv1a(&k, sizeof(k));
        if (g_endpoints.count(h)) continue;
        g_endpoints.insert(h);
        emit_endpoint(0, r->dwOwningPid, r->dwLocalAddr, r->dwLocalPort, 0, 0, false);
    }
}

// ---------------------------------------------------------------- main

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        fwprintf(stderr, L"usage: sd-kernel-events.exe <spooldir> [poll_ms]\n");
        return 2;
    }
    char spool[MAX_PATH];
    WideCharToMultiByte(CP_UTF8, 0, argv[1], -1, spool, sizeof(spool), nullptr, nullptr);
    g_spooldir = spool;
    DWORD poll_ms = argc > 2 ? (DWORD)_wtoi(argv[2]) : 2000;

    HANDLE engine = nullptr;
    DWORD rc = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (rc != ERROR_SUCCESS) {
        fwprintf(stderr, L"FwpmEngineOpen0 failed (%u) — elevation required\n", rc);
        return 3;
    }
    if (!rotate_output()) {
        fwprintf(stderr, L"cannot open spool output in %S\n", spool);
        return 4;
    }
    // startup heartbeat
    emit_common_prefix("heartbeat");
    fprintf(g_out, "\"message\":\"sd-kernel-events starting\",\"version\":\"1.0\"}\n");
    fflush(g_out);

    // Startup reconciliation: pre-initialization state as evidence.
    // Network-capable drivers already loaded when monitoring starts are
    // pre-start activity — emitted once with pre_existing:true.
    {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
        if (scm) {
            DWORD needed = 0, count = 0, resume = 0;
            EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL,
                                  nullptr, 0, &needed, &count, &resume, nullptr);
            std::vector<unsigned char> buf(needed ? needed : 1);
            if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL,
                                      buf.data(), (DWORD)buf.size(), &needed, &count, &resume, nullptr)) {
                ENUM_SERVICE_STATUS_PROCESSW* svcs = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
                static const wchar_t* hints[] = { L"npcap", L"npf", L"windivert", L"netfilter",
                                                  L"wfp", L"ndis", L"filter", L"capture", L"sniff",
                                                  L"tap", L"tunnel", L"vpn", L"wireguard", L"raw" };
                for (DWORD i = 0; i < count; i++) {
                    std::wstring lower = svcs[i].lpServiceName;
                    for (auto& c : lower) c = towlower(c);
                    bool hinted = false;
                    for (auto hint : hints) if (lower.find(hint) != std::wstring::npos) { hinted = true; break; }
                    if (!hinted) continue;
                    emit_common_prefix("kernel_driver_baseline");
                    fprintf(g_out, "\"pre_existing\":true,\"driver\":{\"name\":\"");
                    json_escape(g_out, lower);
                    fprintf(g_out, "\",\"state\":%lu},\"kernel_mechanism\":\"scm-startup-reconciliation\"}\n",
                            svcs[i].ServiceStatusProcess.dwCurrentState);
                }
            }
            CloseServiceHandle(scm);
        }
    }
    fflush(g_out);

    for (;;) {
        if (!rotate_output()) { Sleep(poll_ms); continue; }
        diff_tcp_table();
        diff_udp_table();
        poll_wfp_events(engine);
        g_first_cycle = false;
        fflush(g_out);
        Sleep(poll_ms);
    }
    return 0;
}
