// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <chrono>
#include <ctime>
#include <iostream>
#include <fstream>

using namespace kitsunebi;

static void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

static void verify(const Client::Session& session, kn_blob blob, uint64_t seq,
                   const std::string& mode, std::chrono::steady_clock::time_point start) {
    check(blob.size == 2097883, "wrong file size");
    for (uint64_t at = 0; at < blob.size; at += KN_MAX_READ) {
        size_t length = std::min<uint64_t>(KN_MAX_READ, blob.size-at);
        auto data = session.read(at, length);
        check(data.size() == length, "short read");
        for (size_t i = 0; i < length; ++i)
            check(data[i] == (at+i+seq)%251, "mixed snapshot");
    }
    auto stats = session.stats();
    check(stats.data_bytes == blob.size && !stats.repeated_bytes, "unexpected transfer");
    auto us = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now()-start).count();
    std::cout << mode << " seq=" << seq << " verified=" << stats.data_bytes
              << " repeated=" << stats.repeated_bytes << " us=" << us << std::endl;
}

int main(int argc, char** argv) try {
    if (argc < 6) return 2;
    std::string mode = argv[1];
    uint64_t seq = std::stoul(argv[4]);
    if (mode == "lan") {
        check(argc == 10, "expected port, card, fingerprint and two offline URLs");
        kn_blob blob{};
        blob.size = 2097883;
        std::ifstream in(std::string(argv[2]) + "/fixture.root", std::ios::binary);
        check(bool(in.read(reinterpret_cast<char*>(blob.root.bytes), 32)), "missing pin");
        auto node = PairedNode::pair(argv[2], "drill.local", std::stoul(argv[5]), argv[6], argv[7]);
        const auto start = std::chrono::steady_clock::now();
        verify(node.direct_session(std::string("127.0.0.1:") + argv[5], blob), blob, seq, mode, start);
#ifdef KN_FEATURE_RESILIENT
        check(sdk_info().supports(KN_FEATURE_RESILIENT), "resilient delivery unavailable");
        auto http = Client(argv[8]).with_mirrors({argv[9]}).with_recovery(2, 2000);
        auto cdn = http.session(blob, 0);
        auto nearby = node.direct_session(std::string("127.0.0.1:") + argv[5], blob);
        const auto dest = std::string(argv[2]) + "/installed";
        Assembly a(dest, blob);
        PortablePlan plan;
        plan.remote_bytes = blob.size + KN_MAX_READ;
        plan.remote_reads = 4;
        plan.add(nearby, KN_ROUTE_LAN);
        plan.add(cdn, KN_ROUTE_HTTP);
        const auto begin = std::chrono::steady_clock::now();
        auto report = plan.deliver_resilient(a).delivery;
        check(report.missing_bytes == 0 && report.failed_routes == 1 &&
              report.last_error.code == KN_TRANSPORT && report.http_bytes == 0 &&
              report.lan_bytes == blob.size && report.reads == 4, "failed HTTP to LAN handoff");
        for (auto s : http.source_stats())
            check(s.requests == 1 && s.failures == 1, "unexpected mirror attempt");
        a.publish();
        std::ifstream result(dest, std::ios::binary);
        for (uint64_t i = 0; i < blob.size; ++i)
            check(result.get() == int((i+seq)%251), "mixed delivery");
        check(result.peek() == EOF, "trailing bytes");
        auto us = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now()-begin).count();
        std::cout << "automatic http_failures=2 lan_bytes=" << report.lan_bytes
                  << " reads=" << report.reads << " us=" << us << std::endl;
#endif
        return 0;
    }
    Client client(argv[5]);
    Catalog catalog(argv[2], argv[3], "bench:survival", "suite");
    if (mode == "save") {
        catalog.refresh(client);
        return 0;
    }
    if (mode == "stale") {
        try {
            client.release(argv[3], "bench:survival", "suite", seq);
            throw std::runtime_error("rollback accepted");
        } catch (const Error& e) {
            check(e.result.code == KN_STALE, "wrong rollback error");
            std::cout << "rollback=KN_STALE\n";
            return 0;
        }
    }
    const auto start = std::chrono::steady_clock::now();
    Manifest manifest;
    if (mode == "resolve") {
        check(argc == 10, "expected five contacts");
        CatalogPolicy policy{std::time(nullptr), 3600, seq, seq, {argv+5, argv+argc}};
        auto resolved = catalog.resolve(client, policy);
        check(resolved.endpoint == argv[8], "unexpected catalog endpoint");
        client = std::move(resolved.client);
        manifest = std::move(resolved.manifest);
    } else {
        check(mode == "direct" || mode == "pin", "unknown mode");
        manifest = client.release(argv[3], "bench:survival", "suite", seq);
    }
    check(manifest.sequence == seq && manifest.version == std::to_string(seq)
          && manifest.files.size() == 1, "wrong snapshot");
    auto blob = manifest.files.front().blob;
    if (mode == "pin") {
        std::ofstream out(std::string(argv[2]) + "/fixture.root", std::ios::binary);
        out.write(reinterpret_cast<const char*>(blob.root.bytes), 32);
        out.close();
        check(bool(out), "pin write failed");
    }
    verify(client.with_recovery(3, 5000).session(blob, 0), blob, seq, mode, start);
} catch (const std::exception& e) {
    std::cerr << e.what() << std::endl;
    return 1;
}
