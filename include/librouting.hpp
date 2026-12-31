// librouting.hpp - header-only RAII C++ wrapper around lr_ffi.h.
//
// Provides `librouting::Router`, `librouting::Bytes` and friends that own
// C ABI handles via std::unique_ptr with custom deleters. Throws
// `librouting::Error` (a std::runtime_error subclass) on FFI errors.
#pragma once

extern "C" {
#include "lr_ffi.h"
}

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace librouting {

class Error : public std::runtime_error {
public:
    explicit Error(std::string msg) : std::runtime_error(msg) {}
};

/// Throw `Error(what + ": " + last_error)` when `rc != 0` - the
/// throwing one-liner behind the D5.3 policy-object wrappers.
inline void check_rc(std::int32_t rc, const char* what) {
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string(what) + " failed: " + std::string(err ? err : "unknown"));
    }
}

namespace detail {

struct RouterDeleter {
    void operator()(lr_router_t r) const noexcept {
        if (r) lr_router_destroy(r);
    }
};

struct BytesDeleter {
    void operator()(lr_bytes_t* b) const noexcept {
        if (b) {
            lr_bytes_free(b);
            delete b;
        }
    }
};

/// RAII owner for an `lr_bytes_t` the embedder stores on the stack and
/// passes to an FFI out-parameter. Destroys the buffer at scope exit but
/// leaves the struct itself to the caller, unlike [Bytes], which also
/// owns a heap-allocated struct.
struct ScopedBytes {
    lr_bytes_t b{};
    ScopedBytes() = default;
    ScopedBytes(const ScopedBytes&) = delete;
    ScopedBytes& operator=(const ScopedBytes&) = delete;
    ~ScopedBytes() { lr_bytes_free(&b); }

    lr_bytes_t* get() noexcept { return &b; }
    const lr_bytes_t* get() const noexcept { return &b; }
};

} // namespace detail

using Router = std::unique_ptr<OpaqueRouter, detail::RouterDeleter>;
/// Heap-allocated `lr_bytes_t` returned by an encoder. The deleter first
/// releases the Rust buffer, then the struct the wrapper allocated.
using Bytes = std::unique_ptr<lr_bytes_t, detail::BytesDeleter>;

/// RAII handle to a live ROA store (RFC 6482 / RFC 6811 / RFC 8210;
/// ROADMAP-v3 D2.3) - static + RTR provenance layers with atomic
/// snapshot swaps.
struct RoaStoreDeleter {
    void operator()(lr_roa_store_t s) const noexcept {
        if (s) lr_roa_store_free(s);
    }
};
using RoaStore = std::unique_ptr<OpaqueRoaStore, RoaStoreDeleter>;

/// RAII handle to a shared RFC 2439 damping table (ROADMAP-v3 D4.4).
/// The router's import hook holds its own reference, so destroying
/// this handle releases only the embedder's decay access.
struct DampingDeleter {
    void operator()(lr_damping_t d) const noexcept {
        if (d) lr_damping_destroy(d);
    }
};
using Damping = std::unique_ptr<OpaqueDamping, DampingDeleter>;

inline Router make_router() {
    auto r = lr_router_new();
    if (!r) throw Error("lr_router_new returned null");
    return Router(r);
}

inline RoaStore make_roa_store() {
    auto s = lr_roa_store_new();
    if (!s) throw Error("lr_roa_store_new returned null");
    return RoaStore(s);
}

/// Atomically replace the store's static (configuration) layer.
inline void roa_store_replace_static(RoaStore& s, const std::vector<lr_roa_entry_t>& entries) {
    int rc = lr_roa_store_replace_static(s.get(), entries.data(), entries.size());
    if (rc != 0) {
        throw Error(std::string("lr_roa_store_replace_static: ") + lr_last_error());
    }
}

/// Apply one completed RTR sync's delta batch atomically.
inline void roa_store_apply_deltas(RoaStore& s, const std::vector<lr_roa_delta_t>& deltas) {
    int rc = lr_roa_store_apply_deltas(s.get(), deltas.data(), deltas.size());
    if (rc != 0) {
        throw Error(std::string("lr_roa_store_apply_deltas: ") + lr_last_error());
    }
}

/// RFC 6811 section 2 validation against the current snapshot.
inline std::uint8_t roa_store_validate(RoaStore& s,
                                       const std::uint8_t* addr_v4,
                                       const std::uint8_t* addr_v6,
                                       std::uint8_t prefix_len,
                                       std::uint32_t origin_as,
                                       bool has_origin_as) {
    std::uint8_t state = 0;
    int rc = lr_roa_store_validate(s.get(), addr_v4, addr_v6, prefix_len, origin_as,
                                   has_origin_as ? 1 : 0, &state);
    if (rc != 0) {
        throw Error(std::string("lr_roa_store_validate: ") + lr_last_error());
    }
    return state;
}

inline std::uint64_t add_bgp_session_ext(Router& r,
                                         std::uint32_t local_as,
                                         std::uint32_t peer_as,
                                         std::uint32_t local_bgp_id,
                                         std::uint16_t hold_time,
                                         std::uint16_t keepalive,
                                         bool asn4,
                                         bool graceful_restart,
                                         std::uint16_t gr_restart_time,
                                         bool long_lived_gr,
                                         std::uint32_t llgr_stale_time,
                                         std::uint32_t llgr_max_stale_time);

/// Create a BGP session with the defaults an operator expects:
/// graceful restart on (120 s), RFC 9494 LLGR off.
inline std::uint64_t add_bgp_session(Router& r,
                                     std::uint32_t local_as,
                                     std::uint32_t peer_as,
                                     std::uint32_t local_bgp_id,
                                     std::uint16_t hold_time = 90,
                                     std::uint16_t keepalive = 0,
                                     bool asn4 = true) {
    return add_bgp_session_ext(r, local_as, peer_as, local_bgp_id, hold_time,
                               keepalive, asn4, true, 120, false, 0, 0);
}

/// Extended session creation with graceful-restart knobs.
///
/// - `graceful_restart` / `gr_restart_time`: RFC 4724 (seconds).
/// - `long_lived_gr` / `llgr_stale_time`: RFC 9494 long-lived graceful
///   restart. LLGR requires GR (RFC 9494 section 4.1); it is not advertised
///   when `graceful_restart` is false.
/// - `llgr_max_stale_time`: local cap (seconds) on the stale time
///   received from the peer; 0 honours the peer's value.
inline std::uint64_t add_bgp_session_ext(Router& r,
                                         std::uint32_t local_as,
                                         std::uint32_t peer_as,
                                         std::uint32_t local_bgp_id,
                                         std::uint16_t hold_time,
                                         std::uint16_t keepalive,
                                         bool asn4,
                                         bool graceful_restart,
                                         std::uint16_t gr_restart_time,
                                         bool long_lived_gr,
                                         std::uint32_t llgr_stale_time,
                                         std::uint32_t llgr_max_stale_time) {
    std::uint64_t h = 0;
    int rc = lr_router_add_bgp_session_ext(
        r.get(), local_as, peer_as, local_bgp_id, hold_time, keepalive,
        asn4 ? 1 : 0, graceful_restart ? 1 : 0, gr_restart_time,
        long_lived_gr ? 1 : 0, llgr_stale_time, llgr_max_stale_time, &h);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_add_bgp_session_ext failed: " +
                    std::string(err ? err : "unknown"));
    }
    return h;
}

// ===== D5.1 - OSPF / OSPFv3 / Babel session management =====

/// OSPF protocol version selector (LR_OSPF_V2 / LR_OSPF_V3).
enum class OspfVersion : std::int32_t { V2 = 2, V3 = 3 };

/// OSPF area kind (LR_AREA_*): Normal, RFC 2328 section 3.6 stub and the
/// "totally stubby" variant, RFC 3101 NSSA and the "totally NSSA"
/// variant. The stub/NSSA kinds inject a default route with the
/// configured metric on the area border router.
enum class OspfAreaKind : std::int32_t {
    Normal = 0,
    Stub = 1,
    StubNoSummary = 2,
    Nssa = 3,
    NssaNoSummary = 4,
};

/// OSPF interface network type (RFC 2328 section 9.1): point-to-point always
/// becomes adjacent; broadcast elects a DR/BDR (section 9.4, section 10.4).
enum class OspfNetType : std::int32_t { Ptp = 0, Broadcast = 1 };

/// Add an OSPFv2 session with the library defaults (MTU 1500,
/// point-to-point, Normal area). Returns the session handle.
inline std::uint64_t add_ospf_session(Router& r,
                                      std::uint32_t router_id,
                                      std::uint32_t area_id) {
    std::uint64_t h = 0;
    int rc = lr_router_add_ospf_session(r.get(), router_id, area_id, &h);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_add_ospf_session failed: " +
                    std::string(err ? err : "unknown"));
    }
    return h;
}

/// Add an OSPFv3 session (RFC 5340) with the library defaults.
inline std::uint64_t add_ospfv3_session(Router& r,
                                        std::uint32_t router_id,
                                        std::uint32_t area_id) {
    std::uint64_t h = 0;
    int rc = lr_router_add_ospfv3_session(r.get(), router_id, area_id, &h);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_add_ospfv3_session failed: " +
                    std::string(err ? err : "unknown"));
    }
    return h;
}

/// Add an OSPF session with the full knob set: area kind + default metric, MTU
/// (section 10.6), network type (section 9.1), the section 10.4 segment
/// identities (`has_interface_ip` / `has_neighbor_ip` gate the addresses; v2
/// uses the IPv4 interface address, v3 the Router ID), and the RFC 5340 section
/// A.3.1 Instance ID the session's v3 packets carry in header byte 14
/// (`instance_id`; ignored on the v2 path, whose same slot is the
/// authentication AuType - 0 keeps the default).
inline std::uint64_t add_ospf_session_ext(Router& r,
                                          OspfVersion version,
                                          std::uint32_t router_id,
                                          std::uint32_t area_id,
                                          OspfAreaKind area_kind,
                                          std::uint32_t default_metric,
                                          std::uint16_t mtu,
                                          OspfNetType network_type,
                                          bool has_interface_ip,
                                          std::uint32_t interface_ip,
                                          bool has_neighbor_ip,
                                          std::uint32_t neighbor_ip,
                                          std::uint8_t instance_id = 0) {
    std::uint64_t h = 0;
    int rc = lr_router_add_ospf_session_ext(
        r.get(), static_cast<std::int32_t>(version), router_id, area_id,
        static_cast<std::int32_t>(area_kind), default_metric, mtu,
        static_cast<std::int32_t>(network_type), has_interface_ip ? 1 : 0,
        interface_ip, has_neighbor_ip ? 1 : 0, neighbor_ip, instance_id, &h);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_add_ospf_session_ext failed: " +
                    std::string(err ? err : "unknown"));
    }
    return h;
}

/// Add one Babel interface session (RFC 8966 section 4.2.1). `addr` is the
/// 4-byte IPv4 or 16-byte IPv6 local address announced in Hellos.
inline std::uint64_t add_babel_session(Router& r,
                                       const std::vector<std::uint8_t>& addr) {
    if (addr.size() != 4 && addr.size() != 16) {
        throw Error("add_babel_session: bad address length (want 4 or 16)");
    }
    std::uint64_t h = 0;
    int rc = lr_router_add_babel_session(r.get(), addr.data(),
                                         addr.size() == 16 ? 1 : 0, &h);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_add_babel_session failed: " +
                    std::string(err ? err : "unknown"));
    }
    return h;
}

inline void feed_input(Router& r, std::uint64_t session, const std::uint8_t* data, std::size_t len) {
    int rc = lr_router_feed_input(r.get(), session, data, len);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_feed_input failed: " + std::string(err ? err : "unknown"));
    }
}

inline Bytes drain_output(Router& r, std::uint64_t session) {
    // The FFI writes the bytes into a caller-provided struct. The heap
    // struct is owned by Bytes, whose deleter releases the buffer and
    // then deletes the struct.
    auto out = std::make_unique<lr_bytes_t>();
    int rc = lr_router_drain_output(r.get(), session, out.get());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_drain_output failed: " + std::string(err ? err : "unknown"));
    }
    return Bytes(out.release());
}

inline void tick(Router& r, std::uint64_t now_ms) {
    int rc = lr_router_tick(r.get(), now_ms);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_tick failed: " + std::string(err ? err : "unknown"));
    }
}

/// RFC 5549 Extended Next-Hop tuple: `(NLRI AFI, NLRI SAFI, Nexthop AFI)`.
/// The canonical entry `{1, 1, 2}` advertises IPv4 unicast over an IPv6
/// next-hop.
struct ExtNextHopTuple {
    std::uint16_t nlri_afi;
    std::uint8_t  nlri_safi;
    std::uint16_t nexthop_afi;
};

/// Configure RFC 5549 Extended Next-Hop on a BGP session. Must be called
/// after `add_bgp_session` and before `start_session`.
inline void set_extended_next_hop(Router& r, std::uint64_t session,
                                  const std::vector<ExtNextHopTuple>& tuples) {
    std::vector<std::uint8_t> buf;
    buf.reserve(tuples.size() * 5);
    for (const auto& t : tuples) {
        buf.push_back(static_cast<std::uint8_t>(t.nlri_afi >> 8));
        buf.push_back(static_cast<std::uint8_t>(t.nlri_afi));
        buf.push_back(t.nlri_safi);
        buf.push_back(static_cast<std::uint8_t>(t.nexthop_afi >> 8));
        buf.push_back(static_cast<std::uint8_t>(t.nexthop_afi));
    }
    int rc = lr_router_set_extended_next_hop(
        r.get(), session,
        buf.empty() ? nullptr : buf.data(),
        tuples.size());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_set_extended_next_hop failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// RFC 4760 MP-BGP family: `(AFI, SAFI)`. `{1, 1}` is IPv4 unicast,
/// `{2, 1}` is IPv6 unicast.
struct MPFamily {
    std::uint16_t afi;
    std::uint8_t  safi;
};

/// Override the MP-BGP address families advertised in OPEN. Must be
/// called before `start_session`.
inline void set_mp_families(Router& r, std::uint64_t session,
                            const std::vector<MPFamily>& families) {
    std::vector<std::uint8_t> buf;
    buf.reserve(families.size() * 4);
    for (const auto& f : families) {
        buf.push_back(static_cast<std::uint8_t>(f.afi >> 8));
        buf.push_back(static_cast<std::uint8_t>(f.afi));
        buf.push_back(0); // reserved
        buf.push_back(f.safi);
    }
    int rc = lr_router_set_mp_families(
        r.get(), session,
        buf.empty() ? nullptr : buf.data(),
        families.size());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_set_mp_families failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// Set the local source address for next-hop-self egress. `addr` must be
/// 4 bytes (IPv4) or 16 bytes (IPv6). For RFC 5549 ENH egress over IPv6
/// pass a 16-byte IPv6 address.
inline void set_local_address(Router& r, std::uint64_t session,
                              const std::vector<std::uint8_t>& addr) {
    std::uint16_t afi;
    if (addr.size() == 4) {
        afi = 1;
    } else if (addr.size() == 16) {
        afi = 2;
    } else {
        throw Error("set_local_address: bad address length (want 4 or 16)");
    }
    int rc = lr_router_set_local_address(
        r.get(), session, afi, addr.data(), addr.size());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_set_local_address failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// Set the per-session NEXT_HOP egress policy: FRR
/// `neighbor X next-hop-self [force]` / BIRD `next hop self` /
/// `next hop keep`. `mode` is one of `LR_NEXT_HOP_POLICY_*`
/// (Role/SelfAddress/Force/Preserve); see the C header for the exact
/// semantics of each value.
inline void set_next_hop_policy(Router& r, std::uint64_t session, std::uint8_t mode) {
    int rc = lr_router_set_next_hop_policy(r.get(), session, mode);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_set_next_hop_policy failed: " +
                    std::string(err ? err : "unknown"));
    }
}

// ===== Local route lifecycle =====

/// Originate a local IPv4 route into Loc-RIB and advertise it (FRR
/// `network ...`).
inline void originate_v4(Router& r, const std::array<std::uint8_t, 4>& prefix,
                         std::uint8_t prefix_len, const std::uint8_t* next_hop = nullptr) {
    int rc = lr_router_originate_v4(r.get(), prefix.data(), prefix_len, next_hop);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_originate_v4 failed: " + std::string(err ? err : "unknown"));
    }
}

/// Originate a local IPv6 route (AFI=2, SAFI=1; MP_REACH_NLRI on egress).
inline void originate_v6(Router& r, const std::array<std::uint8_t, 16>& prefix,
                         std::uint8_t prefix_len, const std::uint8_t* next_hop = nullptr) {
    int rc = lr_router_originate_v6(r.get(), prefix.data(), prefix_len, next_hop);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_originate_v6 failed: " + std::string(err ? err : "unknown"));
    }
}

/// Withdraw a locally originated IPv4 route (FRR `no network ...`).
/// Returns true when a route was withdrawn; false when the prefix was
/// not locally originated (idempotent no-op).
inline bool withdraw_v4(Router& r, const std::array<std::uint8_t, 4>& prefix,
                        std::uint8_t prefix_len) {
    int rc = lr_router_withdraw_v4(r.get(), prefix.data(), prefix_len);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_withdraw_v4 failed: " + std::string(err ? err : "unknown"));
    }
    return rc == 0;
}

/// Withdraw a locally originated IPv6 route (FRR `no network ...`).
inline bool withdraw_v6(Router& r, const std::array<std::uint8_t, 16>& prefix,
                       std::uint8_t prefix_len) {
    int rc = lr_router_withdraw_v6(r.get(), prefix.data(), prefix_len);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_withdraw_v6 failed: " + std::string(err ? err : "unknown"));
    }
    return rc == 0;
}

// ===== Static routes (BIRD `protocol static`, FRR `ip route`) =====

/// Install a static IPv4 route into the Loc-RIB. The route's protocol
/// is `Protocol::Static` and its admin distance is 1, so it wins over
/// every dynamic protocol except Connected. Pass `nullptr` for
/// `next_hop` to install a blackhole route (FRR `Null0`, BIRD
/// `blackhole`). `metric` is the per-route metric within the static
/// protocol (lower wins); `tag` is an optional 32-bit route tag
/// carried through redistribution pipes (pass 0 when not set).
inline void install_static_v4(Router& r,
                              const std::array<std::uint8_t, 4>& prefix,
                              std::uint8_t prefix_len,
                              const std::uint8_t* next_hop,
                              std::uint32_t metric = 0,
                              std::uint32_t tag = 0) {
    int rc = lr_router_install_static_v4(r.get(), prefix.data(), prefix_len,
                                         next_hop, metric, tag);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_install_static_v4 failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// Install a static IPv6 route into the Loc-RIB. See `install_static_v4`
/// for the semantics.
inline void install_static_v6(Router& r,
                              const std::array<std::uint8_t, 16>& prefix,
                              std::uint8_t prefix_len,
                              const std::uint8_t* next_hop,
                              std::uint32_t metric = 0,
                              std::uint32_t tag = 0) {
    int rc = lr_router_install_static_v6(r.get(), prefix.data(), prefix_len,
                                         next_hop, metric, tag);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_install_static_v6 failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// Withdraw a previously-installed static IPv4 route. Returns true when
/// a static route was removed; false when the prefix was not a static
/// route (idempotent no-op, matching `withdraw_v4`'s contract).
inline bool uninstall_static_v4(Router& r,
                                const std::array<std::uint8_t, 4>& prefix,
                                std::uint8_t prefix_len) {
    int rc = lr_router_uninstall_static_v4(r.get(), prefix.data(), prefix_len);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_uninstall_static_v4 failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 0;
}

/// Withdraw a previously-installed static IPv6 route. See
/// `uninstall_static_v4` for the semantics and the return value.
inline bool uninstall_static_v6(Router& r,
                                const std::array<std::uint8_t, 16>& prefix,
                                std::uint8_t prefix_len) {
    int rc = lr_router_uninstall_static_v6(r.get(), prefix.data(), prefix_len);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_uninstall_static_v6 failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 0;
}

// ===== Connected routes (BIRD `protocol direct`, FRR `redistribute connected`) =====

/// Install an interface-connected IPv4 route into the Loc-RIB. The
/// route's protocol is `Protocol::Connected` and its admin distance
/// is 0, so it wins over a static route of the same prefix (admin
/// distance 1) and competes with the dynamic protocols' lower
/// preferences by admin distance. Pass `nullptr` for `next_hop` to
/// install a blackhole route (a kernel p2p /32 the daemon has no
/// gateway for). `metric` is the per-route metric within the
/// connected protocol (lower wins); `if_id` is a small opaque
/// stable id the daemon allocates per interface - it is carried in
/// the route's `origin.peer` field so a status renderer can
/// attribute the route back to the interface it came from. Pass 0
/// when the caller does not allocate per-interface ids.
inline void install_connected_v4(Router& r,
                                 const std::array<std::uint8_t, 4>& prefix,
                                 std::uint8_t prefix_len,
                                 const std::uint8_t* next_hop,
                                 std::uint32_t metric = 0,
                                 std::uint64_t if_id = 0) {
    int rc = lr_router_install_connected_v4(r.get(), prefix.data(), prefix_len,
                                            next_hop, metric, if_id);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_install_connected_v4 failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// Install an interface-connected IPv6 route into the Loc-RIB. See
/// `install_connected_v4` for the semantics.
inline void install_connected_v6(Router& r,
                                 const std::array<std::uint8_t, 16>& prefix,
                                 std::uint8_t prefix_len,
                                 const std::uint8_t* next_hop,
                                 std::uint32_t metric = 0,
                                 std::uint64_t if_id = 0) {
    int rc = lr_router_install_connected_v6(r.get(), prefix.data(), prefix_len,
                                            next_hop, metric, if_id);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_install_connected_v6 failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// Withdraw a previously-installed connected IPv4 route. Returns
/// true when a connected route was removed; false when the prefix
/// was not a connected route (idempotent no-op, matching
/// `uninstall_static_v4`'s contract).
inline bool uninstall_connected_v4(Router& r,
                                    const std::array<std::uint8_t, 4>& prefix,
                                    std::uint8_t prefix_len) {
    int rc = lr_router_uninstall_connected_v4(r.get(), prefix.data(), prefix_len);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_uninstall_connected_v4 failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 0;
}

/// Withdraw a previously-installed connected IPv6 route. See
/// `uninstall_connected_v4` for the semantics and the return value.
inline bool uninstall_connected_v6(Router& r,
                                    const std::array<std::uint8_t, 16>& prefix,
                                    std::uint8_t prefix_len) {
    int rc = lr_router_uninstall_connected_v6(r.get(), prefix.data(), prefix_len);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_uninstall_connected_v6 failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 0;
}

// ===== D4.4 - redistribution / aggregation / damping =====

/// Wire protocol identifiers for redistribution pipes. Mirrors
/// `LrProtocol` in lr_ffi.h.
enum class Protocol : std::int32_t {
    Bgp = 0,
    Ospf = 1,
    Ospf3 = 2,
    Babel = 3,
    Static = 4,
    Connected = 5,
};

/// Metric transformation for a redistribution pipe.
enum class MetricPolicy : std::int32_t {
    Inherit = 0,
    Fixed = 1,
    Add = 2,
};

/// One IPv4/IPv6 prefix. IPv4 goes in the first four bytes of `addr`.
inline lr_prefix_t make_prefix(const std::vector<std::uint8_t>& addr, std::uint8_t prefix_len) {
    if (addr.size() != 4 && addr.size() != 16) {
        throw Error("make_prefix: bad address length (want 4 or 16)");
    }
    lr_prefix_t p{};
    std::copy(addr.begin(), addr.end(), p.addr);
    p.is_ipv6 = addr.size() == 16 ? 1 : 0;
    p.prefix_len = prefix_len;
    return p;
}

/// Install a redistribution pipe (BIRD `pipe` / FRR `redistribute`):
/// routes from `source` are re-originated into `target` with the
/// configured metric policy, optional tag and optional allow-list.
inline void add_redistribution_pipe(Router& r,
                                    Protocol source,
                                    Protocol target,
                                    MetricPolicy metric_policy,
                                    std::uint32_t metric,
                                    bool has_tag,
                                    std::uint32_t tag,
                                    const std::vector<lr_prefix_t>& allow = {}) {
    int rc = lr_router_add_redistribution_pipe(
        r.get(), static_cast<std::int32_t>(source), static_cast<std::int32_t>(target),
        static_cast<std::int32_t>(metric_policy), metric, has_tag ? 1 : 0, tag,
        allow.empty() ? nullptr : allow.data(), allow.size());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_add_redistribution_pipe failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// Register an RFC 4271 section 9.2.2.2 aggregate (zeroed AS_PATH +
/// ATOMIC_AGGREGATE + AGGREGATOR while a more-specific exists).
inline void add_aggregate(Router& r, const lr_prefix_t& prefix) {
    int rc = lr_router_add_aggregate(r.get(), &prefix);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_add_aggregate failed: " + std::string(err ? err : "unknown"));
    }
}

/// Withdraw a previously registered aggregate (unknown prefixes are
/// a no-op).
inline void remove_aggregate(Router& r, const lr_prefix_t& prefix) {
    int rc = lr_router_remove_aggregate(r.get(), &prefix);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_remove_aggregate failed: " + std::string(err ? err : "unknown"));
    }
}

/// RFC 2439 damping tunables (mirrors `lr_damping_config_t`).
inline Damping set_damping(Router& r, const lr_damping_config_t& cfg) {
    lr_damping_t d = lr_router_set_damping(r.get(), &cfg);
    if (!d) {
        const char* err = lr_last_error();
        throw Error("lr_router_set_damping failed: " + std::string(err ? err : "unknown"));
    }
    return Damping(d);
}

/// Drive one damping decay pass; returns the number of prefixes that
/// re-emerged from suppression.
inline std::int32_t damping_decay(Damping& d, std::uint64_t now_s) {
    std::int32_t rc = lr_damping_decay(d.get(), now_s);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_damping_decay failed: " + std::string(err ? err : "unknown"));
    }
    return rc;
}

// ===== D5.5 - event polling =====

/// Event kind constants (mirror lr_event_kind_t / LR_EVENT_*).
enum class EventKind : std::int32_t {
    PeerState = 1,
    RouteInstalled = 2,
    RouteWithdrawn = 3,
    Log = 4,
    PrefixAdvertised = 5,
    PrefixRetracted = 6,
    ProtocolError = 7,
    MaxPrefixExceeded = 8,
    MaxPrefixThreshold = 9,
};

/// One serialized router event. Only the fields meaningful for `kind`
/// are populated (see lr_event_t in lr_ffi.h).
struct Event {
    EventKind kind;
    std::uint64_t session = 0;
    std::vector<std::uint8_t> prefix; // 4 bytes (IPv4) or 16 (IPv6)
    std::uint8_t prefix_len = 0;
    bool is_ipv6 = false;
    std::uint32_t path_id = 0;
    std::uint32_t count = 0;
    std::uint32_t limit = 0;
    std::uint32_t pct = 0;
    std::int32_t action = 0;
    std::string text;
};

/// Poll up to `capacity` pending router events. Events beyond the
/// buffer are requeued (nothing is lost); transport-plane events never
/// surface - outgoing bytes ride the drain-output data plane.
inline std::vector<Event> poll_events(Router& r, std::size_t capacity = 32) {
    if (capacity == 0) {
        throw Error("poll_events: capacity must be positive");
    }
    std::vector<lr_event_t> raw(capacity);
    std::int32_t n = lr_router_poll_events(r.get(), raw.data(),
                                           static_cast<std::int32_t>(capacity));
    if (n < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_poll_events failed: " + std::string(err ? err : "unknown"));
    }
    std::vector<Event> out;
    out.reserve(static_cast<std::size_t>(n));
    for (std::int32_t i = 0; i < n; ++i) {
        const auto& e = raw[static_cast<std::size_t>(i)];
        Event ev;
        ev.kind = static_cast<EventKind>(e.kind);
        ev.session = e.session;
        ev.is_ipv6 = e.is_ipv6 != 0;
        const std::size_t plen = e.is_ipv6 ? 16 : 4;
        ev.prefix.assign(e.prefix, e.prefix + plen);
        ev.prefix_len = e.prefix_len;
        ev.path_id = e.path_id;
        ev.count = e.count;
        ev.limit = e.limit;
        ev.pct = e.pct;
        ev.action = e.action;
        ev.text.assign(reinterpret_cast<const char*>(e.text), strnlen(reinterpret_cast<const char*>(e.text), sizeof(e.text)));
        out.push_back(std::move(ev));
    }
    return out;
}

// ===== Structured inspection surface (issue #92) =====
//
// Mirrors the Rust pub API of DefaultRouter::session_summaries /
// ospf_area_ids / ospf_area_topology_version / ospf_area_lsa /
// bgp_session_identity_hash / drain_ospf_grace_events so the
// embedder no longer has to parse the text-form
// `sessions_dump` / `rib_dump` JSON.

/// Session protocol kind (mirrors LR_SESSION_KIND_*).
enum class SessionKind : std::int32_t {
    Bgp   = 1,
    Ospf  = 2,
    Ospf3 = 3,
    Babel = 4,
};

/// Lower-case ASCII name for the kind - same form as Rust's
/// `SessionSummary::kind`.
inline const char* session_kind_name(SessionKind k) {
    switch (k) {
        case SessionKind::Bgp:   return "bgp";
        case SessionKind::Ospf:  return "ospf";
        case SessionKind::Ospf3: return "ospf3";
        case SessionKind::Babel: return "babel";
    }
    return "unknown";
}

/// One session's operational summary (mirrors lr_router::SessionSummary).
struct SessionSummary {
    std::uint64_t handle = 0;
    SessionKind kind = SessionKind::Bgp;
    std::string kind_text;
    std::uint32_t local_as = 0;
    std::uint32_t peer_as = 0;
    std::string state;
    bool established = false;
    bool peer_bgp_id_present = false;
    std::uint32_t peer_bgp_id = 0;
    std::uint16_t negotiated_hold_time = 0;
    std::uint64_t adj_rib_in_len = 0;
    std::uint64_t updates_received = 0;
    std::uint64_t updates_sent = 0;
};

/// Decode a fixed-size NUL-terminated uint8 array as a std::string.
/// The C struct field is `uint8_t arr[N]`; the caller passes the
/// array decayed to a pointer plus its declared size.
inline std::string decode_c_text(const std::uint8_t* p, std::size_t cap) {
    std::size_t n = 0;
    while (n < cap && p[n] != 0) ++n;
    return std::string(reinterpret_cast<const char*>(p), n);
}

/// Number of sessions currently registered on the router. Mirrors
/// `DefaultRouter::session_summaries().len()`.
inline std::size_t session_count(Router& r) {
    return lr_router_session_count(r.get());
}

/// Read one session summary by index. Mirrors
/// `DefaultRouter::session_summaries()[index]`. Throws `Error` when
/// the index is out of range.
inline SessionSummary session_summary_at(Router& r, std::size_t index) {
    lr_session_summary_t raw{};
    int rc = lr_router_session_summary_at(r.get(), index, &raw);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_session_summary_at failed: " +
                    std::string(err ? err : "unknown"));
    }
    SessionSummary s;
    s.handle = raw.handle;
    s.kind = static_cast<SessionKind>(raw.kind);
    s.kind_text = decode_c_text(raw.kind_text, sizeof(raw.kind_text));
    s.local_as = raw.local_as;
    s.peer_as = raw.peer_as;
    s.state = decode_c_text(raw.state_text, sizeof(raw.state_text));
    s.established = raw.established != 0;
    s.peer_bgp_id_present = raw.peer_bgp_id_present != 0;
    s.peer_bgp_id = raw.peer_bgp_id;
    s.negotiated_hold_time = raw.negotiated_hold_time;
    s.adj_rib_in_len = raw.adj_rib_in_len;
    s.updates_received = raw.updates_received;
    s.updates_sent = raw.updates_sent;
    return s;
}

/// Snapshot of every session's operational summary. Convenience
/// wrapper around `session_count` + `session_summary_at`.
inline std::vector<SessionSummary> session_summaries(Router& r) {
    std::size_t n = session_count(r);
    std::vector<SessionSummary> out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        out.push_back(session_summary_at(r, i));
    }
    return out;
}

/// Number of OSPF areas the router currently holds. Mirrors
/// `DefaultRouter::ospf_area_ids().len()`.
inline std::size_t ospf_area_count(Router& r) {
    return lr_router_ospf_area_count(r.get());
}

/// Read one OSPF area ID by index. Mirrors
/// `DefaultRouter::ospf_area_ids()[index]`. The order is ascending
/// (BTreeMap iteration).
inline std::uint32_t ospf_area_id_at(Router& r, std::size_t index) {
    std::uint32_t id = 0;
    int rc = lr_router_ospf_area_id_at(r.get(), index, &id);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_area_id_at failed: " +
                    std::string(err ? err : "unknown"));
    }
    return id;
}

/// Snapshot of every OSPF area ID. Convenience wrapper around
/// `ospf_area_count` + `ospf_area_id_at`.
inline std::vector<std::uint32_t> ospf_area_ids(Router& r) {
    std::size_t n = ospf_area_count(r);
    std::vector<std::uint32_t> out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        out.push_back(ospf_area_id_at(r, i));
    }
    return out;
}

/// OSPF area topology version - a monotonic counter bumped on every
/// *content* change of a topology LSA (types 1-5, 7). Mirrors
/// `DefaultRouter::ospf_area_topology_version`. Throws `Error` when
/// the area is unknown.
inline std::uint64_t ospf_area_topology_version(Router& r, std::uint32_t area_id) {
    std::uint64_t v = 0;
    int rc = lr_router_ospf_area_topology_version(r.get(), area_id, &v);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_area_topology_version failed: " +
                    std::string(err ? err : "unknown"));
    }
    return v;
}

/// One OSPF LSA projection - fixed-layout header plus the body bytes
/// owned by the caller (RAII through `Bytes`).
struct OspfLsa {
    std::uint16_t ls_age = 0;
    std::uint8_t options = 0;
    std::uint16_t ls_type = 0;
    std::uint32_t link_state_id = 0;
    std::uint32_t advertising_router = 0;
    std::uint32_t ls_sequence_number = 0;
    std::uint16_t ls_checksum = 0;
    std::uint16_t length = 0;
    std::vector<std::uint8_t> body;
};

/// Read one LSA out of an area's LSDB by its exact key
/// (ls_type, link_state_id, advertising_router). Mirrors
/// `DefaultRouter::ospf_area_lsa`. Throws `Error` when the area or
/// LSA is unknown.
inline OspfLsa ospf_area_lsa(Router& r,
                             std::uint32_t area_id,
                             std::uint16_t ls_type,
                             std::uint32_t link_state_id,
                             std::uint32_t advertising_router) {
    lr_ospf_lsa_t raw{};
    int rc = lr_router_ospf_area_lsa(r.get(), area_id, ls_type,
                                     link_state_id, advertising_router, &raw);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_area_lsa failed: " +
                    std::string(err ? err : "unknown"));
    }
    OspfLsa out;
    out.ls_age = raw.ls_age;
    out.options = raw.options;
    out.ls_type = raw.ls_type;
    out.link_state_id = raw.link_state_id;
    out.advertising_router = raw.advertising_router;
    out.ls_sequence_number = raw.ls_sequence_number;
    out.ls_checksum = raw.ls_checksum;
    out.length = raw.length;
    if (raw.body.len > 0 && raw.body.ptr != nullptr) {
        out.body.assign(raw.body.ptr, raw.body.ptr + raw.body.len);
    }
    lr_bytes_free(&raw.body);
    return out;
}

/// Stable, content-derived hash that changes when the set of BGP
/// sessions changes structurally (session added/removed, peer
/// address changed, ASN4 mode flipped). Mirrors
/// `DefaultRouter::bgp_session_identity_hash`.
inline std::uint64_t bgp_session_identity_hash(Router& r) {
    return lr_router_bgp_session_identity_hash(r.get());
}

/// One OSPF Graceful-Restart event (RFC 3623 section 3 / RFC 5187 section 2).
/// Mirrors lr_router::OspfGraceEvent.
struct OspfGraceEvent {
    std::uint32_t area = 0;
    std::uint32_t advertising_router = 0;
    std::uint32_t grace_period_secs = 0;
    std::uint8_t reason = 0;
    std::optional<std::array<std::uint8_t, 4>> interface_addr_v4;
    std::optional<std::array<std::uint8_t, 16>> interface_addr_v6;
    std::uint16_t ls_age_secs = 0;
    bool purged = false;
};

/// Drain pending OSPF Graceful-Restart events (RFC 3623 section 3 / RFC
/// 5187 section 2). Mirrors `DefaultRouter::drain_ospf_grace_events`.
/// Events past `capacity` stay queued for the next call.
inline std::vector<OspfGraceEvent> drain_ospf_grace_events(Router& r,
                                                            std::size_t capacity = 32) {
    if (capacity == 0) {
        throw Error("drain_ospf_grace_events: capacity must be positive");
    }
    std::vector<lr_ospf_grace_event_t> raw(capacity);
    std::intptr_t n = lr_router_drain_ospf_grace_events(
        r.get(), raw.data(), static_cast<std::uintptr_t>(capacity));
    if (n < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_drain_ospf_grace_events failed: " +
                    std::string(err ? err : "unknown"));
    }
    std::vector<OspfGraceEvent> out;
    out.reserve(static_cast<std::size_t>(n));
    for (std::intptr_t i = 0; i < n; ++i) {
        const auto& e = raw[static_cast<std::size_t>(i)];
        OspfGraceEvent ev;
        ev.area = e.area;
        ev.advertising_router = e.advertising_router;
        ev.grace_period_secs = e.grace_period_secs;
        ev.reason = e.reason;
        if (e.interface_addr_v4_present) {
            std::array<std::uint8_t, 4> a{};
            std::copy(e.interface_addr_v4, e.interface_addr_v4 + 4, a.begin());
            ev.interface_addr_v4 = a;
        }
        if (e.interface_addr_v6_present) {
            std::array<std::uint8_t, 16> a{};
            std::copy(e.interface_addr_v6, e.interface_addr_v6 + 16, a.begin());
            ev.interface_addr_v6 = a;
        }
        ev.ls_age_secs = e.ls_age_secs;
        ev.purged = e.purged != 0;
        out.push_back(std::move(ev));
    }
    return out;
}

// ===== D5.4 - BGP message encoders =====

/// Encode a KEEPALIVE message (RFC 4271 section 4.4).
inline Bytes encode_keepalive() {
    auto b = std::make_unique<lr_bytes_t>();
    if (lr_bgp_encode_keepalive(b.get()) != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bgp_encode_keepalive failed: " + std::string(err ? err : "unknown"));
    }
    return Bytes(b.release());
}

/// Encode an OPEN message (RFC 4271 section 4.2). With as4 the RFC 6793
/// four-octet-AS capability (code 65) is appended; an AS above 65535
/// then travels as AS_TRANS (23456) in the 16-bit field.
inline Bytes encode_open(std::uint32_t my_as, std::uint16_t hold_time,
                         const std::array<std::uint8_t, 4>& bgp_id, bool as4) {
    auto b = std::make_unique<lr_bytes_t>();
    if (lr_bgp_encode_open(my_as, hold_time, bgp_id.data(), as4 ? 1 : 0, b.get()) != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bgp_encode_open failed: " + std::string(err ? err : "unknown"));
    }
    return Bytes(b.release());
}

/// Encode a NOTIFICATION message (RFC 4271 section 4.5): code + subcode and
/// an optional data payload.
inline Bytes encode_notification(std::uint8_t code, std::uint8_t subcode,
                                 const std::vector<std::uint8_t>& data = {}) {
    auto b = std::make_unique<lr_bytes_t>();
    if (lr_bgp_encode_notification(code, subcode, data.empty() ? nullptr : data.data(),
                                    data.size(), b.get()) != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bgp_encode_notification failed: " + std::string(err ? err : "unknown"));
    }
    return Bytes(b.release());
}

/// Encode a withdraw-only UPDATE (RFC 4271 section 4.3): every listed IPv4
/// prefix goes into the withdrawn-routes section. IPv6 entries are
/// rejected (the legacy NLRI section carries IPv4 only).
inline Bytes encode_update_withdraw_v4(const std::vector<lr_prefix_t>& prefixes) {
    auto b = std::make_unique<lr_bytes_t>();
    if (lr_bgp_encode_update_withdraw_v4(prefixes.empty() ? nullptr : prefixes.data(),
                                          prefixes.size(), b.get()) != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bgp_encode_update_withdraw_v4 failed: " +
                    std::string(err ? err : "unknown"));
    }
    return Bytes(b.release());
}

/// Encode an announcement UPDATE (RFC 4271 section 4.3): ORIGIN + AS_PATH +
/// NEXT_HOP attributes and the IPv4 NLRI. origin selects the ORIGIN
/// value (0=IGP, 1=EGP, 2=INCOMPLETE); as_path is an AS_SEQUENCE in
/// wire order (the origin AS first; empty for a locally originated
/// route); with as4 the segments use the RFC 6793 four-octet encoding.
inline Bytes encode_update_announce_v4(const std::vector<lr_prefix_t>& prefixes,
                                       const std::array<std::uint8_t, 4>& next_hop,
                                       const std::vector<std::uint32_t>& as_path = {},
                                       std::uint8_t origin = 0, bool as4 = true) {
    if (origin > 2) {
        throw Error("encode_update_announce_v4: origin must be 0 (IGP), 1 (EGP) or 2 (INCOMPLETE)");
    }
    auto b = std::make_unique<lr_bytes_t>();
    if (lr_bgp_encode_update_announce_v4(
            prefixes.empty() ? nullptr : prefixes.data(), prefixes.size(), next_hop.data(),
            as_path.empty() ? nullptr : as_path.data(), as_path.size(), origin, as4 ? 1 : 0,
            b.get()) != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bgp_encode_update_announce_v4 failed: " +
                    std::string(err ? err : "unknown"));
    }
    return Bytes(b.release());
}

inline std::vector<std::uint8_t> to_vec(const Bytes& b) {
    if (!b) return {};
    auto len = lr_bytes_len(b.get());
    auto* ptr = lr_bytes_ptr(b.get());
    return std::vector<std::uint8_t>(ptr, ptr + len);
}

// ===== BGP message inspection (parsed-form readers) =====
//
// `lr_bgp_decode` returns the canonical re-encoded bytes - useful for
// differential checks but not for reading a message's fields. The
// handles + readers below mirror the `BgpMessage` enum so an embedder
// can decode a message once and walk its variant fields in C++.

struct BgpMessageDeleter {
    void operator()(lr_bgp_message_t m) const noexcept {
        if (m) lr_bgp_message_free(m);
    }
};
/// An owned BGP-message handle. Decoded from wire bytes via
/// `decode_bgp_message`; release is automatic via the deleter.
using BgpMessage = std::unique_ptr<OpaqueBgpMessage, BgpMessageDeleter>;

/// Decode one BGP message and return an owned handle to the parsed
/// form. Throws `Error` on a decode failure (the underlying last-error
/// string is preserved in the exception message).
inline BgpMessage decode_bgp_message(const std::uint8_t* data, std::size_t len) {
    auto m = lr_bgp_decode_message(data, len);
    if (!m) {
        const char* err = lr_last_error();
        throw Error("lr_bgp_decode_message failed: " + std::string(err ? err : "unknown"));
    }
    return BgpMessage(m);
}
inline BgpMessage decode_bgp_message(const std::vector<std::uint8_t>& bytes) {
    return decode_bgp_message(bytes.data(), bytes.size());
}

/// Variant tag (mirrors `LR_BGP_MSG_*`).
enum class BgpMessageKind : std::uint8_t {
    Open = LR_BGP_MSG_OPEN,
    Update = LR_BGP_MSG_UPDATE,
    Notification = LR_BGP_MSG_NOTIFICATION,
    Keepalive = LR_BGP_MSG_KEEPALIVE,
    RouteRefresh = LR_BGP_MSG_ROUTE_REFRESH,
};

inline BgpMessageKind message_kind(const BgpMessage& m) {
    std::uint8_t k = 0;
    check_rc(lr_bgp_message_type(m.get(), &k), "lr_bgp_message_type");
    return static_cast<BgpMessageKind>(k);
}

/// OPEN reader: version (always 4 on a well-formed message).
inline std::uint8_t open_version(const BgpMessage& m) {
    std::uint8_t v = 0;
    check_rc(lr_bgp_message_open_version(m.get(), &v), "lr_bgp_message_open_version");
    return v;
}

/// OPEN reader: sender AS. Unwraps AS_TRANS (23456) when the RFC 6793
/// four-octet-AS capability is present, returning the real 32-bit AS.
inline std::uint32_t open_my_as(const BgpMessage& m) {
    std::uint32_t v = 0;
    check_rc(lr_bgp_message_open_my_as(m.get(), &v), "lr_bgp_message_open_my_as");
    return v;
}

/// OPEN reader: hold time in seconds.
inline std::uint16_t open_hold_time(const BgpMessage& m) {
    std::uint16_t v = 0;
    check_rc(lr_bgp_message_open_hold_time(m.get(), &v), "lr_bgp_message_open_hold_time");
    return v;
}

/// OPEN reader: 4-byte BGP identifier (network order).
inline std::array<std::uint8_t, 4> open_bgp_id(const BgpMessage& m) {
    std::array<std::uint8_t, 4> id{};
    check_rc(lr_bgp_message_open_bgp_id(m.get(), id.data()), "lr_bgp_message_open_bgp_id");
    return id;
}

/// OPEN reader: number of optional parameters (RFC 5492 capabilities).
inline std::size_t open_param_count(const BgpMessage& m) {
    return lr_bgp_message_open_param_count(m.get());
}

/// One OPEN optional parameter: type byte + raw capability payload
/// (RFC 5492 section 3 - `(code:1, length:1, value:length)` triples).
struct OpenParam {
    std::uint8_t param_type;
    std::vector<std::uint8_t> value;
};

inline OpenParam open_param_at(const BgpMessage& m, std::size_t idx) {
    OpenParam out;
    auto b = std::make_unique<lr_bytes_t>();
    check_rc(lr_bgp_message_open_param_at(m.get(), idx, &out.param_type, b.get()),
             "lr_bgp_message_open_param_at");
    out.value = to_vec(Bytes(b.release()));
    return out;
}

/// NOTIFICATION reader: error code (RFC 4271 section 4.5).
inline std::uint8_t notification_code(const BgpMessage& m) {
    std::uint8_t v = 0;
    check_rc(lr_bgp_message_notification_code(m.get(), &v),
             "lr_bgp_message_notification_code");
    return v;
}

/// NOTIFICATION reader: error subcode.
inline std::uint8_t notification_subcode(const BgpMessage& m) {
    std::uint8_t v = 0;
    check_rc(lr_bgp_message_notification_subcode(m.get(), &v),
             "lr_bgp_message_notification_subcode");
    return v;
}

/// NOTIFICATION reader: variable-length diagnostic data (often empty).
inline std::vector<std::uint8_t> notification_data(const BgpMessage& m) {
    auto b = std::make_unique<lr_bytes_t>();
    check_rc(lr_bgp_message_notification_data(m.get(), b.get()),
             "lr_bgp_message_notification_data");
    return to_vec(Bytes(b.release()));
}

/// ROUTE-REFRESH reader: AFI (RFC 4271 address-family identifier).
inline std::uint16_t route_refresh_afi(const BgpMessage& m) {
    std::uint16_t v = 0;
    check_rc(lr_bgp_message_route_refresh_afi(m.get(), &v),
             "lr_bgp_message_route_refresh_afi");
    return v;
}

/// ROUTE-REFRESH reader: SAFI (sub-address-family identifier).
inline std::uint8_t route_refresh_safi(const BgpMessage& m) {
    std::uint8_t v = 0;
    check_rc(lr_bgp_message_route_refresh_safi(m.get(), &v),
             "lr_bgp_message_route_refresh_safi");
    return v;
}

/// ROUTE-REFRESH reader: RFC 7313 subtype (0 = Normal, 1 = BoRR,
/// 2 = EoRR, 0xff = unknown - RFC 7313 section 3.2 requires the message be
/// silently ignored, so the decoder maps unrecognized values here).
inline std::uint8_t route_refresh_subtype(const BgpMessage& m) {
    std::uint8_t v = 0;
    check_rc(lr_bgp_message_route_refresh_subtype(m.get(), &v),
             "lr_bgp_message_route_refresh_subtype");
    return v;
}

/// UPDATE reader: number of withdrawn routes.
inline std::size_t update_withdrawn_count(const BgpMessage& m) {
    return lr_bgp_message_update_withdrawn_count(m.get());
}

/// UPDATE reader: number of NLRI entries (IPv4 unicast legacy NLRI only;
/// MP-BGP NLRI lives inside the MpReach/MpUnreach path attributes).
inline std::size_t update_nlri_count(const BgpMessage& m) {
    return lr_bgp_message_update_nlri_count(m.get());
}

/// UPDATE reader: number of path attributes.
inline std::size_t update_attr_count(const BgpMessage& m) {
    return lr_bgp_message_update_attr_count(m.get());
}

/// One path attribute: type code, flags byte and raw value bytes.
struct PathAttr {
    std::uint8_t attr_type;
    std::uint8_t flags;
    std::vector<std::uint8_t> value;
};

inline PathAttr update_attr_at(const BgpMessage& m, std::size_t idx) {
    PathAttr out;
    auto b = std::make_unique<lr_bytes_t>();
    check_rc(lr_bgp_message_update_attr_at(m.get(), idx, &out.attr_type, &out.flags, b.get()),
             "lr_bgp_message_update_attr_at");
    out.value = to_vec(Bytes(b.release()));
    return out;
}

/// Read the withdrawn route at `idx` as a `lr_prefix_t`. Throws on
/// out-of-range or variant mismatch (the C ABI returns distinct error
/// codes that surface through `check_rc`'s last-error string).
inline lr_prefix_t update_withdrawn_at(const BgpMessage& m, std::size_t idx) {
    lr_prefix_t p{};
    check_rc(lr_bgp_message_update_withdrawn_at(m.get(), idx, &p),
             "lr_bgp_message_update_withdrawn_at");
    return p;
}

/// Read the NLRI entry at `idx` as a `lr_prefix_t`.
inline lr_prefix_t update_nlri_at(const BgpMessage& m, std::size_t idx) {
    lr_prefix_t p{};
    check_rc(lr_bgp_message_update_nlri_at(m.get(), idx, &p),
             "lr_bgp_message_update_nlri_at");
    return p;
}

// ===== MP-BGP typed readers (RFC 4760 + RFC 7911) - declarations =====
//
// `update_attr_at` exposes the raw attribute bytes for MP_REACH_NLRI /
// MP_UNREACH_NLRI (path attribute type 14 / 15); the readers below
// decode the attribute once via the message handle's `PathAttributes`
// and surface each NLRI entry as a `(path_id, lr_prefix_t)` tuple, the
// same shape the legacy IPv4 NLRI / withdrawn readers use. The
// `next_hop` reader returns a `BgpNextHop` (defined further down with
// the path-attrs surface); the definitions are placed after the
// `BgpNextHop` struct definition to avoid a forward-declaration cycle.

/// MP-BGP address family: (AFI, SAFI). Mirrors `lr_core::nlri::NlriFamily`.
struct BgpMpFamily {
    std::uint16_t afi{0};
    std::uint8_t  safi{0};
};

/// One MP_REACH_NLRI / MP_UNREACH_NLRI NLRI entry. `path_id` is the
/// RFC 7911 Add-Path identifier (0 when Add-Path was not negotiated
/// for the family); `prefix` is the family's prefix projected into
/// the 16-byte zero-padded `lr_prefix_t` shape.
struct BgpMpNlriEntry {
    std::uint32_t path_id{0};
    lr_prefix_t   prefix{};
};

inline bool update_mp_reach_present(const BgpMessage& m) {
    return lr_bgp_message_update_mp_reach_present(m.get()) != 0;
}

inline BgpMpFamily update_mp_reach_family(const BgpMessage& m) {
    BgpMpFamily out;
    check_rc(lr_bgp_message_update_mp_reach_family(m.get(), &out.afi, &out.safi),
             "lr_bgp_message_update_mp_reach_family");
    return out;
}

inline std::size_t update_mp_reach_nlri_count(const BgpMessage& m) {
    return lr_bgp_message_update_mp_reach_nlri_count(m.get());
}

inline BgpMpNlriEntry update_mp_reach_nlri_at(const BgpMessage& m, std::size_t idx) {
    BgpMpNlriEntry out;
    check_rc(lr_bgp_message_update_mp_reach_nlri_at(m.get(), idx, &out.path_id, &out.prefix),
             "lr_bgp_message_update_mp_reach_nlri_at");
    return out;
}

inline bool update_mp_unreach_present(const BgpMessage& m) {
    return lr_bgp_message_update_mp_unreach_present(m.get()) != 0;
}

inline BgpMpFamily update_mp_unreach_family(const BgpMessage& m) {
    BgpMpFamily out;
    check_rc(lr_bgp_message_update_mp_unreach_family(m.get(), &out.afi, &out.safi),
             "lr_bgp_message_update_mp_unreach_family");
    return out;
}

inline std::size_t update_mp_unreach_nlri_count(const BgpMessage& m) {
    return lr_bgp_message_update_mp_unreach_nlri_count(m.get());
}

inline BgpMpNlriEntry update_mp_unreach_nlri_at(const BgpMessage& m, std::size_t idx) {
    BgpMpNlriEntry out;
    check_rc(lr_bgp_message_update_mp_unreach_nlri_at(m.get(), idx, &out.path_id, &out.prefix),
             "lr_bgp_message_update_mp_unreach_nlri_at");
    return out;
}

// ===== D5.3 - policy objects: route handle, prefix-list, route-map,
// resolver =====

/// Verdict encoding for route-map entries.
enum class MapVerdict : std::int32_t { Continue = 0, Permit = 1, Deny = 2 };

/// `lr_route_map_evaluate` outcomes.
enum class EvalVerdict : std::int32_t {
    Fallthrough = -1,
    Deny = 0,
    Permit = 1,
};

struct RouteDeleter {
    void operator()(lr_route_t r) const noexcept { lr_route_free(r); }
};
/// An owned route handle (a boxed `lr_core::rib::Route`).
using Route = std::unique_ptr<OpaqueRoute, RouteDeleter>;

// ===== RouterInstance session-state + Babel runtime (issue #92) =====
//
// Mirrors `crates/lr-ffi/src/router_runtime.rs` one-to-one so a C++
// embedder driving the daemon-equivalent runtime can read the BGP
// FSM state by handle, drive the Babel per-session hooks the daemon
// already turns, and flush the Loc-RIB at shutdown. The C++ shapes
// follow the Rust API hierarchy (a free function in the librouting
// namespace per Rust trait method, taking `Router&` for the router
// and the same parameter names the Rust trait uses) and adapt to
// C++ idioms (`std::optional<T>` for the Rust `Option<T>`, throwing
// `Error` for the Rust `Result<T, E>`).

/// Read the BGP FSM state name of a session by handle. Returns one
/// of "Idle", "Connect", "Active", "OpenSent", "OpenConfirm",
/// "Established" for a BGP session, `std::nullopt` for non-BGP /
/// unknown sessions or when the router handle is invalid. The
/// returned string aliases a thread-local C buffer reused by every
/// `lr_*_name` entry point; copy it into a `std::string` before the
/// next such call.
inline std::optional<std::string> session_peer_state(Router& r,
                                                     std::uint64_t session) {
    const char* ptr = lr_router_session_peer_state(r.get(), session);
    if (!ptr) return std::nullopt;
    return std::string(ptr);
}

/// Read the remaining milliseconds of the max-prefix `Restart`
/// cooldown (BIRD `restart time`, FRR `bgp maximum-prefix restart
/// <secs>`). Returns the remaining milliseconds when a cooldown is
/// in effect, `std::nullopt` when no cooldown is in effect. Throws
/// `Error` on FFI errors.
inline std::optional<std::uint64_t> session_restart_cooldown_remaining(
        Router& r, std::uint64_t session) {
    std::uint64_t ms = 0;
    int rc = lr_router_session_restart_cooldown_remaining(r.get(), session, &ms);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_session_restart_cooldown_remaining failed: " +
                    std::string(err ? err : "unknown"));
    }
    if (rc == 1) return ms;
    return std::nullopt;
}

/// Consume the RFC 4271 section 6.8 collision-loss latch of a session.
/// Returns `true` exactly once after the session lost a collision
/// (its own resolver closed it, or a Cease / Connection Collision
/// Resolution NOTIFICATION arrived) since the latch was last
/// consumed. The latch is consumed on read.
inline bool take_collision_lost(Router& r, std::uint64_t session) {
    int rc = lr_router_take_collision_lost(r.get(), session);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_take_collision_lost failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

/// Whether the session's CURRENT transport incarnation ever reached
/// Established. Embedders use it to reset reconnect backoff only
/// after a genuinely working session (a handshake that died at
/// OpenConfirm must keep the exponential backoff growing).
inline bool session_was_established(Router& r, std::uint64_t session) {
    int rc = lr_router_session_was_established(r.get(), session);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_session_was_established failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

/// Number of paths in the Loc-RIB's Add-Path view (RFC 7911) - the
/// full multiplicity when Add-Path is configured. The companion
/// `rib_len` returns the best-path count (one per prefix).
inline std::int64_t rib_paths_count(Router& r) {
    std::int64_t n = lr_router_rib_paths_count(r.get());
    if (n < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_rib_paths_count failed: " +
                    std::string(err ? err : "unknown"));
    }
    return n;
}

/// Borrow one path from the Loc-RIB's Add-Path view at index `idx`
/// (0-based). Returns an owned `Route` the caller releases by
/// letting the `unique_ptr` go out of scope. Throws `Error` when the
/// index is out of range. The returned `Route` boxes a clone of the
/// underlying route (the inner `&Route` cannot outlive the router
/// lock that guards the Loc-RIB).
inline Route rib_path_at(Router& r, std::size_t idx) {
    lr_route_t raw = nullptr;
    int rc = lr_router_rib_path_at(r.get(), idx, &raw);
    if (rc != 0) {
        const char* err = lr_last_error();
        if (rc == -6) {
            throw Error("lr_router_rib_path_at: index " +
                        std::to_string(idx) + " out of range: " +
                        std::string(err ? err : "unknown"));
        }
        throw Error("lr_router_rib_path_at failed: " +
                    std::string(err ? err : "unknown"));
    }
    return Route(raw);
}

/// Flush every Loc-RIB route - the daemon shutdown hook RFC 4271
/// leaves to the implementor. Queues one `RouteWithdrawn` event per
/// Loc-RIB key (the event consumer / ticker's final drain hands them
/// to the kernel mirror so the routes this daemon installed leave
/// the kernel with it - BIRD's `krt` parity). Idempotent: calling
/// twice queues the withdrawals twice (the second call sees an
/// empty Loc-RIB and queues nothing).
inline void flush_rib_for_shutdown(Router& r) {
    int rc = lr_router_flush_rib_for_shutdown(r.get());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_flush_rib_for_shutdown failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// Drop every route learned over the Babel session `session` and
/// apply the withdrawal delta to Loc-RIB - the `check link`
/// response when an interface goes operationally down (BIRD
/// `check link yes`, RFC 8966 section A.2). The session stays alive for
/// the link's return: routes re-learn from the peer's Updates when
/// the interface comes back. A no-op for non-Babel sessions,
/// matching the Rust trait's default.
inline void babel_flush_session(Router& r, std::uint64_t session) {
    int rc = lr_router_babel_flush_session(r.get(), session);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_babel_flush_session failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// One Babel expiry sweep (RFC 8966 section 3.2.5): expire routes whose
/// re-announcement hold time lapsed and retract everything a dead
/// neighbour taught us, applying the Loc-RIB deltas. The transport
/// should call this about once a second; `now_ms` is the same
/// wall-clock milliseconds `tick` advances.
inline void babel_gc(Router& r, std::uint64_t now_ms) {
    int rc = lr_router_babel_gc(r.get(), now_ms);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_babel_gc failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// Pin the Babel router-id this node announces on session `session`
/// (RFC 8966 section 3.3). `id` must be exactly 8 bytes (the Babel
/// router-id, RFC 8966 section 3.3.1 - the EUI-64 or any other unique
/// 64-bit value). A no-op for non-Babel sessions.
inline void set_babel_own_router_id(Router& r,
                                    std::uint64_t session,
                                    const std::array<std::uint8_t, 8>& id) {
    int rc = lr_router_set_babel_own_router_id(r.get(), session, id.data());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_set_babel_own_router_id failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// Configure the reception-side link-cost parameters of Babel
/// session `session`: the RTT penalty bounds and the maximum
/// (RFC 8966 section A.2.4) applied on top of the txcost learned from the
/// peer's IHU when an Update's advertised metric is folded into the
/// local route metric, plus the interface's nominal receive cost C
/// (RFC 8966 section A.2.1) - the rxcost the session's neighbours report
/// while their Hello history passes the k-out-of-j selection.
/// `rtt_cost` 0 (babeld's default) keeps the RTT feature off;
/// `nominal_rxcost` 0 is refused (RFC 8966 section 3.4.3: the cost is
/// strictly positive), 96 is the wired default and 256 the wireless
/// one. The RTT bounds are microseconds. A no-op for non-Babel
/// sessions.
inline void set_babel_link_cost_params(Router& r,
                                       std::uint64_t session,
                                       std::uint32_t rtt_min_us,
                                       std::uint32_t rtt_max_us,
                                       std::uint16_t rtt_cost,
                                       std::uint16_t nominal_rxcost) {
    int rc = lr_router_set_babel_link_cost_params(r.get(), session,
                                                  rtt_min_us, rtt_max_us,
                                                  rtt_cost,
                                                  nominal_rxcost);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_set_babel_link_cost_params failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// Tell the Babel runtime the address the peer's datagrams come
/// from (RFC 8966 section 3.5.3). `addr` must be 4 bytes (IPv4) or 16
/// bytes (IPv6). The runtime is constructed with the local bind
/// address, so the transport MUST call this per datagram or v6
/// routes fall back to our own address as the next hop.
inline void babel_note_peer(Router& r,
                            std::uint64_t session,
                            const std::vector<std::uint8_t>& addr) {
    if (addr.size() != 4 && addr.size() != 16) {
        throw Error("babel_note_peer: bad address length (want 4 or 16, got " +
                    std::to_string(addr.size()) + ")");
    }
    int rc = lr_router_babel_note_peer(r.get(), session,
                                       addr.size() == 16 ? 1 : 0,
                                       addr.data());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_babel_note_peer failed: " +
                    std::string(err ? err : "unknown"));
    }
}

/// The smoothed RTT measured toward the peer of Babel session
/// `session` (BABEL-RTT, RFC 8966 section A.2.4). Returns the smoothed RTT
/// in microseconds when a fresh sample is available,
/// `std::nullopt` when no fresh sample exists or the session is not
/// a Babel session.
inline std::optional<std::uint32_t> babel_rtt_us(Router& r,
                                                 std::uint64_t session,
                                                 std::uint64_t now_ms) {
    std::uint32_t us = 0;
    int rc = lr_router_babel_rtt_us(r.get(), session, now_ms, &us);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_babel_rtt_us failed: " +
                    std::string(err ? err : "unknown"));
    }
    if (rc == 1) return us;
    return std::nullopt;
}

/// The BABEL-RTT pair the next IHU toward the session's peer should
/// echo - `(peer Hello timestamp, our receive time)`, valid only
/// while the Hello is fresh (RFC 8966 section A.2.4; babeld's 1 s echo
/// window). Returns the (echo_ts, recv_us) pair in microseconds when
/// a fresh pair is available, `std::nullopt` otherwise.
inline std::optional<std::pair<std::uint32_t, std::uint32_t>>
babel_rtt_echo_pair(Router& r, std::uint64_t session, std::uint64_t now_ms) {
    std::uint32_t echo = 0;
    std::uint32_t recv = 0;
    int rc = lr_router_babel_rtt_echo(r.get(), session, now_ms, &echo, &recv);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_babel_rtt_echo failed: " +
                    std::string(err ? err : "unknown"));
    }
    if (rc == 1) return std::make_pair(echo, recv);
    return std::nullopt;
}

/// The current next-hop addresses the Babel peer of session
/// `session` advertises in its Update streams - `(v4, v6)` as
/// learned from the NextHop TLVs (RFC 8966 section 4.6.4), plus the
/// implicit peer-address fallbacks once a datagram has been seen.
/// Returns a pair of optional byte arrays for a Babel session (each
/// may individually be `std::nullopt` when the peer has not
/// advertised a next hop for that family yet), `std::nullopt` for a
/// non-Babel session or an unknown session handle (the C ABI's
/// "no info" return code).
inline std::optional<std::pair<std::optional<std::array<std::uint8_t, 4>>,
                               std::optional<std::array<std::uint8_t, 16>>>>
babel_egress_nexthops(Router& r, std::uint64_t session) {
    std::uint8_t v4p = 0;
    std::uint8_t v6p = 0;
    std::array<std::uint8_t, 4> v4{};
    std::array<std::uint8_t, 16> v6{};
    int rc = lr_router_babel_egress_nexthops(r.get(), session,
                                             &v4p, v4.data(),
                                             &v6p, v6.data());
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_babel_egress_nexthops failed: " +
                    std::string(err ? err : "unknown"));
    }
    if (rc == 1) {
        // Non-Babel session / unknown handle.
        return std::nullopt;
    }
    std::optional<std::array<std::uint8_t, 4>> v4_opt;
    std::optional<std::array<std::uint8_t, 16>> v6_opt;
    if (v4p != 0) v4_opt = v4;
    if (v6p != 0) v6_opt = v6;
    return std::make_pair(std::move(v4_opt), std::move(v6_opt));
}

/// Take the pending "a Route Request arrived" flag (RFC 8966
/// section 3.2.6). Returns `true` exactly once after any Route Request TLV
/// (wildcard or specific) was seen on the session; the transport
/// answers by announcing immediately instead of waiting for the
/// periodic tick.
inline bool babel_take_route_request(Router& r, std::uint64_t session) {
    int rc = lr_router_babel_take_route_request(r.get(), session);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_babel_take_route_request failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

/// Take the pending "a Seqno Request for our own router-id arrived"
/// event (RFC 8966 section 3.2.6.2). Returns the requested seqno exactly
/// once after a peer asked us to re-announce with (at least) that
/// seqno - the restart-recovery path when a peer remembers a higher
/// seqno than our fresh boot value. The transport bumps its
/// announcement seqno to at least the returned value and
/// re-announces. `std::nullopt` when no request is pending.
inline std::optional<std::uint16_t>
babel_take_own_seqno_request(Router& r, std::uint64_t session) {
    std::uint16_t seqno = 0;
    int rc = lr_router_babel_take_own_seqno_request(r.get(), session, &seqno);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_babel_take_own_seqno_request failed: " +
                    std::string(err ? err : "unknown"));
    }
    if (rc == 1) return seqno;
    return std::nullopt;
}

struct PrefixListDeleter {
    void operator()(lr_prefix_list_t l) const noexcept { lr_prefix_list_free(l); }
};
using PrefixListHandle = std::unique_ptr<OpaquePrefixList, PrefixListDeleter>;

struct RouteMapDeleter {
    void operator()(lr_route_map_t m) const noexcept { lr_route_map_free(m); }
};
using RouteMapHandle = std::unique_ptr<OpaqueRouteMap, RouteMapDeleter>;

struct ResolverDeleter {
    void operator()(lr_resolver_t r) const noexcept { lr_resolver_free(r); }
};
using ResolverHandle = std::unique_ptr<OpaqueResolver, ResolverDeleter>;

inline Route make_route_v4(const std::array<std::uint8_t, 4>& octets, std::uint8_t prefix_len,
                           Protocol proto) {
    auto r = lr_route_new_v4(octets.data(), prefix_len, static_cast<std::int32_t>(proto));
    if (!r) {
        const char* err = lr_last_error();
        throw Error("lr_route_new_v4 failed: " + std::string(err ? err : "unknown"));
    }
    return Route(r);
}

inline Route make_route_v6(const std::array<std::uint8_t, 16>& octets, std::uint8_t prefix_len,
                           Protocol proto) {
    auto r = lr_route_new_v6(octets.data(), prefix_len, static_cast<std::int32_t>(proto));
    if (!r) {
        const char* err = lr_last_error();
        throw Error("lr_route_new_v6 failed: " + std::string(err ? err : "unknown"));
    }
    return Route(r);
}

inline void set_next_hop(Route& r, const std::vector<std::uint8_t>& addr) {
    if (addr.size() != 4 && addr.size() != 16) {
        throw Error("set_next_hop: bad address length (want 4 or 16)");
    }
    check_rc(lr_route_set_next_hop(r.get(), addr.data(), addr.size() == 16 ? 1 : 0),
             "lr_route_set_next_hop");
}

/// Reads the next hop; `false` when absent. IPv4 comes back in the
/// first four bytes.
inline bool next_hop(Route& r, std::vector<std::uint8_t>& out, bool& is_ipv6) {
    std::uint8_t buf[16];
    std::int32_t v6 = 0;
    std::int32_t rc = lr_route_next_hop(r.get(), buf, &v6);
    if (rc == 1) return false;
    if (rc != 0) {
        throw Error("lr_route_next_hop failed: " + std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    out.assign(buf, buf + (v6 ? 16 : 4));
    is_ipv6 = v6 != 0;
    return true;
}

inline void set_local_pref(Route& r, std::uint32_t value) {
    check_rc(lr_route_set_local_pref(r.get(), value), "lr_route_set_local_pref");
}

inline std::optional<std::uint32_t> local_pref(Route& r) {
    std::uint32_t v = 0;
    std::int32_t rc = lr_route_local_pref(r.get(), &v);
    if (rc == 1) return std::nullopt;
    if (rc != 0) {
        throw Error("lr_route_local_pref failed: " + std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    return v;
}

inline void set_med(Route& r, std::uint32_t value) {
    check_rc(lr_route_set_med(r.get(), value), "lr_route_set_med");
}

inline std::optional<std::uint32_t> med(Route& r) {
    std::uint32_t v = 0;
    std::int32_t rc = lr_route_med(r.get(), &v);
    if (rc == 1) return std::nullopt;
    if (rc != 0) {
        throw Error("lr_route_med failed: " + std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    return v;
}

/// ORIGIN values (RFC 4271 section 5.1.1).
inline void set_origin(Route& r, std::uint8_t origin) {
    check_rc(lr_route_set_origin(r.get(), origin), "lr_route_set_origin");
}

inline std::optional<std::uint8_t> origin(Route& r) {
    std::uint8_t v = 0;
    std::int32_t rc = lr_route_origin(r.get(), &v);
    if (rc == 1) return std::nullopt;
    if (rc != 0) {
        throw Error("lr_route_origin failed: " + std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    return v;
}

/// Replace the AS_PATH with a flat sequence (empty drops the attribute).
inline void set_as_path(Route& r, const std::vector<std::uint32_t>& asns) {
    check_rc(lr_route_set_as_path(r.get(), asns.empty() ? nullptr : asns.data(), asns.size()),
             "lr_route_set_as_path");
}

inline std::vector<std::uint32_t> as_path(Route& r) {
    // These getters return the element count (>= 0) on success, so
    // only a negative rc is an error.
    std::int64_t n = lr_route_as_path(r.get(), nullptr, 0);
    if (n < 0) return {};
    std::vector<std::uint32_t> out(static_cast<std::size_t>(n));
    if (n > 0 && lr_route_as_path(r.get(), out.data(), out.size()) < 0) {
        throw Error("lr_route_as_path failed: " + std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    return out;
}

inline void add_community(Route& r, std::uint32_t asn, std::uint16_t value) {
    check_rc(lr_route_add_community(r.get(), asn, value), "lr_route_add_community");
}

/// Replace the standard communities from packed `asn << 16 | value`.
inline void set_communities(Route& r, const std::vector<std::uint64_t>& packed) {
    check_rc(lr_route_set_communities(r.get(), packed.empty() ? nullptr : packed.data(), packed.size()),
             "lr_route_set_communities");
}

inline std::vector<std::uint64_t> communities(Route& r) {
    std::int64_t n = lr_route_communities(r.get(), nullptr, 0);
    if (n < 0) return {};
    std::vector<std::uint64_t> out(static_cast<std::size_t>(n));
    if (n > 0 && lr_route_communities(r.get(), out.data(), out.size()) < 0) {
        throw Error("lr_route_communities failed: " + std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    return out;
}

inline void add_large_community(Route& r, std::uint32_t g, std::uint32_t d1, std::uint32_t d2) {
    check_rc(lr_route_add_large_community(r.get(), g, d1, d2), "lr_route_add_large_community");
}

/// Replace the large communities from flat triples.
inline void set_large_communities(Route& r, const std::vector<std::uint32_t>& triples) {
    if (triples.size() % 3 != 0) {
        throw Error("set_large_communities: triples must come in groups of three");
    }
    check_rc(lr_route_set_large_communities(r.get(), triples.empty() ? nullptr : triples.data(),
                                            triples.size() / 3),
             "lr_route_set_large_communities");
}

inline std::vector<std::uint32_t> large_communities(Route& r) {
    std::int64_t n = lr_route_large_communities(r.get(), nullptr, 0);
    if (n < 0) return {};
    std::vector<std::uint32_t> out(static_cast<std::size_t>(n));
    if (n > 0 && lr_route_large_communities(r.get(), out.data(), out.size()) < 0) {
        throw Error("lr_route_large_communities failed: " + std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    return out;
}

/// Build the two-octet-AS-specific form (RFC 4360 section 3.1). `kind` is
/// normally 0x00 (transitive) or 0x40 (non-transitive).
inline lr_ext_comm_t ext_community_two_octet_as(std::uint8_t kind, std::uint8_t subtype,
                                                std::uint16_t asn, std::uint32_t local) {
    lr_ext_comm_t c{};
    c.kind = kind;
    c.subtype = subtype;
    c.value[0] = static_cast<std::uint8_t>(asn >> 8);
    c.value[1] = static_cast<std::uint8_t>(asn);
    c.value[2] = static_cast<std::uint8_t>(local >> 24);
    c.value[3] = static_cast<std::uint8_t>(local >> 16);
    c.value[4] = static_cast<std::uint8_t>(local >> 8);
    c.value[5] = static_cast<std::uint8_t>(local);
    return c;
}

/// Build the IPv4-address-specific form (RFC 4360 section 3.2). `kind` is
/// normally 0x01 (transitive) or 0x41 (non-transitive).
inline lr_ext_comm_t ext_community_ipv4(std::uint8_t kind, std::uint8_t subtype,
                                        const std::uint8_t (&addr)[4], std::uint16_t local) {
    lr_ext_comm_t c{};
    c.kind = kind;
    c.subtype = subtype;
    c.value[0] = addr[0];
    c.value[1] = addr[1];
    c.value[2] = addr[2];
    c.value[3] = addr[3];
    c.value[4] = static_cast<std::uint8_t>(local >> 8);
    c.value[5] = static_cast<std::uint8_t>(local);
    return c;
}

/// Build the four-octet-AS-specific form (RFC 5668 section 2). `kind` is
/// normally 0x02 (transitive) or 0x42 (non-transitive).
inline lr_ext_comm_t ext_community_four_octet_as(std::uint8_t kind, std::uint8_t subtype,
                                                 std::uint32_t asn, std::uint16_t local) {
    lr_ext_comm_t c{};
    c.kind = kind;
    c.subtype = subtype;
    c.value[0] = static_cast<std::uint8_t>(asn >> 24);
    c.value[1] = static_cast<std::uint8_t>(asn >> 16);
    c.value[2] = static_cast<std::uint8_t>(asn >> 8);
    c.value[3] = static_cast<std::uint8_t>(asn);
    c.value[4] = static_cast<std::uint8_t>(local >> 8);
    c.value[5] = static_cast<std::uint8_t>(local);
    return c;
}

/// Build the opaque form (RFC 4360 section 3.3): six opaque value octets.
inline lr_ext_comm_t ext_community_opaque(std::uint8_t kind, std::uint8_t subtype,
                                          const std::uint8_t (&value)[6]) {
    lr_ext_comm_t c{};
    c.kind = kind;
    c.subtype = subtype;
    for (int i = 0; i < 6; ++i) c.value[i] = value[i];
    return c;
}

inline void add_ext_community(Route& r, const lr_ext_comm_t& community) {
    check_rc(lr_route_add_ext_community(r.get(), community.kind, community.subtype,
                                        community.value),
             "lr_route_add_ext_community");
}

inline std::vector<lr_ext_comm_t> ext_communities(Route& r) {
    std::int64_t n = lr_route_ext_communities(r.get(), nullptr, 0);
    if (n < 0) return {};
    std::vector<lr_ext_comm_t> out(static_cast<std::size_t>(n));
    if (n > 0 && lr_route_ext_communities(r.get(), out.data(), out.size()) < 0) {
        throw Error("lr_route_ext_communities failed: " + std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    return out;
}

/// Replace the whole EXTENDED_COMMUNITIES attribute (RFC 4360). An
/// empty list drops the attribute.
inline void set_ext_communities(Route& r, const std::vector<lr_ext_comm_t>& items) {
    check_rc(lr_route_set_ext_communities(r.get(),
                                          items.empty() ? nullptr : items.data(),
                                          items.size()),
             "lr_route_set_ext_communities");
}

inline void set_metric(Route& r, std::uint32_t value) {
    check_rc(lr_route_set_metric(r.get(), value), "lr_route_set_metric");
}

inline std::uint32_t metric(Route& r) {
    std::uint32_t v = 0;
    check_rc(lr_route_metric(r.get(), &v), "lr_route_metric");
    return v;
}

/// `std::nullopt` clears the tag.
inline void set_tag(Route& r, std::optional<std::uint32_t> tag) {
    check_rc(lr_route_set_tag(r.get(), tag ? 1 : 0, tag.value_or(0)), "lr_route_set_tag");
}

inline std::optional<std::uint32_t> tag(Route& r) {
    std::uint32_t v = 0;
    std::int32_t rc = lr_route_tag(r.get(), &v);
    if (rc == 1) return std::nullopt;
    if (rc != 0) {
        throw Error("lr_route_tag failed: " + std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    return v;
}

// ---------------------------------------------------------------------------
// Per-route BGP / Babel / OSPF attribute readers (RFC 4271 section 5.1, RFC
// 4456 section 8, RFC 6514 section 5, RFC 7311, RFC 9231 section 4, RFC 8966
// section 3.2/section 4.6.9, RFC 2328 section 16 / RFC 5340 section 4.1).
// Mirrors the `lr_route_*` C ABI surface defined in
// `crates/lr-ffi/src/route_attrs.rs`. Every read returns `std::nullopt` when
// the attribute is absent so the caller can distinguish "no attribute" from
// "attribute is zero".
// ---------------------------------------------------------------------------

/// True when the route carries an ATOMIC_AGGREGATE (RFC 4271 section 5.1.6).
inline bool atomic_aggregate(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_atomic_aggregate(r.get(), &v), "lr_route_atomic_aggregate");
    return v != 0;
}

/// The ORIGINATOR_ID (RFC 4456 section 8). 4-byte IPv4; `nullopt` when absent.
inline std::optional<std::array<std::uint8_t, 4>> originator_id(Route& r) {
    std::array<std::uint8_t, 4> addr{};
    std::uint8_t present = 0;
    check_rc(lr_route_originator_id(r.get(), addr.data(), &present), "lr_route_originator_id");
    if (!present) return std::nullopt;
    return addr;
}

/// True when the route carries a CLUSTER_LIST (RFC 4456 section 8).
inline bool has_cluster_list(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_has_cluster_list(r.get(), &v), "lr_route_has_cluster_list");
    return v != 0;
}

/// The CLUSTER_LIST (RFC 4456 section 8) - flat 4-byte IPv4 Cluster-IDs.
inline std::vector<std::array<std::uint8_t, 4>> cluster_list(Route& r) {
    std::uintptr_t n = 0;
    check_rc(lr_route_cluster_list_len(r.get(), &n), "lr_route_cluster_list_len");
    std::vector<std::array<std::uint8_t, 4>> out(n);
    for (std::uintptr_t i = 0; i < n; ++i) {
        check_rc(lr_route_cluster_list_at(r.get(), i, out[i].data()), "lr_route_cluster_list_at");
    }
    return out;
}

/// True when the route carries an OTC attribute (RFC 9231 section 4).
inline bool has_otc(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_has_otc(r.get(), &v), "lr_route_has_otc");
    return v != 0;
}

/// The OTC value (RFC 9231 section 4). `nullopt` when absent.
inline std::optional<std::uint32_t> otc(Route& r) {
    std::uint32_t v = 0;
    std::uint8_t present = 0;
    check_rc(lr_route_otc(r.get(), &v, &present), "lr_route_otc");
    if (!present) return std::nullopt;
    return v;
}

/// True when the route carries an AIGP attribute (RFC 7311).
inline bool has_aigp(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_has_aigp(r.get(), &v), "lr_route_has_aigp");
    return v != 0;
}

/// The AIGP value (RFC 7311). `nullopt` when absent.
inline std::optional<std::uint64_t> aigp(Route& r) {
    std::uint64_t v = 0;
    std::uint8_t present = 0;
    check_rc(lr_route_aigp(r.get(), &v, &present), "lr_route_aigp");
    if (!present) return std::nullopt;
    return v;
}

/// True when the route carries an AGGREGATOR (RFC 4271 section 5.1.7 / RFC 6793
/// section 4).
inline bool has_aggregator(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_has_aggregator(r.get(), &v), "lr_route_has_aggregator");
    return v != 0;
}

/// The AGGREGATOR AS number (RFC 4271 section 5.1.7 / RFC 6793 section 4).
/// `nullopt` when absent.
inline std::optional<std::uint32_t> aggregator_asn(Route& r) {
    std::uint32_t v = 0;
    std::uint8_t present = 0;
    check_rc(lr_route_aggregator_asn(r.get(), &v, &present), "lr_route_aggregator_asn");
    if (!present) return std::nullopt;
    return v;
}

/// The AGGREGATOR speaker IPv4 address (RFC 4271 section 5.1.7 / RFC 6793
/// section 4). `nullopt` when absent.
inline std::optional<std::array<std::uint8_t, 4>> aggregator_speaker(Route& r) {
    std::array<std::uint8_t, 4> addr{};
    std::uint8_t present = 0;
    check_rc(lr_route_aggregator_speaker(r.get(), addr.data(), &present),
             "lr_route_aggregator_speaker");
    if (!present) return std::nullopt;
    return addr;
}

/// True when the route carries a PMSI_TUNNEL attribute (RFC 6514 section 5).
inline bool has_pmsi_tunnel(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_has_pmsi_tunnel(r.get(), &v), "lr_route_has_pmsi_tunnel");
    return v != 0;
}

/// The PMSI_TUNNEL flags (RFC 6514 section 5). `nullopt` when absent.
inline std::optional<std::uint8_t> pmsi_tunnel_flags(Route& r) {
    std::uint8_t flags = 0;
    std::uint8_t present = 0;
    check_rc(lr_route_pmsi_tunnel_flags(r.get(), &flags, &present), "lr_route_pmsi_tunnel_flags");
    if (!present) return std::nullopt;
    return flags;
}

/// The flat AS_SEQUENCE (RFC 4271 section 5.1.2) - sets flattened in order.
inline std::vector<std::uint32_t> as_sequence(Route& r) {
    std::uintptr_t n = 0;
    check_rc(lr_route_as_sequence_len(r.get(), &n), "lr_route_as_sequence_len");
    std::vector<std::uint32_t> out(n);
    for (std::uintptr_t i = 0; i < n; ++i) {
        check_rc(lr_route_as_sequence_at(r.get(), i, &out[i]), "lr_route_as_sequence_at");
    }
    return out;
}

/// Replace the route's AS_PATH with a flat AS_SEQUENCE (RFC 4271 section
/// 5.1.2).
inline void set_as_sequence(Route& r, const std::vector<std::uint32_t>& asns) {
    check_rc(lr_route_set_as_sequence(r.get(),
                                      asns.empty() ? nullptr : asns.data(),
                                      asns.size()),
             "lr_route_set_as_sequence");
}

/// Prepend `asn` to the route's AS_PATH (RFC 4271 section 5.1.2 - the standard
/// eBGP AS_PATH prepend action).
inline void prepend_as(Route& r, std::uint32_t asn) {
    check_rc(lr_route_prepend_as(r.get(), asn), "lr_route_prepend_as");
}

/// Remove `community` from the COMMUNITIES attribute (RFC 1997 section 4).
inline void remove_community(Route& r, std::uint32_t asn, std::uint16_t value) {
    check_rc(lr_route_remove_community(r.get(), asn, value), "lr_route_remove_community");
}

/// True when the route carries a Babel metric attribute (RFC 8966 section 3.2).
inline bool has_babel_metric(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_has_babel_metric(r.get(), &v), "lr_route_has_babel_metric");
    return v != 0;
}

/// The Babel primary metric (RFC 8966 section 3.2 + section 3.4.3). `nullopt`
/// when absent.
inline std::optional<std::uint32_t> babel_metric(Route& r) {
    std::uint32_t v = 0;
    std::uint8_t present = 0;
    check_rc(lr_route_babel_metric(r.get(), &v, &present), "lr_route_babel_metric");
    if (!present) return std::nullopt;
    return v;
}

/// True when the route carries a Babel sequence number attribute.
inline bool has_babel_seqno(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_has_babel_seqno(r.get(), &v), "lr_route_has_babel_seqno");
    return v != 0;
}

/// The Babel sequence number (RFC 8966 section 3.2 + section 4.6.9). `nullopt`
/// when absent.
inline std::optional<std::uint16_t> babel_seqno(Route& r) {
    std::uint16_t v = 0;
    std::uint8_t present = 0;
    check_rc(lr_route_babel_seqno(r.get(), &v, &present), "lr_route_babel_seqno");
    if (!present) return std::nullopt;
    return v;
}

/// True when the route carries a Babel router-id attribute.
inline bool has_babel_router_id(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_has_babel_router_id(r.get(), &v), "lr_route_has_babel_router_id");
    return v != 0;
}

/// The Babel router-id (RFC 8966 section 3.2 + section 4.6.9), 8 bytes
/// big-endian. `nullopt` when absent.
inline std::optional<std::array<std::uint8_t, 8>> babel_router_id(Route& r) {
    std::array<std::uint8_t, 8> rid{};
    std::uint8_t present = 0;
    check_rc(lr_route_babel_router_id(r.get(), rid.data(), &present),
             "lr_route_babel_router_id");
    if (!present) return std::nullopt;
    return rid;
}

/// True when the route carries an OSPF metric1 attribute (RFC 2328 section 16).
inline bool has_ospf_metric1(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_has_ospf_metric1(r.get(), &v), "lr_route_has_ospf_metric1");
    return v != 0;
}

/// The OSPF primary metric (RFC 2328 section 16 / RFC 5340 section 4.1).
/// `nullopt` when absent.
inline std::optional<std::uint32_t> ospf_metric1(Route& r) {
    std::uint32_t v = 0;
    std::uint8_t present = 0;
    check_rc(lr_route_ospf_metric1(r.get(), &v, &present), "lr_route_ospf_metric1");
    if (!present) return std::nullopt;
    return v;
}

/// True when the route carries an OSPF metric2 attribute.
inline bool has_ospf_metric2(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_has_ospf_metric2(r.get(), &v), "lr_route_has_ospf_metric2");
    return v != 0;
}

/// The OSPF type-2 external metric (RFC 2328 section 16.4 / RFC 5340 section
/// 4.8.5). `nullopt` when absent.
inline std::optional<std::uint32_t> ospf_metric2(Route& r) {
    std::uint32_t v = 0;
    std::uint8_t present = 0;
    check_rc(lr_route_ospf_metric2(r.get(), &v, &present), "lr_route_ospf_metric2");
    if (!present) return std::nullopt;
    return v;
}

/// True when the route carries an OSPF tag attribute.
inline bool has_ospf_tag(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_has_ospf_tag(r.get(), &v), "lr_route_has_ospf_tag");
    return v != 0;
}

/// The OSPF external route tag (RFC 2328 section A.4.5 / RFC 3101 section 2.3 /
/// RFC 5340 section A.4.7 T bit / RFC 8362 External-Prefix sub-TLV 3).
/// `nullopt` when absent.
inline std::optional<std::uint32_t> ospf_tag(Route& r) {
    std::uint32_t v = 0;
    std::uint8_t present = 0;
    check_rc(lr_route_ospf_tag(r.get(), &v, &present), "lr_route_ospf_tag");
    if (!present) return std::nullopt;
    return v;
}

/// True when the route carries an OSPF router-id attribute.
inline bool has_ospf_router_id(Route& r) {
    std::uint8_t v = 0;
    check_rc(lr_route_has_ospf_router_id(r.get(), &v), "lr_route_has_ospf_router_id");
    return v != 0;
}

/// The OSPF advertising router (RFC 2328 section A.4 / RFC 5340 section A.4).
/// `nullopt` when absent.
inline std::optional<std::uint32_t> ospf_router_id(Route& r) {
    std::uint32_t v = 0;
    std::uint8_t present = 0;
    check_rc(lr_route_ospf_router_id(r.get(), &v, &present), "lr_route_ospf_router_id");
    if (!present) return std::nullopt;
    return v;
}

inline PrefixListHandle make_prefix_list() {
    auto l = lr_prefix_list_new();
    if (!l) throw Error("lr_prefix_list_new returned null");
    return PrefixListHandle(l);
}

inline void prefix_list_add(PrefixListHandle& l, const lr_prefix_t& prefix, std::uint8_t ge,
                            std::uint8_t le, bool permit) {
    check_rc(lr_prefix_list_add(l.get(), &prefix, ge, le, permit ? 1 : 0), "lr_prefix_list_add");
}

/// First-match evaluation; `false` covers deny + implicit deny.
inline bool prefix_list_match(PrefixListHandle& l, const lr_prefix_t& prefix) {
    std::int32_t rc = lr_prefix_list_match(l.get(), &prefix);
    if (rc < 0) {
        throw Error("lr_prefix_list_match failed: " + std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    return rc == 1;
}

inline RouteMapHandle make_route_map() {
    auto m = lr_route_map_new();
    if (!m) throw Error("lr_route_map_new returned null");
    return RouteMapHandle(m);
}

inline void route_map_add_entry(RouteMapHandle& m, const std::vector<lr_match_t>& matches,
                                const std::vector<lr_set_t>& sets, MapVerdict verdict) {
    check_rc(lr_route_map_add_entry(m.get(),
                                    matches.empty() ? nullptr : matches.data(), matches.size(),
                                    sets.empty() ? nullptr : sets.data(), sets.size(),
                                    static_cast<std::int32_t>(verdict)),
             "lr_route_map_add_entry");
}

inline EvalVerdict route_map_evaluate(RouteMapHandle& m, Route& r, ResolverHandle* resolver) {
    std::int32_t verdict = 0;
    lr_resolver_t res = resolver ? resolver->get() : nullptr;
    check_rc(lr_route_map_evaluate(m.get(), r.get(), res, &verdict), "lr_route_map_evaluate");
    return static_cast<EvalVerdict>(verdict);
}

inline ResolverHandle make_resolver() {
    auto r = lr_resolver_new();
    if (!r) throw Error("lr_resolver_new returned null");
    return ResolverHandle(r);
}

/// Register a prefix-list under `name`; the list is copied in. Returns
/// the numeric list id for `lr_match_t::list_id`.
inline std::int32_t resolver_add_prefix_list(ResolverHandle& res, const char* name,
                                             PrefixListHandle& list) {
    std::int32_t id = lr_resolver_add_prefix_list(res.get(), name, list.get());
    if (id < 0) {
        throw Error("lr_resolver_add_prefix_list failed: " +
                    std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    return id;
}

inline std::int32_t resolver_add_as_path_list(ResolverHandle& res, const char* name,
                                              const std::vector<lr_as_path_filter_t>& filters) {
    std::int32_t id = lr_resolver_add_as_path_list(
        res.get(), name, filters.empty() ? nullptr : filters.data(), filters.size());
    if (id < 0) {
        throw Error("lr_resolver_add_as_path_list failed: " +
                    std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    return id;
}

inline std::int32_t resolver_add_community_list(ResolverHandle& res, const char* name,
                                                const std::vector<lr_community_entry_t>& entries) {
    std::int32_t id = lr_resolver_add_community_list(
        res.get(), name, entries.empty() ? nullptr : entries.data(), entries.size());
    if (id < 0) {
        throw Error("lr_resolver_add_community_list failed: " +
                    std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    return id;
}

// ===== D5.2 - Filter DSL: compile / evaluate / free =====

/// `lr_filter_evaluate` verdicts.
enum class FilterVerdict : std::int32_t { Accept = 0, Reject = 1, Fallthrough = 2 };

struct FilterDeleter {
    void operator()(lr_filter_t f) const noexcept { lr_filter_free(f); }
};
/// An owned compiled filter (the D3.7 stack VM).
using Filter = std::unique_ptr<OpaqueFilter, FilterDeleter>;

inline Filter make_filter(const std::string& name, const std::string& body) {
    auto f = lr_filter_compile(name.c_str(), body.c_str());
    if (!f) {
        const char* err = lr_last_error();
        throw Error("lr_filter_compile failed: " + std::string(err ? err : "unknown"));
    }
    return Filter(f);
}

inline std::string filter_name(const Filter& f) {
    std::int64_t need = lr_filter_name(f.get(), nullptr, 0);
    if (need < 0) {
        throw Error("lr_filter_name failed: " + std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    std::string out(static_cast<std::size_t>(need), '\0');
    if (lr_filter_name(f.get(), reinterpret_cast<std::uint8_t*>(out.data()),
                       static_cast<std::size_t>(need)) < 0) {
        throw Error("lr_filter_name failed: " + std::string(lr_last_error() ? lr_last_error() : "unknown"));
    }
    out.resize(static_cast<std::size_t>(need) - 1);
    return out;
}

/// Run the filter against the route. `ctx` may be nullptr (built-in
/// route-backed context). `reason` (optional) receives the
/// `reject with` payload; a runtime error (undefined variable, type
/// error, overflow) also evaluates to Reject with the error text as
/// the reason - a broken filter fails closed.
inline FilterVerdict filter_evaluate(const Filter& f, Route& r,
                                     const lr_filter_context_t* ctx = nullptr,
                                     std::string* reason = nullptr) {
    std::int32_t verdict = 0;
    detail::ScopedBytes buf;
    std::int32_t rc = lr_filter_evaluate(f.get(), r.get(), ctx, &verdict,
                                         reason ? buf.get() : nullptr);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_filter_evaluate failed: " + std::string(err ? err : "unknown"));
    }
    if (reason && buf.get()->ptr) {
        *reason = std::string(reinterpret_cast<const char*>(lr_bytes_ptr(buf.get())),
                              lr_bytes_len(buf.get()));
        // The FFI hands back a NUL-terminated buffer; strip the NUL.
        while (!reason->empty() && reason->back() == '\0') reason->pop_back();
    }
    return static_cast<FilterVerdict>(verdict);
}

// ---------------------------------------------------------------------------
// MPLS Label / LabelStack (RFC 3032 section 2.1, RFC 8277 section 2.2/section
// 2.3)
//
// Mirrors the public Rust API of `lr_mpls::{Label, LabelStack}` and the
// `lr_mpls_*` C ABI surface in `lr_ffi.h`. Each handle is RAII-owned
// via `std::unique_ptr` with a deleter that calls the matching
// `lr_mpls_*_free` function.
// ---------------------------------------------------------------------------

struct MplsLabelDeleter {
    void operator()(lr_mpls_label_t l) const noexcept {
        if (l) lr_mpls_label_free(l);
    }
};
struct MplsLabelStackDeleter {
    void operator()(lr_mpls_label_stack_t s) const noexcept {
        if (s) lr_mpls_label_stack_free(s);
    }
};

/// RAII handle to a single MPLS label value with TC + TTL fields.
using MplsLabel = std::unique_ptr<OpaqueMplsLabel, MplsLabelDeleter>;
/// RAII handle to an ordered MPLS label stack.
using MplsLabelStack = std::unique_ptr<OpaqueMplsLabelStack, MplsLabelStackDeleter>;

/// One fully-specified label `(value, tc, ttl)`. Used by
/// `make_label_stack_from_labels` to build a stack from a flat vector of
/// label specs without round-tripping through individual `MplsLabel`
/// handles. Mirrors `lr_mpls_label_spec_t`.
struct MplsLabelSpec {
    std::uint32_t value;
    std::uint8_t tc;
    std::uint8_t ttl;
};

/// Construct a Label with default TC=0 and TTL=64 (RFC 3032 section 2.1).
/// Infallible - the value is masked to 20 bits on encode.
inline MplsLabel make_label(std::uint32_t value) {
    auto l = lr_mpls_label_new(value);
    if (!l) throw Error("lr_mpls_label_new returned null");
    return MplsLabel(l);
}

/// Checked constructor - throws `Error` when `value` exceeds the 20-bit
/// label range (RFC 3032 section 2.1).
inline MplsLabel make_label_checked(std::uint32_t value) {
    auto l = lr_mpls_label_new_checked(value);
    if (!l) {
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_new_checked failed: " + std::string(err ? err : "unknown"));
    }
    return MplsLabel(l);
}

/// Read the 20-bit label value.
inline std::uint32_t label_value(const MplsLabel& l) {
    return lr_mpls_label_value(l.get());
}
/// Read the 3-bit Traffic Class.
inline std::uint8_t label_tc(const MplsLabel& l) {
    return lr_mpls_label_tc(l.get());
}
/// Read the 8-bit TTL.
inline std::uint8_t label_ttl(const MplsLabel& l) {
    return lr_mpls_label_ttl(l.get());
}
/// True when the label value is in the reserved range 0-15 (RFC 3032 section
/// 2.1).
inline bool label_is_reserved(const MplsLabel& l) {
    return lr_mpls_label_is_reserved(l.get()) != 0;
}

/// Set the Traffic Class (3 bits, RFC 5462). The lower 3 bits of `tc`
/// are taken; the rest are masked. Returns a NEW handle (the input
/// handle is consumed and freed).
inline MplsLabel label_with_tc(MplsLabel& l, std::uint8_t tc) {
    auto out = lr_mpls_label_with_tc(l.release(), tc);
    if (!out) throw Error("lr_mpls_label_with_tc returned null");
    return MplsLabel(out);
}

/// Set the TTL. Returns a NEW handle; the input is consumed.
inline MplsLabel label_with_ttl(MplsLabel& l, std::uint8_t ttl) {
    auto out = lr_mpls_label_with_ttl(l.release(), ttl);
    if (!out) throw Error("lr_mpls_label_with_ttl returned null");
    return MplsLabel(out);
}

/// Encode as a single 3-octet NLRI entry (RFC 8277 section 2.2/section 2.3:
/// `Label(20) | Rsrv(3) | S(1)`, no TTL and no TC field). `bottom`
/// sets the S bit. Returns 3 bytes.
inline std::array<std::uint8_t, 3> label_encode_3octet(const MplsLabel& l, bool bottom) {
    std::array<std::uint8_t, 3> out{};
    std::int32_t rc = lr_mpls_label_encode_3octet(l.get(), bottom ? 1 : 0, out.data());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_encode_3octet failed: " + std::string(err ? err : "unknown"));
    }
    return out;
}

/// Encode as a single 4-octet wire entry (RFC 3032 section 2.1: label + TC
/// + S + TTL). `bottom` sets the S bit. Returns 4 bytes.
inline std::array<std::uint8_t, 4> label_encode_4octet(const MplsLabel& l, bool bottom) {
    std::array<std::uint8_t, 4> out{};
    std::int32_t rc = lr_mpls_label_encode_4octet(l.get(), bottom ? 1 : 0, out.data());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_encode_4octet failed: " + std::string(err ? err : "unknown"));
    }
    return out;
}

/// Construct an empty LabelStack (RFC 3032 section 2.1). Useful as a builder
/// starting point; not a valid wire value (an MPLS frame must carry
/// at least one label).
inline MplsLabelStack make_label_stack() {
    auto s = lr_mpls_label_stack_new();
    if (!s) throw Error("lr_mpls_label_stack_new returned null");
    return MplsLabelStack(s);
}

/// Build a stack from a vector of label values (TC=0, TTL=64).
inline MplsLabelStack make_label_stack_from_values(const std::vector<std::uint32_t>& values) {
    auto s = lr_mpls_label_stack_from_values(values.data(), values.size());
    if (!s) throw Error("lr_mpls_label_stack_from_values returned null");
    return MplsLabelStack(s);
}

/// Build a stack from a vector of fully-specified labels.
inline MplsLabelStack make_label_stack_from_labels(const std::vector<MplsLabelSpec>& labels) {
    // Translate the C++ struct to the C struct - same memory layout,
    // but `std::vector<MplsLabelSpec>` is not directly usable as a
    // `const lr_mpls_label_spec_t*` because the C struct may carry
    // padding the C++ struct does not (or vice versa). Copy into a
    // C-typed buffer to be safe across ABIs.
    std::vector<lr_mpls_label_spec_t> c_specs;
    c_specs.reserve(labels.size());
    for (const auto& l : labels) {
        c_specs.push_back(lr_mpls_label_spec_t{l.value, l.tc, l.ttl});
    }
    auto s = lr_mpls_label_stack_from_labels(c_specs.data(), c_specs.size());
    if (!s) throw Error("lr_mpls_label_stack_from_labels returned null");
    return MplsLabelStack(s);
}

/// Decode the 4-octet-per-entry wire form (RFC 3032 section 2.1). The S bit
/// must mark the bottom entry only.
inline MplsLabelStack decode_label_stack_4octet(const std::uint8_t* data, std::size_t len) {
    lr_mpls_label_stack_t s = nullptr;
    std::int32_t rc = lr_mpls_label_stack_decode_4octet(data, len, &s);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_stack_decode_4octet failed: " + std::string(err ? err : "unknown"));
    }
    if (!s) {
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_stack_decode_4octet returned null: " + std::string(err ? err : "unknown"));
    }
    return MplsLabelStack(s);
}
inline MplsLabelStack decode_label_stack_4octet(const std::vector<std::uint8_t>& bytes) {
    return decode_label_stack_4octet(bytes.data(), bytes.size());
}

/// Decode the 3-octet-per-entry NLRI form (RFC 8277 section 2.2/section 2.3).
/// TTL is not carried in this form and defaults to 0.
inline MplsLabelStack decode_label_stack_3octet(const std::uint8_t* data, std::size_t len) {
    lr_mpls_label_stack_t s = nullptr;
    std::int32_t rc = lr_mpls_label_stack_decode_3octet(data, len, &s);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_stack_decode_3octet failed: " + std::string(err ? err : "unknown"));
    }
    if (!s) {
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_stack_decode_3octet returned null: " + std::string(err ? err : "unknown"));
    }
    return MplsLabelStack(s);
}
inline MplsLabelStack decode_label_stack_3octet(const std::vector<std::uint8_t>& bytes) {
    return decode_label_stack_3octet(bytes.data(), bytes.size());
}

/// Number of labels in the stack.
inline std::size_t label_stack_len(const MplsLabelStack& s) {
    return lr_mpls_label_stack_len(s.get());
}
/// True when the stack holds no labels.
inline bool label_stack_is_empty(const MplsLabelStack& s) {
    return lr_mpls_label_stack_is_empty(s.get()) != 0;
}

/// Read one label by index as a fully-specified `MplsLabelSpec`.
/// Throws `Error` when the index is out of range.
inline MplsLabelSpec label_stack_at(const MplsLabelStack& s, std::size_t index) {
    std::uint32_t v = 0;
    std::uint8_t tc = 0, ttl = 0;
    std::int32_t rc = lr_mpls_label_stack_at(s.get(), index, &v, &tc, &ttl);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_stack_at failed: " + std::string(err ? err : "unknown"));
    }
    return MplsLabelSpec{v, tc, ttl};
}

/// Return the full vector of label specs in stack order (top first).
inline std::vector<MplsLabelSpec> label_stack_labels(const MplsLabelStack& s) {
    std::vector<MplsLabelSpec> out;
    out.reserve(label_stack_len(s));
    for (std::size_t i = 0; i < out.capacity(); ++i) {
        out.push_back(label_stack_at(s, i));
    }
    return out;
}

/// Push a label onto the top of the stack. The label handle is
/// consumed and freed - when the call succeeds. On refusal (a NULL
/// stack) the FFI entry point does NOT consume the handle, so this
/// wrapper re-takes ownership and lets the deleter free it before
/// the error leaves the function.
inline void label_stack_push(MplsLabelStack& s, MplsLabel& label) {
    lr_mpls_label_t raw = label.release();
    std::int32_t rc = lr_mpls_label_stack_push(s.get(), raw);
    if (rc != 0) {
        MplsLabel rebound(raw);
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_stack_push failed: " + std::string(err ? err : "unknown"));
    }
}

/// Push a label onto the bottom of the stack. The label handle is
/// consumed and freed - with the same refusal-path ownership as
/// [`label_stack_push`].
inline void label_stack_push_bottom(MplsLabelStack& s, MplsLabel& label) {
    lr_mpls_label_t raw = label.release();
    std::int32_t rc = lr_mpls_label_stack_push_bottom(s.get(), raw);
    if (rc != 0) {
        MplsLabel rebound(raw);
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_stack_push_bottom failed: " + std::string(err ? err : "unknown"));
    }
}

/// Pop the top label. Returns true when a label was popped, false
/// when the stack was already empty.
inline bool label_stack_pop(MplsLabelStack& s) {
    std::int32_t rc = lr_mpls_label_stack_pop(s.get());
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_stack_pop failed: " + std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

/// Encode the stack as the 4-octet-per-entry wire form (RFC 3032 section 2.1).
/// The S bit is set on the last entry.
inline Bytes label_stack_encode_4octet(const MplsLabelStack& s) {
    auto out = std::make_unique<lr_bytes_t>();
    std::int32_t rc = lr_mpls_label_stack_encode_4octet(s.get(), out.get());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_stack_encode_4octet failed: " + std::string(err ? err : "unknown"));
    }
    return Bytes(out.release());
}

/// Encode the stack as the 3-octet-per-entry NLRI form (RFC 8277
/// section 2.2/section 2.3).
inline Bytes label_stack_encode_3octet(const MplsLabelStack& s) {
    auto out = std::make_unique<lr_bytes_t>();
    std::int32_t rc = lr_mpls_label_stack_encode_3octet(s.get(), out.get());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_mpls_label_stack_encode_3octet failed: " + std::string(err ? err : "unknown"));
    }
    return Bytes(out.release());
}

// ---------------------------------------------------------------------------
// BFD Control packet (RFC 5880 section 4.1)
//
// Mirrors the public Rust API of lr_bfd::{BfdCodec, BfdPacket, State,
// Diagnostic, PacketFlags} and the lr_bfd_* C ABI surface.
// ---------------------------------------------------------------------------

namespace bfd_state {
constexpr std::uint8_t kAdminDown = LR_BFD_STATE_ADMIN_DOWN;
constexpr std::uint8_t kDown = LR_BFD_STATE_DOWN;
constexpr std::uint8_t kInit = LR_BFD_STATE_INIT;
constexpr std::uint8_t kUp = LR_BFD_STATE_UP;
}  // namespace bfd_state

namespace bfd_diag {
constexpr std::uint8_t kNone = LR_BFD_DIAG_NONE;
constexpr std::uint8_t kCtrlExpired = LR_BFD_DIAG_CTRL_EXPIRED;
constexpr std::uint8_t kEchoFailed = LR_BFD_DIAG_ECHO_FAILED;
constexpr std::uint8_t kNeighborSignaled = LR_BFD_DIAG_NEIGHBOR_SIGNALLED;
constexpr std::uint8_t kFwdReset = LR_BFD_DIAG_FWD_RESET;
constexpr std::uint8_t kPathDown = LR_BFD_DIAG_PATH_DOWN;
constexpr std::uint8_t kConcatPathDown = LR_BFD_DIAG_CONCAT_PATH_DOWN;
constexpr std::uint8_t kAdminDown = LR_BFD_DIAG_ADMIN_DOWN;
constexpr std::uint8_t kRevPathDown = LR_BFD_DIAG_REV_PATH_DOWN;
constexpr std::uint8_t kMisConnDefect = LR_BFD_DIAG_MISCONN_DEFECT;
}  // namespace bfd_diag

struct BfdPacketDeleter {
    void operator()(lr_bfd_packet_t p) const noexcept {
        if (p) lr_bfd_packet_free(p);
    }
};

/// RAII handle to a BFD Control packet.
using BfdPacket = std::unique_ptr<OpaqueBfdPacket, BfdPacketDeleter>;

/// Construct an empty BFD packet with sensible defaults (state=Down,
/// diag=None, detect_mult=3, intervals=1s, no auth).
inline BfdPacket make_bfd_packet() {
    auto p = lr_bfd_packet_new();
    if (!p) throw Error("lr_bfd_packet_new returned null");
    return BfdPacket(p);
}

/// Construct an "Up" heartbeat packet.
inline BfdPacket make_bfd_heartbeat(std::uint32_t my_disc, std::uint32_t your_disc) {
    auto p = lr_bfd_packet_heartbeat(my_disc, your_disc);
    if (!p) throw Error("lr_bfd_packet_heartbeat returned null");
    return BfdPacket(p);
}

inline std::uint8_t bfd_packet_version(const BfdPacket& p) {
    return lr_bfd_packet_version(p.get());
}
inline std::uint8_t bfd_packet_diag(const BfdPacket& p) {
    return lr_bfd_packet_diag(p.get());
}
inline std::uint8_t bfd_packet_state(const BfdPacket& p) {
    return lr_bfd_packet_state(p.get());
}
inline std::uint8_t bfd_packet_flags(const BfdPacket& p) {
    return lr_bfd_packet_flags(p.get());
}
inline std::uint8_t bfd_packet_detect_mult(const BfdPacket& p) {
    return lr_bfd_packet_detect_mult(p.get());
}
inline std::uint32_t bfd_packet_my_discriminator(const BfdPacket& p) {
    return lr_bfd_packet_my_discriminator(p.get());
}
inline std::uint32_t bfd_packet_your_discriminator(const BfdPacket& p) {
    return lr_bfd_packet_your_discriminator(p.get());
}
inline std::uint32_t bfd_packet_desired_min_tx_interval(const BfdPacket& p) {
    return lr_bfd_packet_desired_min_tx_interval(p.get());
}
inline std::uint32_t bfd_packet_required_min_rx_interval(const BfdPacket& p) {
    return lr_bfd_packet_required_min_rx_interval(p.get());
}
inline std::uint32_t bfd_packet_required_min_echo_interval(const BfdPacket& p) {
    return lr_bfd_packet_required_min_echo_interval(p.get());
}
inline std::uint8_t bfd_packet_length(const BfdPacket& p) {
    return lr_bfd_packet_length(p.get());
}

inline void bfd_packet_set_diag(BfdPacket& p, std::uint8_t diag) {
    std::int32_t rc = lr_bfd_packet_set_diag(p.get(), diag);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_packet_set_diag failed: " + std::string(err ? err : "unknown"));
    }
}
inline void bfd_packet_set_state(BfdPacket& p, std::uint8_t state) {
    std::int32_t rc = lr_bfd_packet_set_state(p.get(), state);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_packet_set_state failed: " + std::string(err ? err : "unknown"));
    }
}
inline void bfd_packet_set_flags(BfdPacket& p, std::uint8_t flags) {
    std::int32_t rc = lr_bfd_packet_set_flags(p.get(), flags);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_packet_set_flags failed: " + std::string(err ? err : "unknown"));
    }
}
inline void bfd_packet_set_detect_mult(BfdPacket& p, std::uint8_t mult) {
    std::int32_t rc = lr_bfd_packet_set_detect_mult(p.get(), mult);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_packet_set_detect_mult failed: " + std::string(err ? err : "unknown"));
    }
}
inline void bfd_packet_set_my_discriminator(BfdPacket& p, std::uint32_t disc) {
    std::int32_t rc = lr_bfd_packet_set_my_discriminator(p.get(), disc);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_packet_set_my_discriminator failed: " + std::string(err ? err : "unknown"));
    }
}
inline void bfd_packet_set_your_discriminator(BfdPacket& p, std::uint32_t disc) {
    std::int32_t rc = lr_bfd_packet_set_your_discriminator(p.get(), disc);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_packet_set_your_discriminator failed: " + std::string(err ? err : "unknown"));
    }
}
inline void bfd_packet_set_desired_min_tx_interval(BfdPacket& p, std::uint32_t interval) {
    std::int32_t rc = lr_bfd_packet_set_desired_min_tx_interval(p.get(), interval);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_packet_set_desired_min_tx_interval failed: " + std::string(err ? err : "unknown"));
    }
}
inline void bfd_packet_set_required_min_rx_interval(BfdPacket& p, std::uint32_t interval) {
    std::int32_t rc = lr_bfd_packet_set_required_min_rx_interval(p.get(), interval);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_packet_set_required_min_rx_interval failed: " + std::string(err ? err : "unknown"));
    }
}
inline void bfd_packet_set_required_min_echo_interval(BfdPacket& p, std::uint32_t interval) {
    std::int32_t rc = lr_bfd_packet_set_required_min_echo_interval(p.get(), interval);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_packet_set_required_min_echo_interval failed: " + std::string(err ? err : "unknown"));
    }
}

/// Encode the packet to its wire form (24 bytes + auth).
inline Bytes bfd_packet_encode(const BfdPacket& p) {
    auto out = std::make_unique<lr_bytes_t>();
    std::int32_t rc = lr_bfd_encode(p.get(), out.get());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_encode failed: " + std::string(err ? err : "unknown"));
    }
    return Bytes(out.release());
}

/// Decode one BFD Control packet from raw bytes.
inline BfdPacket decode_bfd_packet(const std::uint8_t* data, std::size_t len) {
    lr_bfd_packet_t p = nullptr;
    std::int32_t rc = lr_bfd_decode(data, len, &p);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_decode failed: " + std::string(err ? err : "unknown"));
    }
    if (!p) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_decode returned null: " + std::string(err ? err : "unknown"));
    }
    return BfdPacket(p);
}
inline BfdPacket decode_bfd_packet(const std::vector<std::uint8_t>& bytes) {
    return decode_bfd_packet(bytes.data(), bytes.size());
}

// =========================================================================
// BFD AuthKey + AuthSection (RFC 5880 sections 4.2-4.4) - RAII wrappers.
// Mirrors `lr_bfd::auth::{AuthKey, AuthSection}` so an embedder that
// owns its own BFD packet encoder can build / read / free the
// Authentication Section and the per-key secret directly.
// =========================================================================

/// BFD auth type codes (RFC 5880 section 8 IANA registry).
/// 1 = Simple Password, 2 = Keyed MD5, 3 = Meticulous Keyed MD5,
/// 4 = Keyed SHA1, 5 = Meticulous Keyed SHA1.
namespace bfd_auth_type {
constexpr std::uint8_t kSimplePassword = LR_BFD_AUTH_TYPE_SIMPLE_PASSWORD;
constexpr std::uint8_t kKeyedMd5 = LR_BFD_AUTH_TYPE_KEYED_MD5;
constexpr std::uint8_t kMeticulousKeyedMd5 = LR_BFD_AUTH_TYPE_METICULOUS_KEYED_MD5;
constexpr std::uint8_t kKeyedSha1 = LR_BFD_AUTH_TYPE_KEYED_SHA1;
constexpr std::uint8_t kMeticulousKeyedSha1 = LR_BFD_AUTH_TYPE_METICULOUS_KEYED_SHA1;
}  // namespace bfd_auth_type

inline std::ptrdiff_t bfd_auth_type_expected_digest_len(std::uint8_t auth_type) {
    return lr_bfd_auth_type_expected_digest_len(auth_type);
}
inline bool bfd_auth_type_is_keyed_hash(std::uint8_t auth_type) {
    return lr_bfd_auth_type_is_keyed_hash(auth_type) != 0;
}
inline bool bfd_auth_type_is_meticulous(std::uint8_t auth_type) {
    return lr_bfd_auth_type_is_meticulous(auth_type) != 0;
}

struct BfdAuthKeyDeleter {
    void operator()(lr_bfd_auth_key_t k) const noexcept {
        if (k) lr_bfd_auth_key_free(k);
    }
};

/// RAII handle to one `lr_bfd::auth::AuthKey` - the per-key shared
/// secret + key id pair (RFC 5880 section 4.2).
using BfdAuthKey = std::unique_ptr<OpaqueBfdAuthKey, BfdAuthKeyDeleter>;

inline BfdAuthKey make_bfd_auth_key(std::uint8_t key_id, const std::uint8_t* secret, std::size_t len) {
    auto k = lr_bfd_auth_key_new(key_id, secret, len);
    if (!k) throw Error("lr_bfd_auth_key_new returned null");
    return BfdAuthKey(k);
}
inline BfdAuthKey make_bfd_auth_key(std::uint8_t key_id, const std::vector<std::uint8_t>& secret) {
    return make_bfd_auth_key(key_id, secret.data(), secret.size());
}
inline BfdAuthKey make_bfd_auth_key_simple_password(std::uint8_t key_id,
                                                    const std::uint8_t* password,
                                                    std::size_t len) {
    auto k = lr_bfd_auth_key_simple_password(key_id, password, len);
    if (!k) throw Error("lr_bfd_auth_key_simple_password returned null");
    return BfdAuthKey(k);
}
inline BfdAuthKey make_bfd_auth_key_simple_password(std::uint8_t key_id,
                                                    const std::vector<std::uint8_t>& password) {
    return make_bfd_auth_key_simple_password(key_id, password.data(), password.size());
}

inline std::uint8_t bfd_auth_key_key_id(const BfdAuthKey& k) {
    return lr_bfd_auth_key_key_id(k.get());
}
inline std::size_t bfd_auth_key_data_len(const BfdAuthKey& k) {
    return lr_bfd_auth_key_data_len(k.get());
}
inline std::vector<std::uint8_t> bfd_auth_key_data(const BfdAuthKey& k) {
    std::vector<std::uint8_t> buf(bfd_auth_key_data_len(k));
    std::uintptr_t out_len = 0;
    std::int32_t rc = lr_bfd_auth_key_data(k.get(), buf.data(), buf.size(), &out_len);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_auth_key_data failed: " + std::string(err ? err : "unknown"));
    }
    buf.resize(out_len);
    return buf;
}

struct BfdAuthSectionDeleter {
    void operator()(lr_bfd_auth_section_t s) const noexcept {
        if (s) lr_bfd_auth_section_free(s);
    }
};

/// RAII handle to one `lr_bfd::auth::AuthSection` - the wire form of
/// the Authentication Section (RFC 5880 sections 4.2-4.4).
using BfdAuthSection = std::unique_ptr<OpaqueBfdAuthSection, BfdAuthSectionDeleter>;

inline BfdAuthSection make_bfd_auth_section_simple_password(const std::uint8_t* password,
                                                             std::size_t len,
                                                             std::uint8_t key_id) {
    auto s = lr_bfd_auth_section_simple_password(password, len, key_id);
    if (!s) throw Error("lr_bfd_auth_section_simple_password returned null");
    return BfdAuthSection(s);
}
inline BfdAuthSection make_bfd_auth_section_simple_password(const std::vector<std::uint8_t>& password,
                                                             std::uint8_t key_id) {
    return make_bfd_auth_section_simple_password(password.data(), password.size(), key_id);
}

inline BfdAuthSection make_bfd_auth_section_keyed_md5(std::uint8_t key_id,
                                                       std::uint32_t sequence,
                                                       const std::uint8_t* digest,
                                                       std::size_t len) {
    auto s = lr_bfd_auth_section_keyed_md5(key_id, sequence, digest, len);
    if (!s) throw Error("lr_bfd_auth_section_keyed_md5 returned null");
    return BfdAuthSection(s);
}
inline BfdAuthSection make_bfd_auth_section_keyed_md5(std::uint8_t key_id,
                                                      std::uint32_t sequence,
                                                      const std::vector<std::uint8_t>& digest) {
    return make_bfd_auth_section_keyed_md5(key_id, sequence, digest.data(), digest.size());
}

inline BfdAuthSection make_bfd_auth_section_meticulous_keyed_md5(std::uint8_t key_id,
                                                                 std::uint32_t sequence,
                                                                 const std::uint8_t* digest,
                                                                 std::size_t len) {
    auto s = lr_bfd_auth_section_meticulous_keyed_md5(key_id, sequence, digest, len);
    if (!s) throw Error("lr_bfd_auth_section_meticulous_keyed_md5 returned null");
    return BfdAuthSection(s);
}
inline BfdAuthSection make_bfd_auth_section_meticulous_keyed_md5(std::uint8_t key_id,
                                                                  std::uint32_t sequence,
                                                                  const std::vector<std::uint8_t>& digest) {
    return make_bfd_auth_section_meticulous_keyed_md5(key_id, sequence, digest.data(), digest.size());
}

inline BfdAuthSection make_bfd_auth_section_keyed_sha1(std::uint8_t key_id,
                                                       std::uint32_t sequence,
                                                       const std::uint8_t* digest,
                                                       std::size_t len) {
    auto s = lr_bfd_auth_section_keyed_sha1(key_id, sequence, digest, len);
    if (!s) throw Error("lr_bfd_auth_section_keyed_sha1 returned null");
    return BfdAuthSection(s);
}
inline BfdAuthSection make_bfd_auth_section_keyed_sha1(std::uint8_t key_id,
                                                       std::uint32_t sequence,
                                                       const std::vector<std::uint8_t>& digest) {
    return make_bfd_auth_section_keyed_sha1(key_id, sequence, digest.data(), digest.size());
}

inline BfdAuthSection make_bfd_auth_section_meticulous_keyed_sha1(std::uint8_t key_id,
                                                                   std::uint32_t sequence,
                                                                   const std::uint8_t* digest,
                                                                   std::size_t len) {
    auto s = lr_bfd_auth_section_meticulous_keyed_sha1(key_id, sequence, digest, len);
    if (!s) throw Error("lr_bfd_auth_section_meticulous_keyed_sha1 returned null");
    return BfdAuthSection(s);
}
inline BfdAuthSection make_bfd_auth_section_meticulous_keyed_sha1(std::uint8_t key_id,
                                                                  std::uint32_t sequence,
                                                                  const std::vector<std::uint8_t>& digest) {
    return make_bfd_auth_section_meticulous_keyed_sha1(key_id, sequence, digest.data(), digest.size());
}

inline std::uint8_t bfd_auth_section_auth_type(const BfdAuthSection& s) {
    return lr_bfd_auth_section_auth_type(s.get());
}
inline std::uint8_t bfd_auth_section_key_id(const BfdAuthSection& s) {
    return lr_bfd_auth_section_key_id(s.get());
}
/// Read the sequence number; returns `std::nullopt` when the section
/// has no sequence (Simple Password / unknown types).
inline std::optional<std::uint32_t> bfd_auth_section_sequence(const BfdAuthSection& s) {
    std::uint32_t seq = 0;
    std::int32_t rc = lr_bfd_auth_section_sequence(s.get(), &seq);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_auth_section_sequence failed: " + std::string(err ? err : "unknown"));
    }
    return rc == 1 ? std::optional<std::uint32_t>{seq} : std::nullopt;
}
inline std::size_t bfd_auth_section_data_len(const BfdAuthSection& s) {
    return lr_bfd_auth_section_data_len(s.get());
}
inline std::vector<std::uint8_t> bfd_auth_section_data(const BfdAuthSection& s) {
    std::vector<std::uint8_t> buf(bfd_auth_section_data_len(s));
    std::uintptr_t out_len = 0;
    std::int32_t rc = lr_bfd_auth_section_data(s.get(), buf.data(), buf.size(), &out_len);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_auth_section_data failed: " + std::string(err ? err : "unknown"));
    }
    buf.resize(out_len);
    return buf;
}
inline std::size_t bfd_auth_section_wire_len(const BfdAuthSection& s) {
    return lr_bfd_auth_section_wire_len(s.get());
}

// ---- BfdPacket auth integration (RFC 5880 section 4.1 A bit) ----

/// Install (or replace) the Authentication Section on a `BfdPacket`.
/// The `BfdAuthSection` handle is *consumed* (released) - the boxed
/// `AuthSection` is moved into the packet. Pass a default-constructed
/// (NULL) `BfdAuthSection` to clear the auth field.
inline void bfd_packet_set_auth(BfdPacket& p, BfdAuthSection section) {
    lr_bfd_auth_section_t raw = section.release();
    std::int32_t rc = lr_bfd_packet_set_auth(p.get(), raw);
    if (rc != 0) {
        // set_auth did not consume `raw` (NULL packet path) - re-take
        // ownership so the deleter frees it on the way out.
        BfdAuthSection rebound(raw);
        const char* err = lr_last_error();
        throw Error("lr_bfd_packet_set_auth failed: " + std::string(err ? err : "unknown"));
    }
}

/// True when the packet carries an Authentication Section.
inline bool bfd_packet_auth_present(const BfdPacket& p) {
    return lr_bfd_packet_auth_present(p.get()) != 0;
}

/// Read a *copy* of the packet's Authentication Section. Returns
/// `std::nullopt` when the packet has no auth section.
inline std::optional<BfdAuthSection> bfd_packet_auth(const BfdPacket& p) {
    lr_bfd_auth_section_t raw = nullptr;
    std::int32_t rc = lr_bfd_packet_auth(p.get(), &raw);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_packet_auth failed: " + std::string(err ? err : "unknown"));
    }
    if (!raw) return std::nullopt;
    return std::optional<BfdAuthSection>{BfdAuthSection(raw)};
}

// =========================================================================
// BfdKeyedAuth (RFC 5880 section 6.7 / section 6.8.5) - RAII wrapper. Mirrors
// `lr_bfd::keyed_auth::BfdKeyedAuth` plus the auth_section_for_tx /
// sign_packet / verify_inbound entry points the embedder needs when
// owning its own BFD packet encoder.
// =========================================================================

namespace bfd_auth_algo {
constexpr std::int32_t kKeyedMd5 = LR_BFD_AUTH_ALGO_KEYED_MD5;
constexpr std::int32_t kMeticulousKeyedMd5 = LR_BFD_AUTH_ALGO_METICULOUS_KEYED_MD5;
constexpr std::int32_t kKeyedSha1 = LR_BFD_AUTH_ALGO_KEYED_SHA1;
constexpr std::int32_t kMeticulousKeyedSha1 = LR_BFD_AUTH_ALGO_METICULOUS_KEYED_SHA1;
}  // namespace bfd_auth_algo

struct BfdKeyedAuthDeleter {
    void operator()(lr_bfd_keyed_auth_t a) const noexcept {
        if (a) lr_bfd_keyed_auth_free(a);
    }
};

/// RAII handle to one `lr_bfd::keyed_auth::BfdKeyedAuth`.
using BfdKeyedAuth = std::unique_ptr<OpaqueBfdKeyedAuth, BfdKeyedAuthDeleter>;

inline BfdKeyedAuth make_bfd_keyed_auth(std::int32_t algorithm, std::uint8_t key_id,
                                        const std::uint8_t* secret, std::size_t len) {
    auto a = lr_bfd_keyed_auth_new(algorithm, key_id, secret, len);
    if (!a) throw Error("lr_bfd_keyed_auth_new returned null");
    return BfdKeyedAuth(a);
}
inline BfdKeyedAuth make_bfd_keyed_auth(std::int32_t algorithm, std::uint8_t key_id,
                                        const std::vector<std::uint8_t>& secret) {
    return make_bfd_keyed_auth(algorithm, key_id, secret.data(), secret.size());
}

inline std::uint8_t bfd_keyed_auth_key_id(const BfdKeyedAuth& a) {
    return lr_bfd_keyed_auth_key_id(a.get());
}
inline std::int32_t bfd_keyed_auth_algorithm(const BfdKeyedAuth& a) {
    return lr_bfd_keyed_auth_algorithm(a.get());
}
inline std::uint8_t bfd_keyed_auth_auth_type_value(const BfdKeyedAuth& a) {
    return lr_bfd_keyed_auth_auth_type_value(a.get());
}
inline std::size_t bfd_keyed_auth_digest_len(const BfdKeyedAuth& a) {
    return lr_bfd_keyed_auth_digest_len(a.get());
}
inline bool bfd_keyed_auth_is_meticulous(const BfdKeyedAuth& a) {
    return lr_bfd_keyed_auth_is_meticulous(a.get()) != 0;
}
inline std::uint32_t bfd_keyed_auth_xmit_seq(const BfdKeyedAuth& a) {
    return lr_bfd_keyed_auth_xmit_seq(a.get());
}
inline bool bfd_keyed_auth_rcv_auth_seq_known(const BfdKeyedAuth& a) {
    return lr_bfd_keyed_auth_rcv_auth_seq_known(a.get()) != 0;
}
inline std::uint32_t bfd_keyed_auth_rcv_auth_seq(const BfdKeyedAuth& a) {
    return lr_bfd_keyed_auth_rcv_auth_seq(a.get());
}
inline void bfd_keyed_auth_advance_xmit_seq(BfdKeyedAuth& a) {
    std::int32_t rc = lr_bfd_keyed_auth_advance_xmit_seq(a.get());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_keyed_auth_advance_xmit_seq failed: " + std::string(err ? err : "unknown"));
    }
}

/// Build the wire auth section to ride the next outbound packet
/// (RFC 5880 section 6.7.3 / section 6.7.4): the auth type, key ID, current
/// transmit sequence and the shared key in the digest field.
inline BfdAuthSection bfd_keyed_auth_auth_section_for_tx(const BfdKeyedAuth& a) {
    auto s = lr_bfd_keyed_auth_auth_section_for_tx(a.get());
    if (!s) throw Error("lr_bfd_keyed_auth_auth_section_for_tx returned null");
    return BfdAuthSection(s);
}

/// Sign an encoded outbound BFD Control packet in place (RFC 5880
/// section 6.7.3 / section 6.7.4). The `packet` slice MUST be the full encoded
/// packet with the auth section's digest field carrying the shared
/// key (as produced by `auth_section_for_tx` + `bfd_packet_encode`).
inline void bfd_keyed_auth_sign_packet(const BfdKeyedAuth& a, std::uint8_t* packet, std::size_t len) {
    std::int32_t rc = lr_bfd_keyed_auth_sign_packet(a.get(), packet, len);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_keyed_auth_sign_packet failed: " + std::string(err ? err : "unknown"));
    }
}
inline void bfd_keyed_auth_sign_packet(const BfdKeyedAuth& a, std::vector<std::uint8_t>& packet) {
    bfd_keyed_auth_sign_packet(a, packet.data(), packet.size());
}

/// Verify an inbound BFD Control packet against this auth state
/// (RFC 5880 section 6.7.3 / section 6.7.4 anti-replay + digest check). Returns
/// `true` when the packet authenticates and the sequence number is
/// within the anti-replay window (the receive state is updated in
/// place); `false` otherwise.
inline bool bfd_keyed_auth_verify_inbound(BfdKeyedAuth& a,
                                          const std::uint8_t* packet, std::size_t len,
                                          const BfdAuthSection& section,
                                          std::uint8_t detect_mult) {
    std::int32_t rc = lr_bfd_keyed_auth_verify_inbound(a.get(), packet, len, section.get(), detect_mult);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_bfd_keyed_auth_verify_inbound failed: " + std::string(err ? err : "unknown"));
    }
    return rc == 1;
}
inline bool bfd_keyed_auth_verify_inbound(BfdKeyedAuth& a,
                                          const std::vector<std::uint8_t>& packet,
                                          const BfdAuthSection& section,
                                          std::uint8_t detect_mult) {
    return bfd_keyed_auth_verify_inbound(a, packet.data(), packet.size(), section, detect_mult);
}

// =========================================================================
// SRv6 structured types - Sid / Locator / Srh / Behavior
// (RFC 8754 / RFC 8986). Mirrors `lr_srv6::{Sid, Locator, Srh, Behavior}`.
// =========================================================================

namespace detail {

struct Srv6SidDeleter {
    void operator()(lr_srv6_sid_t s) const noexcept {
        if (s) lr_srv6_sid_free(s);
    }
};

struct Srv6LocatorDeleter {
    void operator()(lr_srv6_locator_t l) const noexcept {
        if (l) lr_srv6_locator_free(l);
    }
};

struct Srv6SrhDeleter {
    void operator()(lr_srv6_srh_t s) const noexcept {
        if (s) lr_srv6_srh_free(s);
    }
};

} // namespace detail

/// RAII handle to a 128-bit SRv6 Segment Identifier (RFC 8754 section 3).
using Srv6Sid = std::unique_ptr<OpaqueSrv6Sid, detail::Srv6SidDeleter>;

/// RAII handle to a locator block (RFC 8754 section 3.1).
using Srv6Locator = std::unique_ptr<OpaqueSrv6Locator, detail::Srv6LocatorDeleter>;

/// RAII handle to a Segment Routing Header (RFC 8754 section 2).
using Srv6Srh = std::unique_ptr<OpaqueSrv6Srh, detail::Srv6SrhDeleter>;

/// SRv6 SRH error discriminant (mirrors `lr_srv6::SrhError`).
enum class Srv6SrhError : std::int32_t {
    TooShort = 0,
    LengthMismatch = 1,
    EmptySegmentList = 2,
    TooManySegments = 3,
    LastEntryOutOfRange = 4,
    SegmentsLeftOutOfRange = 5,
    WrongRoutingType = 6,
    ReservedFlagBits = 7,
    Unknown = -1,
};

/// Sid parse-error discriminant (mirrors `lr_srv6::SidParseError`).
/// Values match `lr_srv6_sid_parse_error_name`'s mapping.
enum class Srv6SidParseError : std::int32_t {
    Empty = 1,
    DoubleDoubleColon = 2,
    BadHextet = 3,
    WrongLength = 4,
};

/// Locator parse-error discriminant (mirrors `lr_srv6::LocatorParseError`).
enum class Srv6LocatorParseError : std::int32_t {
    MissingPrefixLen = 1,
    BadAddr = 2,
    BadPrefixLen = 3,
};

/// Exception thrown on SRv6 SRH encode/decode failure.
class Srv6SrhErrorException : public Error {
public:
    Srv6SrhErrorException(Srv6SrhError code, std::string msg)
        : Error(std::string("SrhError(") + srh_error_name(code) + "): " + msg),
          code_(code) {}
    Srv6SrhError code() const noexcept { return code_; }
private:
    static const char* srh_error_name(Srv6SrhError c) {
        switch (c) {
            case Srv6SrhError::TooShort: return "TooShort";
            case Srv6SrhError::LengthMismatch: return "LengthMismatch";
            case Srv6SrhError::EmptySegmentList: return "EmptySegmentList";
            case Srv6SrhError::TooManySegments: return "TooManySegments";
            case Srv6SrhError::LastEntryOutOfRange: return "LastEntryOutOfRange";
            case Srv6SrhError::SegmentsLeftOutOfRange: return "SegmentsLeftOutOfRange";
            case Srv6SrhError::WrongRoutingType: return "WrongRoutingType";
            case Srv6SrhError::ReservedFlagBits: return "ReservedFlagBits";
            case Srv6SrhError::Unknown: return "Unknown";
        }
        return "Unknown";
    }
    Srv6SrhError code_;
};

/// Exception thrown on SID parse failure.
class Srv6SidParseException : public Error {
public:
    Srv6SidParseException(Srv6SidParseError code, std::string msg)
        : Error(std::string("SidParseError: ") + msg), code_(code) {}
    Srv6SidParseError code() const noexcept { return code_; }
private:
    Srv6SidParseError code_;
};

/// Exception thrown on Locator parse failure.
class Srv6LocatorParseException : public Error {
public:
    Srv6LocatorParseException(Srv6LocatorParseError code, std::string msg)
        : Error(std::string("LocatorParseError: ") + msg), code_(code) {}
    Srv6LocatorParseError code() const noexcept { return code_; }
private:
    Srv6LocatorParseError code_;
};

// ---- Srv6Sid construction ----

/// Construct a SID from 16 raw bytes (network byte order).
inline Srv6Sid make_srv6_sid(const std::array<std::uint8_t, 16>& octets) {
    lr_srv6_sid_t s = lr_srv6_sid_new(octets.data());
    if (!s) {
        throw Error("lr_srv6_sid_new returned null: " + std::string(lr_last_error()));
    }
    return Srv6Sid(s);
}

/// Construct a SID from a 16-byte vector.
inline Srv6Sid make_srv6_sid(const std::vector<std::uint8_t>& octets) {
    if (octets.size() != 16) {
        throw Error("Sid must be 16 bytes, got " + std::to_string(octets.size()));
    }
    std::array<std::uint8_t, 16> arr{};
    std::copy(octets.begin(), octets.end(), arr.begin());
    return make_srv6_sid(arr);
}

/// Construct the all-zeros SID (`::`).
inline Srv6Sid make_srv6_sid_unspecified() {
    return make_srv6_sid(std::array<std::uint8_t, 16>{});
}

/// Parse a SID from the canonical IPv6 textual form (RFC 5952 section 4).
///
/// The string view is copied into a NUL-terminated buffer first:
/// `lr_srv6_sid_from_str` reads a C string, and a `string_view`'s
/// `data()` is not guaranteed to point at one (a view into a config
/// line, a parser slice) - reading past the view's end would be an
/// out-of-bounds read.
inline Srv6Sid parse_srv6_sid(std::string_view s) {
    std::array<std::uint8_t, 16> out{};
    const std::string text(s);
    std::int32_t rc = lr_srv6_sid_from_str(text.c_str(), out.data());
    if (rc == 0) {
        return make_srv6_sid(out);
    }
    if (rc > 0) {
        auto code = static_cast<Srv6SidParseError>(rc);
        throw Srv6SidParseException(code, std::string(s));
    }
    throw Error("lr_srv6_sid_from_str failed (rc=" + std::to_string(rc) + "): "
                + std::string(lr_last_error()));
}

/// Construct a SID by concatenating a locator byte string and a
/// function/argument tail (RFC 8754 section 3.1).
inline Srv6Sid make_srv6_sid_from_locator_tail(
    const std::vector<std::uint8_t>& locator,
    const std::vector<std::uint8_t>& tail,
    std::uint8_t locator_block_bits) {
    lr_srv6_sid_t s = lr_srv6_sid_from_locator_tail(
        locator.data(), locator.size(),
        tail.data(), tail.size(),
        locator_block_bits);
    if (!s) {
        throw Error("lr_srv6_sid_from_locator_tail returned null: "
                    + std::string(lr_last_error()));
    }
    return Srv6Sid(s);
}

// ---- Srv6Sid accessors ----

/// Read the 16 raw bytes.
inline std::array<std::uint8_t, 16> srv6_sid_octets(const Srv6Sid& s) {
    std::array<std::uint8_t, 16> out{};
    std::int32_t rc = lr_srv6_sid_octets(s.get(), out.data());
    if (rc != 0) {
        throw Error("lr_srv6_sid_octets failed: " + std::string(lr_last_error()));
    }
    return out;
}

/// True when the SID is the all-zeros SID (`::`).
inline bool srv6_sid_is_unspecified(const Srv6Sid& s) {
    return lr_srv6_sid_is_unspecified(s.get()) != 0;
}

/// Slice the locator prefix out of the SID (RFC 8754 section 3.1).
/// Returns `(offset, length)` so the caller can borrow the slice via
/// `srv6_sid_octets(s)[offset..offset+length]`. Returns `std::nullopt`
/// when `locator_block_bits` exceeds 128 or is not a multiple of 8.
inline std::optional<std::pair<std::size_t, std::size_t>>
srv6_sid_locator_slice(const Srv6Sid& s, std::uint8_t locator_block_bits) {
    std::size_t off = 0, len = 0;
    if (lr_srv6_sid_locator_slice(s.get(), locator_block_bits, &off, &len)) {
        return std::make_pair(off, len);
    }
    return std::nullopt;
}

/// True when the SID falls inside the given locator block (RFC 8754 section
/// 3.1).
inline bool srv6_sid_is_inside_locator(
    const Srv6Sid& s,
    const std::vector<std::uint8_t>& locator,
    std::uint8_t locator_block_bits) {
    return lr_srv6_sid_is_inside_locator(
        s.get(), locator.data(), locator.size(), locator_block_bits) != 0;
}

/// Render a SID as the canonical IPv6 textual form (RFC 5952 section 4).
inline std::string srv6_sid_to_string(const Srv6Sid& s) {
    auto octets = srv6_sid_octets(s);
    const char* p = lr_srv6_sid_to_str(octets.data());
    if (!p) return {};
    return std::string(p);
}

// ---- Srv6Locator construction ----

/// Construct a Locator from a 16-byte address and a bit length.
/// The address is masked so host bits are zero (RFC 8754 section 3.1).
inline Srv6Locator make_srv6_locator(
    const std::array<std::uint8_t, 16>& addr, std::uint8_t block_bits) {
    if (block_bits > 128) {
        throw Error("block_bits must be <= 128, got " + std::to_string(block_bits));
    }
    lr_srv6_locator_t l = lr_srv6_locator_new(addr.data(), block_bits);
    if (!l) {
        throw Error("lr_srv6_locator_new returned null: " + std::string(lr_last_error()));
    }
    return Srv6Locator(l);
}

/// Build a Locator from a Sid's high `block_bits` bits.
inline Srv6Locator make_srv6_locator_from_sid(const Srv6Sid& sid, std::uint8_t block_bits) {
    lr_srv6_locator_t l = lr_srv6_locator_from_sid(sid.get(), block_bits);
    if (!l) {
        throw Error("lr_srv6_locator_from_sid returned null: " + std::string(lr_last_error()));
    }
    return Srv6Locator(l);
}

/// Parse "fcbb:bb00::/48" (RFC 5952 section 4 + a /prefix suffix).
///
/// Same NUL-termination rule as [`parse_srv6_sid`]: the view is
/// copied into a C string before the parser sees it.
inline Srv6Locator parse_srv6_locator(std::string_view s) {
    std::array<std::uint8_t, 16> addr{};
    std::uint8_t bits = 0;
    const std::string text(s);
    std::int32_t rc = lr_srv6_locator_from_str(text.c_str(), addr.data(), &bits);
    if (rc == 0) {
        return make_srv6_locator(addr, bits);
    }
    if (rc > 0) {
        auto code = static_cast<Srv6LocatorParseError>(rc);
        throw Srv6LocatorParseException(code, std::string(s));
    }
    throw Error("lr_srv6_locator_from_str failed (rc=" + std::to_string(rc) + "): "
                + std::string(lr_last_error()));
}

// ---- Srv6Locator accessors ----

/// The raw 16-byte address (host bits zeroed).
inline std::array<std::uint8_t, 16> srv6_locator_addr(const Srv6Locator& l) {
    std::array<std::uint8_t, 16> out{};
    std::int32_t rc = lr_srv6_locator_addr(l.get(), out.data());
    if (rc != 0) {
        throw Error("lr_srv6_locator_addr failed: " + std::string(lr_last_error()));
    }
    return out;
}

/// The locator prefix length in bits.
inline std::uint8_t srv6_locator_block_bits(const Srv6Locator& l) {
    return lr_srv6_locator_block_bits(l.get());
}

/// The locator's byte length (rounded up).
inline std::size_t srv6_locator_block_bytes(const Srv6Locator& l) {
    return lr_srv6_locator_block_bytes(l.get());
}

/// True when `sid` falls inside this locator.
inline bool srv6_locator_contains_sid(const Srv6Locator& l, const Srv6Sid& sid) {
    return lr_srv6_locator_contains_sid(l.get(), sid.get()) != 0;
}

/// Build a Sid under this locator by appending the 16-byte `tail`.
inline Srv6Sid srv6_locator_sid_with_tail(
    const Srv6Locator& l, const std::array<std::uint8_t, 16>& tail) {
    lr_srv6_sid_t s = lr_srv6_locator_sid_with_tail(l.get(), tail.data());
    if (!s) {
        throw Error("lr_srv6_locator_sid_with_tail returned null: "
                    + std::string(lr_last_error()));
    }
    return Srv6Sid(s);
}

/// Allocate a Sid at a given function index inside this locator.
/// Returns `nullptr` (an empty `Srv6Sid`) when the locator leaves
/// no room for a 4-byte function.
inline Srv6Sid srv6_locator_sid_with_index(
    const Srv6Locator& l, std::uint32_t function_index) {
    lr_srv6_sid_t s = lr_srv6_locator_sid_with_index(l.get(), function_index);
    return Srv6Sid(s);  // may be nullptr
}

/// Render a Locator as "<addr>/<bits>" (RFC 5952 section 4 + RFC 8754 section
/// 3.1).
inline std::string srv6_locator_to_string(const Srv6Locator& l) {
    auto addr = srv6_locator_addr(l);
    const char* p = lr_srv6_locator_to_str(addr.data(), srv6_locator_block_bits(l));
    if (!p) return {};
    return std::string(p);
}

// ---- Srv6Srh construction ----

/// Build an SRH from a segment list in visit order (index 0 = the
/// first segment visited - the same order `ip route ... encap seg6
/// segs A,B,C` takes on its command line). `segments_left` defaults
/// to `segments.size() - 1` (RFC 8754 section 4.1 - the source sets SL =
/// n - 1, which names the first segment on the wire list); it is a
/// WIRE index (section 2 - the wire list is the reverse of the visit order,
/// Segment List[0] carries the last segment of the SR Policy).
inline Srv6Srh make_srv6_srh(const std::vector<std::array<std::uint8_t, 16>>& segments) {
    if (segments.empty()) {
        throw Srv6SrhErrorException(Srv6SrhError::EmptySegmentList, "segment list is empty");
    }
    // Flatten the segment list into a single buffer (16 bytes per SID).
    std::vector<std::uint8_t> flat;
    flat.reserve(segments.size() * 16);
    for (const auto& s : segments) {
        flat.insert(flat.end(), s.begin(), s.end());
    }
    lr_srv6_srh_t s = lr_srv6_srh_new(flat.data(), segments.size());
    if (!s) {
        throw Error("lr_srv6_srh_new returned null: " + std::string(lr_last_error()));
    }
    return Srv6Srh(s);
}

/// Like `make_srv6_srh` but with an explicit `segments_left`.
inline Srv6Srh make_srv6_srh_with_segments_left(
    const std::vector<std::array<std::uint8_t, 16>>& segments,
    std::uint8_t segments_left) {
    if (segments.empty()) {
        throw Srv6SrhErrorException(Srv6SrhError::EmptySegmentList, "segment list is empty");
    }
    std::vector<std::uint8_t> flat;
    flat.reserve(segments.size() * 16);
    for (const auto& s : segments) {
        flat.insert(flat.end(), s.begin(), s.end());
    }
    lr_srv6_srh_t s = lr_srv6_srh_new_with_segments_left(
        flat.data(), segments.size(), segments_left, /*segments_left_present=*/1);
    if (!s) {
        throw Error("lr_srv6_srh_new_with_segments_left returned null: "
                    + std::string(lr_last_error()));
    }
    return Srv6Srh(s);
}

// ---- Srv6Srh builder setters ----

inline Srv6Srh& srv6_srh_set_next_header(Srv6Srh& s, std::uint8_t next_header) {
    if (lr_srv6_srh_set_next_header(s.get(), next_header) != 0) {
        throw Error("lr_srv6_srh_set_next_header failed: " + std::string(lr_last_error()));
    }
    return s;
}

inline Srv6Srh& srv6_srh_set_flags(Srv6Srh& s, std::uint8_t flags) {
    if (lr_srv6_srh_set_flags(s.get(), flags) != 0) {
        throw Error("lr_srv6_srh_set_flags failed: " + std::string(lr_last_error()));
    }
    return s;
}

inline Srv6Srh& srv6_srh_set_tag(Srv6Srh& s, std::uint16_t tag) {
    if (lr_srv6_srh_set_tag(s.get(), tag) != 0) {
        throw Error("lr_srv6_srh_set_tag failed: " + std::string(lr_last_error()));
    }
    return s;
}

inline Srv6Srh& srv6_srh_set_tlvs(Srv6Srh& s, const std::vector<std::uint8_t>& tlvs) {
    if (lr_srv6_srh_set_tlvs(s.get(), tlvs.data(), tlvs.size()) != 0) {
        throw Error("lr_srv6_srh_set_tlvs failed: " + std::string(lr_last_error()));
    }
    return s;
}

// ---- Srv6Srh accessors ----

inline std::uint8_t srv6_srh_next_header(const Srv6Srh& s) {
    return lr_srv6_srh_next_header(s.get());
}

inline std::uint8_t srv6_srh_segments_left(const Srv6Srh& s) {
    return lr_srv6_srh_segments_left(s.get());
}

inline std::uint8_t srv6_srh_last_entry(const Srv6Srh& s) {
    return lr_srv6_srh_last_entry(s.get());
}

inline std::uint8_t srv6_srh_flags(const Srv6Srh& s) {
    return lr_srv6_srh_flags(s.get());
}

inline std::uint16_t srv6_srh_tag(const Srv6Srh& s) {
    return lr_srv6_srh_tag(s.get());
}

inline std::size_t srv6_srh_segment_count(const Srv6Srh& s) {
    return lr_srv6_srh_segment_count(s.get());
}

/// Number of segments - mirrors Rust's `Srh::len`.
inline std::size_t srv6_srh_len(const Srv6Srh& s) {
    return lr_srv6_srh_len(s.get());
}

inline bool srv6_srh_is_empty(const Srv6Srh& s) {
    return lr_srv6_srh_is_empty(s.get()) != 0;
}

inline std::uint8_t srv6_srh_hdr_ext_len(const Srv6Srh& s) {
    return lr_srv6_srh_hdr_ext_len(s.get());
}

/// Segment at `index` (16 raw bytes). Throws on out-of-range.
inline std::array<std::uint8_t, 16> srv6_srh_segment_at(
    const Srv6Srh& s, std::size_t index) {
    std::array<std::uint8_t, 16> out{};
    if (lr_srv6_srh_segment_at(s.get(), index, out.data()) != 0) {
        throw Error("lr_srv6_srh_segment_at: out of range");
    }
    return out;
}

/// All segments as a vector of 16-byte arrays.
inline std::vector<std::array<std::uint8_t, 16>> srv6_srh_segments(const Srv6Srh& s) {
    std::vector<std::array<std::uint8_t, 16>> out;
    out.reserve(srv6_srh_segment_count(s));
    for (std::size_t i = 0; i < out.capacity(); ++i) {
        out.push_back(srv6_srh_segment_at(s, i));
    }
    return out;
}

/// The first segment visited - the outer DA at the sender (RFC 8754
/// section 4.1); on the wire it sits at Segment List[Last Entry] (section 2).
inline std::array<std::uint8_t, 16> srv6_srh_first_segment(const Srv6Srh& s) {
    std::array<std::uint8_t, 16> out{};
    if (lr_srv6_srh_first_segment(s.get(), out.data()) != 0) {
        throw Error("lr_srv6_srh_first_segment: empty SRH");
    }
    return out;
}

/// The current destination - the WIRE Segment List[Segments Left]
/// (RFC 8754 section 4.3.1 S16); at the source (`segments_left == last_entry`)
/// this is the first segment visited, the same SID the sender puts on
/// the outer IPv6 header (section 4.1).
inline std::array<std::uint8_t, 16> srv6_srh_current_destination(const Srv6Srh& s) {
    std::array<std::uint8_t, 16> out{};
    if (lr_srv6_srh_current_destination(s.get(), out.data()) != 0) {
        throw Error("lr_srv6_srh_current_destination: empty SRH");
    }
    return out;
}

/// The TLV bytes following the segment list (RFC 8754 section 2.6).
inline std::vector<std::uint8_t> srv6_srh_tlvs(const Srv6Srh& s) {
    detail::ScopedBytes b;
    if (lr_srv6_srh_tlvs(s.get(), b.get()) != 0) {
        throw Error("lr_srv6_srh_tlvs failed: " + std::string(lr_last_error()));
    }
    const std::uint8_t* p = lr_bytes_ptr(b.get());
    std::size_t n = lr_bytes_len(b.get());
    return std::vector<std::uint8_t>(p, p + n);
}

/// Encode the SRH into wire bytes (RFC 8754 section 2 - auto-padded to a
/// multiple of 8 octets). Throws `Srv6SrhErrorException` on encode failure.
inline Bytes srv6_srh_encode(const Srv6Srh& s) {
    auto out = std::make_unique<lr_bytes_t>();
    std::int32_t rc = lr_srv6_srh_encode(s.get(), out.get());
    if (rc != 0) {
        std::int32_t code = lr_srv6_srh_last_err_code();
        if (code != -1) {
            throw Srv6SrhErrorException(static_cast<Srv6SrhError>(code),
                                        std::string(lr_last_error()));
        }
        throw Error("lr_srv6_srh_encode failed: " + std::string(lr_last_error()));
    }
    return Bytes(out.release());
}

// ---- SRv6 Behavior (RFC 8986 section 4 - endpoint behaviors) ----

/// Parse a 16-bit wire value into `(canonical_wire, name)`.
/// Returns `std::nullopt` when the wire value does not name a known behavior.
inline std::optional<std::pair<std::uint16_t, std::string>>
srv6_behavior_from_wire(std::uint16_t wire) {
    std::uint16_t out_value = 0;
    std::array<char, 64> buf{};
    if (lr_srv6_behavior_from_wire(wire, &out_value, buf.data(), buf.size())) {
        return std::make_pair(out_value, std::string(buf.data()));
    }
    return std::nullopt;
}

/// Canonical wire value for `wire` (strips reserved bits).
inline std::uint16_t srv6_behavior_wire_value(std::uint16_t wire) {
    return lr_srv6_behavior_wire_value(wire);
}

/// The IANA-registered behavior name (e.g. "End", "End.X", "End.DX6").
inline std::string srv6_behavior_name(std::uint16_t wire) {
    auto r = srv6_behavior_from_wire(wire);
    if (r) return r->second;
    return "Unknown(0x" + std::to_string(wire) + ")";
}

inline bool srv6_behavior_is_psp(std::uint16_t wire) {
    return lr_srv6_behavior_is_psp(wire) != 0;
}

inline bool srv6_behavior_is_usp(std::uint16_t wire) {
    return lr_srv6_behavior_is_usp(wire) != 0;
}

inline bool srv6_behavior_is_usd(std::uint16_t wire) {
    return lr_srv6_behavior_is_usd(wire) != 0;
}

inline bool srv6_behavior_is_decap(std::uint16_t wire) {
    return lr_srv6_behavior_is_decap(wire) != 0;
}

inline bool srv6_behavior_is_cross_connect(std::uint16_t wire) {
    return lr_srv6_behavior_is_cross_connect(wire) != 0;
}

inline bool srv6_behavior_is_table_lookup(std::uint16_t wire) {
    return lr_srv6_behavior_is_table_lookup(wire) != 0;
}

// =========================================================================
// ===== lr-ospf - Link State Retransmission List / LSDB / LSA / External ===
// =========================================================================
//
// Mirrors the `lr_ospf` Rust crate's pub modules (RFC 2328 section 13 / section
// 13.5 / section 13.6 / section 13.7) and the C ABI surface
// `lr_ospf_retransmit_*`, `lr_ospf_lsdb_*`, `lr_ospf_lsa_*`,
// `lr_ospf_external_*` in lr_ffi.h. Each RAII handle owns its underlying
// `Box<T>` and frees it via the matching `lr_*_free` in its deleter - matches
// the layering the rest of this header uses for BGP message / route / filter
// handles.

namespace detail {

struct OspfRetransmitListDeleter {
    void operator()(lr_ospf_retransmit_t p) const noexcept {
        if (p) lr_ospf_retransmit_free(p);
    }
};
struct OspfLsdbDeleter {
    void operator()(lr_ospf_lsdb_t p) const noexcept {
        if (p) lr_ospf_lsdb_free(p);
    }
};
struct OspfLsaDeleter {
    void operator()(lr_ospf_lsa_box_t p) const noexcept {
        if (p) lr_ospf_lsa_free(p);
    }
};
struct OspfExternalDestDeleter {
    void operator()(lr_ospf_external_dest_t p) const noexcept {
        if (p) lr_ospf_external_dest_free(p);
    }
};
struct OspfV3ExternalDestDeleter {
    void operator()(lr_ospf_v3_external_dest_t p) const noexcept {
        if (p) lr_ospf_v3_external_dest_free(p);
    }
};

} // namespace detail

/// Fixed-layout 20-byte OSPF LSA header (RFC 2328 section A.4.1 for v2,
/// RFC 5340 section A.4.2 for v3). Mirrors lr_ospf::lsa::LsaHeader.
struct OspfLsaHeader {
    std::uint16_t ls_age;
    std::uint8_t options;
    std::uint16_t ls_type;
    std::uint32_t link_state_id;
    std::uint32_t advertising_router;
    std::uint32_t ls_sequence_number;
    std::uint16_t ls_checksum;
    std::uint16_t length;
};

/// LSA identity tuple used by the LSDB and the retransmission list:
/// (ls_type, link_state_id, advertising_router). Mirrors
/// lr_ospf::lsa::LsaKey.
struct OspfLsaKey {
    std::uint16_t ls_type;
    std::uint32_t link_state_id;
    std::uint32_t advertising_router;
};

/// RAII handle to one lr_ospf::lsa::Lsa instance (header + body).
/// Default-constructed handles and handles returned by `OspfLsaArray::at`
/// (a borrow) do NOT own the underlying C pointer - their destructors
/// are no-ops. Handles constructed via `make()` or `release()`-ed from
/// an owning handle DO own the pointer and free it on destruction.
class OspfLsaHandle {
public:
    OspfLsaHandle() = default;
    /// Owning constructor - the destructor will call lr_ospf_lsa_free.
    explicit OspfLsaHandle(lr_ospf_lsa_box_t ptr) : ptr_(ptr), owns_(true) {}

    /// Construct a new LSA from a header and a body byte vector.
    /// Throws std::runtime_error on allocation failure.
    static OspfLsaHandle make(const OspfLsaHeader& hdr,
                        const unsigned char* body, std::size_t body_len) {
        lr_ospf_lsa_hdr_box_t hdr_box = lr_ospf_lsa_header_new(
            hdr.ls_age, hdr.options, hdr.ls_type,
            hdr.link_state_id, hdr.advertising_router,
            hdr.ls_sequence_number, hdr.ls_checksum, hdr.length);
        if (!hdr_box) throw Error("lr_ospf_lsa_header_new returned null");
        lr_ospf_lsa_box_t p = lr_ospf_lsa_new(hdr_box, body, body_len);
        if (!p) throw Error("lr_ospf_lsa_new returned null");
        return OspfLsaHandle(p);
    }
    static OspfLsaHandle make(const OspfLsaHeader& hdr) {
        return make(hdr, nullptr, 0);
    }

    /// True when this handle owns the underlying C pointer (will free
    /// it on destruction). Borrowing handles return false.
    bool owns() const noexcept { return owns_; }

    /// Release ownership (the C side owns the handle after this call).
    /// After release(), owns() returns false and the destructor is a
    /// no-op. Calling release() on a non-owning handle returns nullptr
    /// and is a no-op.
    lr_ospf_lsa_box_t release() noexcept {
        auto p = ptr_;
        owns_ = false;
        ptr_ = nullptr;
        return p;
    }

    /// Read the LSA header.
    OspfLsaHeader header() const {
        lr_ospf_lsa_hdr_t c{};
        int rc = lr_ospf_lsa_header_get(ptr_, &c);
        if (rc != 0) throw Error(std::string("lr_ospf_lsa_header_get: ") + lr_last_error());
        return OspfLsaHeader{c.ls_age, c.options, c.ls_type, c.link_state_id,
                             c.advertising_router, c.ls_sequence_number,
                             c.ls_checksum, c.length};
    }
    /// Read the body bytes into a std::vector.
    std::vector<unsigned char> body() const {
        lr_bytes_t b{};
        int rc = lr_ospf_lsa_body(ptr_, &b);
        if (rc != 0) throw Error(std::string("lr_ospf_lsa_body: ") + lr_last_error());
        std::vector<unsigned char> out;
        if (b.len > 0) {
            out.assign(b.ptr, b.ptr + b.len);
            lr_bytes_free(&b);
        }
        return out;
    }
    /// Encode the LSA as 20-byte header + body (RFC 2328 section A.4 wire
    /// form).
    std::vector<unsigned char> to_wire() const {
        lr_bytes_t b{};
        int rc = lr_ospf_lsa_to_wire(ptr_, &b);
        if (rc != 0) throw Error(std::string("lr_ospf_lsa_to_wire: ") + lr_last_error());
        std::vector<unsigned char> out;
        if (b.len > 0) {
            out.assign(b.ptr, b.ptr + b.len);
            lr_bytes_free(&b);
        }
        return out;
    }
    /// Compute and store the LSA checksum and length in place
    /// (RFC 2328 section 12.1).
    void finalize() {
        int rc = lr_ospf_lsa_finalize(ptr_);
        if (rc != 0) throw Error(std::string("lr_ospf_lsa_finalize: ") + lr_last_error());
    }
    /// True when the LSA's checksum field validates against the body.
    bool checksum_ok() const {
        return lr_ospf_lsa_handle_checksum_ok(ptr_) != 0;
    }
    /// Read the LSA identity tuple.
    OspfLsaKey key() const {
        std::uint16_t ls_type = 0;
        std::uint32_t ls_id = 0, adv = 0;
        int rc = lr_ospf_lsa_key(ptr_, &ls_type, &ls_id, &adv);
        if (rc != 0) throw Error(std::string("lr_ospf_lsa_key: ") + lr_last_error());
        return OspfLsaKey{ls_type, ls_id, adv};
    }

    /// Underlying C pointer (raw, no transfer of ownership).
    lr_ospf_lsa_box_t raw() const noexcept { return ptr_; }

    ~OspfLsaHandle() {
        if (ptr_ && owns_) {
            lr_ospf_lsa_free(ptr_);
        }
    }

    OspfLsaHandle(const OspfLsaHandle&) = delete;
    OspfLsaHandle& operator=(const OspfLsaHandle&) = delete;
    OspfLsaHandle(OspfLsaHandle&& other) noexcept
        : ptr_(other.ptr_), owns_(other.owns_) {
        other.ptr_ = nullptr;
        other.owns_ = false;
    }
    OspfLsaHandle& operator=(OspfLsaHandle&& other) noexcept {
        if (this != &other) {
            if (ptr_ && owns_) lr_ospf_lsa_free(ptr_);
            ptr_ = other.ptr_;
            owns_ = other.owns_;
            other.ptr_ = nullptr;
            other.owns_ = false;
        }
        return *this;
    }

private:
    lr_ospf_lsa_box_t ptr_ = nullptr;
    bool owns_ = false;

    /// Internal borrow constructor - used by OspfLsaArray::at() to alias
    /// array storage without claiming ownership. The destructor is a
    /// no-op because owns_ stays false.
    struct BorrowTag {};
    OspfLsaHandle(lr_ospf_lsa_box_t ptr, BorrowTag)
        : ptr_(ptr), owns_(false) {}

    friend class OspfLsaArray;
};

/// RAII handle to a flat C array of LSA handles returned by poll /
/// refresh_due / age_out. Frees the array AND every contained LSA on
/// destruction (lr_ospf_lsa_array_free does both). Use at() to borrow
/// individual LSAs - borrowed LSAs alias the array storage and must
/// NOT be freed separately.
class OspfLsaArray {
public:
    OspfLsaArray() = default;
    OspfLsaArray(lr_ospf_lsa_box_t* ptr, std::size_t count)
        : ptr_(ptr), count_(count) {}

    ~OspfLsaArray() { reset(); }

    OspfLsaArray(const OspfLsaArray&) = delete;
    OspfLsaArray& operator=(const OspfLsaArray&) = delete;
    OspfLsaArray(OspfLsaArray&& other) noexcept
        : ptr_(other.ptr_), count_(other.count_) {
        other.ptr_ = nullptr;
        other.count_ = 0;
    }
    OspfLsaArray& operator=(OspfLsaArray&& other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = other.ptr_;
            count_ = other.count_;
            other.ptr_ = nullptr;
            other.count_ = 0;
        }
        return *this;
    }

    std::size_t size() const noexcept { return count_; }
    bool empty() const noexcept { return count_ == 0; }

    /// Borrow the LSA at index i (no allocation, no transfer of
    /// ownership). The returned OspfLsaHandle aliases the array storage -
    /// the caller must NOT call release() or otherwise transfer
    /// ownership of the borrowed handle. Out-of-bounds indices
    /// return a default-constructed (empty) OspfLsaHandle. The
    /// destructor of the returned handle is a no-op (owns()==false).
    OspfLsaHandle at(std::size_t i) const {
        if (i >= count_ || !ptr_) return OspfLsaHandle{};
        return OspfLsaHandle(ptr_[i], OspfLsaHandle::BorrowTag{});
    }

    /// Release ownership without freeing (advanced use).
    lr_ospf_lsa_box_t* release() noexcept {
        auto p = ptr_;
        ptr_ = nullptr;
        count_ = 0;
        return p;
    }

private:
    void reset() noexcept {
        if (ptr_) {
            lr_ospf_lsa_array_free(ptr_, count_);
            ptr_ = nullptr;
            count_ = 0;
        }
    }

    lr_ospf_lsa_box_t* ptr_ = nullptr;
    std::size_t count_ = 0;
};

/// RAII handle to one lr_ospf::lsdb::Lsdb area link-state database.
class OspfLsdb {
public:
    OspfLsdb() : ptr_(lr_ospf_lsdb_new()) {
        if (!ptr_) throw Error("lr_ospf_lsdb_new returned null");
    }

    std::size_t size() const noexcept { return lr_ospf_lsdb_len(ptr_.get()); }
    bool empty() const noexcept { return lr_ospf_lsdb_is_empty(ptr_.get()) != 0; }

    /// Install `lsa` (transfers ownership). Returns 1=New, 2=Replaced,
    /// 0=Ignored, 3=Purged.
    int install(OspfLsaHandle lsa, std::uint64_t now_ms = 0) {
        int rc = lr_ospf_lsdb_install(ptr_.get(), lsa.release(), now_ms);
        if (rc < 0) throw Error(std::string("lr_ospf_lsdb_install: ") + lr_last_error());
        return rc;
    }
    bool remove(const OspfLsaKey& k) {
        int rc = lr_ospf_lsdb_remove(ptr_.get(), k.ls_type,
                                    k.link_state_id, k.advertising_router);
        if (rc < 0) throw Error(std::string("lr_ospf_lsdb_remove: ") + lr_last_error());
        return rc != 0;
    }
    /// Get a *clone* of the LSA identified by `k` (caller owns the
    /// returned handle). Returns std::nullopt when absent.
    std::optional<OspfLsaHandle> get(const OspfLsaKey& k) const {
        lr_ospf_lsa_box_t out = nullptr;
        int rc = lr_ospf_lsdb_get(ptr_.get(), k.ls_type, k.link_state_id,
                                  k.advertising_router, &out);
        if (rc < 0) throw Error(std::string("lr_ospf_lsdb_get: ") + lr_last_error());
        if (!out) return std::nullopt;
        return OspfLsaHandle(out);
    }
    /// Every LSA header in the LSDB (copied into a std::vector).
    std::vector<OspfLsaHeader> headers() const {
        lr_ospf_lsa_hdr_t* p = nullptr;
        std::uintptr_t n = 0;
        int rc = lr_ospf_lsdb_headers(ptr_.get(), &p, &n);
        if (rc != 0) throw Error(std::string("lr_ospf_lsdb_headers: ") + lr_last_error());
        std::vector<OspfLsaHeader> out;
        if (!p || n == 0) return out;
        out.reserve(n);
        for (std::uintptr_t i = 0; i < n; ++i) {
            out.push_back(OspfLsaHeader{
                p[i].ls_age, p[i].options, p[i].ls_type, p[i].link_state_id,
                p[i].advertising_router, p[i].ls_sequence_number,
                p[i].ls_checksum, p[i].length});
        }
        lr_ospf_lsa_hdr_array_free(p, n);
        return out;
    }
    /// LSAs whose LS age has crossed LSRefreshTime (RFC 2328 section 14.1).
    OspfLsaArray refresh_due(std::uint32_t router_id, std::uint64_t now_ms) const {
        lr_ospf_lsa_box_t* p = nullptr;
        std::uintptr_t n = 0;
        int rc = lr_ospf_lsdb_refresh_due(ptr_.get(), router_id, now_ms, &p, &n);
        if (rc != 0) throw Error(std::string("lr_ospf_lsdb_refresh_due: ") + lr_last_error());
        return OspfLsaArray(p, n);
    }
    /// LSAs whose age crossed MaxAge and were flushed (RFC 2328 section 14.4).
    OspfLsaArray age_out(std::uint64_t now_ms) const {
        lr_ospf_lsa_box_t* p = nullptr;
        std::uintptr_t n = 0;
        int rc = lr_ospf_lsdb_age_out(ptr_.get(), now_ms, &p, &n);
        if (rc != 0) throw Error(std::string("lr_ospf_lsdb_age_out: ") + lr_last_error());
        return OspfLsaArray(p, n);
    }

private:
    std::unique_ptr<std::remove_pointer_t<lr_ospf_lsdb_t>,
                    detail::OspfLsdbDeleter> ptr_;
};

/// RAII handle to one per-neighbor LSA retransmission list
/// (RFC 2328 section 13.5). The flood path adds LSAs; the LS-Acknowledgment
/// handler drains them (section 13.7); the poll loop re-floods aged entries
/// (section 13.6).
class OspfRetransmitList {
public:
    OspfRetransmitList() : ptr_(lr_ospf_retransmit_new()) {
        if (!ptr_) throw Error("lr_ospf_retransmit_new returned null");
    }

    std::size_t size() const noexcept { return lr_ospf_retransmit_len(ptr_.get()); }
    bool empty() const noexcept { return lr_ospf_retransmit_is_empty(ptr_.get()) != 0; }

    bool contains(const OspfLsaKey& k) const {
        return lr_ospf_retransmit_contains(ptr_.get(), k.ls_type,
                                            k.link_state_id,
                                            k.advertising_router) != 0;
    }
    /// Record `lsa` on the list stamped at `now_ms` (section 13.5 step 5).
    /// Transfers ownership of the LSA handle.
    void record_flood(OspfLsaHandle lsa, std::uint64_t now_ms) {
        int rc = lr_ospf_retransmit_record_flood(ptr_.get(), lsa.release(), now_ms);
        if (rc != 0) throw Error(std::string("lr_ospf_retransmit_record_flood: ") + lr_last_error());
    }
    bool remove(const OspfLsaKey& k) {
        return lr_ospf_retransmit_remove(ptr_.get(), k.ls_type,
                                         k.link_state_id,
                                         k.advertising_router) != 0;
    }
    void clear() { lr_ospf_retransmit_clear(ptr_.get()); }

    /// Drain `acks` from the list (section 13.7). Returns the number of
    /// entries actually removed - useful for stray-ack diagnostics.
    std::size_t apply_acks(const std::vector<OspfLsaHeader>& acks) {
        if (acks.empty()) return 0;
        return lr_ospf_retransmit_apply_acks(ptr_.get(),
            reinterpret_cast<const lr_ospf_lsa_hdr_t*>(acks.data()),
            acks.size());
    }
    /// Return LSAs whose now_ms - last_sent_ms >= rxmt_interval_ms
    /// (section 13.6). The returned LSAs are NOT removed from the list; their
    /// last_sent_ms is bumped to now_ms.
    OspfLsaArray poll(std::uint64_t now_ms, std::uint64_t rxmt_interval_ms) {
        lr_ospf_lsa_box_t* p = nullptr;
        std::uintptr_t n = 0;
        int rc = lr_ospf_retransmit_poll(ptr_.get(), now_ms,
                                         rxmt_interval_ms, &p, &n);
        if (rc != 0) throw Error(std::string("lr_ospf_retransmit_poll: ") + lr_last_error());
        return OspfLsaArray(p, n);
    }

private:
    std::unique_ptr<std::remove_pointer_t<lr_ospf_retransmit_t>,
                    detail::OspfRetransmitListDeleter> ptr_;
};

/// External-LSA metric type - RFC 2328 section 2.3.
enum class OspfExternalMetricType : std::int32_t {
    Type1 = 0,  ///< LR_OSPF_METRIC_TYPE_1 - added to the internal cost.
    Type2 = 1,  ///< LR_OSPF_METRIC_TYPE_2 - compared only against other Type-2.
};

/// RAII handle to one AS-external-LSA destination (RFC 2328 section 2.3 /
/// section A.4.5).
class OspfExternalDest {
public:
    OspfExternalDest(const unsigned char* prefix_v4,
                     const unsigned char* prefix_v6,
                     std::uint8_t prefix_len, std::uint32_t metric,
                     OspfExternalMetricType mt)
        : ptr_(lr_ospf_external_dest_new(prefix_v4, prefix_v6, prefix_len,
                                         metric,
                                         static_cast<std::int32_t>(mt))) {
        if (!ptr_) throw Error("lr_ospf_external_dest_new returned null");
    }
    static OspfExternalDest v4(const unsigned char prefix[4],
                               std::uint8_t prefix_len, std::uint32_t metric,
                               OspfExternalMetricType mt = OspfExternalMetricType::Type1) {
        return OspfExternalDest(prefix, nullptr, prefix_len, metric, mt);
    }
    static OspfExternalDest v6(const unsigned char prefix[16],
                               std::uint8_t prefix_len, std::uint32_t metric,
                               OspfExternalMetricType mt = OspfExternalMetricType::Type1) {
        return OspfExternalDest(nullptr, prefix, prefix_len, metric, mt);
    }

    void set_forwarding_addr_v4(std::uint32_t addr) {
        int rc = lr_ospf_external_dest_set_forwarding_addr(ptr_.get(), addr);
        if (rc != 0) throw Error(std::string("lr_ospf_external_dest_set_forwarding_addr: ") + lr_last_error());
    }
    void set_route_tag(std::uint32_t tag) {
        int rc = lr_ospf_external_dest_set_route_tag(ptr_.get(), tag);
        if (rc != 0) throw Error(std::string("lr_ospf_external_dest_set_route_tag: ") + lr_last_error());
    }
    void set_p_bit(std::uint8_t p) {
        int rc = lr_ospf_external_dest_set_p_bit(ptr_.get(), p);
        if (rc != 0) throw Error(std::string("lr_ospf_external_dest_set_p_bit: ") + lr_last_error());
    }

    std::uint32_t metric() const { return lr_ospf_external_dest_metric(ptr_.get()); }
    OspfExternalMetricType metric_type() const {
        return static_cast<OspfExternalMetricType>(
            lr_ospf_external_dest_metric_type(ptr_.get()));
    }
    std::uint32_t forwarding_addr() const {
        return lr_ospf_external_dest_forwarding_addr(ptr_.get());
    }
    std::uint32_t route_tag() const {
        return lr_ospf_external_dest_route_tag(ptr_.get());
    }
    std::uint8_t p_bit() const { return lr_ospf_external_dest_p_bit(ptr_.get()); }

    /// Borrow the underlying C handle (does NOT transfer
    /// ownership). Used by the router-level redistribute entry
    /// points (`librouting::ospf_redistribute`).
    lr_ospf_external_dest_t c_handle() const noexcept { return ptr_.get(); }

private:
    std::unique_ptr<std::remove_pointer_t<lr_ospf_external_dest_t>,
                    detail::OspfExternalDestDeleter> ptr_;
};

/// RAII handle to one OSPFv3 AS-external-LSA destination (RFC 5340
/// section 4.4.3.6 / section A.4.7) - the v3 counterpart of `OspfExternalDest`.
/// The v3 plane carries IPv6 prefixes only and the forwarding address
/// is an IPv6 16-byte array (rather than a 32-bit IPv4 word), so the
/// v2 `OspfExternalDest` handle cannot be reused.
class OspfV3ExternalDest {
public:
    /// Construct a v3 external destination for an IPv6 prefix.
    /// `metric_type2` selects Type-2 (E bit set) when `true`; the
    /// metric is capped just below LSInfinity.
    OspfV3ExternalDest(const unsigned char prefix_v6[16],
                       std::uint8_t prefix_len, std::uint32_t metric,
                       bool metric_type2 = false)
        : ptr_(lr_ospf_v3_external_dest_new(nullptr, prefix_v6, prefix_len,
                                            metric,
                                            metric_type2 ? std::uint8_t{1}
                                                         : std::uint8_t{0})) {
        if (!ptr_) throw Error("lr_ospf_v3_external_dest_new returned null");
    }

    static OspfV3ExternalDest v6(const unsigned char prefix[16],
                                 std::uint8_t prefix_len, std::uint32_t metric,
                                 bool metric_type2 = false) {
        return OspfV3ExternalDest(prefix, prefix_len, metric, metric_type2);
    }

    /// Set the IPv6 forwarding address (RFC 5340 section A.4.7 `F` bit).
    /// Must be a global IPv6 address - unspecified and link-local
    /// values are illegal and the router rejects the redistribute
    /// call when set. Pass 16 zero bytes to clear (use
    /// `clear_forwarding_addr()` instead for the no-arg form).
    void set_forwarding_addr(const unsigned char addr[16]) {
        int rc = lr_ospf_v3_external_dest_set_forwarding_addr(ptr_.get(), addr);
        if (rc != 0) throw Error(std::string("lr_ospf_v3_external_dest_set_forwarding_addr: ") + lr_last_error());
    }
    /// Drop the F bit (forwards to the ASBR).
    void clear_forwarding_addr() {
        int rc = lr_ospf_v3_external_dest_clear_forwarding_addr(ptr_.get());
        if (rc != 0) throw Error(std::string("lr_ospf_v3_external_dest_clear_forwarding_addr: ") + lr_last_error());
    }
    /// Set the external route tag (RFC 5340 section A.4.7 `T` bit).
    void set_route_tag(std::uint32_t tag) {
        int rc = lr_ospf_v3_external_dest_set_route_tag(ptr_.get(), tag);
        if (rc != 0) throw Error(std::string("lr_ospf_v3_external_dest_set_route_tag: ") + lr_last_error());
    }
    /// Drop the T bit.
    void clear_route_tag() {
        int rc = lr_ospf_v3_external_dest_clear_route_tag(ptr_.get());
        if (rc != 0) throw Error(std::string("lr_ospf_v3_external_dest_clear_route_tag: ") + lr_last_error());
    }

    /// Read the configured prefix. Throws `Error` on FFI failure.
    lr_core_prefix_t prefix() const {
        lr_core_prefix_t out{};
        int rc = lr_ospf_v3_external_dest_prefix(ptr_.get(), &out);
        if (rc != 0) throw Error(std::string("lr_ospf_v3_external_dest_prefix: ") + lr_last_error());
        return out;
    }
    /// Read the configured metric.
    std::uint32_t metric() const { return lr_ospf_v3_external_dest_metric(ptr_.get()); }
    /// `true` when the metric is Type-2 (E bit set).
    bool type2() const { return lr_ospf_v3_external_dest_type2(ptr_.get()) != 0; }
    /// Read the configured IPv6 forwarding address. Returns
    /// `std::nullopt` when the F bit is clear.
    std::optional<std::array<std::uint8_t, 16>> forwarding_addr() const {
        std::array<std::uint8_t, 16> out{};
        int rc = lr_ospf_v3_external_dest_forwarding_addr(ptr_.get(), out.data());
        if (rc < 0) throw Error(std::string("lr_ospf_v3_external_dest_forwarding_addr: ") + lr_last_error());
        if (rc == 1) return out;
        return std::nullopt;
    }
    /// Read the configured external route tag. Returns `std::nullopt`
    /// when the T bit is clear.
    std::optional<std::uint32_t> route_tag() const {
        std::uint32_t tag = 0;
        int rc = lr_ospf_v3_external_dest_route_tag(ptr_.get(), &tag);
        if (rc < 0) throw Error(std::string("lr_ospf_v3_external_dest_route_tag: ") + lr_last_error());
        if (rc == 1) return tag;
        return std::nullopt;
    }

    /// Borrow the underlying C handle (does NOT transfer
    /// ownership). Used by the router-level redistribute-v3 entry
    /// point (`librouting::ospf_redistribute_v3`).
    lr_ospf_v3_external_dest_t c_handle() const noexcept { return ptr_.get(); }

private:
    std::unique_ptr<std::remove_pointer_t<lr_ospf_v3_external_dest_t>,
                    detail::OspfV3ExternalDestDeleter> ptr_;
};

// =========================================================================
// ===== OSPF runtime: virtual links + AS-external redistribution ==========
// =========================================================================
//
// Mirrors `crates/lr-ffi/src/router_ospf_runtime.rs` one-to-one so a
// C++ embedder driving the daemon-equivalent runtime can configure
// RFC 2328 section 15 virtual links, redistribute external routes on the
// v2 / v3 plane, and inspect the ASBR flag - the same surface the
// daemon's OSPF module uses. The functions live here (after the
// `OspfExternalDest` / `OspfV3ExternalDest` RAII classes) because the
// redistribute overloads borrow the dest handle.

/// Configure a virtual link to the area border router `endpoint`,
/// riding through `transit_area` (RFC 2328 section 15). Returns `true` when
/// the link was added; `false` when OSPF is not active, the transit
/// area is not attached, runs OSPFv3 or is a stub/NSSA area, the
/// endpoint is this router itself, or the link already exists.
inline bool ospf_add_virtual_link(Router& r, std::uint32_t transit_area,
                                  std::uint32_t endpoint) {
    int rc = lr_router_ospf_add_virtual_link(r.get(), transit_area, endpoint);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_add_virtual_link failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

/// Remove a configured virtual link, tearing down its backbone
/// adjacency (and the routes it justified) when it was up. Returns
/// `true` when the link existed and was removed, `false` when no
/// such link was configured.
inline bool ospf_remove_virtual_link(Router& r, std::uint32_t transit_area,
                                      std::uint32_t endpoint) {
    int rc = lr_router_ospf_remove_virtual_link(r.get(), transit_area, endpoint);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_remove_virtual_link failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

/// Whether the virtual link through `transit_area` to `endpoint` is
/// currently up (RFC 2328 section 15).
inline bool ospf_virtual_link_up(Router& r, std::uint32_t transit_area,
                                 std::uint32_t endpoint) {
    int rc = lr_router_ospf_virtual_link_up(r.get(), transit_area, endpoint);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_virtual_link_up failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

/// The backbone session handle of an up virtual link (RFC 2328 section 15).
/// Returns `std::nullopt` when the link is down - the embedder wires
/// the transport: drain it via `drain_output` and deliver the bytes
/// to the peer endpoint's virtual session (tunnelled through the
/// transit area), feeding what returns the same way.
inline std::optional<std::uint64_t> ospf_virtual_link_session(
        Router& r, std::uint32_t transit_area, std::uint32_t endpoint) {
    std::uint64_t h = 0;
    int rc = lr_router_ospf_virtual_link_session(r.get(), transit_area,
                                                 endpoint, &h);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_virtual_link_session failed: " +
                    std::string(err ? err : "unknown"));
    }
    if (rc == 1) return h;
    return std::nullopt;
}

/// Redistribute one external destination on the OSPFv2 plane (RFC
/// 2328 section 12.4.3): originate a type-5 AS-external-LSA (and a type-7
/// NSSA-LSA in NSSA areas) into every attached OSPFv2 area. The
/// `dest` handle is borrowed (the caller still owns it and frees it
/// via `OspfExternalDest`'s destructor). Returns `true` when the
/// redistribution intent was recorded; `false` when the destination's
/// prefix is not IPv4 - use `ospf_redistribute_v3` for IPv6.
inline bool ospf_redistribute(Router& r, const OspfExternalDest& dest) {
    int rc = lr_router_ospf_redistribute(r.get(), dest.c_handle());
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_redistribute failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

/// Drop the redistribution intent covering `prefix` on the OSPFv2
/// plane (RFC 2328 section 12.4.3, RFC 3101 section 2.4): MaxAge-flush the
/// self-originated type-5 / type-7 LSA from every area. Returns
/// `true` when a matching redistribution existed and was flushed.
inline bool ospf_unredistribute(Router& r, const lr_core_prefix_t& prefix) {
    int rc = lr_router_ospf_unredistribute(r.get(), prefix);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_unredistribute failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

/// Redistribute one external destination on the OSPFv3 plane (RFC
/// 5340 section 4.4.3.6). The `dest` handle is borrowed. Returns `true`
/// when the intent was recorded; `false` when the prefix is not
/// IPv6 or the forwarding address is illegal.
inline bool ospf_redistribute_v3(Router& r, const OspfV3ExternalDest& dest) {
    int rc = lr_router_ospf_redistribute_v3(r.get(), dest.c_handle());
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_redistribute_v3 failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

/// Drop the redistribution intent covering `prefix` on the OSPFv3
/// plane (RFC 5340 section A.4.7).
inline bool ospf_unredistribute_v3(Router& r, const lr_core_prefix_t& prefix) {
    int rc = lr_router_ospf_unredistribute_v3(r.get(), prefix);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_unredistribute_v3 failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

/// `true` while at least one AS-external redistribution intent is
/// recorded (the `E`-bit condition of the router-LSA flags - lets
/// the daemon notice the ASBR status flip and re-originate its
/// Router-LSAs immediately). Mirrors `DefaultRouter::ospf_is_asbr`.
inline bool ospf_is_asbr(Router& r) {
    int rc = lr_router_ospf_is_asbr(r.get());
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_is_asbr failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

// =========================================================================
// ===== OSPF area type - value wrapper around `lr_ospf_area_type_t` =======
// =========================================================================
//
// Mirrors `lr_router::OspfAreaType` (RFC 2328 section 3.6 stub areas;
// RFC 3101 NSSA) one-to-one. The C struct `lr_ospf_area_type_t` is
// already `#[repr(C)]` and trivially copyable, so the C++ wrapper
// is a thin value class with static factories - no unique_ptr, no
// deleter. The `kind` / `default_metric` fields and the reader
// methods line up with the Rust enum's `is_stub` / `is_nssa` /
// `is_stubby` / `no_summary` / `default_metric` accessors.

/// OSPF area type policy (RFC 2328 section 3.6 / RFC 3101).
///
/// Value type wrapping `lr_ospf_area_type_t`. Construct via the
/// static factories (`OspfAreaType::normal()`, `stub(dm)`,
/// `stub_no_summary(dm)`, `nssa(dm)`, `nssa_no_summary(dm)`) and
/// inspect via `kind()`, `is_stub()`, `is_nssa()`, `is_stubby()`,
/// `no_summary()`, `default_metric()`.
class OspfAreaType {
public:
    /// The area-kind enum (mirrors `LR_AREA_*`).
    enum class Kind : std::int32_t {
        Normal           = 0,
        Stub             = 1,
        StubNoSummary    = 2,
        Nssa             = 3,
        NssaNoSummary    = 4,
    };

    OspfAreaType() = default;
    /* implicit */ OspfAreaType(lr_ospf_area_type_t t) noexcept : t_(t) {}

    /// Convert to the underlying C struct (implicit by value).
    operator lr_ospf_area_type_t() const noexcept { return t_; }

    // ----- factories (mirror Rust constructors) -----

    static OspfAreaType normal() noexcept {
        return OspfAreaType(lr_ospf_area_type_normal());
    }
    static OspfAreaType stub(std::uint32_t default_metric) noexcept {
        return OspfAreaType(lr_ospf_area_type_stub(default_metric));
    }
    static OspfAreaType stub_no_summary(std::uint32_t default_metric) noexcept {
        return OspfAreaType(lr_ospf_area_type_stub_no_summary(default_metric));
    }
    static OspfAreaType nssa(std::uint32_t default_metric) noexcept {
        return OspfAreaType(lr_ospf_area_type_nssa(default_metric));
    }
    static OspfAreaType nssa_no_summary(std::uint32_t default_metric) noexcept {
        return OspfAreaType(lr_ospf_area_type_nssa_no_summary(default_metric));
    }

    // ----- readers (mirror Rust accessors) -----

    /// The area-kind enum value (one of `OspfAreaType::Kind::*`).
    Kind kind() const noexcept {
        return static_cast<Kind>(lr_ospf_area_type_kind(t_));
    }
    /// `true` when this is a stub variant (`Stub` or `StubNoSummary`).
    bool is_stub() const noexcept {
        return lr_ospf_area_type_is_stub(t_) != 0;
    }
    /// `true` when this is an NSSA variant (`Nssa` or `NssaNoSummary`).
    bool is_nssa() const noexcept {
        return lr_ospf_area_type_is_nssa(t_) != 0;
    }
    /// `true` when type-5 / type-4 LSAs are refused (stub or NSSA).
    bool is_stubby() const noexcept {
        return lr_ospf_area_type_is_stubby(t_) != 0;
    }
    /// `true` when this is a totally-stubby / totally-NSSA variant
    /// (no type-3 summaries except the injected default).
    bool no_summary() const noexcept {
        return lr_ospf_area_type_no_summary(t_) != 0;
    }
    /// Border-router-injected default-route metric
    /// (`std::nullopt` for `Normal`; the metric for stub / NSSA).
    std::optional<std::uint32_t> default_metric() const noexcept {
        std::uint32_t dm = 0;
        if (lr_ospf_area_type_default_metric(t_, &dm) != 0) return dm;
        return std::nullopt;
    }

    /// Borrow the underlying C struct (does not transfer ownership).
    lr_ospf_area_type_t c_handle() const noexcept { return t_; }

private:
    lr_ospf_area_type_t t_{};
};

/// Set an attached OSPF area's type policy (RFC 2328 section 3.6 /
/// RFC 3101) using the full struct-value (carries the
/// border-router-injected default-route metric). The router refuses
/// to convert the backbone (`area_id == 0`) to a stub / NSSA kind
/// and refuses a no-op conversion; both return `false`.
inline bool ospf_set_area_type(Router& r, std::uint32_t area_id,
                               const OspfAreaType& t) {
    int rc = lr_router_ospf_set_area_type_ext(r.get(), area_id, t.c_handle());
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_set_area_type_ext failed: " +
                    std::string(err ? err : "unknown"));
    }
    return rc == 1;
}

/// Read one attached OSPF area's type policy (RFC 2328 section 3.6 /
/// RFC 3101). Returns `std::nullopt` when the area is unknown (not
/// yet attached or already torn down).
inline std::optional<OspfAreaType> ospf_area_type(Router& r,
                                                  std::uint32_t area_id) {
    lr_ospf_area_type_t out{};
    int rc = lr_router_ospf_area_type(r.get(), area_id, &out);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_area_type failed: " +
                    std::string(err ? err : "unknown"));
    }
    if (rc == 1) return OspfAreaType(out);
    return std::nullopt;
}

// =========================================================================
// ===== OSPF DR/BDR election reporting + Router-LSA flags reader ========
// =========================================================================
//
// Mirrors `DefaultRouter::set_ospf_dr_state` (RFC 2328 section 9.4 step 7) and
// `DefaultRouter::ospf_router_lsa_flags` (RFC 2328 section A.4.2 V/E/B bits).
// An embedder running its own DR/BDR election over bidirectional
// neighbors (the daemon's OSPF module, or an OSPF-speaking embedder)
// reports the elected routers via `set_ospf_dr_state`; the reader
// exposes the V/E/B bits the router-LSA originator should advertise
// for a given area without having to re-derive them from the LSDB.

/// Push the current DR/BDR election result (RFC 2328 section 9.4) for the
/// OSPF segment a session's interface attaches to. Mirrors
/// `DefaultRouter::set_ospf_dr_state`. Returns `true` when the DR/BDR
/// pair changed (the section 10.4 adjacency decision was re-run for the
/// session's neighbor), `false` when it did not.
///
/// `session` is the handle returned by `add_ospf_session*` /
/// `add_ospfv3_session`. `dr` / `bdr` are the elected routers' IP
/// interface addresses (0.0.0.0 when none is elected - section 9.4 permits a
/// no-DR / no-BDR outcome on a stub segment).
///
/// Throws `Error` on an unknown session, a non-OSPF session, or a
/// NULL router handle.
inline bool set_ospf_dr_state(Router& r, std::uint64_t session,
                              std::uint32_t dr, std::uint32_t bdr) {
    std::uint8_t changed = 0;
    int rc = lr_router_set_ospf_dr_state(r.get(), session, dr, bdr, &changed);
    if (rc < 0) {
        const char* err = lr_last_error();
        throw Error("lr_router_set_ospf_dr_state failed: " +
                    std::string(err ? err : "unknown"));
    }
    return changed != 0;
}

/// The Router-LSA body flags (RFC 2328 section A.4.2 V/E/B bits) the router
/// should advertise for `area_id`, derived from the router's current
/// state. Mirrors `DefaultRouter::ospf_router_lsa_flags` one-to-one.
struct OspfRouterLsaFlags {
    /// `V` - the router is an endpoint of a virtual link whose
    /// transit area is `area_id` (section 15: the V-bit rides the transit
    /// area's Router-LSA).
    bool virtual_link;
    /// `E` - at least one AS-external redistribution intent exists
    /// (the ASBR condition - section 12.4.1.1).
    bool asbr;
    /// `B` - the router is attached to more than one OSPFv2 area
    /// (the ABR condition - section 12.4.1).
    bool border;
};

/// Read the Router-LSA body flags (RFC 2328 section A.4.2 V/E/B bits) for
/// `area_id`. Returns `std::nullopt` when `area_id` is unknown to
/// the router (not attached); throws `Error` on a NULL router handle
/// or a NULL output pointer.
inline std::optional<OspfRouterLsaFlags> ospf_router_lsa_flags(
    Router& r, std::uint32_t area_id) {
    std::uint8_t v = 0, e = 0, b = 0;
    int rc = lr_router_ospf_router_lsa_flags(r.get(), area_id, &v, &e, &b);
    if (rc < 0) {
        // -6 (LR_ERR_OTHER) on an unknown area: surface as
        // std::nullopt to match `ospf_area_type`'s contract.
        if (rc == -6) return std::nullopt;
        const char* err = lr_last_error();
        throw Error("lr_router_ospf_router_lsa_flags failed: " +
                    std::string(err ? err : "unknown"));
    }
    return OspfRouterLsaFlags{
        .virtual_link = v != 0,
        .asbr = e != 0,
        .border = b != 0,
    };
}

// =========================================================================
// ===== Simple router-wide readers (mirror Rust boolean / usize readers) ==
// =========================================================================
//
// Mirror `DefaultRouter::enforce_first_as` / `add_path_max_paths` /
// `roa_validate_enabled` - the reader side of the existing setters.
// Each returns the router-wide configuration value; a NULL router
// handle falls back to the documented default (0 / 1) the router
// constructs with, so a panic cannot be observed through these
// readers.

/// Reader for `set_enforce_first_as`. Returns `true` when the
/// enforce-first-as check is on, `false` when off.
inline bool enforce_first_as(Router& r) noexcept {
    return lr_router_enforce_first_as(r.get()) != 0;
}

/// Reader for `set_add_path_max_paths`. Returns the router-wide
/// Add-Path cap (>= 1; default `1` for a freshly-constructed router).
inline std::uint32_t add_path_max_paths(Router& r) noexcept {
    return lr_router_add_path_max_paths(r.get());
}

/// Reader for `set_roa_validate`. Returns `true` when the RFC 6811 section 2
/// prefix-origin validation hook is installed at import time, `false`
/// when off.
inline bool roa_validate_enabled(Router& r) noexcept {
    return lr_router_roa_validate_enabled(r.get()) != 0;
}

// =========================================================================
// ===== lr-osroute::seg6_route - Seg6Route / Seg6LocalRoute / Seg6Netlink ==
// =========================================================================
//
// Mirrors `lr_osroute::seg6_route` (RFC 8754 section 2 + RFC 8986 section 4 +
// the Linux `seg6` / `seg6local` lwtunnel netlink surface). Same hierarchy as
// the Rust crate's module split:
//   - Seg6Route       - lr_osroute::seg6_route::Seg6Route       (RFC 8754
//     section 2)
//   - Seg6LocalRoute  - lr_osroute::seg6_route::Seg6LocalRoute  (RFC 8986
//     section 4)
//   - Seg6Netlink     - lr_osroute::seg6_route::Seg6Netlink     (NETLINK_ROUTE)
//   - Seg6EncapMode   - lr_osroute::seg6_route::Seg6EncapMode
//   - Seg6RouteError  - lr_osroute::seg6_route::Seg6RouteError

namespace detail {

struct Seg6RouteDeleter {
    void operator()(lr_seg6_route_t r) const noexcept {
        if (r) lr_seg6_route_free(r);
    }
};

struct Seg6LocalRouteDeleter {
    void operator()(lr_seg6_local_route_t r) const noexcept {
        if (r) lr_seg6_local_route_free(r);
    }
};

struct Seg6NetlinkDeleter {
    void operator()(lr_seg6_netlink_t n) const noexcept {
        if (n) lr_seg6_netlink_free(n);
    }
};

} // namespace detail

/// RAII handle to a `seg6` encap route (RFC 8754 section 2).
using Seg6Route = std::unique_ptr<OpaqueSeg6Route, detail::Seg6RouteDeleter>;

/// RAII handle to a `seg6local` endpoint route (RFC 8986 section 4).
using Seg6LocalRoute = std::unique_ptr<OpaqueSeg6LocalRoute, detail::Seg6LocalRouteDeleter>;

/// RAII handle to a `NETLINK_ROUTE` backend for SRv6 route installation.
using Seg6Netlink = std::unique_ptr<OpaqueSeg6Netlink, detail::Seg6NetlinkDeleter>;

/// Seg6EncapMode (mirrors `uapi/linux/seg6_iptunnel.h`).
enum class Seg6EncapMode : std::uint32_t {
    Inline = LR_SEG6_ENCAP_INLINE,
    Encap = LR_SEG6_ENCAP_ENCAP,
};

/// Seg6RouteError discriminant (mirrors `lr_osroute::Seg6RouteError`).
/// Positive integers; the global `LR_ERR_*` codes remain negative.
enum class Seg6RouteError : std::int32_t {
    Unsupported = LR_SEG6_ERR_UNSUPPORTED,
    NotEnabled = LR_SEG6_ERR_NOT_ENABLED,
    Syscall = LR_SEG6_ERR_SYSCALL,
    Kernel = LR_SEG6_ERR_KERNEL,
    BadSrh = LR_SEG6_ERR_BAD_SRH,
    UnsupportedAction = LR_SEG6_ERR_UNSUPPORTED_ACTION,
    Unknown = LR_SEG6_ERR_UNKNOWN,
};

/// Exception thrown on seg6 route failure (carries the discriminant
/// and the human-readable last-error message).
class Seg6RouteErrorException : public Error {
public:
    Seg6RouteErrorException(Seg6RouteError code, std::string msg)
        : Error(std::string("Seg6RouteError(") + name(code) + "): " + msg),
          code_(code) {}
    Seg6RouteError code() const noexcept { return code_; }

    static const char* name(Seg6RouteError c) {
        switch (c) {
            case Seg6RouteError::Unsupported: return "unsupported";
            case Seg6RouteError::NotEnabled: return "not-enabled";
            case Seg6RouteError::Syscall: return "syscall";
            case Seg6RouteError::Kernel: return "kernel";
            case Seg6RouteError::BadSrh: return "bad-srh";
            case Seg6RouteError::UnsupportedAction: return "unsupported-action";
            case Seg6RouteError::Unknown: return "unknown";
        }
        return "unknown";
    }
private:
    Seg6RouteError code_;
};

/// Throw `Seg6RouteErrorException` when the C ABI recorded a
/// `Seg6RouteError` in the last-error string (peeked via
/// `lr_seg6_route_err_code`). Falls back to a generic `Error` when
/// no seg6 error is recorded (the rc was negative - `LR_ERR_*`).
inline void throw_seg6_err(const char* what) {
    auto code_int = lr_seg6_route_err_code();
    const char* err = lr_last_error();
    std::string msg = err ? std::string(err) : std::string("unknown");
    if (code_int == LR_SEG6_ERR_UNKNOWN) {
        throw Error(std::string(what) + std::string(" failed: ") + msg);
    }
    throw Seg6RouteErrorException(
        static_cast<Seg6RouteError>(code_int),
        std::move(msg));
}

// ---- Seg6Route construction + mutators ----

/// Construct a `seg6` encap route (RFC 8754 section 2 - the LSP head-end:
/// push an SRH on packets matching `prefix`). The default encap
/// mode is `Encap`. The SRH handle is borrowed - the constructor
/// clones the inner SRH.
inline Seg6Route make_seg6_route(lr_prefix_t prefix, lr_srv6_srh_t srh) {
    if (!srh) {
        throw Error("make_seg6_route: srh is null");
    }
    if (prefix.is_ipv6 == 0) {
        throw Error("make_seg6_route: prefix must be IPv6 (seg6 lwtunnel is IPv6-only)");
    }
    auto r = lr_seg6_route_new(prefix, srh);
    if (!r) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_route_new: ") + (err ? err : "unknown"));
    }
    return Seg6Route(r);
}

/// Set the encap mode. Builder-style.
inline Seg6Route& seg6_route_set_mode(Seg6Route& r, Seg6EncapMode mode) {
    auto rc = lr_seg6_route_set_mode(r.get(), static_cast<std::uint32_t>(mode));
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_route_set_mode: ") + (err ? err : "unknown"));
    }
    return r;
}

/// Set the output interface index. Builder-style.
inline Seg6Route& seg6_route_set_if_index(Seg6Route& r, std::uint32_t if_index) {
    auto rc = lr_seg6_route_set_if_index(r.get(), if_index);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_route_set_if_index: ") + (err ? err : "unknown"));
    }
    return r;
}

// ---- Seg6LocalRoute construction + mutators ----

/// Construct a `seg6local` endpoint route (RFC 8986 section 4 - the LSP
/// tail-end: run `behavior` when a packet arrives addressed to
/// `sid`). `behavior_wire` is an IANA behavior wire value (one of
/// the `lr_srv6::Behavior` wire codes - End=1, End.X=5, End.T=9,
/// ...). The SID handle is borrowed - the constructor reads the 16
/// octets and rebuilds the `Sid`.
inline Seg6LocalRoute make_seg6_local_route(lr_srv6_sid_t sid, std::uint16_t behavior_wire) {
    if (!sid) {
        throw Error("make_seg6_local_route: sid is null");
    }
    auto r = lr_seg6_local_route_new(sid, behavior_wire);
    if (!r) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_local_route_new: ") + (err ? err : "unknown"));
    }
    return Seg6LocalRoute(r);
}

/// Set the route-level egress interface index. Builder-style.
inline Seg6LocalRoute& seg6_local_route_set_if_index(Seg6LocalRoute& r, std::uint32_t if_index) {
    auto rc = lr_seg6_local_route_set_if_index(r.get(), if_index);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_local_route_set_if_index: ") + (err ? err : "unknown"));
    }
    return r;
}

/// Set the IPv4 next-hop (SEG6_LOCAL_NH4 - the End.DX4 parameter).
inline Seg6LocalRoute& seg6_local_route_set_nh4(Seg6LocalRoute& r, const std::array<std::uint8_t, 4>& nh4) {
    auto rc = lr_seg6_local_route_set_nh4(r.get(), nh4.data());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_local_route_set_nh4: ") + (err ? err : "unknown"));
    }
    return r;
}

/// Set the IPv6 next-hop (SEG6_LOCAL_NH6 - the End.X / End.DX6
/// parameter).
inline Seg6LocalRoute& seg6_local_route_set_nh6(Seg6LocalRoute& r, const std::array<std::uint8_t, 16>& nh6) {
    auto rc = lr_seg6_local_route_set_nh6(r.get(), nh6.data());
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_local_route_set_nh6: ") + (err ? err : "unknown"));
    }
    return r;
}

/// Set the input interface index. Builder-style. Note: no mainline
/// kernel `seg6local` action consumes the IIF parameter today -
/// the install will fail with a descriptive error until a kernel
/// action adopts it.
inline Seg6LocalRoute& seg6_local_route_set_iif(Seg6LocalRoute& r, std::uint32_t iif) {
    auto rc = lr_seg6_local_route_set_iif(r.get(), iif);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_local_route_set_iif: ") + (err ? err : "unknown"));
    }
    return r;
}

/// Set the output interface index. Builder-style.
inline Seg6LocalRoute& seg6_local_route_set_oif(Seg6LocalRoute& r, std::uint32_t oif) {
    auto rc = lr_seg6_local_route_set_oif(r.get(), oif);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_local_route_set_oif: ") + (err ? err : "unknown"));
    }
    return r;
}

/// Set the routing table ID. Mutually exclusive with
/// `seg6_local_route_set_vrf_table`. Builder-style.
inline Seg6LocalRoute& seg6_local_route_set_table(Seg6LocalRoute& r, std::uint32_t table) {
    auto rc = lr_seg6_local_route_set_table(r.get(), table);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_local_route_set_table: ") + (err ? err : "unknown"));
    }
    return r;
}

/// Set the VRF table ID. Mutually exclusive with
/// `seg6_local_route_set_table`. Builder-style.
inline Seg6LocalRoute& seg6_local_route_set_vrf_table(Seg6LocalRoute& r, std::uint32_t vrf_table) {
    auto rc = lr_seg6_local_route_set_vrf_table(r.get(), vrf_table);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_local_route_set_vrf_table: ") + (err ? err : "unknown"));
    }
    return r;
}

/// Set the SRv6 Routing Header (SEG6_LOCAL_SRH - the End.B6.Insert /
/// End.B6.Encaps parameter). The SRH handle is borrowed - the
/// setter clones the inner SRH. Builder-style.
inline Seg6LocalRoute& seg6_local_route_set_srh(Seg6LocalRoute& r, lr_srv6_srh_t srh) {
    if (!srh) {
        throw Error("seg6_local_route_set_srh: srh is null");
    }
    auto rc = lr_seg6_local_route_set_srh(r.get(), srh);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_local_route_set_srh: ") + (err ? err : "unknown"));
    }
    return r;
}

// ---- Seg6Netlink ----

/// Open a `NETLINK_ROUTE` socket for SRv6 route installation.
/// Throws `Seg6RouteErrorException` when the kernel's `seg6_enabled`
/// sysctl is 0 (Code = `NotEnabled`) or the platform has no SRv6
/// (Code = `Unsupported`).
inline Seg6Netlink make_seg6_netlink() {
    auto n = lr_seg6_netlink_connect();
    if (!n) {
        throw_seg6_err("lr_seg6_netlink_connect");
    }
    return Seg6Netlink(n);
}

/// Install a `seg6` encap route (RFC 8754 section 2 - the LSP head-end:
/// push an SRH on packets matching `prefix`).
inline void seg6_netlink_add_seg6_route(Seg6Netlink& n, const Seg6Route& route) {
    if (!route) {
        throw Error("seg6_netlink_add_seg6_route: route is null");
    }
    auto rc = lr_seg6_netlink_add_seg6_route(n.get(), route.get());
    if (rc != 0) {
        throw_seg6_err("lr_seg6_netlink_add_seg6_route");
    }
}

/// Delete a `seg6` encap route by prefix (the minimal prefix-shaped
/// delete iproute2 sends: `ip route del PREFIX`).
inline void seg6_netlink_delete_seg6_route(Seg6Netlink& n, lr_prefix_t prefix) {
    auto rc = lr_seg6_netlink_delete_seg6_route(n.get(), prefix);
    if (rc != 0) {
        throw_seg6_err("lr_seg6_netlink_delete_seg6_route");
    }
}

/// Install a `seg6local` endpoint route (RFC 8986 section 4 - the LSP
/// tail-end: run `behavior` when a packet arrives addressed to
/// `sid`).
inline void seg6_netlink_add_seg6local_route(Seg6Netlink& n, const Seg6LocalRoute& route) {
    if (!route) {
        throw Error("seg6_netlink_add_seg6local_route: route is null");
    }
    auto rc = lr_seg6_netlink_add_seg6local_route(n.get(), route.get());
    if (rc != 0) {
        throw_seg6_err("lr_seg6_netlink_add_seg6local_route");
    }
}

/// Delete a `seg6local` endpoint route by SID (the same minimal
/// prefix-shaped delete as `seg6_netlink_delete_seg6_route`, against
/// the local table - seg6local rows are /128 SIDs).
inline void seg6_netlink_delete_seg6local_route(Seg6Netlink& n, lr_srv6_sid_t sid) {
    if (!sid) {
        throw Error("seg6_netlink_delete_seg6local_route: sid is null");
    }
    auto rc = lr_seg6_netlink_delete_seg6local_route(n.get(), sid);
    if (rc != 0) {
        throw_seg6_err("lr_seg6_netlink_delete_seg6local_route");
    }
}

/// Read the most recent request bytes (the diagnostic for "the
/// kernel rejected this and I need to see what \"this\" was" -
/// hex-dump it on failure and compare against a reference
/// implementation's bytes). Returns an empty vector when no
/// request has been sent yet.
inline std::vector<std::uint8_t> seg6_netlink_last_request_bytes(Seg6Netlink& n) {
    lr_bytes_t out{};
    auto rc = lr_seg6_netlink_last_request_bytes(n.get(), &out);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_netlink_last_request_bytes: ") + (err ? err : "unknown"));
    }
    std::vector<std::uint8_t> buf;
    if (out.ptr && out.len > 0) {
        buf.assign(out.ptr, out.ptr + out.len);
    }
    lr_bytes_free(&out);
    return buf;
}

/// Read the most recent response bytes (the raw NAK, extack
/// attributes included, for the same purpose as
/// `seg6_netlink_last_request_bytes`). Returns an empty vector when
/// no response has been received yet.
inline std::vector<std::uint8_t> seg6_netlink_last_response_bytes(Seg6Netlink& n) {
    lr_bytes_t out{};
    auto rc = lr_seg6_netlink_last_response_bytes(n.get(), &out);
    if (rc != 0) {
        const char* err = lr_last_error();
        throw Error(std::string("lr_seg6_netlink_last_response_bytes: ") + (err ? err : "unknown"));
    }
    std::vector<std::uint8_t> buf;
    if (out.ptr && out.len > 0) {
        buf.assign(out.ptr, out.ptr + out.len);
    }
    lr_bytes_free(&out);
    return buf;
}

// ---------------------------------------------------------------------------
// RTR client (RFC 8210 sections 6-8 RPKI-Router protocol state machine).
//
// Mirrors the public Rust API of `lr_bgp::rtr::client::{RtrClient,
// ClientStep, RoaDelta, RouterKeyDelta, AspaDelta}` -
// transport-agnostic state machine: the embedder owns the TCP
// connection, the clock and the live ROA table; the C++ `RtrClient`
// owns the protocol (one session, one authoritative ROA snapshot).
// RAII frees the underlying `lr_rtr_client_t` on destruction.
// ---------------------------------------------------------------------------

/// One ROA record delta of a completed RTR sync (RFC 8210 section 5.6 /
/// section 5.7). Mirrors `lr_bgp::rtr::client::RoaDelta`.
struct RoaDelta {
    bool announce;
    lr_roa_entry_t entry;
};

/// One BGPsec Router Key entry (RFC 8210 section 5.10). The wire identity is
/// `(ski, asn)`; the SPKI blob is the full DER `subjectPublicKeyInfo`
/// the cache vouches for. The C++ projection copies the SPKI into a
/// `std::vector<std::uint8_t>` so the value is owned and freed on
/// destruction - no manual lifetime bookkeeping is needed.
struct RouterKeyEntry {
    std::array<std::uint8_t, 20> ski;
    std::uint32_t asn;
    std::vector<std::uint8_t> subject_public_key_info;
};

/// One Router Key delta of a completed RTR sync (RFC 8210 section 5.10).
/// Mirrors `lr_bgp::rtr::client::RouterKeyDelta`.
struct RouterKeyDelta {
    bool announce;
    RouterKeyEntry entry;
};

/// One ASPA record (RFC 8210 section 5.11, SIDROPS ASPA profile). The wire
/// identity is `customer_asn`; the providers are the cache-attested
/// provider ASNs in ascending order (the Rust side canonicalises to a
/// `BTreeSet<u32>` so wire order does not affect equality).
struct AspaEntry {
    std::uint32_t customer_asn;
    std::vector<std::uint32_t> providers;
};

/// One ASPA delta of a completed RTR sync (RFC 8210 section 5.11). Mirrors
/// `lr_bgp::rtr::client::AspaDelta`.
struct AspaDelta {
    bool announce;
    AspaEntry entry;
};

/// `ClientStep` projection - what the embedder should do after one
/// protocol step. Owns the wire bytes (`send`), the ROA deltas
/// (`roa_deltas`), the Router Key deltas (`router_key_deltas`), the
/// ASPA deltas (`aspa_deltas`) and the diagnostic log lines
/// (`logs`). All five are freed by the destructor.
class RtrClientStep {
public:
    RtrClientStep() = default;
    RtrClientStep(const RtrClientStep&) = delete;
    RtrClientStep& operator=(const RtrClientStep&) = delete;
    RtrClientStep(RtrClientStep&& other) noexcept
        : step_(other.step_), moved_(other.moved_) {
        other.step_ = lr_rtr_client_step_t{};
        other.moved_ = true;
    }
    RtrClientStep& operator=(RtrClientStep&& other) noexcept {
        if (this != &other) {
            free_if_owned();
            step_ = other.step_;
            moved_ = other.moved_;
            other.step_ = lr_rtr_client_step_t{};
            other.moved_ = true;
        }
        return *this;
    }
    ~RtrClientStep() { free_if_owned(); }

    /// True when this step completed a sync (End of Data processed).
    bool synced() const noexcept { return step_.synced != 0; }
    /// True when the transport connection should be closed.
    bool drop() const noexcept { return step_.drop != 0; }
    /// True when the last synced data exceeded its expire interval
    /// without a successful poll (section 6) - validation on it must stop.
    bool expired() const noexcept { return step_.expired != 0; }

    /// Wire bytes to transmit. Returns an empty vector when the
    /// step carries no outgoing PDU.
    std::vector<std::uint8_t> send_bytes() const {
        std::vector<std::uint8_t> out;
        if (step_.send_bytes.ptr && step_.send_bytes.len > 0) {
            out.assign(step_.send_bytes.ptr,
                       step_.send_bytes.ptr + step_.send_bytes.len);
        }
        return out;
    }
    /// Number of ROA deltas in this step (zero unless `synced`).
    std::size_t roa_delta_count() const noexcept { return step_.roa_delta_count; }
    /// Read one ROA delta by index. Out-of-bounds indices return
    /// std::nullopt (mirrors the `Option<RoaDelta>` shape the Rust
    /// API surfaces on the same index check).
    std::optional<RoaDelta> roa_delta_at(std::size_t i) const {
        if (i >= step_.roa_delta_count) return std::nullopt;
        lr_roa_delta_t d{};
        int rc = lr_rtr_client_step_roa_delta_at(&step_, i, &d);
        if (rc != 0) return std::nullopt;
        return RoaDelta{d.announce != 0, d.entry};
    }
    /// All ROA deltas as a single vector (convenience for embedders
    /// that drain the whole batch in one pass).
    std::vector<RoaDelta> roa_deltas() const {
        std::vector<RoaDelta> out;
        out.reserve(step_.roa_delta_count);
        for (std::size_t i = 0; i < step_.roa_delta_count; ++i) {
            lr_roa_delta_t d{};
            if (lr_rtr_client_step_roa_delta_at(&step_, i, &d) != 0) break;
            out.push_back(RoaDelta{d.announce != 0, d.entry});
        }
        return out;
    }

    /// Number of BGPsec Router Key deltas in this step (RFC 8210
    /// section 5.10 - zero unless `synced`, always zero for v0 caches).
    std::size_t router_key_delta_count() const noexcept {
        return step_.router_key_delta_count;
    }
    /// Read one Router Key delta by index. Out-of-bounds indices
    /// return std::nullopt. The SPKI bytes are copied into the
    /// returned `RouterKeyEntry::subject_public_key_info` vector, so
    /// the value is owned and freed on destruction - the caller does
    /// not need to track the step's lifetime past the call.
    std::optional<RouterKeyDelta> router_key_delta_at(std::size_t i) const {
        if (i >= step_.router_key_delta_count) return std::nullopt;
        lr_router_key_delta_t d{};
        int rc = lr_rtr_client_step_router_key_delta_at(&step_, i, &d);
        if (rc != 0) return std::nullopt;
        RouterKeyEntry entry{};
        std::copy(std::begin(d.entry.ski), std::end(d.entry.ski), entry.ski.begin());
        entry.asn = d.entry.asn;
        if (d.entry.subject_public_key_info && d.entry.subject_public_key_info_len > 0) {
            entry.subject_public_key_info.assign(
                d.entry.subject_public_key_info,
                d.entry.subject_public_key_info + d.entry.subject_public_key_info_len);
        }
        return RouterKeyDelta{d.announce != 0, std::move(entry)};
    }
    /// All Router Key deltas as a single vector (convenience for
    /// embedders that drain the whole batch in one pass).
    std::vector<RouterKeyDelta> router_key_deltas() const {
        std::vector<RouterKeyDelta> out;
        out.reserve(step_.router_key_delta_count);
        for (std::size_t i = 0; i < step_.router_key_delta_count; ++i) {
            auto d = router_key_delta_at(i);
            if (!d) break;
            out.push_back(std::move(*d));
        }
        return out;
    }

    /// Number of ASPA deltas in this step (RFC 8210 section 5.11 - zero
    /// unless `synced`, always zero for v0/v1 caches).
    std::size_t aspa_delta_count() const noexcept {
        return step_.aspa_delta_count;
    }
    /// Read one ASPA delta by index. Out-of-bounds indices return
    /// std::nullopt. The provider ASNs are copied into the returned
    /// `AspaEntry::providers` vector, so the value is owned and
    /// freed on destruction - the caller does not need to track the
    /// step's lifetime past the call.
    std::optional<AspaDelta> aspa_delta_at(std::size_t i) const {
        if (i >= step_.aspa_delta_count) return std::nullopt;
        lr_aspa_delta_t d{};
        int rc = lr_rtr_client_step_aspa_delta_at(&step_, i, &d);
        if (rc != 0) return std::nullopt;
        AspaEntry entry{};
        entry.customer_asn = d.entry.customer_asn;
        if (d.entry.providers && d.entry.provider_count > 0) {
            entry.providers.assign(
                d.entry.providers,
                d.entry.providers + d.entry.provider_count);
        }
        return AspaDelta{d.announce != 0, std::move(entry)};
    }
    /// All ASPA deltas as a single vector (convenience for
    /// embedders that drain the whole batch in one pass).
    std::vector<AspaDelta> aspa_deltas() const {
        std::vector<AspaDelta> out;
        out.reserve(step_.aspa_delta_count);
        for (std::size_t i = 0; i < step_.aspa_delta_count; ++i) {
            auto d = aspa_delta_at(i);
            if (!d) break;
            out.push_back(std::move(*d));
        }
        return out;
    }

    /// Number of diagnostic log lines the state machine produced.
    std::size_t log_count() const noexcept { return step_.log_count; }
    /// Read one log line by index. Returns std::nullopt on a NULL
    /// step, an out-of-bounds index, or a NULL entry inside the
    /// array (which never happens for steps produced by
    /// `poll` / `on_pdu_raw` but is defended for safety).
    std::optional<std::string> log_at(std::size_t i) const {
        if (i >= step_.log_count) return std::nullopt;
        auto n = lr_rtr_client_step_log_at(&step_, i, nullptr, 0);
        if (n == 0) return std::nullopt;
        std::string out(n, '\0');
        auto written = lr_rtr_client_step_log_at(
            &step_, i, reinterpret_cast<std::uint8_t*>(out.data()), n + 1);
        if (written == 0) return std::nullopt;
        out.resize(written);
        return out;
    }
    /// All log lines as a single vector.
    std::vector<std::string> logs() const {
        std::vector<std::string> out;
        out.reserve(step_.log_count);
        for (std::size_t i = 0; i < step_.log_count; ++i) {
            auto s = log_at(i);
            if (!s) break;
            out.push_back(std::move(*s));
        }
        return out;
    }

    /// Borrow the underlying C struct (advanced use - lifetime
    /// stays bound to this `RtrClientStep`).
    const lr_rtr_client_step_t& raw() const noexcept { return step_; }

    /// Take ownership of the underlying C struct (advanced use -
    /// the caller becomes responsible for `lr_rtr_client_step_free`).
    lr_rtr_client_step_t release() noexcept {
        auto out = step_;
        step_ = lr_rtr_client_step_t{};
        moved_ = true;
        return out;
    }

    /// Construct from a raw C struct (takes ownership). Used by
    /// `RtrClient::poll` / `RtrClient::on_pdu_raw`.
    static RtrClientStep adopt(lr_rtr_client_step_t s) {
        RtrClientStep out;
        out.step_ = s;
        out.moved_ = false;
        return out;
    }

private:
    void free_if_owned() noexcept {
        if (!moved_) {
            lr_rtr_client_step_free(&step_);
        }
        moved_ = true;
    }
    lr_rtr_client_step_t step_{};
    bool moved_ = true;  // default-constructed steps have nothing to free
};

struct RtrClientDeleter {
    void operator()(lr_rtr_client_t c) const noexcept {
        if (c) lr_rtr_client_free(c);
    }
};

/// RAII handle to one RTR client state machine (RFC 8210 sections 6-8).
class RtrClient {
public:
    RtrClient() : ptr_(lr_rtr_client_new()) {
        if (!ptr_) throw Error("lr_rtr_client_new returned null");
    }
    explicit RtrClient(lr_rtr_client_t p) : ptr_(p) {
        if (!p) throw Error("RtrClient: null handle");
    }

    lr_rtr_client_t get() const noexcept { return ptr_.get(); }
    lr_rtr_client_t release() noexcept { return ptr_.release(); }

    /// Protocol version in use (post-section 7 downgrade).
    std::uint8_t version() const noexcept {
        return lr_rtr_client_version(ptr_.get());
    }
    /// The remembered session ID, or std::nullopt until the first
    /// Cache Response (RFC 8210 section 8.2).
    std::optional<std::uint16_t> session_id() const {
        std::uint16_t v = 0;
        if (lr_rtr_client_session_id(ptr_.get(), &v) == 0) return std::nullopt;
        return v;
    }
    /// The serial of the last completed sync, or std::nullopt.
    std::optional<std::uint32_t> serial() const {
        std::uint32_t v = 0;
        if (lr_rtr_client_serial(ptr_.get(), &v) == 0) return std::nullopt;
        return v;
    }
    /// Phase name ("awaiting-reset" / "awaiting-serial" /
    /// "receiving" / "synced") for diagnostics.
    std::string phase_name() const {
        std::string out;
        out.resize(32);
        auto n = lr_rtr_client_phase_name(ptr_.get(),
                                          reinterpret_cast<std::uint8_t*>(out.data()),
                                          out.size());
        if (n > out.size()) {
            out.resize(n);
            n = lr_rtr_client_phase_name(ptr_.get(),
                                         reinterpret_cast<std::uint8_t*>(out.data()),
                                         out.size());
        }
        out.resize(n);
        return out;
    }
    /// section 6 timing intervals (refresh, retry, expire - seconds).
    std::tuple<std::uint32_t, std::uint32_t, std::uint32_t> intervals() const {
        std::uint32_t r = 0, re = 0, e = 0;
        int rc = lr_rtr_client_intervals(ptr_.get(), &r, &re, &e);
        if (rc != 0) throw Error("lr_rtr_client_intervals failed");
        return {r, re, e};
    }
    /// Override the initial section 6 intervals. The embedder calls this
    /// once at construction from its configuration; a v1+ cache
    /// replaces all three from every End-of-Data PDU (section 6).
    void set_intervals(std::uint32_t refresh,
                       std::uint32_t retry,
                       std::uint32_t expire) {
        int rc = lr_rtr_client_set_intervals(ptr_.get(), refresh, retry, expire);
        if (rc != 0) throw Error("lr_rtr_client_set_intervals failed");
    }
    /// Bytes to transmit when the transport comes up (section 8.1): a
    /// Serial Query when the client remembers an unexpired session,
    /// a Reset Query otherwise.
    std::vector<std::uint8_t> on_connect() {
        lr_bytes_t out{};
        int rc = lr_rtr_client_on_connect(ptr_.get(), &out);
        if (rc != 0) throw Error("lr_rtr_client_on_connect failed");
        std::vector<std::uint8_t> buf;
        if (out.ptr && out.len > 0) buf.assign(out.ptr, out.ptr + out.len);
        lr_bytes_free(&out);
        return buf;
    }
    /// Run the section 6 timing rules at `now_ms`. Returns the projection
    /// of "what to do next" - see `RtrClientStep`.
    RtrClientStep poll(std::uint64_t now_ms) {
        lr_rtr_client_step_t s{};
        int rc = lr_rtr_client_poll(ptr_.get(), now_ms, &s);
        if (rc != 0) throw Error("lr_rtr_client_poll failed");
        return RtrClientStep::adopt(s);
    }
    /// Decode one RTR PDU from `data` and feed it to the client (RFC 8210
    /// section 5 / section 8.2 - the receive-side entry point). Returns the
    /// same projection as `poll`.
    RtrClientStep on_pdu_raw(const std::uint8_t* data, std::size_t len, std::uint64_t now_ms) {
        lr_rtr_client_step_t s{};
        int rc = lr_rtr_client_on_pdu_raw(ptr_.get(),
                                          const_cast<std::uint8_t*>(data), len,
                                          now_ms, &s);
        if (rc != 0) throw Error("lr_rtr_client_on_pdu_raw failed");
        return RtrClientStep::adopt(s);
    }
    /// Read the authoritative ROA record set after the last
    /// completed sync, sorted for deterministic snapshots.
    std::vector<lr_roa_entry_t> snapshot() const {
        std::vector<lr_roa_entry_t> out;
        std::size_t n = lr_rtr_client_snapshot(ptr_.get(), nullptr, 0);
        if (n == 0) return out;
        out.resize(n);
        lr_rtr_client_snapshot(ptr_.get(), out.data(), n);
        return out;
    }

private:
    std::unique_ptr<OpaqueRtrClient, RtrClientDeleter> ptr_;
};

// ===========================================================================
// RIB storage - Loc-RIB / Adj-RIB-In / Adj-RIB-Out / cross-protocol mux.
//
// Mirrors the public Rust API of lr_rib::{LocRib, AdjRibIn, AdjRibOut,
// RibMux, RouteSelector} and the C ABI surface in crates/lr-ffi/src/rib.rs
// (lr_loc_rib_*, lr_adj_rib_in_*, lr_adj_rib_out_*, lr_rib_mux_*,
// lr_route_selector_*).
//
// RFC references:
//   - RFC 4271 section 9: the RIB model (Adj-RIB-In, Loc-RIB, Adj-RIB-Out).
//   - RFC 7911: Add-Path keeps more than one path per prefix in Loc-RIB.
//   - RFC 8277: labeled-unicast uses a source-prefix in the key.
// ===========================================================================

namespace detail {
struct LocRibDeleter {
    void operator()(lr_loc_rib_t p) const noexcept { if (p) lr_loc_rib_free(p); }
};
struct AdjRibInDeleter {
    void operator()(lr_adj_rib_in_t p) const noexcept { if (p) lr_adj_rib_in_free(p); }
};
struct AdjRibOutDeleter {
    void operator()(lr_adj_rib_out_t p) const noexcept { if (p) lr_adj_rib_out_free(p); }
};
struct RibMuxDeleter {
    void operator()(lr_rib_mux_t p) const noexcept { if (p) lr_rib_mux_free(p); }
};

/// Invoke a user callback from an FFI trampoline, catching every
/// exception so none ever unwinds across the C boundary (the library
/// is compiled with panic=abort; an exception through an
/// `extern "C"` frame is undefined behaviour, and a lambda that
/// throws through one of the RAII trampolines below would also free
/// a *borrowed* handle on its way out).
///
/// The first exception is latched into `pending` and every later
/// invocation is a no-op; the trampoline's caller rethrows it after
/// the FFI call returns - `rethrow_pending(pending)` is the one-line
/// tail every wrapper needs.
template <typename Invoke>
inline void guarded_callback(std::exception_ptr& pending, Invoke&& f) {
    if (pending) return;
    try {
        f();
    } catch (...) {
        pending = std::current_exception();
    }
}

/// Rethrow the exception `guarded_callback` latched, if any. Called
/// after the FFI call returns.
inline void rethrow_pending(const std::exception_ptr& pending) {
    if (pending) std::rethrow_exception(pending);
}
} // namespace detail

/// AFI / SAFI constants (mirror lr_core::nlri::NlriFamily).
inline constexpr std::uint16_t AFI_IPV4 = 1;
inline constexpr std::uint16_t AFI_IPV6 = 2;
inline constexpr std::uint8_t SAFI_UNICAST = 1;
inline constexpr std::uint8_t SAFI_MULTICAST = 2;
inline constexpr std::uint8_t SAFI_LABELED_UNICAST = 4;

/// Repr-C RouteKey mirror. The prefix is (addr, prefix_len); the
/// address slice is 4 (IPv4) or 16 (IPv6) bytes. `afi` / `safi`
/// identify the NLRI family. The optional source prefix carries the
/// RFC 8277 source-specific address.
struct RouteKey {
    std::vector<std::uint8_t> addr;
    std::uint8_t prefix_len = 0;
    std::uint16_t afi = AFI_IPV4;
    std::uint8_t safi = SAFI_UNICAST;
    std::vector<std::uint8_t> source;  // empty when has_source == 0
    std::uint8_t source_len = 0;
};

/// Repr-C RouteOrigin mirror. `protocol` is one of the Protocol
/// constants; `peer` is the per-peer session handle (0 for locally
/// originated routes).
struct RouteOrigin {
    Protocol protocol = Protocol::Bgp;
    std::uint64_t peer = 0;
};

/// Generation-based delta returned from LocRib::diff_since. Only the
/// three counts are surfaced through the C ABI today. `history_lost`
/// marks a `since_gen` older than the 16-generation history ring
/// retains: the counts describe nothing - resynchronize with a full
/// walk (`iter_best`) and take a fresh generation.
struct RibDiff {
    std::size_t added = 0;
    std::size_t modified = 0;
    std::size_t removed = 0;
    bool history_lost = false;
};

namespace detail {
/// Build a `lr_prefix_t` from a (addr, prefix_len) pair. The address
/// slice must be 4 or 16 bytes.
inline lr_prefix_t to_lr_prefix(const std::vector<std::uint8_t>& addr,
                                 std::uint8_t prefix_len) {
    if (addr.size() != 4 && addr.size() != 16) {
        throw Error("prefix address must be 4 or 16 bytes");
    }
    lr_prefix_t p{};
    std::copy(addr.begin(), addr.end(), p.addr);
    p.is_ipv6 = addr.size() == 16 ? 1 : 0;
    p.prefix_len = prefix_len;
    return p;
}

/// Build a `lr_core_prefix_t` from a (addr, prefix_len) pair. IPv4
/// addresses occupy the *last* 4 bytes of the 16-byte `octets` array
/// (the IPv4-mapped IPv6 layout the C ABI uses).
inline lr_core_prefix_t to_lr_core_prefix(const std::vector<std::uint8_t>& addr,
                                            std::uint8_t prefix_len) {
    if (addr.size() != 4 && addr.size() != 16) {
        throw Error("prefix address must be 4 or 16 bytes");
    }
    lr_core_prefix_t p{};
    if (addr.size() == 4) {
        p.addr.is_ipv6 = 0;
        for (std::size_t i = 0; i < 4; ++i) p.addr.octets[12 + i] = addr[i];
    } else {
        p.addr.is_ipv6 = 1;
        for (std::size_t i = 0; i < 16; ++i) p.addr.octets[i] = addr[i];
    }
    p.prefix_len = prefix_len;
    return p;
}

/// Build a `lr_route_key_t` from a RouteKey. The structured layout
/// matches the C header (lr_core_prefix_t prefix + uint16_t afi_safi
/// + uint8_t has_source + lr_core_prefix_t source_prefix).
inline lr_route_key_t to_lr_route_key(const RouteKey& k) {
    lr_route_key_t ck{};
    ck.prefix = to_lr_core_prefix(k.addr, k.prefix_len);
    ck.afi_safi = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(k.afi) << 8) |
        (static_cast<std::uint16_t>(k.safi) & 0xff));
    if (!k.source.empty()) {
        ck.has_source = 1;
        ck.source_prefix = to_lr_core_prefix(k.source, k.source_len);
    } else {
        ck.has_source = 0;
    }
    return ck;
}

/// Inverse of [to_lr_route_key]: materialize a Go-style `RouteKey`
/// from the C ABI's `lr_route_key_t`. Used by FFI iterators that
/// surface keys to the embedder (e.g. `AdjRibOut::advertised_keys`).
inline RouteKey from_lr_route_key(const lr_route_key_t& ck) {
    RouteKey k;
    if (ck.prefix.addr.is_ipv6 != 0) {
        k.addr.assign(ck.prefix.addr.octets, ck.prefix.addr.octets + 16);
    } else {
        // IPv4 occupies the *last* 4 bytes of the 16-byte octets array.
        k.addr.assign(ck.prefix.addr.octets + 12, ck.prefix.addr.octets + 16);
    }
    k.prefix_len = ck.prefix.prefix_len;
    k.afi = static_cast<std::uint16_t>(ck.afi_safi >> 8);
    k.safi = static_cast<std::uint8_t>(ck.afi_safi & 0xff);
    if (ck.has_source != 0) {
        if (ck.source_prefix.addr.is_ipv6 != 0) {
            k.source.assign(ck.source_prefix.addr.octets, ck.source_prefix.addr.octets + 16);
        } else {
            k.source.assign(ck.source_prefix.addr.octets + 12, ck.source_prefix.addr.octets + 16);
        }
        k.source_len = ck.source_prefix.prefix_len;
    }
    return k;
}

inline lr_route_origin_t to_lr_route_origin(const RouteOrigin& o) {
    lr_route_origin_t out{};
    out.protocol = static_cast<std::uint8_t>(o.protocol);
    out.peer = o.peer;
    return out;
}
} // namespace detail

/// RAII handle to one lr_rib::LocRib (RFC 4271 section 9.1). The Loc-RIB
/// holds the routes after import policy and best-path selection.
class LocRib {
public:
    LocRib() : ptr_(lr_loc_rib_new()) {
        if (!ptr_) throw Error(std::string("lr_loc_rib_new: ") + lr_last_error());
    }

    std::size_t size() const noexcept { return lr_loc_rib_len(ptr_.get()); }
    bool empty() const noexcept { return lr_loc_rib_is_empty(ptr_.get()) != 0; }
    /// Total number of stored paths (>= size() under RFC 7911 Add-Path).
    std::size_t paths_size() const noexcept { return lr_loc_rib_paths_len(ptr_.get()); }
    std::uint64_t generation() const noexcept { return lr_loc_rib_generation(ptr_.get()); }

    /// Install one path. The route handle is *consumed*.
    /// Returns true when the install changed the Loc-RIB.
    bool install(Route route) {
        int rc = lr_loc_rib_install(ptr_.get(), route.release());
        if (rc < 0) throw Error(std::string("lr_loc_rib_install: ") + lr_last_error());
        return rc == 1;
    }
    /// Uninstall a key. Returns true when a route was withdrawn.
    bool uninstall(const RouteKey& k) {
        lr_prefix_t prefix = detail::to_lr_prefix(k.addr, k.prefix_len);
        lr_prefix_t src{};
        lr_prefix_t* src_p = nullptr;
        if (!k.source.empty()) {
            src = detail::to_lr_prefix(k.source, k.source_len);
            src_p = &src;
        }
        int rc = lr_loc_rib_uninstall(ptr_.get(), &prefix, k.afi, k.safi, src_p);
        if (rc < 0) throw Error(std::string("lr_loc_rib_uninstall: ") + lr_last_error());
        return rc == 1;
    }
    /// Install a ranked set of paths for a key (RFC 7911 Add-Path).
    /// The handles are *consumed* - the Loc-RIB takes ownership and
    /// frees them; pass the vector by value (`std::move(paths)`).
    void install_set(const RouteKey& k, std::vector<Route> routes) {
        if (routes.empty()) throw Error("install_set: at least one route required");
        lr_route_key_t ck = detail::to_lr_route_key(k);
        std::vector<lr_route_t> handles(routes.size());
        for (std::size_t i = 0; i < routes.size(); ++i) {
            handles[i] = routes[i].get();
        }
        int rc = lr_loc_rib_install_set(ptr_.get(), &ck, handles.data(), routes.size());
        if (rc < 0) {
            // Nothing was consumed - the wrappers keep ownership.
            throw Error(std::string("lr_loc_rib_install_set: ") + lr_last_error());
        }
        // The call consumed every handle: relinquish without freeing.
        for (auto& r : routes) r.release();
    }
    /// Number of paths stored for a key (RFC 7911 Add-Path).
    std::size_t paths(const RouteKey& k) const {
        lr_route_key_t ck = detail::to_lr_route_key(k);
        return lr_loc_rib_paths(ptr_.get(), &ck);
    }
    /// True when a route is present for the given key.
    bool best_present(const RouteKey& k) const {
        lr_prefix_t prefix = detail::to_lr_prefix(k.addr, k.prefix_len);
        lr_prefix_t src{};
        lr_prefix_t* src_p = nullptr;
        if (!k.source.empty()) {
            src = detail::to_lr_prefix(k.source, k.source_len);
            src_p = &src;
        }
        return lr_loc_rib_best_present(ptr_.get(), &prefix, k.afi, k.safi, src_p) != 0;
    }
    /// Read the best path for a key. Returns a NEW Route (a copy the
    /// caller owns), or nullptr when the key is absent.
    Route best(const RouteKey& k) const {
        lr_prefix_t prefix = detail::to_lr_prefix(k.addr, k.prefix_len);
        lr_prefix_t src{};
        lr_prefix_t* src_p = nullptr;
        if (!k.source.empty()) {
            src = detail::to_lr_prefix(k.source, k.source_len);
            src_p = &src;
        }
        lr_route_t out = nullptr;
        int rc = lr_loc_rib_best(ptr_.get(), &prefix, k.afi, k.safi, src_p, &out);
        if (rc < 0) throw Error(std::string("lr_loc_rib_best: ") + lr_last_error());
        return Route(out);
    }
    /// Walk every best route in the Loc-RIB. The callback receives a
    /// *borrowed* route handle - the caller must NOT free it. An
    /// exception thrown by the callback is caught at the trampoline
    /// (it never unwinds across the C boundary), the callback is not
    /// invoked again, and the exception rethrows from this method
    /// once the FFI call returns.
    template <typename F>
    std::size_t iter_best(F&& cb) {
        struct Ctx { F* f; std::exception_ptr pending; };
        Ctx ctx{&cb, nullptr};
        auto trampoline = +[](lr_route_t route, void* user) {
            auto* c = static_cast<Ctx*>(user);
            // The handle is borrowed (the Loc-RIB owns it for the
            // walk) - no RAII wrapper, an escaping exception must not
            // free it on the way out.
            detail::guarded_callback(c->pending, [&] { (*c->f)(route); });
        };
        std::int64_t n = lr_loc_rib_iter_best(ptr_.get(), trampoline, &ctx);
        detail::rethrow_pending(ctx.pending);
        if (n < 0) throw Error(std::string("lr_loc_rib_iter_best: ") + lr_last_error());
        return static_cast<std::size_t>(n);
    }
    /// Walk every path (every multipath entry, not just the best).
    /// See `iter_best` for the borrowing contract.
    template <typename F>
    std::size_t iter_paths(F&& cb) {
        struct Ctx { F* f; std::exception_ptr pending; };
        Ctx ctx{&cb, nullptr};
        auto trampoline = +[](lr_route_t route, void* user) {
            auto* c = static_cast<Ctx*>(user);
            // Borrowed handle: no RAII wrapper (see iter_best).
            detail::guarded_callback(c->pending, [&] { (*c->f)(route); });
        };
        std::int64_t n = lr_loc_rib_iter_paths(ptr_.get(), trampoline, &ctx);
        detail::rethrow_pending(ctx.pending);
        if (n < 0) throw Error(std::string("lr_loc_rib_iter_paths: ") + lr_last_error());
        return static_cast<std::size_t>(n);
    }
    /// Walk every (RouteKey, paths) set in the Loc-RIB. The callback
    /// receives a 16-byte address buffer (IPv4 occupies the first 4
    /// bytes), the prefix length, an IPv6 flag, and the path count.
    template <typename F>
    std::size_t iter_sets(F&& cb) {
        struct Ctx { F* f; std::exception_ptr pending; };
        Ctx ctx{&cb, nullptr};
        auto trampoline = +[](std::uint8_t* prefix_out, std::uint8_t prefix_len,
                              std::uint8_t is_ipv6, std::uintptr_t path_count,
                              void* user) {
            auto* c = static_cast<Ctx*>(user);
            detail::guarded_callback(c->pending, [&] {
                std::array<std::uint8_t, 16> addr{};
                for (std::size_t i = 0; i < 16; ++i) addr[i] = prefix_out[i];
                (*c->f)(addr, prefix_len, is_ipv6 != 0,
                        static_cast<std::size_t>(path_count));
            });
        };
        std::int64_t n = lr_loc_rib_iter_sets(ptr_.get(), trampoline, &ctx);
        detail::rethrow_pending(ctx.pending);
        if (n < 0) throw Error(std::string("lr_loc_rib_iter_sets: ") + lr_last_error());
        return static_cast<std::size_t>(n);
    }
    /// Compute the diff between the Loc-RIB's current state and its
    /// state at generation `since_gen`. `history_lost` on the reply
    /// means `since_gen` fell outside the 16-generation history ring:
    /// the counts are zero, and the caller resynchronizes with a
    /// full walk (`iter_best`) instead of reading "no changes".
    RibDiff diff_since(std::uint64_t since_gen) const {
        std::uintptr_t added = 0, modified = 0, removed = 0;
        int rc = lr_loc_rib_diff_since(ptr_.get(), since_gen, &added, &modified, &removed);
        if (rc < 0) throw Error(std::string("lr_loc_rib_diff_since: ") + lr_last_error());
        return RibDiff{added, modified, removed, rc == 1};
    }

private:
    std::unique_ptr<OpaqueLocRib, detail::LocRibDeleter> ptr_;
};

/// RAII handle to one lr_rib::AdjRibIn (RFC 4271 section 9). The Adj-RIB-In
/// holds the pre-policy routes received from each peer, keyed by
/// (origin, RouteKey, path_id).
class AdjRibIn {
public:
    AdjRibIn() : ptr_(lr_adj_rib_in_new()) {
        if (!ptr_) throw Error(std::string("lr_adj_rib_in_new: ") + lr_last_error());
    }

    std::size_t size() const noexcept { return lr_adj_rib_in_len(ptr_.get()); }
    bool empty() const noexcept { return lr_adj_rib_in_is_empty(ptr_.get()) != 0; }

    /// Install one pre-policy route from `origin`. The route handle
    /// is *consumed*.
    void feed(const RouteOrigin& origin, Route route) {
        int rc = lr_adj_rib_in_feed(ptr_.get(), origin.peer,
                                     static_cast<std::int32_t>(origin.protocol),
                                     route.release());
        if (rc < 0) throw Error(std::string("lr_adj_rib_in_feed: ") + lr_last_error());
    }
    /// Withdraw one (origin, key, path_id) tuple. Returns true when
    /// a route was withdrawn.
    bool withdraw(const RouteOrigin& origin, const RouteKey& k, std::uint32_t path_id = 0) {
        lr_prefix_t prefix = detail::to_lr_prefix(k.addr, k.prefix_len);
        lr_prefix_t src{};
        lr_prefix_t* src_p = nullptr;
        if (!k.source.empty()) {
            src = detail::to_lr_prefix(k.source, k.source_len);
            src_p = &src;
        }
        int rc = lr_adj_rib_in_withdraw(ptr_.get(), origin.peer,
                                          static_cast<std::int32_t>(origin.protocol),
                                          &prefix, k.afi, k.safi, src_p, path_id);
        if (rc < 0) throw Error(std::string("lr_adj_rib_in_withdraw: ") + lr_last_error());
        return rc == 1;
    }
    /// Look up a route by (origin, key, path_id). Returns a NEW Route
    /// (a copy) or nullptr when absent.
    Route get(const RouteOrigin& origin, const RouteKey& k, std::uint32_t path_id = 0) const {
        lr_route_key_t ck = detail::to_lr_route_key(k);
        lr_route_origin_t oc = detail::to_lr_route_origin(origin);
        lr_route_t out = nullptr;
        int rc = lr_adj_rib_in_get(ptr_.get(), oc, &ck, path_id, &out);
        if (rc < 0) throw Error(std::string("lr_adj_rib_in_get: ") + lr_last_error());
        return Route(out);
    }
    /// List the origins that have a route for `key`.
    std::vector<RouteOrigin> origins_for(const RouteKey& k) const {
        lr_route_key_t ck = detail::to_lr_route_key(k);
        std::vector<lr_route_origin_t> buf(64);
        std::uintptr_t count = 0;
        int rc = lr_adj_rib_in_origins_for(ptr_.get(), &ck, buf.data(), buf.size(), &count);
        if (rc < 0) throw Error(std::string("lr_adj_rib_in_origins_for: ") + lr_last_error());
        if (count > buf.size()) {
            buf.resize(count);
            rc = lr_adj_rib_in_origins_for(ptr_.get(), &ck, buf.data(), buf.size(), &count);
            if (rc < 0) throw Error(std::string("lr_adj_rib_in_origins_for (retry): ") + lr_last_error());
        }
        std::vector<RouteOrigin> out(count);
        for (std::size_t i = 0; i < count; ++i) {
            out[i] = RouteOrigin{static_cast<Protocol>(buf[i].protocol), buf[i].peer};
        }
        return out;
    }
    /// Drop every route from every origin.
    void clear() {
        int rc = lr_adj_rib_in_clear(ptr_.get());
        if (rc < 0) throw Error(std::string("lr_adj_rib_in_clear: ") + lr_last_error());
    }
    /// Drop every route from one origin.
    void clear_for(const RouteOrigin& origin) {
        lr_route_origin_t oc = detail::to_lr_route_origin(origin);
        int rc = lr_adj_rib_in_clear_for(ptr_.get(), oc);
        if (rc < 0) throw Error(std::string("lr_adj_rib_in_clear_for: ") + lr_last_error());
    }
    /// Walk every route in the Adj-RIB-In, regardless of origin.
    /// See `LocRib::iter_best` for the borrowing contract.
    template <typename F>
    std::size_t iter_all(F&& cb) {
        struct Ctx { F* f; std::exception_ptr pending; };
        Ctx ctx{&cb, nullptr};
        auto trampoline = +[](lr_route_t route, void* user) {
            auto* c = static_cast<Ctx*>(user);
            // Borrowed handle: no RAII wrapper (see LocRib::iter_best).
            detail::guarded_callback(c->pending, [&] { (*c->f)(route); });
        };
        std::int64_t n = lr_adj_rib_in_iter_all(ptr_.get(), trampoline, &ctx);
        detail::rethrow_pending(ctx.pending);
        if (n < 0) throw Error(std::string("lr_adj_rib_in_iter_all: ") + lr_last_error());
        return static_cast<std::size_t>(n);
    }
    /// Walk every route from one origin.
    template <typename F>
    std::size_t iter_origin(const RouteOrigin& origin, F&& cb) {
        struct Ctx { F* f; std::exception_ptr pending; };
        Ctx ctx{&cb, nullptr};
        auto trampoline = +[](lr_route_t route, void* user) {
            auto* c = static_cast<Ctx*>(user);
            // Borrowed handle: no RAII wrapper (see LocRib::iter_best).
            detail::guarded_callback(c->pending, [&] { (*c->f)(route); });
        };
        std::int64_t n = lr_adj_rib_in_iter_origin(ptr_.get(), origin.peer,
                                                     static_cast<std::int32_t>(origin.protocol),
                                                     trampoline, &ctx);
        detail::rethrow_pending(ctx.pending);
        if (n < 0) throw Error(std::string("lr_adj_rib_in_iter_origin: ") + lr_last_error());
        return static_cast<std::size_t>(n);
    }

private:
    std::unique_ptr<OpaqueAdjRibIn, detail::AdjRibInDeleter> ptr_;
};

/// RAII handle to one lr_rib::AdjRibOut (RFC 4271 section 9). The Adj-RIB-Out
/// holds the routes advertised to each peer, keyed by
/// (dest, RouteKey, tx_path_id).
class AdjRibOut {
public:
    AdjRibOut() : ptr_(lr_adj_rib_out_new()) {
        if (!ptr_) throw Error(std::string("lr_adj_rib_out_new: ") + lr_last_error());
    }

    std::size_t size() const noexcept { return lr_adj_rib_out_len(ptr_.get()); }
    bool empty() const noexcept { return lr_adj_rib_out_is_empty(ptr_.get()) != 0; }

    /// Advertise one route to a destination. The route handle is
    /// *not* consumed - the Adj-RIB-Out stores a clone.
    void advertise(const RouteOrigin& dest, const Route& route, std::uint32_t tx_path_id = 0) {
        int rc = lr_adj_rib_out_advertise(ptr_.get(), dest.peer,
                                            static_cast<std::int32_t>(dest.protocol),
                                            const_cast<lr_route_t>(route.get()), tx_path_id);
        if (rc < 0) throw Error(std::string("lr_adj_rib_out_advertise: ") + lr_last_error());
    }
    /// Suppress (withdraw) one (dest, key, tx_path_id) tuple. Returns
    /// true when a route was suppressed.
    bool suppress(const RouteOrigin& dest, const RouteKey& k, std::uint32_t tx_path_id = 0) {
        lr_prefix_t prefix = detail::to_lr_prefix(k.addr, k.prefix_len);
        lr_prefix_t src{};
        lr_prefix_t* src_p = nullptr;
        if (!k.source.empty()) {
            src = detail::to_lr_prefix(k.source, k.source_len);
            src_p = &src;
        }
        int rc = lr_adj_rib_out_suppress(ptr_.get(), dest.peer,
                                            static_cast<std::int32_t>(dest.protocol),
                                            &prefix, k.afi, k.safi, src_p, tx_path_id);
        if (rc < 0) throw Error(std::string("lr_adj_rib_out_suppress: ") + lr_last_error());
        return rc == 1;
    }
    /// Read the TX path IDs advertised to `dest` for `key`.
    std::vector<std::uint32_t> tx_path_ids(const RouteOrigin& dest, const RouteKey& k) const {
        lr_route_key_t ck = detail::to_lr_route_key(k);
        lr_route_origin_t oc = detail::to_lr_route_origin(dest);
        std::vector<std::uint32_t> buf(64);
        std::uintptr_t count = 0;
        int rc = lr_adj_rib_out_tx_path_ids(ptr_.get(), oc, &ck, buf.data(), buf.size(), &count);
        if (rc < 0) throw Error(std::string("lr_adj_rib_out_tx_path_ids: ") + lr_last_error());
        if (count > buf.size()) {
            buf.resize(count);
            rc = lr_adj_rib_out_tx_path_ids(ptr_.get(), oc, &ck, buf.data(), buf.size(), &count);
            if (rc < 0) throw Error(std::string("lr_adj_rib_out_tx_path_ids (retry): ") + lr_last_error());
        }
        buf.resize(count);
        return buf;
    }
    /// Drop every advertised route. The RIB becomes empty.
    void clear() {
        int rc = lr_adj_rib_out_clear(ptr_.get());
        if (rc < 0) throw Error(std::string("lr_adj_rib_out_clear: ") + lr_last_error());
    }
    /// Drop every advertised route for one destination.
    void clear_for(const RouteOrigin& dest) {
        lr_route_origin_t oc = detail::to_lr_route_origin(dest);
        int rc = lr_adj_rib_out_clear_for(ptr_.get(), oc);
        if (rc < 0) throw Error(std::string("lr_adj_rib_out_clear_for: ") + lr_last_error());
    }
    /// Walk every route advertised to a given destination.
    /// See `LocRib::iter_best` for the borrowing contract.
    template <typename F>
    std::size_t iter_for(const RouteOrigin& dest, F&& cb) {
        struct Ctx { F* f; std::exception_ptr pending; };
        Ctx ctx{&cb, nullptr};
        auto trampoline = +[](lr_route_t route, void* user) {
            auto* c = static_cast<Ctx*>(user);
            // Borrowed handle: no RAII wrapper (see LocRib::iter_best).
            detail::guarded_callback(c->pending, [&] { (*c->f)(route); });
        };
        std::int64_t n = lr_adj_rib_out_iter_for(ptr_.get(), dest.peer,
                                                   static_cast<std::int32_t>(dest.protocol),
                                                   trampoline, &ctx);
        detail::rethrow_pending(ctx.pending);
        if (n < 0) throw Error(std::string("lr_adj_rib_out_iter_for: ") + lr_last_error());
        return static_cast<std::size_t>(n);
    }
    /// Walk every advertised (tx_path_id, route) pair for (dest, key).
    /// The callback receives the borrowed `lr_route_t` (do NOT free
    /// it; the Adj-RIB-Out owns it for the duration of the walk).
    template <typename F>
    std::size_t paths_for(const RouteOrigin& dest, const RouteKey& k, F&& cb) {
        struct Ctx { F* f; std::exception_ptr pending; };
        Ctx ctx{&cb, nullptr};
        auto trampoline = +[](std::uint32_t path_id, lr_route_t route, void* user) {
            auto* c = static_cast<Ctx*>(user);
            detail::guarded_callback(c->pending, [&] { (*c->f)(path_id, route); });
        };
        lr_route_key_t ck = detail::to_lr_route_key(k);
        lr_route_origin_t oc = detail::to_lr_route_origin(dest);
        std::int64_t n = lr_adj_rib_out_paths_for(ptr_.get(), oc, &ck,
                                                    trampoline, &ctx);
        detail::rethrow_pending(ctx.pending);
        if (n < 0) throw Error(std::string("lr_adj_rib_out_paths_for: ") + lr_last_error());
        return static_cast<std::size_t>(n);
    }
    /// Walk every (RouteKey, [tx_path_id]) pair advertised to `dest`
    /// for the given AFI/SAFI family. Returns a vector of (key, ids)
    /// pairs; both the key and the ids are materialized into C++-owned
    /// storage, so the returned vector is safe to keep.
    std::vector<std::pair<RouteKey, std::vector<std::uint32_t>>>
    advertised_keys(const RouteOrigin& dest, std::uint16_t afi, std::uint8_t safi) const {
        std::vector<std::pair<RouteKey, std::vector<std::uint32_t>>> out;
        struct Ctx { decltype(out)* v; std::exception_ptr pending; };
        Ctx ctx{&out, nullptr};
        auto trampoline = +[](const lr_route_key_t* key,
                              const std::uint32_t* path_ids,
                              std::uintptr_t count,
                              void* user) {
            auto* c = static_cast<Ctx*>(user);
            detail::guarded_callback(c->pending, [&] {
                RouteKey k = detail::from_lr_route_key(*key);
                std::vector<std::uint32_t> ids;
                if (path_ids != nullptr && count > 0) {
                    ids.assign(path_ids, path_ids + count);
                }
                c->v->emplace_back(std::move(k), std::move(ids));
            });
        };
        lr_route_origin_t oc = detail::to_lr_route_origin(dest);
        std::int64_t n = lr_adj_rib_out_advertised_keys(ptr_.get(), oc, afi, safi,
                                                         trampoline, &ctx);
        detail::rethrow_pending(ctx.pending);
        if (n < 0) throw Error(std::string("lr_adj_rib_out_advertised_keys: ") + lr_last_error());
        return out;
    }

private:
    std::unique_ptr<OpaqueAdjRibOut, detail::AdjRibOutDeleter> ptr_;
};

/// RAII handle to one lr_rib::RibMux - the cross-protocol mux (RFC
/// 4271 section 9 + the admin-distance model the daemon uses to merge BGP /
/// OSPF / Babel routes into one FIB).
class RibMux {
public:
    RibMux() : ptr_(lr_rib_mux_new()) {
        if (!ptr_) throw Error(std::string("lr_rib_mux_new: ") + lr_last_error());
    }

    std::size_t size() const noexcept { return lr_rib_mux_len(ptr_.get()); }
    bool empty() const noexcept { return lr_rib_mux_is_empty(ptr_.get()) != 0; }

    /// Install one route (the handle is *consumed*).
    void install(Route route) {
        int rc = lr_rib_mux_install(ptr_.get(), route.release());
        if (rc < 0) throw Error(std::string("lr_rib_mux_install: ") + lr_last_error());
    }
    /// Uninstall a key. Returns true when a route was withdrawn.
    bool uninstall(const RouteKey& k) {
        lr_prefix_t prefix = detail::to_lr_prefix(k.addr, k.prefix_len);
        lr_prefix_t src{};
        lr_prefix_t* src_p = nullptr;
        if (!k.source.empty()) {
            src = detail::to_lr_prefix(k.source, k.source_len);
            src_p = &src;
        }
        int rc = lr_rib_mux_uninstall(ptr_.get(), &prefix, k.afi, k.safi, src_p);
        if (rc < 0) throw Error(std::string("lr_rib_mux_uninstall: ") + lr_last_error());
        return rc == 1;
    }
    /// Read the merged route for a key. Returns a NEW Route (a copy)
    /// or nullptr when the key is absent.
    Route get(const RouteKey& k) const {
        lr_prefix_t prefix = detail::to_lr_prefix(k.addr, k.prefix_len);
        lr_prefix_t src{};
        lr_prefix_t* src_p = nullptr;
        if (!k.source.empty()) {
            src = detail::to_lr_prefix(k.source, k.source_len);
            src_p = &src;
        }
        lr_route_t out = nullptr;
        int rc = lr_rib_mux_get(ptr_.get(), &prefix, k.afi, k.safi, src_p, &out);
        if (rc < 0) throw Error(std::string("lr_rib_mux_get: ") + lr_last_error());
        return Route(out);
    }
    /// Walk every merged route in the mux. The callback receives the
    /// borrowed `lr_route_t` (do NOT free it; the mux owns it for the
    /// duration of the walk).
    template <typename F>
    std::size_t iter(F&& cb) const {
        struct Ctx { F* f; std::exception_ptr pending; };
        Ctx ctx{&cb, nullptr};
        auto trampoline = +[](lr_route_t route, void* user) {
            auto* c = static_cast<Ctx*>(user);
            detail::guarded_callback(c->pending, [&] { (*c->f)(route); });
        };
        std::int64_t n = lr_rib_mux_iter(ptr_.get(), trampoline, &ctx);
        detail::rethrow_pending(ctx.pending);
        if (n < 0) throw Error(std::string("lr_rib_mux_iter: ") + lr_last_error());
        return static_cast<std::size_t>(n);
    }

private:
    std::unique_ptr<OpaqueRibMux, detail::RibMuxDeleter> ptr_;
};

/// BIRD/FRR best-path selector (RFC 4271 section 9.1).
class RouteSelector {
public:
    /// Apply the BIRD/FRR best-path selector to a flat array of route
    /// handles. Returns the index of the winning route, or -1 when
    /// the array is empty. The handles are *not* consumed.
    static std::int64_t select(const std::vector<lr_route_t>& routes) {
        if (routes.empty()) return -1;
        return lr_route_selector_select(routes.data(), routes.size());
    }
    /// Apply the BGP-specific best-path selector (RFC 4271 section 9.1).
    static std::int64_t select_bgp(const std::vector<lr_route_t>& routes) {
        if (routes.empty()) return -1;
        return lr_route_selector_select_bgp(routes.data(), routes.size());
    }
    /// Compare two routes with the daemon's default comparator (admin
    /// distance, then metric, then age, then protocol priority).
    /// Returns -1 when `a` is preferred over `b`, 0 when they tie,
    /// 1 when `b` is preferred over `a`. The handles are *not*
    /// consumed.
    static std::int32_t compare(lr_route_t a, lr_route_t b) {
        std::int32_t rc = lr_route_selector_compare(a, b);
        if (rc < -1) {
            throw Error(std::string("lr_route_selector_compare: ") + lr_last_error());
        }
        return rc;
    }
};

// =========================================================================
// Attributes - generic ordered attribute set + apply_set_checked surface.
//
// Mirrors `crates/lr-ffi/src/attributes.rs` (lr_attributes_* C ABI) and
// `crates/lr-ffi/src/policy_chain.rs` (lr_apply_set_checked / error name).
// The Rust crate split mirrors:
//   - Attributes     - lr_core::attr::Attributes (BTreeMap by tag)
//   - apply_set_checked - lr_policy::action::apply_set_checked
//   - ApplySetError  - lr_policy::action::ApplySetError (RequiresBgpFeature)
//
// The C++ shapes follow the existing RAII pattern (unique_ptr with
// custom deleter, std::optional<T> for Rust Option<T>, throw Error on
// the LR_APPLY_SET_ERROR_UNKNOWN / NOT_WIRED discriminants).
// =========================================================================

namespace detail {
struct AttributesDeleter {
    void operator()(lr_attributes_t p) const noexcept { if (p) lr_attributes_free(p); }
};
} // namespace detail

/// SetAction discriminants (mirror LR_SET_*). The four BGP-specific
/// variants (SetLocalPref / SetMed / SetPrependAs / SetAddCommunity)
/// require the `bgp` feature on the underlying `lr-policy` crate; the
/// cross-protocol SetMetric / SetTag variants apply unconditionally.
enum class SetActionKind : std::uint8_t {
    LocalPref    = LR_SET_LOCAL_PREF,
    Med          = LR_SET_MED,
    NextHop      = LR_SET_NEXT_HOP,
    PrependAs    = LR_SET_PREPEND_AS,
    AddCommunity = LR_SET_ADD_COMMUNITY,
    Metric       = LR_SET_METRIC,
    Tag          = LR_SET_TAG,
};

/// ApplySetError discriminants (mirror LR_APPLY_SET_ERROR_*).
enum class ApplySetErrorCode : std::uint8_t {
    Ok                   = LR_APPLY_SET_ERROR_OK,
    LocalPrefNoBgp       = LR_APPLY_SET_ERROR_LOCAL_PREF_NO_BGP,
    MedNoBgp             = LR_APPLY_SET_ERROR_MED_NO_BGP,
    PrependAsNoBgp       = LR_APPLY_SET_ERROR_PREPEND_AS_NO_BGP,
    AddCommunityNoBgp    = LR_APPLY_SET_ERROR_ADD_COMMUNITY_NO_BGP,
    NotWired             = LR_APPLY_SET_ERROR_NOT_WIRED,
    Unknown              = LR_APPLY_SET_ERROR_UNKNOWN,
};

/// Look up the C ABI's name for an ApplySetError discriminant. The
/// string is stable across versions for the documented discriminants.
inline std::string apply_set_error_name(std::uint8_t code) {
    const char* ptr = lr_apply_set_error_name(code);
    if (!ptr) return std::string("unknown ApplySetError code ") + std::to_string(code);
    return std::string(ptr);
}

/// Exception raised by apply_set_checked when the action cannot be
/// applied. The `code` field carries the raw LR_APPLY_SET_ERROR_*
/// discriminant so a C++ caller can `switch` on it; the `what()` string
/// is the C ABI's name for the discriminant, matching the C / Python
/// / Go binding's diagnostic exactly.
class ApplySetError : public Error {
public:
    explicit ApplySetError(std::uint8_t code)
        : Error(apply_set_error_name(code)), code_(code) {}
    std::uint8_t code() const noexcept { return code_; }
private:
    std::uint8_t code_;
};

/// Apply a SetAction to a route via the fail-closed apply_set_checked
/// surface. Mirrors lr_policy::action::apply_set_checked.
///
/// The per-action payload shape follows the Rust SetAction variant:
///   - SetActionKind::LocalPref:    arg1 = value (u32)
///   - SetActionKind::Med:          arg1 = value (u32)
///   - SetActionKind::PrependAs:    arg1 = asn (u32)
///   - SetActionKind::AddCommunity: arg1 = asn (u32), arg2 = local (u16)
///   - SetActionKind::Metric:       arg1 = value (u32)
///   - SetActionKind::Tag:          arg1 = tag (u32)
///
/// SetActionKind::NextHop is not handled here because the variant takes
/// an IpAddr (16 bytes for IPv6) that does not fit in three u32 slots;
/// the dedicated `lr_route_set_next_hop` is the surface for that variant.
///
/// Throws `ApplySetError` when the action cannot be applied.
inline void apply_set_checked(lr_route_t route, SetActionKind kind,
                                std::uint32_t arg1 = 0,
                                std::uint32_t arg2 = 0,
                                std::uint32_t arg3 = 0) {
    std::uint8_t code = lr_apply_set_checked(route,
        static_cast<std::uint8_t>(kind), arg1, arg2, arg3);
    if (code != LR_APPLY_SET_ERROR_OK) {
        throw ApplySetError(code);
    }
}

/// RAII handle to a generic attribute set. Wraps the boxed
/// `lr_core::attr::Attributes` so a C++ embedder can build, populate
/// and read a typed-attribute container using the same surface the
/// Rust crate exposes. The container is a BTreeMap keyed by 8-bit tag
/// -- insertion replaces any existing entry for the same tag, iteration
/// order is ascending by tag.
class Attributes {
public:
    Attributes() : ptr_(lr_attributes_new()) {
        if (!ptr_) throw Error(std::string("lr_attributes_new: ") + lr_last_error());
    }

    std::size_t size() const noexcept { return lr_attributes_len(ptr_.get()); }
    bool empty() const noexcept { return lr_attributes_is_empty(ptr_.get()) != 0; }

    /// Insert / replace one attribute by tag. `value` is the raw
    /// attribute payload (an empty span inserts the tag with no
    /// payload).
    void insert(std::uint8_t tag, std::uint8_t flags, std::string_view value) {
        const std::uint8_t* ptr = value.empty() ? nullptr
            : reinterpret_cast<const std::uint8_t*>(value.data());
        int rc = lr_attributes_insert(ptr_.get(), tag, flags, ptr, value.size());
        if (rc != 0) {
            throw Error(std::string("lr_attributes_insert: ") + lr_last_error());
        }
    }

    /// Read one attribute by tag. Returns `std::nullopt` when the tag
    /// is absent; otherwise a pair `(flags, value)`.
    std::optional<std::pair<std::uint8_t, std::vector<std::uint8_t>>>
    get(std::uint8_t tag) const {
        std::uint8_t flags = 0;
        // Two-pass: discover the length, then read it.
        std::int64_t n = lr_attributes_get(ptr_.get(), tag, &flags, nullptr, 0);
        if (n < 0) return std::nullopt;
        std::vector<std::uint8_t> buf(static_cast<std::size_t>(n));
        std::int64_t got = 0;
        if (n > 0) {
            got = lr_attributes_get(ptr_.get(), tag, &flags, buf.data(), buf.size());
            if (got < 0) return std::nullopt;
            buf.resize(static_cast<std::size_t>(got));
        }
        return std::make_pair(flags, std::move(buf));
    }

    /// Read a 4-byte big-endian unsigned integer attribute. Returns 0
    /// when the tag is absent or the value is not exactly 4 bytes long
    /// -- use `get` when the distinction matters.
    std::uint32_t get_u32_be(std::uint8_t tag) const noexcept {
        return lr_attributes_get_u32_be(ptr_.get(), tag);
    }

    /// Read an 8-byte big-endian unsigned integer attribute. Returns 0
    /// when the tag is absent or the value is not exactly 8 bytes long.
    std::uint64_t get_u64_be(std::uint8_t tag) const noexcept {
        return lr_attributes_get_u64_be(ptr_.get(), tag);
    }

    /// Read a 1-byte unsigned integer attribute. Returns 0 when the
    /// tag is absent.
    std::uint8_t get_u8(std::uint8_t tag) const noexcept {
        return lr_attributes_get_u8(ptr_.get(), tag);
    }

    /// Remove one attribute by tag. Returns true when the attribute was
    /// present (and is now removed), false when it was not in the set.
    bool remove(std::uint8_t tag) {
        int rc = lr_attributes_remove(ptr_.get(), tag);
        if (rc < 0) {
            throw Error(std::string("lr_attributes_remove: ") + lr_last_error());
        }
        return rc != 0;
    }

    /// Read one attribute by index. Returns `std::nullopt` when the
    /// index is out of range; otherwise a triple `(tag, flags, value)`.
    /// Iteration order is ascending by tag (BTreeMap order).
    struct Entry {
        std::uint8_t tag;
        std::uint8_t flags;
        std::vector<std::uint8_t> value;
    };
    std::optional<Entry> at(std::size_t index) const {
        std::uint8_t tag = 0, flags = 0;
        std::int64_t n = lr_attributes_at(ptr_.get(), index, &tag, &flags, nullptr, 0);
        if (n < 0) return std::nullopt;
        std::vector<std::uint8_t> buf(static_cast<std::size_t>(n));
        std::int64_t got = 0;
        if (n > 0) {
            got = lr_attributes_at(ptr_.get(), index, &tag, &flags, buf.data(), buf.size());
            if (got < 0) return std::nullopt;
            buf.resize(static_cast<std::size_t>(got));
        }
        return Entry{tag, flags, std::move(buf)};
    }

    /// Iterate every attribute in ascending tag order. The callback is
    /// invoked once per attribute; iteration stops early when the
    /// callback returns false.
    template <typename F>
    void for_each(F&& fn) const {
        for (std::size_t i = 0; i < size(); ++i) {
            auto e = at(i);
            if (!e) break;
            if (!fn(e->tag, e->flags, e->value)) break;
        }
    }

private:
    std::unique_ptr<OpaqueAttributes, detail::AttributesDeleter> ptr_;
};

// =========================================================================
// Babel - RFC 8966 (the Babel routing protocol) + RFC 8967 (HMAC auth).
// =========================================================================

namespace detail {

struct BabelFrameDeleter {
    void operator()(OpaqueBabelFrame* p) const noexcept { lr_babel_frame_free(p); }
};
struct BabelCodecDeleter {
    void operator()(OpaqueBabelCodec* p) const noexcept { lr_babel_codec_free(p); }
};
struct BabelTlvDeleter {
    void operator()(OpaqueBabelTlv* p) const noexcept { lr_babel_tlv_free(p); }
};
struct BabelRouteKeyDeleter {
    void operator()(OpaqueBabelRouteKey* p) const noexcept { lr_babel_route_key_free(p); }
};
struct BabelRouteDeleter {
    void operator()(OpaqueBabelRoute* p) const noexcept { lr_babel_route_free(p); }
};
struct BabelRouteTableDeleter {
    void operator()(OpaqueBabelRouteTable* p) const noexcept { lr_babel_route_table_free(p); }
};
struct BabelNeighborDeleter {
    void operator()(OpaqueBabelNeighbor* p) const noexcept { lr_babel_neighbor_free(p); }
};
struct BabelMacKeyDeleter {
    void operator()(OpaqueBabelMacKey* p) const noexcept { lr_babel_mac_key_free(p); }
};
struct BabelPseudoHeaderDeleter {
    void operator()(OpaqueBabelPseudoHeader* p) const noexcept { lr_babel_pseudo_header_free(p); }
};
struct BabelPacketCounterDeleter {
    void operator()(OpaqueBabelPacketCounter* p) const noexcept { lr_babel_packet_counter_free(p); }
};
struct BabelReplayProtectionDeleter {
    void operator()(OpaqueBabelReplayProtection* p) const noexcept { lr_babel_replay_protection_free(p); }
};
struct BabelHelloDeleter {
    void operator()(OpaqueBabelHello* p) const noexcept { lr_babel_hello_free(p); }
};
struct BabelIhuDeleter {
    void operator()(OpaqueBabelIhu* p) const noexcept { lr_babel_ihu_free(p); }
};
struct BabelAckReqDeleter {
    void operator()(OpaqueBabelAckReq* p) const noexcept { lr_babel_ack_req_free(p); }
};
struct BabelAckDeleter {
    void operator()(OpaqueBabelAck* p) const noexcept { lr_babel_ack_free(p); }
};
struct BabelNextHopDeleter {
    void operator()(OpaqueBabelNextHop* p) const noexcept { lr_babel_next_hop_free(p); }
};
struct BabelRouterIdDeleter {
    void operator()(OpaqueBabelRouterId* p) const noexcept { lr_babel_router_id_free(p); }
};
struct BabelRouteRequestDeleter {
    void operator()(OpaqueBabelRouteRequest* p) const noexcept { lr_babel_route_request_free(p); }
};
struct BabelSeqnoRequestDeleter {
    void operator()(OpaqueBabelSeqnoRequest* p) const noexcept { lr_babel_seqno_request_free(p); }
};

/// Build a 16-byte address buffer with IPv4 in the last 4 bytes
/// (the IPv4-mapped IPv6 layout used by lr_babel_route_key_*_addr /
/// lr_babel_route_next_hop on the read path). For 16-byte inputs the
/// bytes are copied verbatim.
inline std::array<std::uint8_t, 16> to_babel_addr16(const std::vector<std::uint8_t>& addr) {
    std::array<std::uint8_t, 16> buf{};
    if (addr.size() == 4) {
        std::copy(addr.begin(), addr.end(), buf.begin() + 12);
    } else if (addr.size() == 16) {
        std::copy(addr.begin(), addr.end(), buf.begin());
    } else {
        throw Error("to_babel_addr16: address must be 4 or 16 bytes");
    }
    return buf;
}

/// Read the address out of a 16-byte buffer (the inverse of
/// to_babel_addr16) given the family.
inline std::vector<std::uint8_t> from_babel_addr16(const std::array<std::uint8_t, 16>& buf, bool is_v6) {
    if (is_v6) return std::vector<std::uint8_t>(buf.begin(), buf.end());
    return std::vector<std::uint8_t>(buf.begin() + 12, buf.end());
}

} // namespace detail

// ---- TLV type / AE / MAC algorithm constants (mirror lr_ffi.h) ----

namespace babel_tlv_type {
    constexpr std::uint8_t Pad1 = 0;
    constexpr std::uint8_t PadN = 1;
    constexpr std::uint8_t AckReq = 2;
    constexpr std::uint8_t Ack = 3;
    constexpr std::uint8_t Hello = 4;
    constexpr std::uint8_t Ihu = 5;
    constexpr std::uint8_t RouterID = 6;
    constexpr std::uint8_t NextHop = 7;
    constexpr std::uint8_t Update = 8;
    constexpr std::uint8_t RouteRequest = 9;
    constexpr std::uint8_t SeqnoRequest = 10;
    constexpr std::uint8_t TSpc = 11;
    constexpr std::uint8_t Hmac = 12;
} // namespace babel_tlv_type

namespace babel_ae {
    constexpr std::uint8_t Wildcard = 0;
    constexpr std::uint8_t IPv4 = 1;
    constexpr std::uint8_t IPv6 = 2;
    constexpr std::uint8_t IPv6LinkLocal = 3;
} // namespace babel_ae

namespace babel_mac {
    constexpr std::int32_t HMACSHA256 = 1;
    constexpr std::int32_t Blake2s128 = 2;
} // namespace babel_mac

/// BabelRouteKey mirrors `lr_babel::route::RouteKey` - destination
/// prefix + optional source prefix + 8-byte router identifier
/// (RFC 8966 section 3.1).
struct BabelRouteKey {
    std::vector<std::uint8_t> destination_addr;  // 4 or 16 bytes
    std::uint8_t destination_prefix_len = 0;
    std::vector<std::uint8_t> source_addr;  // empty for non-source-specific
    std::uint8_t source_prefix_len = 0;
    std::array<std::uint8_t, 8> router_id{};

    bool is_source_specific() const noexcept { return !source_addr.empty(); }
};

/// BabelRoute mirrors `lr_babel::route::BabelRoute` - the per-destination
/// route entry (RFC 8966 section 3.2).
struct BabelRoute {
    BabelRouteKey key;
    std::uint16_t seqno = 0;
    std::uint32_t metric = 0;
    std::vector<std::uint8_t> next_hop;  // 4 or 16 bytes
    bool feasible = false;
    bool installed = false;
};

// ---- TLV - RFC 8966 section 4.3 ----

/// RAII handle to a single Babel TLV.
class BabelTlv {
public:
    BabelTlv() = default;
    explicit BabelTlv(lr_babel_tlv_t p) : ptr_(p) {}

    /// Build a TLV with the given kind code and value bytes.
    static BabelTlv make(std::uint8_t kind, std::vector<std::uint8_t> value = {}) {
        lr_babel_tlv_t p = lr_babel_tlv_new(kind, value.data(), value.size());
        if (!p) throw Error(std::string("lr_babel_tlv_new: ") + lr_last_error());
        return BabelTlv(p);
    }
    /// Build a Pad1 TLV (RFC 8966 section 4.6.1).
    static BabelTlv pad1() { return BabelTlv(lr_babel_tlv_pad1()); }
    /// Build a PadN TLV (RFC 8966 section 4.6.2).
    static BabelTlv pad_n(std::size_t n) { return BabelTlv(lr_babel_tlv_pad_n(n)); }

    std::uint8_t kind() const noexcept { return lr_babel_tlv_kind(ptr_.get()); }
    std::vector<std::uint8_t> value() const {
        lr_bytes_t b{};
        int rc = lr_babel_tlv_value(ptr_.get(), &b);
        if (rc != 0) throw Error(std::string("lr_babel_tlv_value: ") + lr_last_error());
        std::vector<std::uint8_t> out;
        if (lr_bytes_len(&b) > 0) {
            const std::uint8_t* p = lr_bytes_ptr(&b);
            out.assign(p, p + lr_bytes_len(&b));
        }
        lr_bytes_free(&b);
        return out;
    }

    lr_babel_tlv_t release() noexcept { return ptr_.release(); }
    lr_babel_tlv_t get() const noexcept { return ptr_.get(); }

private:
    std::unique_ptr<OpaqueBabelTlv, detail::BabelTlvDeleter> ptr_;
};

// ---- BabelFrame - RFC 8966 section 4.1 ----

/// RAII handle to a Babel frame body.
class BabelFrame {
public:
    BabelFrame() = default;
    explicit BabelFrame(lr_babel_frame_t p) : ptr_(p) {}

    /// Build an empty frame.
    static BabelFrame empty() { return BabelFrame(lr_babel_frame_new_empty()); }
    /// Build a frame from a flat list of TLVs. The TLV handles are
    /// *consumed* - release() them before passing in - when the call
    /// succeeds; on refusal it consumes none, so every released handle
    /// is re-taken and freed here.
    static BabelFrame from_tlvs(std::vector<BabelTlv> tlvs) {
        std::vector<lr_babel_tlv_t> raw;
        raw.reserve(tlvs.size());
        for (auto& t : tlvs) raw.push_back(t.release());
        lr_babel_frame_t p = lr_babel_frame_new_from_tlvs(raw.data(), raw.size());
        if (!p) {
            for (auto h : raw) {
                BabelTlv rebound(h);
            }
            throw Error(std::string("lr_babel_frame_new_from_tlvs: ") + lr_last_error());
        }
        return BabelFrame(p);
    }
    /// Decode a raw Babel wire frame.
    static BabelFrame decode(const std::uint8_t* data, std::size_t len) {
        lr_babel_frame_t out = nullptr;
        int rc = lr_babel_decode_frame(data, len, &out);
        if (rc != 0) throw Error(std::string("lr_babel_decode_frame: ") + lr_last_error());
        if (!out) throw Error("lr_babel_decode_frame: NULL out");
        return BabelFrame(out);
    }
    static BabelFrame decode(const std::vector<std::uint8_t>& wire) {
        return decode(wire.data(), wire.size());
    }

    /// Append one TLV. The TLV handle is consumed when the call
    /// succeeds; on refusal (a NULL frame) the FFI entry point does
    /// not consume it, so the wrapper re-takes ownership and lets the
    /// deleter free it before the error leaves.
    void push(BabelTlv tlv) {
        lr_babel_tlv_t raw = tlv.release();
        std::int32_t rc = lr_babel_frame_push_tlv(ptr_.get(), raw);
        if (rc != 0) {
            BabelTlv rebound(raw);
            throw Error(std::string("lr_babel_frame_push_tlv: ") + lr_last_error());
        }
    }

    std::size_t tlv_count() const noexcept { return lr_babel_frame_tlv_count(ptr_.get()); }
    std::uint8_t tlv_type_at(std::size_t index) const {
        return lr_babel_frame_tlv_type_at(ptr_.get(), index);
    }
    std::vector<std::uint8_t> tlv_value_at(std::size_t index) const {
        std::size_t n = lr_babel_frame_tlv_value_len_at(ptr_.get(), index);
        if (n == 0) return {};
        std::vector<std::uint8_t> out(n);
        lr_babel_frame_tlv_value_at(ptr_.get(), index, out.data(), n);
        return out;
    }
    /// Encode the frame to its on-the-wire representation.
    std::vector<std::uint8_t> encode() const {
        lr_bytes_t b{};
        int rc = lr_babel_encode_frame(ptr_.get(), &b);
        if (rc != 0) throw Error(std::string("lr_babel_encode_frame: ") + lr_last_error());
        std::vector<std::uint8_t> out;
        if (lr_bytes_len(&b) > 0) {
            const std::uint8_t* p = lr_bytes_ptr(&b);
            out.assign(p, p + lr_bytes_len(&b));
        }
        lr_bytes_free(&b);
        return out;
    }

    lr_babel_frame_t get() const noexcept { return ptr_.get(); }

private:
    std::unique_ptr<OpaqueBabelFrame, detail::BabelFrameDeleter> ptr_;
};

// ---- BabelCodec - RFC 8966 section 4.3 + RFC 8967 ----

class BabelCodec {
public:
    BabelCodec() : ptr_(lr_babel_codec_new()) {
        if (!ptr_) throw Error(std::string("lr_babel_codec_new: ") + lr_last_error());
    }

    /// Decode a wire slice; returns a BabelFrame when complete, or
    /// std::nullopt when more bytes are needed.
    std::optional<BabelFrame> decode_slice(const std::uint8_t* data, std::size_t len) {
        lr_babel_frame_t out = nullptr;
        int rc = lr_babel_codec_decode_slice(ptr_.get(), data, len, &out);
        if (rc != 0) throw Error(std::string("lr_babel_codec_decode_slice: ") + lr_last_error());
        if (!out) return std::nullopt;
        return BabelFrame(out);
    }
    std::optional<BabelFrame> decode_slice(const std::vector<std::uint8_t>& wire) {
        return decode_slice(wire.data(), wire.size());
    }

    std::vector<std::uint8_t> encode_vec(const BabelFrame& f) const {
        lr_bytes_t b{};
        int rc = lr_babel_codec_encode_vec(ptr_.get(), f.get(), &b);
        if (rc != 0) throw Error(std::string("lr_babel_codec_encode_vec: ") + lr_last_error());
        std::vector<std::uint8_t> out;
        if (lr_bytes_len(&b) > 0) {
            const std::uint8_t* p = lr_bytes_ptr(&b);
            out.assign(p, p + lr_bytes_len(&b));
        }
        lr_bytes_free(&b);
        return out;
    }

private:
    std::unique_ptr<OpaqueBabelCodec, detail::BabelCodecDeleter> ptr_;
};

// ---- BabelRouteTable - RFC 8966 section 3.5 ----

/// RAII handle to a BabelRouteTable. The table tracks feasibility
/// state per destination and yields the lowest-metric feasible route
/// per destination via `best_routes_iter`.
class BabelRouteTable {
public:
    BabelRouteTable() : ptr_(lr_babel_route_table_new()) {
        if (!ptr_) throw Error(std::string("lr_babel_route_table_new: ") + lr_last_error());
    }

    std::size_t size() const noexcept { return lr_babel_route_table_len(ptr_.get()); }
    bool empty() const noexcept { return lr_babel_route_table_is_empty(ptr_.get()) != 0; }

    /// Insert a route. The route is cloned into the table.
    void insert(const BabelRoute& r) {
        auto key_h = detail_route_key_to_c(r.key);
        if (r.next_hop.size() != 4 && r.next_hop.size() != 16)
            throw Error("BabelRouteTable.insert: next_hop must be 4 or 16 bytes");
        // The C ABI's lr_babel_route_new reads the first 4 bytes for
        // IPv4 (not the IPv4-mapped IPv6 layout). Pass the raw bytes.
        std::uint8_t nh_is_v6 = (r.next_hop.size() == 16) ? 1 : 0;
        lr_babel_route_t route_h = lr_babel_route_new(
            key_h.get(), r.seqno, r.metric, nh_is_v6, r.next_hop.data(),
            r.feasible ? 1 : 0, r.installed ? 1 : 0);
        if (!route_h) throw Error(std::string("lr_babel_route_new: ") + lr_last_error());
        int rc = lr_babel_route_table_insert(ptr_.get(), route_h);
        lr_babel_route_free(route_h);
        if (rc != 0) throw Error(std::string("lr_babel_route_table_insert: ") + lr_last_error());
    }

    void withdraw(const BabelRouteKey& k) {
        auto key_h = detail_route_key_to_c(k);
        int rc = lr_babel_route_table_withdraw(ptr_.get(), key_h.get());
        if (rc != 0) throw Error(std::string("lr_babel_route_table_withdraw: ") + lr_last_error());
    }

    std::size_t expire(std::uint64_t now_ms) {
        return lr_babel_route_table_expire(ptr_.get(), now_ms);
    }

    bool contains(const BabelRouteKey& k) const {
        auto key_h = detail_route_key_to_c(k);
        return lr_babel_route_table_contains(ptr_.get(), key_h.get()) != 0;
    }

    /// Read the route stored under `k`. Returns std::nullopt when
    /// the key is not present.
    std::optional<BabelRoute> get(const BabelRouteKey& k) const {
        auto key_h = detail_route_key_to_c(k);
        lr_babel_route_t rp = lr_babel_route_table_get(ptr_.get(), key_h.get());
        if (!rp) return std::nullopt;
        return detail_route_from_c(rp);
    }

    std::size_t best_routes_count() const {
        return lr_babel_route_table_best_routes_count(ptr_.get());
    }

    /// Iterate every route in the table. The callback receives a
    /// borrowed BabelRoute snapshot copied out of the table.
    template <typename F>
    void iter_all(F&& cb) {
        struct Ctx { F* f; std::exception_ptr pending; };
        Ctx ctx{&cb, nullptr};
        auto trampoline = +[](lr_babel_route_t route, void* user) -> std::int32_t {
            auto* c = static_cast<Ctx*>(user);
            if (c->pending) return -1;
            try {
                (*c->f)(detail_route_from_c(route));
            } catch (...) {
                c->pending = std::current_exception();
                return -1;
            }
            return 0;
        };
        std::int32_t rc = lr_babel_route_table_iter(ptr_.get(), trampoline, &ctx);
        detail::rethrow_pending(ctx.pending);
        if (rc != 0) throw Error(std::string("lr_babel_route_table_iter: ") + lr_last_error());
    }
    /// Iterate the best (lowest-metric feasible) route per destination.
    template <typename F>
    void iter_best(F&& cb) {
        struct Ctx { F* f; std::exception_ptr pending; };
        Ctx ctx{&cb, nullptr};
        auto trampoline = +[](lr_babel_route_t route, void* user) -> std::int32_t {
            auto* c = static_cast<Ctx*>(user);
            if (c->pending) return -1;
            try {
                (*c->f)(detail_route_from_c(route));
            } catch (...) {
                c->pending = std::current_exception();
                return -1;
            }
            return 0;
        };
        std::int32_t rc = lr_babel_route_table_best_routes_iter(ptr_.get(), trampoline, &ctx);
        detail::rethrow_pending(ctx.pending);
        if (rc != 0) throw Error(std::string("lr_babel_route_table_best_routes_iter: ") + lr_last_error());
    }

private:
    static std::unique_ptr<OpaqueBabelRouteKey, detail::BabelRouteKeyDeleter>
    detail_route_key_to_c(const BabelRouteKey& k) {
        if (k.destination_addr.size() != 4 && k.destination_addr.size() != 16)
            throw Error("BabelRouteKey: destination address must be 4 or 16 bytes");
        auto dest16 = detail::to_babel_addr16(k.destination_addr);
        std::uint8_t dest_is_v6 = (k.destination_addr.size() == 16) ? 1 : 0;
        std::uint8_t src_present = k.is_source_specific() ? 1 : 0;
        std::uint8_t src_is_v6 = 0;
        std::array<std::uint8_t, 16> src16{};
        if (k.is_source_specific()) {
            src16 = detail::to_babel_addr16(k.source_addr);
            src_is_v6 = (k.source_addr.size() == 16) ? 1 : 0;
        }
        lr_babel_route_key_t p = lr_babel_route_key_new(
            dest_is_v6, dest16.data(), k.destination_prefix_len,
            src_present, src_is_v6,
            k.is_source_specific() ? src16.data() : nullptr,
            k.source_prefix_len, k.router_id.data());
        if (!p) throw Error(std::string("lr_babel_route_key_new: ") + lr_last_error());
        return std::unique_ptr<OpaqueBabelRouteKey, detail::BabelRouteKeyDeleter>(p);
    }

    static BabelRouteKey detail_route_key_from_c(lr_babel_route_key_t h) {
        BabelRouteKey k;
        bool is_v6 = lr_babel_route_key_destination_is_ipv6(h) != 0;
        std::array<std::uint8_t, 16> buf{};
        lr_babel_route_key_destination_addr(h, buf.data());
        k.destination_addr = detail::from_babel_addr16(buf, is_v6);
        k.destination_prefix_len = lr_babel_route_key_destination_prefix_len(h);
        if (lr_babel_route_key_source_present(h) != 0) {
            bool src_v6 = lr_babel_route_key_source_is_ipv6(h) != 0;
            std::array<std::uint8_t, 16> sbuf{};
            lr_babel_route_key_source_addr(h, sbuf.data());
            k.source_addr = detail::from_babel_addr16(sbuf, src_v6);
            k.source_prefix_len = lr_babel_route_key_source_prefix_len(h);
        }
        lr_babel_route_key_router_id(h, k.router_id.data());
        return k;
    }

    static BabelRoute detail_route_from_c(lr_babel_route_t h) {
        BabelRoute r;
        lr_babel_route_key_t key_h = lr_babel_route_borrow_key(h);
        r.key = detail_route_key_from_c(key_h);
        r.seqno = lr_babel_route_seqno(h);
        r.metric = lr_babel_route_metric(h);
        bool is_v6 = lr_babel_route_next_hop_is_ipv6(h) != 0;
        std::array<std::uint8_t, 16> buf{};
        lr_babel_route_next_hop(h, buf.data());
        r.next_hop = detail::from_babel_addr16(buf, is_v6);
        r.feasible = lr_babel_route_feasible(h) != 0;
        r.installed = lr_babel_route_installed(h) != 0;
        return r;
    }

    std::unique_ptr<OpaqueBabelRouteTable, detail::BabelRouteTableDeleter> ptr_;
};

// ---- BabelNeighbor - RFC 8966 section 3.4 ----

class BabelNeighbor {
public:
    /// Construct a neighbor at the given remote address (4 or 16 bytes).
    explicit BabelNeighbor(const std::vector<std::uint8_t>& addr, std::uint64_t now_ms = 0) {
        if (addr.size() != 4 && addr.size() != 16)
            throw Error("BabelNeighbor: address must be 4 or 16 bytes");
        const std::uint8_t* v4 = nullptr;
        const std::uint8_t* v6 = nullptr;
        if (addr.size() == 4) v4 = addr.data();
        else v6 = addr.data();
        lr_babel_neighbor_t p = lr_babel_neighbor_new(v4, v6, now_ms);
        if (!p) throw Error(std::string("lr_babel_neighbor_new: ") + lr_last_error());
        ptr_.reset(p);
    }

    void hello(std::uint16_t seqno, std::uint16_t interval_cs, std::uint64_t now_ms) {
        int rc = lr_babel_neighbor_hello(ptr_.get(), seqno, interval_cs, now_ms);
        if (rc != 0) throw Error(std::string("lr_babel_neighbor_hello: ") + lr_last_error());
    }
    void ihu(std::uint16_t rxcost, std::uint16_t interval_cs, std::uint64_t now_ms) {
        int rc = lr_babel_neighbor_ihu(ptr_.get(), rxcost, interval_cs, now_ms);
        if (rc != 0) throw Error(std::string("lr_babel_neighbor_ihu: ") + lr_last_error());
    }
    std::uint32_t rtt_us(std::uint64_t now_ms) const {
        return lr_babel_neighbor_rtt_us(ptr_.get(), now_ms);
    }
    bool rtt_valid(std::uint64_t now_ms) const {
        return lr_babel_neighbor_rtt_valid(ptr_.get(), now_ms) != 0;
    }

private:
    std::unique_ptr<OpaqueBabelNeighbor, detail::BabelNeighborDeleter> ptr_;
};

// ---- MacKey - RFC 8967 section 2.1 ----

class BabelMacKey {
public:
    BabelMacKey(std::int32_t algorithm, std::vector<std::uint8_t> secret) {
        lr_babel_mac_key_t p = lr_babel_mac_key_new(algorithm, secret.data(), secret.size());
        if (!p) throw Error(std::string("lr_babel_mac_key_new: ") + lr_last_error());
        ptr_.reset(p);
    }
    static BabelMacKey hmac_sha256(std::vector<std::uint8_t> secret) {
        lr_babel_mac_key_t p = lr_babel_mac_key_hmac_sha256(secret.data(), secret.size());
        if (!p) throw Error(std::string("lr_babel_mac_key_hmac_sha256: ") + lr_last_error());
        return BabelMacKey(p);
    }
    static BabelMacKey blake2s128(std::vector<std::uint8_t> secret) {
        lr_babel_mac_key_t p = lr_babel_mac_key_blake2s128(secret.data(), secret.size());
        if (!p) throw Error(std::string("lr_babel_mac_key_blake2s128: ") + lr_last_error());
        return BabelMacKey(p);
    }

    std::int32_t algorithm() const noexcept { return lr_babel_mac_key_algorithm(ptr_.get()); }
    std::size_t digest_len() const noexcept { return lr_babel_mac_key_digest_len(ptr_.get()); }
    std::size_t secret_len() const noexcept { return lr_babel_mac_key_secret_len(ptr_.get()); }
    std::vector<std::uint8_t> secret() const {
        std::size_t n = secret_len();
        if (n == 0) return {};
        std::vector<std::uint8_t> out(n);
        lr_babel_mac_key_secret_copy(ptr_.get(), out.data(), n);
        return out;
    }

    lr_babel_mac_key_t get() const noexcept { return ptr_.get(); }

private:
    explicit BabelMacKey(lr_babel_mac_key_t p) : ptr_(p) {}
    std::unique_ptr<OpaqueBabelMacKey, detail::BabelMacKeyDeleter> ptr_;
};

// ---- PseudoHeader - RFC 8967 section 4.2 ----

class BabelPseudoHeader {
public:
    static BabelPseudoHeader v4(const std::array<std::uint8_t, 4>& src,
                                std::uint16_t src_port,
                                const std::array<std::uint8_t, 4>& dst,
                                std::uint16_t dst_port) {
        lr_babel_pseudo_header_t p = lr_babel_pseudo_header_new_v4(
            src.data(), src_port, dst.data(), dst_port);
        if (!p) throw Error(std::string("lr_babel_pseudo_header_new_v4: ") + lr_last_error());
        return BabelPseudoHeader(p);
    }
    static BabelPseudoHeader v6(const std::array<std::uint8_t, 16>& src,
                                std::uint16_t src_port,
                                const std::array<std::uint8_t, 16>& dst,
                                std::uint16_t dst_port) {
        lr_babel_pseudo_header_t p = lr_babel_pseudo_header_new_v6(
            src.data(), src_port, dst.data(), dst_port);
        if (!p) throw Error(std::string("lr_babel_pseudo_header_new_v6: ") + lr_last_error());
        return BabelPseudoHeader(p);
    }

    std::vector<std::uint8_t> encode() const {
        lr_bytes_t b{};
        int rc = lr_babel_pseudo_header_encode(ptr_.get(), &b);
        if (rc != 0) throw Error(std::string("lr_babel_pseudo_header_encode: ") + lr_last_error());
        std::vector<std::uint8_t> out;
        if (lr_bytes_len(&b) > 0) {
            const std::uint8_t* p = lr_bytes_ptr(&b);
            out.assign(p, p + lr_bytes_len(&b));
        }
        lr_bytes_free(&b);
        return out;
    }

    lr_babel_pseudo_header_t get() const noexcept { return ptr_.get(); }

private:
    explicit BabelPseudoHeader(lr_babel_pseudo_header_t p) : ptr_(p) {}
    std::unique_ptr<OpaqueBabelPseudoHeader, detail::BabelPseudoHeaderDeleter> ptr_;
};

// ---- PacketCounter - RFC 8967 section 3.2 ----

class BabelPacketCounter {
public:
    BabelPacketCounter(std::vector<std::uint8_t> index, std::uint32_t initial) {
        lr_babel_packet_counter_t p = lr_babel_packet_counter_new(
            index.data(), index.size(), initial);
        if (!p) throw Error(std::string("lr_babel_packet_counter_new: ") + lr_last_error());
        ptr_.reset(p);
    }

    std::uint32_t counter() const noexcept {
        return lr_babel_packet_counter_peek_counter(ptr_.get());
    }
    std::size_t index_len() const noexcept {
        return lr_babel_packet_counter_peek_index_len(ptr_.get());
    }
    std::vector<std::uint8_t> index() const {
        std::size_t n = index_len();
        if (n == 0) return {};
        std::vector<std::uint8_t> out(n);
        lr_babel_packet_counter_peek_index_copy(ptr_.get(), out.data(), n);
        return out;
    }

private:
    std::unique_ptr<OpaqueBabelPacketCounter, detail::BabelPacketCounterDeleter> ptr_;
};

// ---- ReplayProtection - RFC 8967 section 3.3 ----

class BabelReplayProtection {
public:
    BabelReplayProtection() : ptr_(lr_babel_replay_protection_new()) {
        if (!ptr_) throw Error(std::string("lr_babel_replay_protection_new: ") + lr_last_error());
    }
    /// Accept a packet; returns true when (index, counter) is strictly
    /// greater than the previously-accepted counter for this index.
    bool accept(const std::vector<std::uint8_t>& index, std::uint32_t counter) {
        std::int32_t rc = lr_babel_replay_protection_accept(
            ptr_.get(), index.data(), index.size(), counter);
        if (rc < 0) throw Error(std::string("lr_babel_replay_protection_accept: ") + lr_last_error());
        return rc != 0;
    }

private:
    std::unique_ptr<OpaqueBabelReplayProtection, detail::BabelReplayProtectionDeleter> ptr_;
};

// ---- Message constructors - RFC 8966 section 4.6 ----

class BabelHello {
public:
    BabelHello(std::uint16_t seqno, std::uint16_t interval_cs)
        : ptr_(lr_babel_hello_new(seqno, interval_cs)) {
        if (!ptr_) throw Error(std::string("lr_babel_hello_new: ") + lr_last_error());
    }
    void set_unicast(bool on) {
        int rc = lr_babel_hello_set_unicast(ptr_.get(), on ? 1 : 0);
        if (rc != 0) throw Error(std::string("lr_babel_hello_set_unicast: ") + lr_last_error());
    }
    std::uint16_t seqno() const noexcept { return lr_babel_hello_seqno(ptr_.get()); }
    std::uint16_t interval_cs() const noexcept { return lr_babel_hello_interval_cs(ptr_.get()); }
    std::uint16_t flags() const noexcept { return lr_babel_hello_flags(ptr_.get()); }
    std::optional<std::uint32_t> timestamp() const {
        std::uint8_t present = 0;
        std::uint32_t out = 0;
        int rc = lr_babel_hello_timestamp(ptr_.get(), &present, &out);
        if (rc < 0 || present == 0) return std::nullopt;
        return out;
    }
    std::vector<std::uint8_t> encode() const {
        lr_bytes_t b{};
        int rc = lr_babel_hello_encode(ptr_.get(), &b);
        if (rc != 0) throw Error(std::string("lr_babel_hello_encode: ") + lr_last_error());
        std::vector<std::uint8_t> out;
        if (lr_bytes_len(&b) > 0) {
            const std::uint8_t* p = lr_bytes_ptr(&b);
            out.assign(p, p + lr_bytes_len(&b));
        }
        lr_bytes_free(&b);
        return out;
    }

private:
    std::unique_ptr<OpaqueBabelHello, detail::BabelHelloDeleter> ptr_;
};

class BabelIhu {
public:
    BabelIhu(std::uint16_t rxcost, std::uint16_t interval_cs)
        : ptr_(lr_babel_ihu_new(rxcost, interval_cs)) {
        if (!ptr_) throw Error(std::string("lr_babel_ihu_new: ") + lr_last_error());
    }
    std::uint8_t ae() const noexcept { return lr_babel_ihu_ae(ptr_.get()); }
    std::uint16_t rxcost() const noexcept { return lr_babel_ihu_rxcost(ptr_.get()); }
    std::uint16_t interval_cs() const noexcept { return lr_babel_ihu_interval_cs(ptr_.get()); }
    std::vector<std::uint8_t> encode() const {
        lr_bytes_t b{};
        int rc = lr_babel_ihu_encode(ptr_.get(), &b);
        if (rc != 0) throw Error(std::string("lr_babel_ihu_encode: ") + lr_last_error());
        std::vector<std::uint8_t> out;
        if (lr_bytes_len(&b) > 0) {
            const std::uint8_t* p = lr_bytes_ptr(&b);
            out.assign(p, p + lr_bytes_len(&b));
        }
        lr_bytes_free(&b);
        return out;
    }

private:
    std::unique_ptr<OpaqueBabelIhu, detail::BabelIhuDeleter> ptr_;
};

class BabelAckReq {
public:
    BabelAckReq(std::uint16_t nonce, std::uint16_t interval_cs)
        : ptr_(lr_babel_ack_req_new(nonce, interval_cs)) {
        if (!ptr_) throw Error(std::string("lr_babel_ack_req_new: ") + lr_last_error());
    }
    std::uint16_t nonce() const noexcept { return lr_babel_ack_req_nonce(ptr_.get()); }
    std::uint16_t interval_cs() const noexcept { return lr_babel_ack_req_interval_cs(ptr_.get()); }

private:
    std::unique_ptr<OpaqueBabelAckReq, detail::BabelAckReqDeleter> ptr_;
};

class BabelAck {
public:
    explicit BabelAck(std::uint16_t opaque)
        : ptr_(lr_babel_ack_new(opaque)) {
        if (!ptr_) throw Error(std::string("lr_babel_ack_new: ") + lr_last_error());
    }
    std::uint16_t opaque() const noexcept { return lr_babel_ack_opaque(ptr_.get()); }
    std::vector<std::uint8_t> encode() const {
        lr_bytes_t b{};
        int rc = lr_babel_ack_encode(ptr_.get(), &b);
        if (rc != 0) throw Error(std::string("lr_babel_ack_encode: ") + lr_last_error());
        std::vector<std::uint8_t> out;
        if (lr_bytes_len(&b) > 0) {
            const std::uint8_t* p = lr_bytes_ptr(&b);
            out.assign(p, p + lr_bytes_len(&b));
        }
        lr_bytes_free(&b);
        return out;
    }

private:
    std::unique_ptr<OpaqueBabelAck, detail::BabelAckDeleter> ptr_;
};

class BabelNextHop {
public:
    explicit BabelNextHop(const std::vector<std::uint8_t>& addr) {
        if (addr.size() == 4) {
            ptr_.reset(lr_babel_next_hop_new_v4(addr.data()));
        } else if (addr.size() == 16) {
            ptr_.reset(lr_babel_next_hop_new_v6(addr.data()));
        } else {
            throw Error("BabelNextHop: address must be 4 or 16 bytes");
        }
        if (!ptr_) throw Error(std::string("lr_babel_next_hop_new_*: ") + lr_last_error());
    }
    std::uint8_t ae() const noexcept { return lr_babel_next_hop_ae(ptr_.get()); }
    std::vector<std::uint8_t> address() const {
        std::array<std::uint8_t, 16> buf{};
        std::size_t n = lr_babel_next_hop_address(ptr_.get(), buf.data(), buf.size());
        if (n == 0) return {};
        return std::vector<std::uint8_t>(buf.begin(), buf.begin() + n);
    }
    std::vector<std::uint8_t> encode() const {
        lr_bytes_t b{};
        int rc = lr_babel_next_hop_encode(ptr_.get(), &b);
        if (rc != 0) throw Error(std::string("lr_babel_next_hop_encode: ") + lr_last_error());
        std::vector<std::uint8_t> out;
        if (lr_bytes_len(&b) > 0) {
            const std::uint8_t* p = lr_bytes_ptr(&b);
            out.assign(p, p + lr_bytes_len(&b));
        }
        lr_bytes_free(&b);
        return out;
    }

private:
    std::unique_ptr<OpaqueBabelNextHop, detail::BabelNextHopDeleter> ptr_;
};

class BabelRouterId {
public:
    explicit BabelRouterId(const std::array<std::uint8_t, 8>& router_id) {
        lr_babel_router_id_t p = lr_babel_router_id_new(router_id.data());
        if (!p) throw Error(std::string("lr_babel_router_id_new: ") + lr_last_error());
        ptr_.reset(p);
    }
    std::array<std::uint8_t, 8> bytes() const {
        // The C ABI copies the 8-byte Router-ID proper (the two
        // reserved octets of the RFC 8966 wire form are not part of
        // the contract).
        std::array<std::uint8_t, 8> out{};
        int rc = lr_babel_router_id_bytes(ptr_.get(), out.data());
        if (rc != 0) throw Error(std::string("lr_babel_router_id_bytes: ") + lr_last_error());
        return out;
    }

private:
    std::unique_ptr<OpaqueBabelRouterId, detail::BabelRouterIdDeleter> ptr_;
};

class BabelRouteRequest {
public:
    static BabelRouteRequest wildcard() {
        return BabelRouteRequest(lr_babel_route_request_new_wildcard());
    }

private:
    explicit BabelRouteRequest(lr_babel_route_request_t p) {
        if (!p) throw Error(std::string("lr_babel_route_request_new_wildcard: ") + lr_last_error());
        ptr_.reset(p);
    }
    std::unique_ptr<OpaqueBabelRouteRequest, detail::BabelRouteRequestDeleter> ptr_;
};

class BabelSeqnoRequest {
public:
    BabelSeqnoRequest(const std::vector<std::uint8_t>& prefix, std::uint8_t prefix_len,
                      std::uint16_t seqno, const std::array<std::uint8_t, 8>& router_id,
                      std::uint8_t hop_count = 255) {
        if (prefix.size() != 4 && prefix.size() != 16)
            throw Error("BabelSeqnoRequest: prefix must be 4 or 16 bytes");
        const std::uint8_t* v4 = nullptr;
        const std::uint8_t* v6 = nullptr;
        if (prefix.size() == 4) v4 = prefix.data();
        else v6 = prefix.data();
        lr_babel_seqno_request_t p = lr_babel_seqno_request_new(
            v4, v6, prefix_len, seqno, router_id.data(), hop_count);
        if (!p) throw Error(std::string("lr_babel_seqno_request_new: ") + lr_last_error());
        ptr_.reset(p);
    }

private:
    std::unique_ptr<OpaqueBabelSeqnoRequest, detail::BabelSeqnoRequestDeleter> ptr_;
};

// ---- Free function helpers - metric helpers
// (RFC 8966 section A.2.4 / section 3.1 / section 3.2.2) ----

/// RTT-based extra link cost (RFC 8966 section A.2.4, BABEL-RTT).
inline std::uint16_t babel_rtt_penalty(std::uint32_t rtt_us, std::uint32_t rtt_min_us,
                                       std::uint32_t rtt_max_us, std::uint16_t max_penalty) {
    return lr_babel_rtt_penalty(rtt_us, rtt_min_us, rtt_max_us, max_penalty);
}
/// Sum a list of per-link metric values (RFC 8966 section 3.1).
inline std::uint32_t babel_route_metric_sum(const std::vector<std::uint32_t>& link_metrics) {
    if (link_metrics.empty()) return 0;
    return lr_babel_route_metric_sum(link_metrics.data(), link_metrics.size());
}
/// Feasibility condition (RFC 8966 section 3.2.2).
inline bool babel_feasible(std::uint16_t route_seqno, std::uint32_t route_metric,
                           std::uint16_t feasible_seqno, std::uint32_t feasible_metric) {
    return lr_babel_feasible(route_seqno, route_metric,
                              feasible_seqno, feasible_metric) != 0;
}

// =========================================================================
// BGP Path Attributes - RFC 4271 section 5.1 PathAttributes container.
//
// Mirrors `crates/lr-ffi/src/bgp_path.rs` (lr_bgp_path_attrs_* C ABI)
// plus the minimal lr_bgp_large_community / lr_bgp_as_path helpers
// required to construct / free the handles the readers return. The
// full lr_bgp_as_path_* (21 entry points) and lr_bgp_large_community
// encode/decode set entry points are a separate follow-up commit.
//
// The C++ shapes follow the existing RAII pattern (unique_ptr with
// custom deleter, std::optional<T> for Rust Option<T>, throw Error on
// FFI errors). The IANA attribute type codes mirror `lr_bgp::path::AttrType`
// as a scoped enum so a C++ caller can write BgpAttrType::LocalPref
// instead of the bare u8.
// =========================================================================

namespace detail {
struct BgpPathAttrsDeleter {
    void operator()(lr_bgp_path_attrs_t p) const noexcept {
        if (p) lr_bgp_path_attrs_free(p);
    }
};
struct BgpLargeCommunityDeleter {
    void operator()(lr_bgp_large_community_t p) const noexcept {
        if (p) lr_bgp_large_community_free(p);
    }
};
struct BgpAsPathDeleter {
    void operator()(lr_bgp_as_path_t p) const noexcept {
        if (p) lr_bgp_as_path_free(p);
    }
};
} // namespace detail

/// RAII handle to a boxed PathAttributes set (RFC 4271 section 5.1).
using BgpPathAttrsHandle = std::unique_ptr<OpaqueBgpPathAttrs, detail::BgpPathAttrsDeleter>;
/// RAII handle to one RFC 8097 Large Community (three 32-bit fields).
using BgpLargeCommunityHandle = std::unique_ptr<OpaqueBgpLargeCommunity, detail::BgpLargeCommunityDeleter>;
/// RAII handle to an opaque AS_PATH. The full BgpAsPath surface (decode
/// / encode / prepend / segment iteration / loop-check) is a separate
/// follow-up commit; this RAII wrapper only owns the handle's lifetime.
using BgpAsPathHandle = std::unique_ptr<OpaqueBgpAsPath, detail::BgpAsPathDeleter>;

/// IANA BGP path attribute type codes (RFC 4271 section 5.1 + extensions).
/// Mirrors `lr_bgp::path::AttrType` so a C++ caller can drive
/// `bgp_path_attrs_get` / `bgp_path_attrs_remove` / `bgp_path_attrs_at`
/// with the same constants the C ABI and the Rust crate use.
enum class BgpAttrType : std::uint8_t {
    Origin            = 1,
    AsPath            = 2,
    NextHop           = 3,
    MultiExitDisc     = 4,
    LocalPref         = 5,
    AtomicAggregate   = 6,
    Aggregator        = 7,
    Communities       = 8,
    OriginatorId      = 9,
    ClusterList       = 10,
    MpReachNlri       = 14,
    MpUnreachNlri     = 15,
    ExtendedCommunities = 16,
    As4Path           = 17,
    PmsiTunnel        = 22,
    Aigp              = 26,
    LargeCommunities  = 32,
    Otc               = 35,
    // librouting-private tags - never transmitted on the wire;
    // used by the Loc-RIB / policy DSL to carry metadata the
    // best-path selector reads.
    LrOspfMetric2     = 253,
    LrOspfRouterId    = 252,
    LrBabelRouterId   = 250,
    LrBabelSeqno      = 249,
    LrIgpMetric       = 246,
    LrPeerSourceAddress = 245,
    LrMplsLabelStack  = 255,
};

/// NEXT_HOP / MP_REACH_NLRI next-hop kind values (lr_bgp_next_hop_t::kind).
/// The kind value mirrors the C ABI's `kind` field for both the legacy
/// `NEXT_HOP` attribute and the `MP_REACH_NLRI` next-hop. The two extra
/// variants below (`V6LinkLocal`, `V6GlobalLinkLocal`) are reachable
/// only through `MP_REACH_NLRI` (`update_mp_reach_next_hop`); the
/// legacy `NEXT_HOP` is always V4 / V6 / V4-over-V6.
enum class BgpNextHopKind : std::uint8_t {
    V4              = 0,
    V6              = 1,  // RFC 2545 V6Global (16-byte next-hop).
    V4OverV6        = 2,  // RFC 5549 IPv4-over-IPv6.
    V6LinkLocal     = 3,  // RFC 2545 section 2 link-local only (16 bytes).
    // RFC 2545 section 2 global + link-local (32 bytes).
    V6GlobalLinkLocal = 4,
};

/// ORIGIN attribute values (RFC 4271 section 5.1.1).
enum class BgpOrigin : std::uint8_t {
    Igp         = 0,
    Egp         = 1,
    Incomplete  = 2,
};

/// One IPv4/IPv6 next-hop value (RFC 4271 section 5.1.3 / RFC 4760 section 3 /
/// RFC 5549 IPv4-over-IPv6). `addr` is always 16 bytes - the first
/// 4 bytes are used when `kind == BgpNextHopKind::V4`. `present` is
/// `true` when the attribute is set on the underlying PathAttributes.
struct BgpNextHop {
    std::array<std::uint8_t, 16> addr{};
    BgpNextHopKind kind{BgpNextHopKind::V4};
    bool present{false};

    /// Return the next-hop as a 4-byte IPv4 array (when V4 / V4-over-V6)
    /// or a 16-byte IPv6 array (when V6). Returns `std::nullopt` when
    /// the attribute is absent.
    std::optional<std::array<std::uint8_t, 16>> ip_bytes() const {
        if (!present) return std::nullopt;
        return addr;
    }
};

/// Construct an empty BgpPathAttrs set. Throws `Error` on allocation
/// failure.
inline BgpPathAttrsHandle make_bgp_path_attrs() {
    auto p = lr_bgp_path_attrs_new();
    if (!p) throw Error("lr_bgp_path_attrs_new returned null");
    return BgpPathAttrsHandle(p);
}

/// Number of typed attribute readers wired on this set (the
/// `PathAttributes::len` counter - distinct from `count`, which is
/// the raw attribute count including unknown / unparsed entries).
inline std::size_t bgp_path_attrs_len(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_len(a.get());
}

/// True when no typed attribute is set. A non-typed-attr set may
/// still have a non-zero `bgp_path_attrs_count`.
inline bool bgp_path_attrs_is_empty(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_is_empty(a.get()) != 0;
}

/// Raw attribute count - the number of entries in the underlying
/// ordered map, including unknown / unparsed attributes the typed
/// readers do not surface.
inline std::size_t bgp_path_attrs_count(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_count(a.get());
}

/// Read the attribute at `index` in insertion order. Returns
/// `std::nullopt` when out of range.
inline std::optional<PathAttr> bgp_path_attrs_at(const BgpPathAttrsHandle& a,
                                                 std::size_t index) {
    std::uint8_t flags = 0;
    std::uint8_t ty = 0;
    auto b = std::make_unique<lr_bytes_t>();
    std::uint8_t present = lr_bgp_path_attrs_at(a.get(), index,
                                                &flags, &ty, b.get());
    if (!present) return std::nullopt;
    PathAttr out;
    out.flags = flags;
    out.attr_type = ty;
    out.value = to_vec(Bytes(b.release()));
    return out;
}

/// Read the attribute with IANA type code `ty`. Returns
/// `std::nullopt` when absent.
inline std::optional<PathAttr> bgp_path_attrs_get(const BgpPathAttrsHandle& a,
                                                  BgpAttrType ty) {
    std::uint8_t flags = 0;
    std::uint8_t out_ty = 0;
    auto b = std::make_unique<lr_bytes_t>();
    std::uint8_t present = lr_bgp_path_attrs_get(a.get(),
        static_cast<std::uint8_t>(ty), &flags, &out_ty, b.get());
    if (!present) return std::nullopt;
    PathAttr out;
    out.flags = flags;
    out.attr_type = out_ty;
    out.value = to_vec(Bytes(b.release()));
    return out;
}

/// Remove the attribute with IANA type code `ty`. Returns `true`
/// when the attribute was present (and is now gone), `false` when
/// it was absent.
inline bool bgp_path_attrs_remove(const BgpPathAttrsHandle& a, BgpAttrType ty) {
    return lr_bgp_path_attrs_remove(a.get(), static_cast<std::uint8_t>(ty)) != 0;
}

/// Insert a raw attribute `value` with the given `flags` and `ty`
/// (IANA code). Throws `Error` on FFI errors.
inline void bgp_path_attrs_insert_raw(const BgpPathAttrsHandle& a,
                                      std::uint8_t flags, BgpAttrType ty,
                                      const std::vector<std::uint8_t>& value) {
    check_rc(lr_bgp_path_attrs_insert_raw(a.get(), flags,
        static_cast<std::uint8_t>(ty),
        value.empty() ? nullptr : value.data(), value.size()),
        "lr_bgp_path_attrs_insert_raw");
}

// ---- RFC 4271 section 5.1 - well-known mandatory + discretionary ----

/// Read the ORIGIN attribute (RFC 4271 section 5.1.1). Returns `std::nullopt`
/// when absent.
inline std::optional<BgpOrigin> bgp_path_attrs_origin(const BgpPathAttrsHandle& a) {
    std::uint8_t out = 0;
    if (lr_bgp_path_attrs_origin(a.get(), &out))
        return static_cast<BgpOrigin>(out);
    return std::nullopt;
}

/// Read the MULTI_EXIT_DISC attribute (RFC 4271 section 5.1.4).
inline std::optional<std::uint32_t> bgp_path_attrs_med(const BgpPathAttrsHandle& a) {
    std::uint32_t out = 0;
    if (lr_bgp_path_attrs_med(a.get(), &out)) return out;
    return std::nullopt;
}

/// Read the LOCAL_PREF attribute (RFC 4271 section 5.1.5).
inline std::optional<std::uint32_t> bgp_path_attrs_local_pref(const BgpPathAttrsHandle& a) {
    std::uint32_t out = 0;
    if (lr_bgp_path_attrs_local_pref(a.get(), &out)) return out;
    return std::nullopt;
}

/// Set the LOCAL_PREF attribute (RFC 4271 section 5.1.5). Throws on FFI error.
inline void bgp_path_attrs_set_local_pref(const BgpPathAttrsHandle& a,
                                           std::uint32_t value) {
    check_rc(lr_bgp_path_attrs_set_local_pref(a.get(), value),
             "lr_bgp_path_attrs_set_local_pref");
}

/// True when the ATOMIC_AGGREGATE attribute is present (RFC 4271 section
/// 5.1.6).
inline bool bgp_path_attrs_atomic_aggregate(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_atomic_aggregate(a.get()) != 0;
}

/// Read the AGGREGATOR attribute (RFC 4271 section 5.1.7). Returns
/// `(asn, speaker)` or `std::nullopt` when absent.
inline std::optional<std::pair<std::uint32_t, std::uint32_t>>
bgp_path_attrs_aggregator(const BgpPathAttrsHandle& a) {
    std::uint32_t asn = 0, spk = 0;
    if (lr_bgp_path_attrs_aggregator(a.get(), &asn, &spk))
        return std::make_pair(asn, spk);
    return std::nullopt;
}

/// Read the NEXT_HOP attribute (RFC 4271 section 5.1.3). The returned
/// BgpNextHop carries `present=false` when the attribute is absent.
inline BgpNextHop bgp_path_attrs_next_hop(const BgpPathAttrsHandle& a) {
    lr_bgp_next_hop_t c{};
    if (!lr_bgp_path_attrs_next_hop(a.get(), &c)) {
        return BgpNextHop{};
    }
    BgpNextHop out;
    out.kind = static_cast<BgpNextHopKind>(c.kind);
    out.present = c.present != 0;
    std::memcpy(out.addr.data(), c.addr, 16);
    return out;
}

/// MP_REACH_NLRI next-hop on a `BgpMessage` (RFC 4760 section 3 + RFC 5549 +
/// RFC 2545 link-local form). Declared alongside the message-level
/// readers in the early UPDATE section but defined here because it
/// returns `BgpNextHop`. `kind = BgpNextHopKind::V6GlobalLinkLocal`
/// exposes only the global half in `addr`; the link-local half is
/// dropped (matches the `bgp_path_attrs_mp_reach` behaviour - embedders
/// that need both halves read the raw attribute bytes via
/// `update_attr_at` for the MP_REACH_NLRI index).
inline BgpNextHop update_mp_reach_next_hop(const BgpMessage& m) {
    lr_bgp_next_hop_t c{};
    check_rc(lr_bgp_message_update_mp_reach_next_hop(m.get(), &c),
             "lr_bgp_message_update_mp_reach_next_hop");
    BgpNextHop out;
    out.kind = static_cast<BgpNextHopKind>(c.kind);
    out.present = c.present != 0;
    std::memcpy(out.addr.data(), c.addr, 16);
    return out;
}

// ---- RFC 4271 section 5.1.2 + RFC 6793 - AS_PATH ----

/// Read the AS_PATH attribute (RFC 4271 section 5.1.2). Returns a RAII
/// handle (caller frees via scope exit) or `nullptr` when absent.
inline BgpAsPathHandle bgp_path_attrs_as_path(const BgpPathAttrsHandle& a) {
    return BgpAsPathHandle(lr_bgp_path_attrs_as_path(a.get()));
}

/// Read the AS_PATH attribute in the explicit 2-byte or 4-byte AS
/// form (RFC 6793 section 4 - when `asn4` is true the path carries 4-byte
/// AS numbers). Returns `nullptr` when absent.
inline BgpAsPathHandle bgp_path_attrs_as_path_wire(const BgpPathAttrsHandle& a,
                                                   bool asn4) {
    return BgpAsPathHandle(lr_bgp_path_attrs_as_path_wire(a.get(), asn4 ? 1 : 0));
}

/// Read the AS4_PATH attribute (RFC 6793 section 3). Returns `nullptr` when
/// absent.
inline BgpAsPathHandle bgp_path_attrs_as4_path(const BgpPathAttrsHandle& a) {
    return BgpAsPathHandle(lr_bgp_path_attrs_as4_path(a.get()));
}

// ---- RFC 4456 - Route Reflection ----

/// Read the ORIGINATOR_ID attribute (RFC 4456 section 5).
inline std::optional<std::uint32_t>
bgp_path_attrs_originator_id(const BgpPathAttrsHandle& a) {
    std::uint32_t out = 0;
    if (lr_bgp_path_attrs_originator_id(a.get(), &out)) return out;
    return std::nullopt;
}

/// True when the CLUSTER_LIST attribute is present (RFC 4456 section 8).
inline bool bgp_path_attrs_has_cluster_list(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_has_cluster_list(a.get()) != 0;
}

/// Read the CLUSTER_LIST attribute (RFC 4456 section 8) as the raw byte
/// stream - one 4-byte cluster-id per entry, in network byte order.
/// Returns an empty vector when absent.
inline std::vector<std::uint8_t>
bgp_path_attrs_cluster_list(const BgpPathAttrsHandle& a) {
    auto b = std::make_unique<lr_bytes_t>();
    lr_bgp_path_attrs_cluster_list(a.get(), b.get());
    return to_vec(Bytes(b.release()));
}

// ---- RFC 1997 / 4360 / 8097 - Communities ----

/// Read the COMMUNITIES attribute (RFC 1997) as a vector of u32
/// values - each `asn<<16 | value`. Returns an empty vector when
/// absent.
inline std::vector<std::uint32_t>
bgp_path_attrs_communities(const BgpPathAttrsHandle& a) {
    auto b = std::make_unique<lr_bytes_t>();
    std::size_t n = lr_bgp_path_attrs_communities(a.get(), b.get());
    std::vector<std::uint32_t> out;
    if (n == 0) {
        Bytes(b.release());  // free the empty bytes struct
        return out;
    }
    auto raw = to_vec(Bytes(b.release()));
    if (raw.size() < n * 4) return out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        std::uint32_t v = (std::uint32_t(raw[i * 4]) << 24) |
                          (std::uint32_t(raw[i * 4 + 1]) << 16) |
                          (std::uint32_t(raw[i * 4 + 2]) << 8) |
                          std::uint32_t(raw[i * 4 + 3]);
        out.push_back(v);
    }
    return out;
}

/// Read the EXTENDED COMMUNITIES attribute (RFC 4360) as the raw
/// 8-octet-per-entry byte stream. Returns an empty vector when absent.
inline std::vector<std::uint8_t>
bgp_path_attrs_ext_communities(const BgpPathAttrsHandle& a) {
    auto b = std::make_unique<lr_bytes_t>();
    lr_bgp_path_attrs_ext_communities(a.get(), b.get());
    return to_vec(Bytes(b.release()));
}

/// One RFC 8097 Large Community value (global admin + two local
/// data words), read by `bgp_path_attrs_large_communities`. The
/// struct is plain data so callers can copy / compare freely.
struct BgpLargeCommunityValue {
    std::uint32_t global_admin;
    std::uint32_t local_data1;
    std::uint32_t local_data2;
};

/// Read the LARGE COMMUNITIES attribute (RFC 8097) as a vector of
/// value triples. Returns an empty vector when absent.
inline std::vector<BgpLargeCommunityValue>
bgp_path_attrs_large_communities(const BgpPathAttrsHandle& a) {
    auto b = std::make_unique<lr_bytes_t>();
    std::size_t n = lr_bgp_path_attrs_large_communities(a.get(), b.get());
    std::vector<BgpLargeCommunityValue> out;
    if (n == 0) {
        Bytes(b.release());
        return out;
    }
    auto raw = to_vec(Bytes(b.release()));
    if (raw.size() < n * 12) return out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        const auto* p = raw.data() + i * 12;
        BgpLargeCommunityValue v;
        v.global_admin = (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) |
                         (std::uint32_t(p[2]) << 8) | std::uint32_t(p[3]);
        v.local_data1  = (std::uint32_t(p[4]) << 24) | (std::uint32_t(p[5]) << 16) |
                         (std::uint32_t(p[6]) << 8) | std::uint32_t(p[7]);
        v.local_data2  = (std::uint32_t(p[8]) << 24) | (std::uint32_t(p[9]) << 16) |
                         (std::uint32_t(p[10]) << 8) | std::uint32_t(p[11]);
        out.push_back(v);
    }
    return out;
}

/// True when the COMMUNITIES attribute contains the given u32
/// community value (RFC 1997).
inline bool bgp_path_attrs_has_community(const BgpPathAttrsHandle& a,
                                          std::uint32_t community) {
    return lr_bgp_path_attrs_has_community(a.get(), community) != 0;
}

/// Insert one u32 community value into the COMMUNITIES attribute
/// (RFC 1997). Throws on FFI error.
inline void bgp_path_attrs_insert_community(const BgpPathAttrsHandle& a,
                                            std::uint32_t community) {
    check_rc(lr_bgp_path_attrs_insert_community(a.get(), community),
             "lr_bgp_path_attrs_insert_community");
}

/// Construct a Large Community from its three 32-bit fields
/// (RFC 8097). Throws on allocation failure.
inline BgpLargeCommunityHandle make_bgp_large_community(std::uint32_t global_admin,
                                                          std::uint32_t local_data1,
                                                          std::uint32_t local_data2) {
    auto p = lr_bgp_large_community_new(global_admin, local_data1, local_data2);
    if (!p) throw Error("lr_bgp_large_community_new returned null");
    return BgpLargeCommunityHandle(p);
}

inline std::uint32_t bgp_large_community_global_admin(const BgpLargeCommunityHandle& c) {
    return lr_bgp_large_community_global_admin(c.get());
}
inline std::uint32_t bgp_large_community_local_data1(const BgpLargeCommunityHandle& c) {
    return lr_bgp_large_community_local_data1(c.get());
}
inline std::uint32_t bgp_large_community_local_data2(const BgpLargeCommunityHandle& c) {
    return lr_bgp_large_community_local_data2(c.get());
}

/// Insert one Large Community into the LARGE COMMUNITIES attribute
/// (RFC 8097). Throws on FFI error.
inline void bgp_path_attrs_insert_large_community(const BgpPathAttrsHandle& a,
                                                   const BgpLargeCommunityHandle& c) {
    check_rc(lr_bgp_path_attrs_insert_large_community(a.get(), c.get()),
             "lr_bgp_path_attrs_insert_large_community");
}

// ---- RFC 7311 / 8124 - AIGP ----

inline bool bgp_path_attrs_has_aigp(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_has_aigp(a.get()) != 0;
}
inline std::optional<std::uint64_t> bgp_path_attrs_aigp(const BgpPathAttrsHandle& a) {
    std::uint64_t out = 0;
    if (lr_bgp_path_attrs_aigp(a.get(), &out)) return out;
    return std::nullopt;
}

// ---- RFC 9655 - OTC (Only To Customer) ----

inline bool bgp_path_attrs_has_otc(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_has_otc(a.get()) != 0;
}
inline std::optional<std::uint32_t> bgp_path_attrs_otc(const BgpPathAttrsHandle& a) {
    std::uint32_t out = 0;
    if (lr_bgp_path_attrs_otc(a.get(), &out)) return out;
    return std::nullopt;
}

// ---- RFC 6514 - PMSI Tunnel ----

inline bool bgp_path_attrs_has_pmsi_tunnel(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_has_pmsi_tunnel(a.get()) != 0;
}

// ---- RFC 8277 - MPLS Label Stack ----

inline MplsLabelStack bgp_path_attrs_label_stack(const BgpPathAttrsHandle& a) {
    return MplsLabelStack(lr_bgp_path_attrs_label_stack(a.get()));
}
inline void bgp_path_attrs_set_label_stack(const BgpPathAttrsHandle& a,
                                            const MplsLabelStack& stack) {
    check_rc(lr_bgp_path_attrs_set_label_stack(a.get(), stack.get()),
             "lr_bgp_path_attrs_set_label_stack");
}

// ---- MP-BGP (RFC 4760) ----

/// MP_REACH_NLRI attribute (RFC 4760 section 3) parsed into a struct.
struct BgpMpReach {
    std::uint16_t family_afi;
    std::uint8_t  family_safi;
    BgpNextHop    next_hop;
    std::vector<std::uint8_t> nlri_bytes;
};

/// MP_UNREACH_NLRI attribute (RFC 4760 section 3) parsed into a struct.
struct BgpMpUnreach {
    std::uint16_t family_afi;
    std::uint8_t  family_safi;
    std::vector<std::uint8_t> nlri_bytes;
};

inline std::optional<BgpMpReach>
bgp_path_attrs_mp_reach(const BgpPathAttrsHandle& a) {
    std::uint16_t afi = 0;
    std::uint8_t safi = 0;
    lr_bgp_next_hop_t nh{};
    auto b = std::make_unique<lr_bytes_t>();
    std::uint8_t present = lr_bgp_path_attrs_mp_reach(a.get(), &afi, &safi, &nh, b.get());
    if (!present) {
        Bytes(b.release());
        return std::nullopt;
    }
    BgpMpReach out;
    out.family_afi = afi;
    out.family_safi = safi;
    out.next_hop.kind = static_cast<BgpNextHopKind>(nh.kind);
    out.next_hop.present = nh.present != 0;
    std::memcpy(out.next_hop.addr.data(), nh.addr, 16);
    out.nlri_bytes = to_vec(Bytes(b.release()));
    return out;
}

inline std::optional<BgpMpUnreach>
bgp_path_attrs_mp_unreach(const BgpPathAttrsHandle& a) {
    std::uint16_t afi = 0;
    std::uint8_t safi = 0;
    auto b = std::make_unique<lr_bytes_t>();
    std::uint8_t present = lr_bgp_path_attrs_mp_unreach(a.get(), &afi, &safi, b.get());
    if (!present) {
        Bytes(b.release());
        return std::nullopt;
    }
    BgpMpUnreach out;
    out.family_afi = afi;
    out.family_safi = safi;
    out.nlri_bytes = to_vec(Bytes(b.release()));
    return out;
}

// ---- OSPF redistrib (RFC 4577 section 3) ----

inline void bgp_path_attrs_set_ospf_metric2(const BgpPathAttrsHandle& a,
                                            std::uint32_t metric) {
    check_rc(lr_bgp_path_attrs_set_ospf_metric2(a.get(), metric),
             "lr_bgp_path_attrs_set_ospf_metric2");
}
inline std::optional<std::uint32_t>
bgp_path_attrs_ospf_metric2(const BgpPathAttrsHandle& a) {
    std::uint32_t out = 0;
    if (lr_bgp_path_attrs_ospf_metric2(a.get(), &out)) return out;
    return std::nullopt;
}
inline bool bgp_path_attrs_has_ospf_metric2(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_has_ospf_metric2(a.get()) != 0;
}

inline void bgp_path_attrs_set_ospf_router_id(const BgpPathAttrsHandle& a,
                                               std::uint32_t router_id) {
    check_rc(lr_bgp_path_attrs_set_ospf_router_id(a.get(), router_id),
             "lr_bgp_path_attrs_set_ospf_router_id");
}
inline std::optional<std::uint32_t>
bgp_path_attrs_ospf_router_id(const BgpPathAttrsHandle& a) {
    std::uint32_t out = 0;
    if (lr_bgp_path_attrs_ospf_router_id(a.get(), &out)) return out;
    return std::nullopt;
}
inline bool bgp_path_attrs_has_ospf_router_id(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_has_ospf_router_id(a.get()) != 0;
}

// ---- Babel redistrib (RFC 7999 + babel-ext) ----

inline void bgp_path_attrs_set_babel_seqno(const BgpPathAttrsHandle& a,
                                            std::uint16_t seqno) {
    check_rc(lr_bgp_path_attrs_set_babel_seqno(a.get(), seqno),
             "lr_bgp_path_attrs_set_babel_seqno");
}
inline std::optional<std::uint16_t>
bgp_path_attrs_babel_seqno(const BgpPathAttrsHandle& a) {
    std::uint16_t out = 0;
    if (lr_bgp_path_attrs_babel_seqno(a.get(), &out)) return out;
    return std::nullopt;
}
inline bool bgp_path_attrs_has_babel_seqno(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_has_babel_seqno(a.get()) != 0;
}

inline void bgp_path_attrs_set_babel_router_id(const BgpPathAttrsHandle& a,
                                                std::uint64_t router_id) {
    check_rc(lr_bgp_path_attrs_set_babel_router_id(a.get(), router_id),
             "lr_bgp_path_attrs_set_babel_router_id");
}
inline std::optional<std::uint64_t>
bgp_path_attrs_babel_router_id(const BgpPathAttrsHandle& a) {
    std::uint64_t out = 0;
    if (lr_bgp_path_attrs_babel_router_id(a.get(), &out)) return out;
    return std::nullopt;
}
inline bool bgp_path_attrs_has_babel_router_id(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_has_babel_router_id(a.get()) != 0;
}

// ---- IGP metric (RFC 4271 section 9.1.2.2 step (e)) ----

inline void bgp_path_attrs_set_igp_metric(const BgpPathAttrsHandle& a,
                                           std::uint32_t metric) {
    check_rc(lr_bgp_path_attrs_set_igp_metric(a.get(), metric),
             "lr_bgp_path_attrs_set_igp_metric");
}
inline std::optional<std::uint32_t>
bgp_path_attrs_igp_metric(const BgpPathAttrsHandle& a) {
    std::uint32_t out = 0;
    if (lr_bgp_path_attrs_igp_metric(a.get(), &out)) return out;
    return std::nullopt;
}
inline bool bgp_path_attrs_has_igp_metric(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_has_igp_metric(a.get()) != 0;
}

// ---- Peer source address (RFC 4271 section 6.3) ----

/// Set the peer-source-address attribute (RFC 4271 section 6.3). `addr`
/// must be 4 bytes for IPv4 or 16 bytes for IPv6; throws
/// `Error` on a length mismatch or FFI failure.
inline void bgp_path_attrs_set_peer_source_address(const BgpPathAttrsHandle& a,
                                                   const std::vector<std::uint8_t>& addr,
                                                   bool is_ipv6) {
    std::size_t expected = is_ipv6 ? 16 : 4;
    if (addr.size() != expected) {
        throw Error("bgp_path_attrs_set_peer_source_address: addr must be " +
                    std::to_string(expected) + " bytes");
    }
    check_rc(lr_bgp_path_attrs_set_peer_source_address(a.get(),
        addr.data(), is_ipv6 ? 1 : 0), "lr_bgp_path_attrs_set_peer_source_address");
}

/// Read the peer-source-address attribute (RFC 4271 section 6.3). Returns
/// `(addr, is_ipv6)` or `std::nullopt` when absent.
inline std::optional<std::pair<std::vector<std::uint8_t>, bool>>
bgp_path_attrs_peer_source_address(const BgpPathAttrsHandle& a) {
    std::array<std::uint8_t, 16> buf{};
    std::uint8_t is_v6 = 0;
    if (!lr_bgp_path_attrs_peer_source_address(a.get(), buf.data(), &is_v6))
        return std::nullopt;
    std::size_t n = is_v6 ? 16 : 4;
    std::vector<std::uint8_t> out(buf.begin(), buf.begin() + n);
    return std::make_pair(std::move(out), is_v6 != 0);
}

inline bool bgp_path_attrs_has_peer_source_address(const BgpPathAttrsHandle& a) {
    return lr_bgp_path_attrs_has_peer_source_address(a.get()) != 0;
}

// ===========================================================================
// ===== Foundational lr-core value types + owned buffer / timer / memory ====
// ===========================================================================
//
// Mirrors `lr_core::addr::{IpAddr, Prefix, Asn, RouterId}`,
// `lr_core::nlri::NlriFamily`, `lr_core::rib::{Preference, Protocol,
// RouteKey}`, `lr_core::buf::{ReadBuf, WriteBuf}`,
// `lr_core::timer::{TimerQueue, TimerSpec}`,
// `lr_core::checksum::{crc16_arc, crc32c, fletcher32,
// ospf_lsa_checksum}`, `lr_core::time::{Instant, Duration}`, and
// `lr_ffi::memory_conn::MemoryConn`.
//
// Value types (IpAddr, CorePrefix, Asn, RouterId, Preference,
// NlriFamily, RawRouteKey) are returned by value across the C ABI
// and are cheap to copy. Owned handles (BoxedIpAddr, ReadBuf,
// WriteBuf, TimerQueue, MemoryConn) wrap opaque pointers via
// std::unique_ptr with custom deleters.

namespace detail {

struct BoxedIpAddrDeleter {
    void operator()(::IpAddr* a) const noexcept {
        if (a) lr_ip_addr_free(a);
    }
};

struct ReadBufDeleter {
    void operator()(OpaqueReadBuf* r) const noexcept {
        if (r) lr_read_buf_free(r);
    }
};

struct WriteBufDeleter {
    void operator()(OpaqueWriteBuf* w) const noexcept {
        if (w) lr_write_buf_free(w);
    }
};

struct TimerQueueDeleter {
    void operator()(OpaqueTimerQueue* q) const noexcept {
        if (q) lr_timer_queue_free(q);
    }
};

struct MemoryConnDeleter {
    void operator()(OpaqueMemoryConn* c) const noexcept {
        if (c) lr_memory_conn_free(c);
    }
};

} // namespace detail

// ---- IpAddress (RFC 4291 / RFC 4001) ----
//
// Named `IpAddress` (not `IpAddr`) to avoid shadowing the C ABI's
// global `IpAddr` typedef (the boxed `OpaqueIpAddr *` returned by
// `lr_ip_addr_from_v4_bytes`). The boxed handle is exposed as
// `BoxedIpAddr` below; the value-type inline struct is `IpAddress`.

/// Repr-C IP address - v4 or v6. The C ABI stores it as a 1-byte
/// is_ipv6 flag + 16 octets (IPv4 occupies the last 4 in
/// ::ffff:a.b.c.d form).
class IpAddress {
public:
    IpAddress() : c_{} {}
    /* implicit */ IpAddress(lr_ip_addr_t c) : c_(c) {}

    static IpAddress v4(const std::array<std::uint8_t, 4>& octets) {
        return IpAddress(lr_ip_addr_v4(octets.data()));
    }
    static IpAddress v6(const std::array<std::uint8_t, 16>& octets) {
        return IpAddress(lr_ip_addr_v6(octets.data()));
    }
    static IpAddress from_bytes(const std::vector<std::uint8_t>& b) {
        if (b.size() == 4) {
            std::array<std::uint8_t, 4> a{};
            std::copy(b.begin(), b.end(), a.begin());
            return v4(a);
        }
        if (b.size() == 16) {
            std::array<std::uint8_t, 16> a{};
            std::copy(b.begin(), b.end(), a.begin());
            return v6(a);
        }
        throw Error("IpAddress::from_bytes: bad length (want 4 or 16)");
    }

    bool is_ipv4() const noexcept { return lr_ip_addr_is_ipv4(c_) != 0; }
    bool is_ipv6() const noexcept { return lr_ip_addr_is_ipv6(c_) != 0; }
    bool is_unspecified() const noexcept { return lr_ip_addr_is_unspecified(c_) != 0; }
    bool is_multicast() const noexcept { return lr_ip_addr_is_multicast(c_) != 0; }

    /// Read the address as 4 (V4) or 16 (V6) bytes.
    std::vector<std::uint8_t> octets() const {
        std::array<std::uint8_t, 16> buf{};
        std::size_t n = lr_ip_addr_octets(c_, buf.data(), buf.size());
        return std::vector<std::uint8_t>(buf.begin(), buf.begin() + n);
    }

    /// Read the 4 IPv4 octets. Throws when the address is IPv6.
    std::array<std::uint8_t, 4> octets4() const {
        if (!is_ipv4()) throw Error("octets4 on IPv6 address");
        auto o = octets();
        std::array<std::uint8_t, 4> out{};
        std::copy(o.begin(), o.end(), out.begin());
        return out;
    }

    const lr_ip_addr_t& raw() const noexcept { return c_; }

private:
    lr_ip_addr_t c_;
};

inline bool operator==(const IpAddress& a, const IpAddress& b) {
    return a.is_ipv4() == b.is_ipv4() && a.octets() == b.octets();
}

// ---- BoxedIpAddr (RFC 4291 section 2.5.5.2 IPv4-mapped IPv6) ----
//
// The C ABI has a second IpAddr surface - boxed `IpAddr *` returned
// by `lr_ip_addr_from_v4_bytes` / `lr_ip_addr_from_v6_bytes` /
// `lr_ip_addr_from_bytes`, freed via `lr_ip_addr_free`. This is the
// surface that supports `lr_ip_addr_to_ipv4_mapped` and the
// `lr_nlri_family_from_addr` derivation. `IpAddr` here is the global
// `OpaqueIpAddr *` typedef from `lr_ffi.h`.

using BoxedIpAddr = std::unique_ptr<::IpAddr, detail::BoxedIpAddrDeleter>;

inline BoxedIpAddr make_boxed_ipv4(const std::array<std::uint8_t, 4>& octets) {
    ::IpAddr* p = lr_ip_addr_from_v4_bytes(octets.data());
    if (!p) throw Error("lr_ip_addr_from_v4_bytes returned null");
    return BoxedIpAddr(p);
}

inline BoxedIpAddr make_boxed_ipv6(const std::array<std::uint8_t, 16>& octets) {
    ::IpAddr* p = lr_ip_addr_from_v6_bytes(octets.data());
    if (!p) throw Error("lr_ip_addr_from_v6_bytes returned null");
    return BoxedIpAddr(p);
}

inline BoxedIpAddr make_boxed_ip_from_bytes(const std::vector<std::uint8_t>& b) {
    if (b.size() == 4) {
        std::array<std::uint8_t, 4> a{};
        std::copy(b.begin(), b.end(), a.begin());
        return make_boxed_ipv4(a);
    }
    if (b.size() == 16) {
        std::array<std::uint8_t, 16> a{};
        std::copy(b.begin(), b.end(), a.begin());
        return make_boxed_ipv6(a);
    }
    throw Error("make_boxed_ip_from_bytes: bad length (want 4 or 16)");
}

inline bool ip_addr_is_ipv4_mapped_ipv6(const BoxedIpAddr& a) {
    return a && lr_ip_addr_is_ipv4_mapped_ipv6(a.get()) != 0;
}

inline BoxedIpAddr ip_addr_to_ipv4_mapped(const BoxedIpAddr& a) {
    if (!a) return BoxedIpAddr();
    ::IpAddr* p = lr_ip_addr_to_ipv4_mapped(a.get());
    return BoxedIpAddr(p);  // p may be null for V6 input
}

// Convert an IPv4-mapped IPv6 address back to the plain IPv4 address
// it carries - the inverse of ip_addr_to_ipv4_mapped. Only the mapped
// form converts; the deprecated IPv4-compatible form (::a.b.c.d) and
// every other IPv6 value return an empty handle.
inline BoxedIpAddr ip_addr_to_ipv4_unmapped(const BoxedIpAddr& a) {
    if (!a) return BoxedIpAddr();
    ::IpAddr* p = lr_ip_addr_to_ipv4_unmapped(a.get());
    return BoxedIpAddr(p);  // p may be null for non-mapped input
}

// ---- CorePrefix (RFC 4632 / RFC 4291) ----

class CorePrefix {
public:
    CorePrefix() : c_{} {}
    /* implicit */ CorePrefix(lr_core_prefix_t c) : c_(c) {}

    static CorePrefix v4(const std::array<std::uint8_t, 4>& octets,
                          std::uint8_t prefix_len) {
        return CorePrefix(lr_core_prefix_v4(octets.data(), prefix_len));
    }
    static CorePrefix v6(const std::array<std::uint8_t, 16>& octets,
                          std::uint8_t prefix_len) {
        return CorePrefix(lr_core_prefix_v6(octets.data(), prefix_len));
    }

    bool is_ipv4() const noexcept { return lr_core_prefix_is_ipv4(c_) != 0; }
    bool is_ipv6() const noexcept { return lr_core_prefix_is_ipv6(c_) != 0; }
    std::uint8_t prefix_len() const noexcept { return c_.prefix_len; }
    IpAddress addr() const noexcept { return IpAddress(c_.addr); }

    bool contains(const IpAddress& a) const noexcept {
        return lr_core_prefix_contains(c_, a.raw()) != 0;
    }
    bool contains_prefix(const CorePrefix& inner) const noexcept {
        return lr_core_prefix_contains_prefix(c_, inner.c_) != 0;
    }
    IpAddress network() const {
        lr_ip_addr_t out{};
        int rc = lr_core_prefix_network(c_, &out);
        if (rc != 0)
            throw Error(std::string("lr_core_prefix_network: ") + lr_last_error());
        return IpAddress(out);
    }

    const lr_core_prefix_t& raw() const noexcept { return c_; }

private:
    lr_core_prefix_t c_;
};

// ---- Asn (RFC 6996 / RFC 6793) ----

class Asn {
public:
    explicit Asn(std::uint32_t value) : c_{value} {}
    /* implicit */ Asn(lr_asn_t c) : c_(c) {}

    std::uint32_t value() const noexcept { return c_.value; }

    bool is_private() const noexcept { return lr_asn_is_private(c_) != 0; }
    bool is_as_trans() const noexcept { return lr_asn_is_as_trans(c_) != 0; }
    bool is_as23456() const noexcept { return lr_asn_is_as23456(c_) != 0; }

    std::uint32_t as_u32() const noexcept { return lr_asn_as_u32(c_.value); }
    std::uint16_t as_u16() const noexcept { return lr_asn_as_u16(c_.value); }

private:
    lr_asn_t c_;
};

// ---- RouterId ----

class RouterId {
public:
    explicit RouterId(std::uint32_t value) : c_{value} {}
    /* implicit */ RouterId(lr_router_id_t c) : c_(c) {}

    static RouterId from_v4(const std::array<std::uint8_t, 4>& octets) {
        return RouterId(lr_router_id_from_v4(octets.data()));
    }

    std::uint32_t value() const noexcept { return c_.value; }
    std::array<std::uint8_t, 4> to_v4_bytes() const {
        std::array<std::uint8_t, 4> out{};
        int rc = lr_router_id_to_v4_bytes(c_, out.data());
        if (rc != 0)
            throw Error(std::string("lr_router_id_to_v4_bytes: ") + lr_last_error());
        return out;
    }

private:
    lr_router_id_t c_;
};

// ---- Protocol helpers ----

inline std::string protocol_bird_name(std::uint8_t proto) {
    std::array<char, 32> buf{};
    std::size_t n = lr_protocol_bird_name(proto, buf.data(), buf.size());
    return std::string(buf.begin(), buf.begin() + n);
}

inline std::uint32_t protocol_default_admin_distance(std::uint8_t proto) {
    return lr_protocol_default_admin_distance(proto);
}

// Protocol constant enum - mirrors LR_PROTOCOL_* in lr_ffi.h.
namespace protocol {
constexpr std::uint8_t bgp = 0;
constexpr std::uint8_t ospfv2 = 1;
constexpr std::uint8_t ospfv3 = 2;
constexpr std::uint8_t babel = 3;
constexpr std::uint8_t rt_static = 4;
constexpr std::uint8_t connected = 5;
constexpr std::uint8_t other = 6;
} // namespace protocol

// ---- Instant / Duration ----

inline std::uint64_t instant_from_millis(std::uint64_t ms) {
    return lr_instant_from_millis(ms);
}
inline std::uint64_t instant_from_secs(std::uint64_t s) {
    return lr_instant_from_secs(s);
}
inline std::uint64_t instant_as_millis(std::uint64_t instant) {
    return lr_instant_as_millis(instant);
}
inline std::uint64_t instant_as_secs(std::uint64_t instant) {
    return lr_instant_as_secs(instant);
}
inline std::uint64_t instant_saturating_sub(std::uint64_t earlier,
                                             std::uint64_t later) {
    return lr_instant_saturating_sub(earlier, later);
}
inline std::uint64_t instant_checked_add(std::uint64_t instant,
                                          std::uint64_t duration_ms) {
    return lr_instant_checked_add(instant, duration_ms);
}
/// Returns std::nullopt when the subtraction would underflow.
inline std::optional<std::uint64_t>
instant_checked_sub(std::uint64_t instant, std::uint64_t other) {
    std::uint64_t out{};
    int rc = lr_instant_checked_sub(instant, other, &out);
    if (rc == -2) return std::nullopt;  // LR_ERR_INVALID_HANDLE = underflow
    if (rc != 0)
        throw Error(std::string("lr_instant_checked_sub: ") + lr_last_error());
    return out;
}

inline std::uint64_t duration_from_millis(std::uint64_t ms) {
    return lr_duration_from_millis(ms);
}
inline std::uint64_t duration_from_secs(std::uint64_t s) {
    return lr_duration_from_secs(s);
}
inline std::uint64_t duration_as_millis(std::uint64_t d) {
    return lr_duration_as_millis(d);
}
inline std::uint64_t duration_as_secs(std::uint64_t d) {
    return lr_duration_as_secs(d);
}
inline std::uint64_t duration_checked_add(std::uint64_t a, std::uint64_t b) {
    return lr_duration_checked_add(a, b);
}

// ---- RawRouteKey ----
//
// The existing RouteKey used elsewhere in this header is the
// high-level form; RawRouteKey is the direct wrapper around the C
// ABI's lr_route_key_new / lr_route_key_with_source constructors.

class RawRouteKey {
public:
    RawRouteKey() : c_{} {}

    static RawRouteKey make(const CorePrefix& prefix, std::uint16_t afi_safi) {
        RawRouteKey out;
        int rc = lr_route_key_new(prefix.raw(), afi_safi, &out.c_);
        if (rc != 0)
            throw Error(std::string("lr_route_key_new: ") + lr_last_error());
        return out;
    }
    static RawRouteKey make_with_source(const CorePrefix& prefix,
                                          std::uint16_t afi_safi,
                                          const CorePrefix& source) {
        RawRouteKey out;
        int rc = lr_route_key_with_source(prefix.raw(), afi_safi,
                                          source.raw(), &out.c_);
        if (rc != 0)
            throw Error(std::string("lr_route_key_with_source: ") + lr_last_error());
        return out;
    }

    CorePrefix prefix() const noexcept { return CorePrefix(c_.prefix); }
    std::uint16_t afi_safi() const noexcept { return c_.afi_safi; }
    bool has_source() const noexcept { return c_.has_source != 0; }
    CorePrefix source_prefix() const noexcept { return CorePrefix(c_.source_prefix); }

    const lr_route_key_t& raw() const noexcept { return c_; }

private:
    lr_route_key_t c_;
};

// ---- Preference ----

class Preference {
public:
    Preference(std::uint32_t admin_distance, std::uint32_t metric)
        : c_(lr_preference_new(admin_distance, metric)) {}

    std::uint32_t admin_distance() const noexcept { return c_.admin_distance; }
    std::uint32_t metric() const noexcept { return c_.metric; }

private:
    lr_preference_t c_;
};

// ---- NlriFamily (RFC 4760) ----

class NlriFamily {
public:
    NlriFamily() : c_{} {}
    /* implicit */ NlriFamily(lr_nlri_family_t c) : c_(c) {}

    std::uint16_t afi() const noexcept { return c_.afi; }
    std::uint8_t safi() const noexcept { return c_.safi; }
    bool is_ipv4() const noexcept { return lr_nlri_family_is_ipv4(c_) != 0; }
    bool is_ipv6() const noexcept { return lr_nlri_family_is_ipv6(c_) != 0; }
    bool is_labeled_unicast() const noexcept {
        return lr_nlri_family_is_labeled_unicast(c_) != 0;
    }
    bool is_bgp_ls() const noexcept { return lr_nlri_family_is_bgp_ls(c_) != 0; }
    bool is_bgp_ls_vpn() const noexcept {
        return lr_nlri_family_is_bgp_ls_vpn(c_) != 0;
    }

    const lr_nlri_family_t& raw() const noexcept { return c_; }

private:
    lr_nlri_family_t c_;
};

inline NlriFamily nlri_family_ipv4_unicast() {
    return NlriFamily(lr_nlri_family_ipv4_unicast());
}
inline NlriFamily nlri_family_ipv6_unicast() {
    return NlriFamily(lr_nlri_family_ipv6_unicast());
}
inline NlriFamily nlri_family_ipv4_multicast() {
    return NlriFamily(lr_nlri_family_ipv4_multicast());
}
inline NlriFamily nlri_family_ipv4_mpls_vpn() {
    return NlriFamily(lr_nlri_family_ipv4_mpls_vpn());
}
inline NlriFamily nlri_family_ipv6_mpls_vpn() {
    return NlriFamily(lr_nlri_family_ipv6_mpls_vpn());
}
inline NlriFamily nlri_family_ipv4_labeled_unicast() {
    return NlriFamily(lr_nlri_family_ipv4_labeled_unicast());
}
inline NlriFamily nlri_family_ipv6_labeled_unicast() {
    return NlriFamily(lr_nlri_family_ipv6_labeled_unicast());
}
inline NlriFamily nlri_family_bgp_ls() {
    return NlriFamily(lr_nlri_family_bgp_ls());
}
inline NlriFamily nlri_family_bgp_ls_vpn() {
    return NlriFamily(lr_nlri_family_bgp_ls_vpn());
}
inline NlriFamily nlri_family_from_addr(const BoxedIpAddr& a) {
    if (!a) throw Error("nlri_family_from_addr: null addr");
    lr_nlri_family_t out{};
    int rc = lr_nlri_family_from_addr(a.get(), &out);
    if (rc != 0)
        throw Error(std::string("lr_nlri_family_from_addr: ") + lr_last_error());
    return NlriFamily(out);
}

// ---- CRC / Fletcher / OSPF LSA checksum ----

inline std::uint16_t crc16_arc(const std::uint8_t* data, std::size_t len) {
    return lr_crc16_arc(data, len);
}
inline std::uint16_t crc16_arc(const std::vector<std::uint8_t>& v) {
    return v.empty() ? lr_crc16_arc(nullptr, 0)
                     : lr_crc16_arc(v.data(), v.size());
}
inline std::uint32_t crc32c(const std::uint8_t* data, std::size_t len) {
    return lr_crc32c(data, len);
}
inline std::uint32_t crc32c(const std::vector<std::uint8_t>& v) {
    return v.empty() ? lr_crc32c(nullptr, 0) : lr_crc32c(v.data(), v.size());
}
inline std::uint32_t fletcher32(const std::uint8_t* data, std::size_t len) {
    return lr_fletcher32(data, len);
}
inline std::uint32_t fletcher32(const std::vector<std::uint8_t>& v) {
    return v.empty() ? lr_fletcher32(nullptr, 0) : lr_fletcher32(v.data(), v.size());
}
inline std::uint16_t ospf_lsa_checksum(const std::uint8_t* lsa, std::size_t len) {
    return lr_ospf_lsa_checksum(lsa, len);
}
inline std::uint16_t ospf_lsa_checksum(const std::vector<std::uint8_t>& v) {
    return v.size() < 20 ? 0 : lr_ospf_lsa_checksum(v.data(), v.size());
}
inline bool ospf_lsa_checksum_ok(const std::uint8_t* lsa, std::size_t len) {
    return len < 20 ? false : lr_ospf_lsa_checksum_ok(lsa, len) != 0;
}
inline bool ospf_lsa_checksum_ok(const std::vector<std::uint8_t>& v) {
    return v.size() < 20 ? false : lr_ospf_lsa_checksum_ok(v.data(), v.size()) != 0;
}

// ---- ReadBuf ----

using ReadBuf = std::unique_ptr<OpaqueReadBuf, detail::ReadBufDeleter>;

inline ReadBuf make_read_buf(const std::uint8_t* data, std::size_t len) {
    OpaqueReadBuf* p = lr_read_buf_new(data, len);
    if (!p) throw Error("lr_read_buf_new returned null");
    return ReadBuf(p);
}
inline ReadBuf make_read_buf(const std::vector<std::uint8_t>& v) {
    return v.empty() ? make_read_buf(nullptr, 0)
                     : make_read_buf(v.data(), v.size());
}

inline std::size_t read_buf_remaining(const ReadBuf& r) {
    return lr_read_buf_remaining(r.get());
}
inline std::size_t read_buf_position(const ReadBuf& r) {
    return lr_read_buf_position(r.get());
}
inline void read_buf_advance(const ReadBuf& r, std::size_t n) {
    int rc = lr_read_buf_advance(r.get(), n);
    if (rc != 0)
        throw Error(std::string("lr_read_buf_advance: ") + lr_last_error());
}
inline std::optional<std::uint8_t> read_buf_peek_u8(const ReadBuf& r) {
    std::uint8_t out{};
    int rc = lr_read_buf_peek_u8(r.get(), &out);
    if (rc == 1) return std::nullopt;
    if (rc != 0)
        throw Error(std::string("lr_read_buf_peek_u8: ") + lr_last_error());
    return out;
}
inline std::optional<std::uint8_t> read_buf_get_u8(const ReadBuf& r) {
    std::uint8_t out{};
    int rc = lr_read_buf_get_u8(r.get(), &out);
    if (rc == 1) return std::nullopt;
    if (rc != 0)
        throw Error(std::string("lr_read_buf_get_u8: ") + lr_last_error());
    return out;
}
inline std::optional<std::uint16_t> read_buf_get_u16_be(const ReadBuf& r) {
    std::uint16_t out{};
    int rc = lr_read_buf_get_u16_be(r.get(), &out);
    if (rc == 1) return std::nullopt;
    if (rc != 0)
        throw Error(std::string("lr_read_buf_get_u16_be: ") + lr_last_error());
    return out;
}
inline std::optional<std::uint32_t> read_buf_get_u32_be(const ReadBuf& r) {
    std::uint32_t out{};
    int rc = lr_read_buf_get_u32_be(r.get(), &out);
    if (rc == 1) return std::nullopt;
    if (rc != 0)
        throw Error(std::string("lr_read_buf_get_u32_be: ") + lr_last_error());
    return out;
}
inline std::optional<std::uint64_t> read_buf_get_u64_be(const ReadBuf& r) {
    std::uint64_t out{};
    int rc = lr_read_buf_get_u64_be(r.get(), &out);
    if (rc == 1) return std::nullopt;
    if (rc != 0)
        throw Error(std::string("lr_read_buf_get_u64_be: ") + lr_last_error());
    return out;
}
inline std::optional<std::vector<std::uint8_t>>
read_buf_get_bytes(const ReadBuf& r, std::size_t n) {
    detail::ScopedBytes b;
    int rc = lr_read_buf_get_bytes(r.get(), n, b.get());
    if (rc == 1) return std::nullopt;
    if (rc != 0)
        throw Error(std::string("lr_read_buf_get_bytes: ") + lr_last_error());
    const std::uint8_t* p = lr_bytes_ptr(b.get());
    std::size_t len = lr_bytes_len(b.get());
    return std::vector<std::uint8_t>(p, p + len);
}
inline std::vector<std::uint8_t> read_buf_chunk(const ReadBuf& r) {
    detail::ScopedBytes b;
    int rc = lr_read_buf_chunk(r.get(), b.get());
    if (rc != 0)
        throw Error(std::string("lr_read_buf_chunk: ") + lr_last_error());
    const std::uint8_t* p = lr_bytes_ptr(b.get());
    std::size_t len = lr_bytes_len(b.get());
    return std::vector<std::uint8_t>(p, p + len);
}

// ---- WriteBuf ----

using WriteBuf = std::unique_ptr<OpaqueWriteBuf, detail::WriteBufDeleter>;

inline WriteBuf make_write_buf(std::size_t cap) {
    OpaqueWriteBuf* p = lr_write_buf_new(cap);
    if (!p) throw Error("lr_write_buf_new returned null");
    return WriteBuf(p);
}

inline std::size_t write_buf_position(const WriteBuf& w) {
    return lr_write_buf_position(w.get());
}
inline std::size_t write_buf_remaining_mut(const WriteBuf& w) {
    return lr_write_buf_remaining_mut(w.get());
}
inline std::size_t write_buf_capacity(const WriteBuf& w) {
    return lr_write_buf_capacity(w.get());
}
inline void write_buf_put_u8(const WriteBuf& w, std::uint8_t v) {
    int rc = lr_write_buf_put_u8(w.get(), v);
    if (rc != 0)
        throw Error(std::string("lr_write_buf_put_u8: ") + lr_last_error());
}
inline void write_buf_put_bytes(const WriteBuf& w, const std::uint8_t* b,
                                 std::size_t len) {
    int rc = lr_write_buf_put_bytes(w.get(), b, len);
    if (rc != 0)
        throw Error(std::string("lr_write_buf_put_bytes: ") + lr_last_error());
}
inline void write_buf_put_bytes(const WriteBuf& w,
                                 const std::vector<std::uint8_t>& v) {
    write_buf_put_bytes(w, v.empty() ? nullptr : v.data(), v.size());
}
inline void write_buf_put_u16_be(const WriteBuf& w, std::uint16_t v) {
    int rc = lr_write_buf_put_u16_be(w.get(), v);
    if (rc != 0)
        throw Error(std::string("lr_write_buf_put_u16_be: ") + lr_last_error());
}
inline void write_buf_put_u32_be(const WriteBuf& w, std::uint32_t v) {
    int rc = lr_write_buf_put_u32_be(w.get(), v);
    if (rc != 0)
        throw Error(std::string("lr_write_buf_put_u32_be: ") + lr_last_error());
}
inline void write_buf_put_u64_be(const WriteBuf& w, std::uint64_t v) {
    int rc = lr_write_buf_put_u64_be(w.get(), v);
    if (rc != 0)
        throw Error(std::string("lr_write_buf_put_u64_be: ") + lr_last_error());
}
inline void write_buf_patch(const WriteBuf& w, std::size_t at,
                              const std::uint8_t* data, std::size_t len) {
    int rc = lr_write_buf_patch(w.get(), at, data, len);
    if (rc != 0)
        throw Error(std::string("lr_write_buf_patch: ") + lr_last_error());
}
inline void write_buf_patch(const WriteBuf& w, std::size_t at,
                              const std::vector<std::uint8_t>& v) {
    write_buf_patch(w, at, v.empty() ? nullptr : v.data(), v.size());
}
inline void write_buf_reserve(const WriteBuf& w, std::size_t additional) {
    int rc = lr_write_buf_reserve(w.get(), additional);
    if (rc != 0)
        throw Error(std::string("lr_write_buf_reserve: ") + lr_last_error());
}
inline std::vector<std::uint8_t> write_buf_written(const WriteBuf& w) {
    detail::ScopedBytes b;
    int rc = lr_write_buf_written(w.get(), b.get());
    if (rc != 0)
        throw Error(std::string("lr_write_buf_written: ") + lr_last_error());
    const std::uint8_t* p = lr_bytes_ptr(b.get());
    std::size_t len = lr_bytes_len(b.get());
    return std::vector<std::uint8_t>(p, p + len);
}
inline std::vector<std::uint8_t> write_buf_take_bytes(const WriteBuf& w) {
    detail::ScopedBytes b;
    int rc = lr_write_buf_take_bytes(w.get(), b.get());
    if (rc != 0)
        throw Error(std::string("lr_write_buf_take_bytes: ") + lr_last_error());
    const std::uint8_t* p = lr_bytes_ptr(b.get());
    std::size_t len = lr_bytes_len(b.get());
    return std::vector<std::uint8_t>(p, p + len);
}

// ---- TimerQueue / TimerSpec ----

class TimerSpec {
public:
    TimerSpec() : c_{} {}
    /* implicit */ TimerSpec(lr_timer_spec_t c) : c_(c) {}

    static TimerSpec once(std::uint64_t after_ms) {
        return TimerSpec(lr_timer_spec_once(after_ms));
    }
    static TimerSpec periodic(std::uint64_t after_ms, std::uint64_t periodic_ms) {
        return TimerSpec(lr_timer_spec_periodic(after_ms, periodic_ms));
    }

    std::uint64_t after_ms() const noexcept { return c_.after_ms; }
    std::uint64_t periodic_ms() const noexcept { return c_.periodic_ms; }
    const lr_timer_spec_t& raw() const noexcept { return c_; }

private:
    lr_timer_spec_t c_;
};

using TimerQueue = std::unique_ptr<OpaqueTimerQueue, detail::TimerQueueDeleter>;

inline TimerQueue make_timer_queue() {
    OpaqueTimerQueue* p = lr_timer_queue_new();
    if (!p) throw Error("lr_timer_queue_new returned null");
    return TimerQueue(p);
}

inline void timer_queue_arm(const TimerQueue& q, std::uint64_t now_ms,
                             std::uint32_t id, const TimerSpec& spec) {
    int rc = lr_timer_queue_arm(q.get(), now_ms, id, spec.raw());
    if (rc != 0)
        throw Error(std::string("lr_timer_queue_arm: ") + lr_last_error());
}
inline void timer_queue_cancel(const TimerQueue& q, std::uint32_t id) {
    int rc = lr_timer_queue_cancel(q.get(), id);
    if (rc != 0)
        throw Error(std::string("lr_timer_queue_cancel: ") + lr_last_error());
}
inline void timer_queue_cancel_all(const TimerQueue& q) {
    int rc = lr_timer_queue_cancel_all(q.get());
    if (rc != 0)
        throw Error(std::string("lr_timer_queue_cancel_all: ") + lr_last_error());
}
inline std::vector<std::uint32_t>
timer_queue_tick(const TimerQueue& q, std::uint64_t now_ms) {
    lr_timer_id_t* arr = nullptr;
    std::uintptr_t count = 0;
    int rc = lr_timer_queue_tick(q.get(), now_ms, &arr, &count);
    if (rc != 0)
        throw Error(std::string("lr_timer_queue_tick: ") + lr_last_error());
    std::vector<std::uint32_t> out(arr, arr + count);
    if (arr && count > 0) lr_timer_queue_drain_free(arr, count);
    return out;
}
inline bool timer_queue_is_empty(const TimerQueue& q) {
    return lr_timer_queue_is_empty(q.get()) != 0;
}
inline std::size_t timer_queue_len(const TimerQueue& q) {
    return lr_timer_queue_len(q.get());
}
inline std::uint64_t timer_queue_next_fire_ms(const TimerQueue& q) {
    return lr_timer_queue_next_fire_ms(q.get());
}

// ---- MemoryConn ----

using MemoryConn = std::unique_ptr<OpaqueMemoryConn, detail::MemoryConnDeleter>;

inline MemoryConn make_memory_conn() {
    OpaqueMemoryConn* p = lr_memory_conn_new();
    if (!p) throw Error("lr_memory_conn_new returned null");
    return MemoryConn(p);
}
inline std::pair<MemoryConn, MemoryConn> make_memory_conn_pair() {
    lr_memory_conn_t a{}, b{};
    int rc = lr_memory_conn_pair(&a, &b);
    if (rc != 0)
        throw Error(std::string("lr_memory_conn_pair: ") + lr_last_error());
    return {MemoryConn(a), MemoryConn(b)};
}
inline void memory_conn_push_input(const MemoryConn& c, const std::uint8_t* b,
                                     std::size_t len) {
    int rc = lr_memory_conn_push_input(c.get(), b, len);
    if (rc != 0)
        throw Error(std::string("lr_memory_conn_push_input: ") + lr_last_error());
}
inline void memory_conn_push_input(const MemoryConn& c,
                                     const std::vector<std::uint8_t>& v) {
    memory_conn_push_input(c, v.empty() ? nullptr : v.data(), v.size());
}
inline std::vector<std::uint8_t> memory_conn_take_input(const MemoryConn& c) {
    detail::ScopedBytes b;
    int rc = lr_memory_conn_take_input(c.get(), b.get());
    if (rc != 0)
        throw Error(std::string("lr_memory_conn_take_input: ") + lr_last_error());
    const std::uint8_t* p = lr_bytes_ptr(b.get());
    std::size_t len = lr_bytes_len(b.get());
    return std::vector<std::uint8_t>(p, p + len);
}
inline void memory_conn_put_output(const MemoryConn& c, const std::uint8_t* b,
                                     std::size_t len) {
    int rc = lr_memory_conn_put_output(c.get(), b, len);
    if (rc != 0)
        throw Error(std::string("lr_memory_conn_put_output: ") + lr_last_error());
}
inline void memory_conn_put_output(const MemoryConn& c,
                                     const std::vector<std::uint8_t>& v) {
    memory_conn_put_output(c, v.empty() ? nullptr : v.data(), v.size());
}
inline std::vector<std::uint8_t> memory_conn_drain_output(const MemoryConn& c) {
    detail::ScopedBytes b;
    int rc = lr_memory_conn_drain_output(c.get(), b.get());
    if (rc != 0)
        throw Error(std::string("lr_memory_conn_drain_output: ") + lr_last_error());
    const std::uint8_t* p = lr_bytes_ptr(b.get());
    std::size_t len = lr_bytes_len(b.get());
    return std::vector<std::uint8_t>(p, p + len);
}


/// Filter Value kinds (mirror LR_VALUE_*): the payload-carrying types
/// a filter expression evaluates to. Consumed by the enum-class
/// policy_value_truthy overload below.
enum class FilterValueKind : std::int32_t {
    Int              = LR_VALUE_INT,
    Bool             = LR_VALUE_BOOL,
    Str              = LR_VALUE_STR,
    Ip               = LR_VALUE_IP,
    Prefix           = LR_VALUE_PREFIX,
    Asn              = LR_VALUE_ASN,
    AsPath           = LR_VALUE_AS_PATH,
    Communities      = LR_VALUE_COMMUNITIES,
    CommPattern      = LR_VALUE_COMM_PATTERN,
    LargeCommunities = LR_VALUE_LARGE_COMMUNITIES,
    ExtCommunities   = LR_VALUE_EXT_COMMUNITIES,
    Set              = LR_VALUE_SET,
    Protocol         = LR_VALUE_PROTOCOL,
    RoaState         = LR_VALUE_ROA_STATE,
};

/// Filter binary operators (mirror LR_BINARY_OP_*). Consumed by
/// policy_binary_op_precedence.
enum class FilterBinaryOp : std::int32_t {
    And      = LR_BINARY_OP_AND,
    Or       = LR_BINARY_OP_OR,
    Eq       = LR_BINARY_OP_EQ,
    Ne       = LR_BINARY_OP_NE,
    Lt       = LR_BINARY_OP_LT,
    Le       = LR_BINARY_OP_LE,
    Gt       = LR_BINARY_OP_GT,
    Ge       = LR_BINARY_OP_GE,
    Add      = LR_BINARY_OP_ADD,
    Sub      = LR_BINARY_OP_SUB,
    Mul      = LR_BINARY_OP_MUL,
    Div      = LR_BINARY_OP_DIV,
    Mod      = LR_BINARY_OP_MOD,
    BitAnd   = LR_BINARY_OP_BIT_AND,
    BitOr    = LR_BINARY_OP_BIT_OR,
    BitXor   = LR_BINARY_OP_BIT_XOR,
    Shl      = LR_BINARY_OP_SHL,
    Shr      = LR_BINARY_OP_SHR,
    Match    = LR_BINARY_OP_MATCH,
    NotMatch = LR_BINARY_OP_NOT_MATCH,
};

/// Route-field kinds (mirror LR_ROUTE_FIELD_*), one per filter DSL
/// field in Rust enum declaration order; new fields append. Consumed
/// by policy_route_field_is_settable.
enum class RouteField : std::int32_t {
    Net                    = LR_ROUTE_FIELD_NET,
    Proto                  = LR_ROUTE_FIELD_PROTO,
    Source                 = LR_ROUTE_FIELD_SOURCE,
    BgpLocalPref           = LR_ROUTE_FIELD_BGP_LOCAL_PREF,
    BgpMed                 = LR_ROUTE_FIELD_BGP_MED,
    BgpNextHop             = LR_ROUTE_FIELD_BGP_NEXT_HOP,
    BgpAsPath              = LR_ROUTE_FIELD_BGP_AS_PATH,
    BgpCommunities         = LR_ROUTE_FIELD_BGP_COMMUNITIES,
    BgpExtCommunities      = LR_ROUTE_FIELD_BGP_EXT_COMMUNITIES,
    BgpLargeCommunities    = LR_ROUTE_FIELD_BGP_LARGE_COMMUNITIES,
    BgpOrigin              = LR_ROUTE_FIELD_BGP_ORIGIN,
    BgpAtomicAggregate     = LR_ROUTE_FIELD_BGP_ATOMIC_AGGREGATE,
    BgpOriginatorId        = LR_ROUTE_FIELD_BGP_ORIGINATOR_ID,
    BgpClusterList         = LR_ROUTE_FIELD_BGP_CLUSTER_LIST,
    BgpOtc                 = LR_ROUTE_FIELD_BGP_OTC,
    BgpAigp                = LR_ROUTE_FIELD_BGP_AIGP,
    BgpAggregatorAsn       = LR_ROUTE_FIELD_BGP_AGGREGATOR_ASN,
    BgpAggregatorSpeaker   = LR_ROUTE_FIELD_BGP_AGGREGATOR_SPEAKER,
    BgpPmsiTunnel          = LR_ROUTE_FIELD_BGP_PMSI_TUNNEL,
    OspfMetric1            = LR_ROUTE_FIELD_OSPF_METRIC1,
    OspfMetric2            = LR_ROUTE_FIELD_OSPF_METRIC2,
    OspfTag                = LR_ROUTE_FIELD_OSPF_TAG,
    OspfRouterId           = LR_ROUTE_FIELD_OSPF_ROUTER_ID,
    BabelMetric            = LR_ROUTE_FIELD_BABEL_METRIC,
    BabelSeqno             = LR_ROUTE_FIELD_BABEL_SEQNO,
    BabelRouterId          = LR_ROUTE_FIELD_BABEL_ROUTER_ID,
    LrxpVerified           = LR_ROUTE_FIELD_LRXP_VERIFIED,
    LrxpPartialTransit     = LR_ROUTE_FIELD_LRXP_PARTIAL_TRANSIT,
    LrxpHintRank           = LR_ROUTE_FIELD_LRXP_HINT_RANK,
    LrxpHintDampFom        = LR_ROUTE_FIELD_LRXP_HINT_DAMP_FOM,
    LrxpHintIgpCost        = LR_ROUTE_FIELD_LRXP_HINT_IGP_COST,
    LrxpPolicyRole         = LR_ROUTE_FIELD_LRXP_POLICY_ROLE,
    LrxpPolicyImportDigest = LR_ROUTE_FIELD_LRXP_POLICY_IMPORT_DIGEST,
    LrxpPolicyExportDigest = LR_ROUTE_FIELD_LRXP_POLICY_EXPORT_DIGEST,
    LrxpOriginAs           = LR_ROUTE_FIELD_LRXP_ORIGIN_AS,
    LrxpOriginMaxValidLen  = LR_ROUTE_FIELD_LRXP_ORIGIN_MAX_VALID_LEN,
    LrxpOriginExpiry       = LR_ROUTE_FIELD_LRXP_ORIGIN_EXPIRY,
    RoaState               = LR_ROUTE_FIELD_ROA_STATE,
};

/// Kind-level truthiness for a filter Value: true when every value of
/// the named kind is truthy (ip, prefix, asn, community-pattern,
/// protocol, roa-state); false when truthiness depends on the value's
/// contents (int: 0 is falsy; bool; string and the sequence kinds:
/// empty is falsy).
inline std::uint8_t policy_value_truthy(std::int32_t value_kind) {
    return lr_policy_value_truthy(value_kind);
}

inline bool policy_value_truthy(FilterValueKind value_kind) {
    return lr_policy_value_truthy(static_cast<std::int32_t>(value_kind)) != 0;
}

/// Precedence of a filter binary operator - higher binds tighter
/// (BIRD grammar layering); 0 for an unknown id.
inline std::uint8_t policy_binary_op_precedence(std::int32_t op) {
    return lr_policy_binary_op_precedence(op);
}

inline std::uint8_t policy_binary_op_precedence(FilterBinaryOp op) {
    return lr_policy_binary_op_precedence(static_cast<std::int32_t>(op));
}

/// True when the route field is assignable in the filter DSL
/// (`bgp.local_pref = 100;`) - the exact predicate the parser
/// enforces on assignment targets.
inline std::uint8_t policy_route_field_is_settable(std::int32_t kind) {
    return lr_policy_route_field_is_settable(kind);
}

inline bool policy_route_field_is_settable(RouteField kind) {
    return lr_policy_route_field_is_settable(static_cast<std::int32_t>(kind)) != 0;
}

// ===== GENERATED ADDITIONS - do not edit by hand. =====

namespace gen {

using ::librouting::Error;

struct AdjRibInDeleter {
    void operator()(lr_adj_rib_in_t h) const noexcept { if (h) lr_adj_rib_in_free(h); }
};
using AdjRibInHandle = std::unique_ptr<OpaqueAdjRibIn, AdjRibInDeleter>;

struct AdjRibOutDeleter {
    void operator()(lr_adj_rib_out_t h) const noexcept { if (h) lr_adj_rib_out_free(h); }
};
using AdjRibOutHandle = std::unique_ptr<OpaqueAdjRibOut, AdjRibOutDeleter>;

struct AttributesDeleter {
    void operator()(lr_attributes_t h) const noexcept { if (h) lr_attributes_free(h); }
};
using AttributesHandle = std::unique_ptr<OpaqueAttributes, AttributesDeleter>;

struct BabelAckReqDeleter {
    void operator()(lr_babel_ack_req_t h) const noexcept { if (h) lr_babel_ack_req_free(h); }
};
using BabelAckReqHandle = std::unique_ptr<OpaqueBabelAckReq, BabelAckReqDeleter>;

struct BabelAckDeleter {
    void operator()(lr_babel_ack_t h) const noexcept { if (h) lr_babel_ack_free(h); }
};
using BabelAckHandle = std::unique_ptr<OpaqueBabelAck, BabelAckDeleter>;

struct BabelCodecDeleter {
    void operator()(lr_babel_codec_t h) const noexcept { if (h) lr_babel_codec_free(h); }
};
using BabelCodecHandle = std::unique_ptr<OpaqueBabelCodec, BabelCodecDeleter>;

struct BabelFrameArrayDeleter {
    void operator()(lr_babel_frame_array_t h) const noexcept { if (h) lr_babel_frame_array_free(h); }
};
using BabelFrameArrayHandle = std::unique_ptr<OpaqueBabelFrameArray, BabelFrameArrayDeleter>;

struct BabelFrameDeleter {
    void operator()(lr_babel_frame_t h) const noexcept { if (h) lr_babel_frame_free(h); }
};
using BabelFrameHandle = std::unique_ptr<OpaqueBabelFrame, BabelFrameDeleter>;

struct BabelHelloDeleter {
    void operator()(lr_babel_hello_t h) const noexcept { if (h) lr_babel_hello_free(h); }
};
using BabelHelloHandle = std::unique_ptr<OpaqueBabelHello, BabelHelloDeleter>;

struct BabelIhuDeleter {
    void operator()(lr_babel_ihu_t h) const noexcept { if (h) lr_babel_ihu_free(h); }
};
using BabelIhuHandle = std::unique_ptr<OpaqueBabelIhu, BabelIhuDeleter>;

struct BabelMacKeyDeleter {
    void operator()(lr_babel_mac_key_t h) const noexcept { if (h) lr_babel_mac_key_free(h); }
};
using BabelMacKeyHandle = std::unique_ptr<OpaqueBabelMacKey, BabelMacKeyDeleter>;

struct BabelNeighborDeleter {
    void operator()(lr_babel_neighbor_t h) const noexcept { if (h) lr_babel_neighbor_free(h); }
};
using BabelNeighborHandle = std::unique_ptr<OpaqueBabelNeighbor, BabelNeighborDeleter>;

struct BabelNextHopDeleter {
    void operator()(lr_babel_next_hop_t h) const noexcept { if (h) lr_babel_next_hop_free(h); }
};
using BabelNextHopHandle = std::unique_ptr<OpaqueBabelNextHop, BabelNextHopDeleter>;

struct BabelPacketCounterDeleter {
    void operator()(lr_babel_packet_counter_t h) const noexcept { if (h) lr_babel_packet_counter_free(h); }
};
using BabelPacketCounterHandle = std::unique_ptr<OpaqueBabelPacketCounter, BabelPacketCounterDeleter>;

struct BabelPseudoHeaderDeleter {
    void operator()(lr_babel_pseudo_header_t h) const noexcept { if (h) lr_babel_pseudo_header_free(h); }
};
using BabelPseudoHeaderHandle = std::unique_ptr<OpaqueBabelPseudoHeader, BabelPseudoHeaderDeleter>;

struct BabelReplayProtectionDeleter {
    void operator()(lr_babel_replay_protection_t h) const noexcept { if (h) lr_babel_replay_protection_free(h); }
};
using BabelReplayProtectionHandle = std::unique_ptr<OpaqueBabelReplayProtection, BabelReplayProtectionDeleter>;

struct BabelRouteKeyDeleter {
    void operator()(lr_babel_route_key_t h) const noexcept { if (h) lr_babel_route_key_free(h); }
};
using BabelRouteKeyHandle = std::unique_ptr<OpaqueBabelRouteKey, BabelRouteKeyDeleter>;

struct BabelRouteRequestDeleter {
    void operator()(lr_babel_route_request_t h) const noexcept { if (h) lr_babel_route_request_free(h); }
};
using BabelRouteRequestHandle = std::unique_ptr<OpaqueBabelRouteRequest, BabelRouteRequestDeleter>;

struct BabelRouteDeleter {
    void operator()(lr_babel_route_t h) const noexcept { if (h) lr_babel_route_free(h); }
};
using BabelRouteHandle = std::unique_ptr<OpaqueBabelRoute, BabelRouteDeleter>;

struct BabelRouteTableDeleter {
    void operator()(lr_babel_route_table_t h) const noexcept { if (h) lr_babel_route_table_free(h); }
};
using BabelRouteTableHandle = std::unique_ptr<OpaqueBabelRouteTable, BabelRouteTableDeleter>;

struct BabelRouterIdDeleter {
    void operator()(lr_babel_router_id_t h) const noexcept { if (h) lr_babel_router_id_free(h); }
};
using BabelRouterIdHandle = std::unique_ptr<OpaqueBabelRouterId, BabelRouterIdDeleter>;

struct BabelSeqnoRequestDeleter {
    void operator()(lr_babel_seqno_request_t h) const noexcept { if (h) lr_babel_seqno_request_free(h); }
};
using BabelSeqnoRequestHandle = std::unique_ptr<OpaqueBabelSeqnoRequest, BabelSeqnoRequestDeleter>;

struct BabelTlvDeleter {
    void operator()(lr_babel_tlv_t h) const noexcept { if (h) lr_babel_tlv_free(h); }
};
using BabelTlvHandle = std::unique_ptr<OpaqueBabelTlv, BabelTlvDeleter>;

struct BabelUpdateDeleter {
    void operator()(lr_babel_update_t h) const noexcept { if (h) lr_babel_update_free(h); }
};
using BabelUpdateHandle = std::unique_ptr<OpaqueBabelUpdate, BabelUpdateDeleter>;

struct BfdAuthKeyDeleter {
    void operator()(lr_bfd_auth_key_t h) const noexcept { if (h) lr_bfd_auth_key_free(h); }
};
using BfdAuthKeyHandle = std::unique_ptr<OpaqueBfdAuthKey, BfdAuthKeyDeleter>;

struct BfdAuthSectionDeleter {
    void operator()(lr_bfd_auth_section_t h) const noexcept { if (h) lr_bfd_auth_section_free(h); }
};
using BfdAuthSectionHandle = std::unique_ptr<OpaqueBfdAuthSection, BfdAuthSectionDeleter>;

struct BfdConfigDeleter {
    void operator()(lr_bfd_config_t h) const noexcept { if (h) lr_bfd_config_free(h); }
};
using BfdConfigHandle = std::unique_ptr<OpaqueBfdConfig, BfdConfigDeleter>;

struct BfdKeyedAuthDeleter {
    void operator()(lr_bfd_keyed_auth_t h) const noexcept { if (h) lr_bfd_keyed_auth_free(h); }
};
using BfdKeyedAuthHandle = std::unique_ptr<OpaqueBfdKeyedAuth, BfdKeyedAuthDeleter>;

struct BfdPacketDeleter {
    void operator()(lr_bfd_packet_t h) const noexcept { if (h) lr_bfd_packet_free(h); }
};
using BfdPacketHandle = std::unique_ptr<OpaqueBfdPacket, BfdPacketDeleter>;

struct BfdSessionEventDeleter {
    void operator()(lr_bfd_session_event_t h) const noexcept { if (h) lr_bfd_session_event_free(h); }
};
using BfdSessionEventHandle = std::unique_ptr<OpaqueBfdSessionEvent, BfdSessionEventDeleter>;

struct BfdSessionDeleter {
    void operator()(lr_bfd_session_t h) const noexcept { if (h) lr_bfd_session_free(h); }
};
using BfdSessionHandle = std::unique_ptr<OpaqueBfdSession, BfdSessionDeleter>;

struct BgpAsPathDeleter {
    void operator()(lr_bgp_as_path_t h) const noexcept { if (h) lr_bgp_as_path_free(h); }
};
using BgpAsPathHandle = std::unique_ptr<OpaqueBgpAsPath, BgpAsPathDeleter>;

struct BgpCapabilityArrayDeleter {
    void operator()(lr_bgp_capability_array_t h) const noexcept { if (h) lr_bgp_cap_array_free(h); }
};
using BgpCapabilityArrayHandle = std::unique_ptr<OpaqueBgpCapArray, BgpCapabilityArrayDeleter>;

struct BgpCapabilityDeleter {
    void operator()(lr_bgp_capability_t h) const noexcept { if (h) lr_bgp_cap_free(h); }
};
using BgpCapabilityHandle = std::unique_ptr<OpaqueBgpCapability, BgpCapabilityDeleter>;

struct BgpCodecDeleter {
    void operator()(lr_bgp_codec_t h) const noexcept { if (h) lr_bgp_codec_free(h); }
};
using BgpCodecHandle = std::unique_ptr<OpaqueBgpCodec, BgpCodecDeleter>;

struct BgpCommunityDeleter {
    void operator()(lr_bgp_community_t h) const noexcept { if (h) lr_bgp_community_free(h); }
};
using BgpCommunityHandle = std::unique_ptr<OpaqueBgpCommunity, BgpCommunityDeleter>;

struct BgpConfedConfigDeleter {
    void operator()(lr_bgp_confed_config_t h) const noexcept { if (h) lr_bgp_confed_config_free(h); }
};
using BgpConfedConfigHandle = std::unique_ptr<OpaqueConfederationConfig, BgpConfedConfigDeleter>;

struct BgpExtCommunityDeleter {
    void operator()(lr_bgp_ext_community_t h) const noexcept { if (h) lr_bgp_ext_community_free(h); }
};
using BgpExtCommunityHandle = std::unique_ptr<OpaqueBgpExtCommunity, BgpExtCommunityDeleter>;

struct BgpLargeCommunityDeleter {
    void operator()(lr_bgp_large_community_t h) const noexcept { if (h) lr_bgp_large_community_free(h); }
};
using BgpLargeCommunityHandle = std::unique_ptr<OpaqueBgpLargeCommunity, BgpLargeCommunityDeleter>;

struct BgpLsAttrDeleter {
    void operator()(lr_bgp_ls_attr_t h) const noexcept { if (h) lr_bgp_ls_attr_free(h); }
};
using BgpLsAttrHandle = std::unique_ptr<OpaqueBgpLsAttr, BgpLsAttrDeleter>;

struct BgpLsTlvDeleter {
    void operator()(lr_bgp_ls_tlv_t h) const noexcept { if (h) lr_bgp_ls_tlv_free(h); }
};
using BgpLsTlvHandle = std::unique_ptr<OpaqueBgpLsTlv, BgpLsTlvDeleter>;

struct BgpLsTlvVecDeleter {
    void operator()(lr_bgp_ls_tlv_vec_t h) const noexcept { if (h) lr_bgp_ls_tlv_vec_free(h); }
};
using BgpLsTlvVecHandle = std::unique_ptr<OpaqueBgpLsTlvVec, BgpLsTlvVecDeleter>;

struct BgpMessageDeleter {
    void operator()(lr_bgp_message_t h) const noexcept { if (h) lr_bgp_message_free(h); }
};
using BgpMessageHandle = std::unique_ptr<OpaqueBgpMessage, BgpMessageDeleter>;

struct BgpOtcDeleter {
    void operator()(lr_bgp_otc_t h) const noexcept { if (h) lr_bgp_otc_free(h); }
};
using BgpOtcHandle = std::unique_ptr<OpaqueOtc, BgpOtcDeleter>;

struct BgpPathAttrsDeleter {
    void operator()(lr_bgp_path_attrs_t h) const noexcept { if (h) lr_bgp_path_attrs_free(h); }
};
using BgpPathAttrsHandle = std::unique_ptr<OpaqueBgpPathAttrs, BgpPathAttrsDeleter>;

struct BgpPeerConfigDeleter {
    void operator()(lr_bgp_peer_config_t h) const noexcept { if (h) lr_bgp_peer_config_free(h); }
};
using BgpPeerConfigHandle = std::unique_ptr<OpaquePeerConfig, BgpPeerConfigDeleter>;

struct BgpPeerDeleter {
    void operator()(lr_bgp_peer_t h) const noexcept { if (h) lr_bgp_peer_free(h); }
};
using BgpPeerHandle = std::unique_ptr<OpaqueBgpPeer, BgpPeerDeleter>;

struct BgpPeerTopologyDeleter {
    void operator()(lr_bgp_peer_topology_t h) const noexcept { if (h) lr_bgp_peer_topology_free(h); }
};
using BgpPeerTopologyHandle = std::unique_ptr<OpaquePeerTopology, BgpPeerTopologyDeleter>;

struct BgpRrConfigDeleter {
    void operator()(lr_bgp_rr_config_t h) const noexcept { if (h) lr_bgp_rr_config_free(h); }
};
using BgpRrConfigHandle = std::unique_ptr<OpaqueRouteReflectorConfig, BgpRrConfigDeleter>;

struct BgpRsConfigDeleter {
    void operator()(lr_bgp_rs_config_t h) const noexcept { if (h) lr_bgp_rs_config_free(h); }
};
using BgpRsConfigHandle = std::unique_ptr<OpaqueRouteServerConfig, BgpRsConfigDeleter>;

struct BmpCodecDeleter {
    void operator()(lr_bmp_codec_t h) const noexcept { if (h) lr_bmp_codec_free(h); }
};
using BmpCodecHandle = std::unique_ptr<OpaqueBmpCodec, BmpCodecDeleter>;

struct BmpMessageDeleter {
    void operator()(lr_bmp_message_t h) const noexcept { if (h) lr_bmp_message_free(h); }
};
using BmpMessageHandle = std::unique_ptr<OpaqueBmpMessage, BmpMessageDeleter>;

struct BytesTDeleter {
    void operator()(lr_bytes_t_handle h) const noexcept { if (h) lr_bgp_cap_bytes_free(h); }
};
using BytesTHandle = std::unique_ptr<OpaqueBgpCapBytes, BytesTDeleter>;

struct DampingDeleter {
    void operator()(lr_damping_t h) const noexcept { if (h) lr_damping_destroy(h); }
};
using DampingHandle = std::unique_ptr<OpaqueDamping, DampingDeleter>;

struct DampingTableDeleter {
    void operator()(lr_damping_table_t h) const noexcept { if (h) lr_damping_table_free(h); }
};
using DampingTableHandle = std::unique_ptr<OpaqueDampingTable, DampingTableDeleter>;

struct FilterDeleter {
    void operator()(lr_filter_t h) const noexcept { if (h) lr_filter_free(h); }
};
using FilterHandle = std::unique_ptr<OpaqueFilter, FilterDeleter>;

struct LdpDiscoveryConfigDeleter {
    void operator()(lr_ldp_discovery_config_t h) const noexcept { if (h) lr_ldp_discovery_config_free(h); }
};
using LdpDiscoveryConfigHandle = std::unique_ptr<OpaqueLdpDiscoveryConfig, LdpDiscoveryConfigDeleter>;

struct LdpDiscoveryDeleter {
    void operator()(lr_ldp_discovery_t h) const noexcept { if (h) lr_ldp_discovery_free(h); }
};
using LdpDiscoveryHandle = std::unique_ptr<OpaqueLdpDiscovery, LdpDiscoveryDeleter>;

struct LdpEngineConfigDeleter {
    void operator()(lr_ldp_engine_config_t h) const noexcept { if (h) lr_ldp_engine_config_free(h); }
};
using LdpEngineConfigHandle = std::unique_ptr<OpaqueLdpEngineConfig, LdpEngineConfigDeleter>;

struct LdpEngineDeleter {
    void operator()(lr_ldp_engine_t h) const noexcept { if (h) lr_ldp_engine_free(h); }
};
using LdpEngineHandle = std::unique_ptr<OpaqueLdpEngine, LdpEngineDeleter>;

struct LdpFecDeleter {
    void operator()(lr_ldp_fec_t h) const noexcept { if (h) lr_ldp_fec_free(h); }
};
using LdpFecHandle = std::unique_ptr<OpaqueLdpFec, LdpFecDeleter>;

struct LdpLabelStoreDeleter {
    void operator()(lr_ldp_label_store_t h) const noexcept { if (h) lr_ldp_label_store_free(h); }
};
using LdpLabelStoreHandle = std::unique_ptr<OpaqueLdpLabelStore, LdpLabelStoreDeleter>;

struct LdpLabelDeleter {
    void operator()(lr_ldp_label_t h) const noexcept { if (h) lr_ldp_label_free(h); }
};
using LdpLabelHandle = std::unique_ptr<OpaqueLdpGenericLabel, LdpLabelDeleter>;

struct LdpPduDeleter {
    void operator()(lr_ldp_pdu_t h) const noexcept { if (h) lr_ldp_pdu_free(h); }
};
using LdpPduHandle = std::unique_ptr<OpaqueLdpPdu, LdpPduDeleter>;

struct LdpSessionDeleter {
    void operator()(lr_ldp_session_t h) const noexcept { if (h) lr_ldp_session_free(h); }
};
using LdpSessionHandle = std::unique_ptr<OpaqueLdpSession, LdpSessionDeleter>;

struct LdpTransitDeleter {
    void operator()(lr_ldp_transit_t h) const noexcept { if (h) lr_ldp_transit_free(h); }
};
using LdpTransitHandle = std::unique_ptr<OpaqueLdpTransit, LdpTransitDeleter>;

struct LocRibDeleter {
    void operator()(lr_loc_rib_t h) const noexcept { if (h) lr_loc_rib_free(h); }
};
using LocRibHandle = std::unique_ptr<OpaqueLocRib, LocRibDeleter>;

struct MemoryConnDeleter {
    void operator()(lr_memory_conn_t h) const noexcept { if (h) lr_memory_conn_free(h); }
};
using MemoryConnHandle = std::unique_ptr<OpaqueMemoryConn, MemoryConnDeleter>;

struct MplsLabelStackDeleter {
    void operator()(lr_mpls_label_stack_t h) const noexcept { if (h) lr_mpls_label_stack_free(h); }
};
using MplsLabelStackHandle = std::unique_ptr<OpaqueMplsLabelStack, MplsLabelStackDeleter>;

struct MplsLabelDeleter {
    void operator()(lr_mpls_label_t h) const noexcept { if (h) lr_mpls_label_free(h); }
};
using MplsLabelHandle = std::unique_ptr<OpaqueMplsLabel, MplsLabelDeleter>;

struct MrtReaderDeleter {
    void operator()(lr_mrt_reader_t h) const noexcept { if (h) lr_mrt_reader_free(h); }
};
using MrtReaderHandle = std::unique_ptr<OpaqueMrtReader, MrtReaderDeleter>;

struct MrtRecordDeleter {
    void operator()(lr_mrt_record_t h) const noexcept { if (h) lr_mrt_record_free(h); }
};
using MrtRecordHandle = std::unique_ptr<OpaqueMrtRecord, MrtRecordDeleter>;

struct MrtRibDumpDeleter {
    void operator()(lr_mrt_rib_dump_t h) const noexcept { if (h) lr_mrt_rib_dump_free(h); }
};
using MrtRibDumpHandle = std::unique_ptr<OpaqueMrtRibDump, MrtRibDumpDeleter>;

struct OspfAsbrDestDeleter {
    void operator()(lr_ospf_asbr_dest_t h) const noexcept { if (h) lr_ospf_asbr_dest_free(h); }
};
using OspfAsbrDestHandle = std::unique_ptr<OpaqueOspfAsbrDest, OspfAsbrDestDeleter>;

struct OspfCryptoAuthDeleter {
    void operator()(lr_ospf_crypto_auth_t h) const noexcept { if (h) lr_ospf_crypto_auth_free(h); }
};
using OspfCryptoAuthHandle = std::unique_ptr<OpaqueOspfCryptoAuth, OspfCryptoAuthDeleter>;

struct OspfDbExchangeDeleter {
    void operator()(lr_ospf_db_exchange_t h) const noexcept { if (h) lr_ospf_db_exchange_free(h); }
};
using OspfDbExchangeHandle = std::unique_ptr<OpaqueOspfDbExchange, OspfDbExchangeDeleter>;

struct OspfExternalDestDeleter {
    void operator()(lr_ospf_external_dest_t h) const noexcept { if (h) lr_ospf_external_dest_free(h); }
};
using OspfExternalDestHandle = std::unique_ptr<OpaqueOspfExternalDest, OspfExternalDestDeleter>;

struct OspfExternalRouteDeleter {
    void operator()(lr_ospf_external_route_t /*h*/) const noexcept { /* no free - owned by parent */ }
};
using OspfExternalRouteHandle = std::unique_ptr<OpaqueOspfExternalRoute, OspfExternalRouteDeleter>;

struct OspfExternalRouteV3Deleter {
    void operator()(lr_ospf_external_route_v3_t /*h*/) const noexcept { /* no free - owned by parent */ }
};
using OspfExternalRouteV3Handle = std::unique_ptr<OpaqueOspfExternalRouteV3, OspfExternalRouteV3Deleter>;

struct OspfExternalRouteV3VecDeleter {
    void operator()(lr_ospf_external_route_v3_vec_t h) const noexcept { if (h) lr_ospf_external_route_v3_vec_free(h); }
};
using OspfExternalRouteV3VecHandle = std::unique_ptr<OpaqueOspfExternalRouteV3Vec, OspfExternalRouteV3VecDeleter>;

struct OspfExternalRouteVecDeleter {
    void operator()(lr_ospf_external_route_vec_t h) const noexcept { if (h) lr_ospf_external_route_vec_free(h); }
};
using OspfExternalRouteVecHandle = std::unique_ptr<OpaqueOspfExternalRouteVec, OspfExternalRouteVecDeleter>;

struct OspfHelperEntryDeleter {
    void operator()(lr_ospf_helper_entry_t h) const noexcept { if (h) lr_ospf_helper_entry_free(h); }
};
using OspfHelperEntryHandle = std::unique_ptr<OpaqueOspfHelperEntry, OspfHelperEntryDeleter>;

struct OspfIfActionDeleter {
    void operator()(lr_ospf_if_action_t h) const noexcept { if (h) lr_ospf_interface_action_free(h); }
};
using OspfIfActionHandle = std::unique_ptr<OpaqueOspfIfAction, OspfIfActionDeleter>;

struct OspfInterfaceDeleter {
    void operator()(lr_ospf_interface_t h) const noexcept { if (h) lr_ospf_interface_free(h); }
};
using OspfInterfaceHandle = std::unique_ptr<OpaqueOspfInterface, OspfInterfaceDeleter>;

struct OspfLsaBoxDeleter {
    void operator()(lr_ospf_lsa_box_t h) const noexcept { if (h) lr_ospf_lsa_free(h); }
};
using OspfLsaBoxHandle = std::unique_ptr<OpaqueOspfLsaBox, OspfLsaBoxDeleter>;

struct OspfLsaHdrBoxDeleter {
    void operator()(lr_ospf_lsa_hdr_box_t h) const noexcept { if (h) lr_ospf_lsa_header_free(h); }
};
using OspfLsaHdrBoxHandle = std::unique_ptr<OpaqueOspfLsaHdrBox, OspfLsaHdrBoxDeleter>;

struct OspfLsdbDeleter {
    void operator()(lr_ospf_lsdb_t h) const noexcept { if (h) lr_ospf_lsdb_free(h); }
};
using OspfLsdbHandle = std::unique_ptr<OpaqueOspfLsdb, OspfLsdbDeleter>;

struct OspfNeighborDeleter {
    void operator()(lr_ospf_neighbor_t h) const noexcept { if (h) lr_ospf_neighbor_free(h); }
};
using OspfNeighborHandle = std::unique_ptr<OpaqueOspfNeighbor, OspfNeighborDeleter>;

struct OspfNssaDefaultDeleter {
    void operator()(lr_ospf_nssa_default_t h) const noexcept { if (h) lr_ospf_nssa_default_free(h); }
};
using OspfNssaDefaultHandle = std::unique_ptr<OpaqueOspfNssaDefault, OspfNssaDefaultDeleter>;

struct OspfNssaRouteVecDeleter {
    void operator()(lr_ospf_nssa_route_vec_t h) const noexcept { if (h) lr_ospf_external_route_vec_free(h); }
};
using OspfNssaRouteVecHandle = std::unique_ptr<OpaqueOspfExternalRouteVec, OspfNssaRouteVecDeleter>;

struct OspfPacketDeleter {
    void operator()(lr_ospf_packet_t h) const noexcept { if (h) lr_ospf_packet_free(h); }
};
using OspfPacketHandle = std::unique_ptr<OpaqueOspfPacket, OspfPacketDeleter>;

struct OspfRestartTrackerDeleter {
    void operator()(lr_ospf_restart_tracker_t /*h*/) const noexcept { /* no free - owned by parent */ }
};
using OspfRestartTrackerHandle = std::unique_ptr<OpaqueOspfRestartTracker, OspfRestartTrackerDeleter>;

struct OspfRetransmitDeleter {
    void operator()(lr_ospf_retransmit_t h) const noexcept { if (h) lr_ospf_retransmit_free(h); }
};
using OspfRetransmitHandle = std::unique_ptr<OpaqueOspfRetransmitList, OspfRetransmitDeleter>;

struct OspfRouterLsaLinkDeleter {
    void operator()(lr_ospf_router_lsa_link_t h) const noexcept { if (h) lr_ospf_router_lsa_link_free(h); }
};
using OspfRouterLsaLinkHandle = std::unique_ptr<OpaqueOspfRouterLsaLink, OspfRouterLsaLinkDeleter>;

struct OspfSimplePasswordDeleter {
    void operator()(lr_ospf_simple_password_t h) const noexcept { if (h) lr_ospf_simple_password_free(h); }
};
using OspfSimplePasswordHandle = std::unique_ptr<OpaqueOspfSimplePassword, OspfSimplePasswordDeleter>;

struct OspfSpfResultDeleter {
    void operator()(lr_ospf_spf_result_t h) const noexcept { if (h) lr_ospf_spf_result_free(h); }
};
using OspfSpfResultHandle = std::unique_ptr<OpaqueOspfSpfResult, OspfSpfResultDeleter>;

struct OspfSpfV3ResultDeleter {
    void operator()(lr_ospf_spf_v3_result_t h) const noexcept { if (h) lr_ospf_spf_v3_result_free(h); }
};
using OspfSpfV3ResultHandle = std::unique_ptr<OpaqueOspfSpfResultV3, OspfSpfV3ResultDeleter>;

struct OspfSrDbDeleter {
    void operator()(lr_ospf_sr_db_t h) const noexcept { if (h) lr_ospf_sr_db_free(h); }
};
using OspfSrDbHandle = std::unique_ptr<OpaqueOspfSrDb, OspfSrDbDeleter>;

struct OspfSrv6DbDeleter {
    void operator()(lr_ospf_srv6_db_t h) const noexcept { if (h) lr_ospf_srv6_db_free(h); }
};
using OspfSrv6DbHandle = std::unique_ptr<OpaqueOspfSrv6Db, OspfSrv6DbDeleter>;

struct OspfSummaryDestDeleter {
    void operator()(lr_ospf_summary_dest_t h) const noexcept { if (h) lr_ospf_summary_dest_free(h); }
};
using OspfSummaryDestHandle = std::unique_ptr<OpaqueOspfSummaryDest, OspfSummaryDestDeleter>;

struct OspfV3AuthDeleter {
    void operator()(lr_ospf_v3_auth_t h) const noexcept { if (h) lr_ospf_v3_auth_free(h); }
};
using OspfV3AuthHandle = std::unique_ptr<OpaqueOspfV3Auth, OspfV3AuthDeleter>;

struct OspfV3ExternalDestDeleter {
    void operator()(lr_ospf_v3_external_dest_t h) const noexcept { if (h) lr_ospf_v3_external_dest_free(h); }
};
using OspfV3ExternalDestHandle = std::unique_ptr<OpaqueOspfV3ExternalDest, OspfV3ExternalDestDeleter>;

struct OsrouteDeleter {
    void operator()(lr_osroute_t h) const noexcept { if (h) lr_osroute_destroy(h); }
};
using OsrouteHandle = std::unique_ptr<OpaqueOsRouteTable, OsrouteDeleter>;

struct PeerHealthTableDeleter {
    void operator()(lr_peer_health_table_t h) const noexcept { if (h) lr_peer_health_table_free(h); }
};
using PeerHealthTableHandle = std::unique_ptr<OpaquePeerHealthTable, PeerHealthTableDeleter>;

struct PolicyChainDeleter {
    void operator()(lr_policy_chain_t h) const noexcept { if (h) lr_policy_chain_free(h); }
};
using PolicyChainHandle = std::unique_ptr<OpaquePolicyChain, PolicyChainDeleter>;

struct PolicyDeleter {
    void operator()(lr_policy_t h) const noexcept { if (h) lr_policy_free(h); }
};
using PolicyHandle = std::unique_ptr<OpaquePolicy, PolicyDeleter>;

struct PrefixListDeleter {
    void operator()(lr_prefix_list_t h) const noexcept { if (h) lr_prefix_list_free(h); }
};
using PrefixListHandle = std::unique_ptr<OpaquePrefixList, PrefixListDeleter>;

struct ReadBufDeleter {
    void operator()(lr_read_buf_t h) const noexcept { if (h) lr_read_buf_free(h); }
};
using ReadBufHandle = std::unique_ptr<OpaqueReadBuf, ReadBufDeleter>;

struct ResolverDeleter {
    void operator()(lr_resolver_t h) const noexcept { if (h) lr_resolver_free(h); }
};
using ResolverHandle = std::unique_ptr<OpaqueResolver, ResolverDeleter>;

struct RibMuxDeleter {
    void operator()(lr_rib_mux_t h) const noexcept { if (h) lr_rib_mux_free(h); }
};
using RibMuxHandle = std::unique_ptr<OpaqueRibMux, RibMuxDeleter>;

struct RoaStoreDeleter {
    void operator()(lr_roa_store_t h) const noexcept { if (h) lr_roa_store_free(h); }
};
using RoaStoreHandle = std::unique_ptr<OpaqueRoaStore, RoaStoreDeleter>;

struct RoaTableBuilderDeleter {
    void operator()(lr_roa_table_builder_t h) const noexcept { if (h) lr_roa_table_builder_free(h); }
};
using RoaTableBuilderHandle = std::unique_ptr<OpaqueRoaTableBuilder, RoaTableBuilderDeleter>;

struct RoaTableDeleter {
    void operator()(lr_roa_table_t h) const noexcept { if (h) lr_roa_table_free(h); }
};
using RoaTableHandle = std::unique_ptr<OpaqueRoaTable, RoaTableDeleter>;

struct RouteMapDeleter {
    void operator()(lr_route_map_t h) const noexcept { if (h) lr_route_map_free(h); }
};
using RouteMapHandle = std::unique_ptr<OpaqueRouteMap, RouteMapDeleter>;

struct RouteDeleter {
    void operator()(lr_route_t h) const noexcept { if (h) lr_route_free(h); }
};
using RouteHandle = std::unique_ptr<OpaqueRoute, RouteDeleter>;

struct RouterDeleter {
    void operator()(lr_router_t h) const noexcept { if (h) lr_router_destroy(h); }
};
using RouterHandle = std::unique_ptr<OpaqueRouter, RouterDeleter>;

struct RtrClientDeleter {
    void operator()(lr_rtr_client_t h) const noexcept { if (h) lr_rtr_client_free(h); }
};
using RtrClientHandle = std::unique_ptr<OpaqueRtrClient, RtrClientDeleter>;

struct RtrPduDeleter {
    void operator()(lr_rtr_pdu_t h) const noexcept { if (h) lr_rtr_pdu_free(h); }
};
using RtrPduHandle = std::unique_ptr<OpaqueRtrPdu, RtrPduDeleter>;

struct SafetyNetDeleter {
    void operator()(lr_safety_net_t h) const noexcept { if (h) lr_safety_net_free(h); }
};
using SafetyNetHandle = std::unique_ptr<OpaqueSafetyNet, SafetyNetDeleter>;

struct Seg6LocalRouteDeleter {
    void operator()(lr_seg6_local_route_t h) const noexcept { if (h) lr_seg6_local_route_free(h); }
};
using Seg6LocalRouteHandle = std::unique_ptr<OpaqueSeg6LocalRoute, Seg6LocalRouteDeleter>;

struct Seg6NetlinkDeleter {
    void operator()(lr_seg6_netlink_t h) const noexcept { if (h) lr_seg6_netlink_free(h); }
};
using Seg6NetlinkHandle = std::unique_ptr<OpaqueSeg6Netlink, Seg6NetlinkDeleter>;

struct Seg6RouteDeleter {
    void operator()(lr_seg6_route_t h) const noexcept { if (h) lr_seg6_route_free(h); }
};
using Seg6RouteHandle = std::unique_ptr<OpaqueSeg6Route, Seg6RouteDeleter>;

struct SessionConfigDeleter {
    void operator()(lr_session_config_t h) const noexcept { if (h) lr_session_config_free(h); }
};
using SessionConfigHandle = std::unique_ptr<OpaqueSessionConfig, SessionConfigDeleter>;

struct Srv6LocatorDeleter {
    void operator()(lr_srv6_locator_t h) const noexcept { if (h) lr_srv6_locator_free(h); }
};
using Srv6LocatorHandle = std::unique_ptr<OpaqueSrv6Locator, Srv6LocatorDeleter>;

struct Srv6SidDeleter {
    void operator()(lr_srv6_sid_t h) const noexcept { if (h) lr_srv6_sid_free(h); }
};
using Srv6SidHandle = std::unique_ptr<OpaqueSrv6Sid, Srv6SidDeleter>;

struct Srv6SrhDeleter {
    void operator()(lr_srv6_srh_t h) const noexcept { if (h) lr_srv6_srh_free(h); }
};
using Srv6SrhHandle = std::unique_ptr<OpaqueSrv6Srh, Srv6SrhDeleter>;

struct TcpAuthDeleter {
    void operator()(lr_tcp_auth_t h) const noexcept { if (h) lr_tcp_auth_free(h); }
};
using TcpAuthHandle = std::unique_ptr<OpaqueTcpAuth, TcpAuthDeleter>;

struct TimerQueueDeleter {
    void operator()(lr_timer_queue_t h) const noexcept { if (h) lr_timer_queue_free(h); }
};
using TimerQueueHandle = std::unique_ptr<OpaqueTimerQueue, TimerQueueDeleter>;

struct WriteBufDeleter {
    void operator()(lr_write_buf_t h) const noexcept { if (h) lr_write_buf_free(h); }
};
using WriteBufHandle = std::unique_ptr<OpaqueWriteBuf, WriteBufDeleter>;

inline std::uint8_t babel_tlv_type_from_u8(std::uint8_t wire) {
    return lr_babel_tlv_type_from_u8(wire);
}

inline std::uint8_t babel_tlv_type_to_u8(std::uint8_t value) {
    return lr_babel_tlv_type_to_u8(value);
}

inline const char* babel_tlv_type_name(std::uint8_t value) {
    return lr_babel_tlv_type_name(value);
}

inline std::uint32_t babel_link_cost(std::uint16_t rxcost) {
    return lr_babel_link_cost(rxcost);
}

inline struct lr_best_path_config_t best_path_config_default() {
    return lr_best_path_config_default();
}

inline struct lr_best_path_config_t best_path_config_new(std::uint8_t always_compare_med, std::uint8_t missing_med_as_infinity, std::uint8_t deterministic_router_id, std::uint8_t prefer_externals, std::uint8_t count_confed_in_path_len, std::uint32_t multipath, std::uint8_t multipath_relax, std::uint8_t graceful_shutdown_least_preferred, std::uint8_t compare_igp_metric, std::uint8_t prefer_next_hop_self) {
    return lr_best_path_config_new(always_compare_med, missing_med_as_infinity, deterministic_router_id, prefer_externals, count_confed_in_path_len, multipath, multipath_relax, graceful_shutdown_least_preferred, compare_igp_metric, prefer_next_hop_self);
}

inline std::int32_t best_path_compare(lr_route_t a, lr_route_t b, struct lr_best_path_config_t cfg) {
    std::int32_t rc = lr_best_path_compare(a, b, cfg);
    if (rc < 0) throw Error(std::string("lr_best_path_compare failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_route_t best_path_select(const lr_route_t* routes, std::uintptr_t count, struct lr_best_path_config_t cfg) {
    return lr_best_path_select(routes, count, cfg);
}

inline std::int32_t best_path_rank(const lr_route_t* routes, std::uintptr_t count, struct lr_best_path_config_t cfg, struct lr_bytes_t* out) {
    std::int32_t rc = lr_best_path_rank(routes, count, cfg, out);
    if (rc < 0) throw Error(std::string("lr_best_path_rank failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t best_path_multipath(const lr_route_t* routes, std::uintptr_t count, struct lr_best_path_config_t cfg, struct lr_bytes_t* out) {
    std::int32_t rc = lr_best_path_multipath(routes, count, cfg, out);
    if (rc < 0) throw Error(std::string("lr_best_path_multipath failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t best_path_compare_multipath(lr_route_t a, lr_route_t b, struct lr_best_path_config_t cfg) {
    std::int32_t rc = lr_best_path_compare_multipath(a, b, cfg);
    if (rc < 0) throw Error(std::string("lr_best_path_compare_multipath failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t best_path_compare_out(lr_route_t a, lr_route_t b, struct lr_best_path_config_t cfg, std::int32_t* out) {
    std::int32_t rc = lr_best_path_compare_out(a, b, cfg, out);
    if (rc < 0) throw Error(std::string("lr_best_path_compare_out failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t best_path_compare_multipath_out(lr_route_t a, lr_route_t b, struct lr_best_path_config_t cfg, std::int32_t* out) {
    std::int32_t rc = lr_best_path_compare_multipath_out(a, b, cfg, out);
    if (rc < 0) throw Error(std::string("lr_best_path_compare_multipath_out failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t bfd_auth_type_from_u8(std::uint8_t v) {
    return lr_bfd_auth_type_from_u8(v);
}

inline std::uint8_t bfd_auth_type_to_u8(std::uint8_t v) {
    return lr_bfd_auth_type_to_u8(v);
}

inline const char* bfd_auth_type_name(std::uint8_t v) {
    return lr_bfd_auth_type_name(v);
}

inline std::uint8_t bfd_diagnostic_from_u8(std::uint8_t v) {
    return lr_bfd_diagnostic_from_u8(v);
}

inline std::uint8_t bfd_diagnostic_to_u8(std::uint8_t v) {
    return lr_bfd_diagnostic_to_u8(v);
}

inline const char* bfd_diagnostic_name(std::uint8_t v) {
    return lr_bfd_diagnostic_name(v);
}

inline std::uint8_t bfd_state_from_u8(std::uint8_t v) {
    return lr_bfd_state_from_u8(v);
}

inline std::uint8_t bfd_state_to_u8(std::uint8_t v) {
    return lr_bfd_state_to_u8(v);
}

inline const char* bfd_state_name(std::uint8_t v) {
    return lr_bfd_state_name(v);
}

inline std::uint8_t bfd_keyed_auth_algorithm_from_u8(std::uint8_t v) {
    return lr_bfd_keyed_auth_algorithm_from_u8(v);
}

inline std::uint8_t bfd_keyed_auth_algorithm_to_u8(std::uint8_t v) {
    return lr_bfd_keyed_auth_algorithm_to_u8(v);
}

inline const char* bfd_keyed_auth_algorithm_name(std::uint8_t v) {
    return lr_bfd_keyed_auth_algorithm_name(v);
}

inline std::int32_t bfd_auth_type_from_algorithm(std::int32_t algorithm) {
    std::int32_t rc = lr_bfd_auth_type_from_algorithm(algorithm);
    if (rc < 0) throw Error(std::string("lr_bfd_auth_type_from_algorithm failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline void bfd_session_event_array_free(lr_bfd_session_event_t* array, std::uintptr_t count) {
    lr_bfd_session_event_array_free(array, count);
}

inline lr_bgp_codec_t bgp_codec_with_asn4(std::uint8_t asn4) {
    return lr_bgp_codec_with_asn4(asn4);
}

inline std::int32_t bgp_reconcile_as4(std::uint8_t wire_present, const std::uint8_t* wire_data, std::uintptr_t wire_len, std::uint8_t as4_present, const std::uint8_t* as4_data, std::uintptr_t as4_len, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_reconcile_as4(wire_present, wire_data, wire_len, as4_present, as4_data, as4_len, out);
    if (rc < 0) throw Error(std::string("lr_bgp_reconcile_as4 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_decode_tlv_stream(const std::uint8_t* data, std::uintptr_t len, std::uintptr_t* out_count, struct lr_bgp_ls_tlv_entry_t ** out_array) {
    std::int32_t rc = lr_bgp_decode_tlv_stream(data, len, out_count, out_array);
    if (rc < 0) throw Error(std::string("lr_bgp_decode_tlv_stream failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_encode_tlv_stream(const struct lr_bgp_ls_tlv_entry_t* tlvs, std::uintptr_t count, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_encode_tlv_stream(tlvs, count, out);
    if (rc < 0) throw Error(std::string("lr_bgp_encode_tlv_stream failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline void bgp_ls_tlv_array_free(struct lr_bgp_ls_tlv_entry_t* arr, std::uintptr_t count) {
    lr_bgp_ls_tlv_array_free(arr, count);
}

inline std::int32_t bgp_labeled_nlri_encode_list(const std::uint8_t* data, std::uintptr_t len, std::uint8_t add_path, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_labeled_nlri_encode_list(data, len, add_path, out);
    if (rc < 0) throw Error(std::string("lr_bgp_labeled_nlri_encode_list failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_bgp_community_t bgp_community_from_u32(std::uint32_t value) {
    return lr_bgp_community_from_u32(value);
}

inline lr_bgp_community_t bgp_community_new_well_known(std::int32_t kind) {
    return lr_bgp_community_new_well_known(kind);
}

inline std::int32_t bgp_community_encode_set(const std::uint32_t* values, std::uintptr_t count, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_community_encode_set(values, count, out);
    if (rc < 0) throw Error(std::string("lr_bgp_community_encode_set failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_community_decode_set(const std::uint8_t* data, std::uintptr_t len, struct lr_bytes_t* out_values, std::uintptr_t* out_count) {
    std::int32_t rc = lr_bgp_community_decode_set(data, len, out_values, out_count);
    if (rc < 0) throw Error(std::string("lr_bgp_community_decode_set failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_large_community_encode_set(const std::uint32_t* triples, std::uintptr_t count, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_large_community_encode_set(triples, count, out);
    if (rc < 0) throw Error(std::string("lr_bgp_large_community_encode_set failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_large_community_decode_set(const std::uint8_t* data, std::uintptr_t len, struct lr_bytes_t* out_values, std::uintptr_t* out_count) {
    std::int32_t rc = lr_bgp_large_community_decode_set(data, len, out_values, out_count);
    if (rc < 0) throw Error(std::string("lr_bgp_large_community_decode_set failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_ext_community_encode_set(const struct lr_ext_comm_t* specs, std::uintptr_t count, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_ext_community_encode_set(specs, count, out);
    if (rc < 0) throw Error(std::string("lr_bgp_ext_community_encode_set failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_ext_community_decode_set(const std::uint8_t* data, std::uintptr_t len, struct lr_bytes_t* out_values, std::uintptr_t* out_count) {
    std::int32_t rc = lr_bgp_ext_community_decode_set(data, len, out_values, out_count);
    if (rc < 0) throw Error(std::string("lr_bgp_ext_community_decode_set failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t bgp_error_code_from_u8(std::uint8_t v) {
    return lr_bgp_error_code_from_u8(v);
}

inline std::uint8_t bgp_error_code_to_u8(std::uint8_t v) {
    return lr_bgp_error_code_to_u8(v);
}

inline const char* bgp_error_code_name(std::uint8_t v) {
    return lr_bgp_error_code_name(v);
}

inline std::uint8_t bgp_open_error_subcode_from_u8(std::uint8_t v) {
    return lr_bgp_open_error_subcode_from_u8(v);
}

inline std::uint8_t bgp_open_error_subcode_to_u8(std::uint8_t v) {
    return lr_bgp_open_error_subcode_to_u8(v);
}

inline const char* bgp_open_error_subcode_name(std::uint8_t v) {
    return lr_bgp_open_error_subcode_name(v);
}

inline std::uint8_t bgp_update_error_subcode_from_u8(std::uint8_t v) {
    return lr_bgp_update_error_subcode_from_u8(v);
}

inline std::uint8_t bgp_update_error_subcode_to_u8(std::uint8_t v) {
    return lr_bgp_update_error_subcode_to_u8(v);
}

inline const char* bgp_update_error_subcode_name(std::uint8_t v) {
    return lr_bgp_update_error_subcode_name(v);
}

inline std::uint8_t bgp_header_error_subcode_from_u8(std::uint8_t v) {
    return lr_bgp_header_error_subcode_from_u8(v);
}

inline std::uint8_t bgp_header_error_subcode_to_u8(std::uint8_t v) {
    return lr_bgp_header_error_subcode_to_u8(v);
}

inline const char* bgp_header_error_subcode_name(std::uint8_t v) {
    return lr_bgp_header_error_subcode_name(v);
}

inline std::uint8_t bgp_cease_subcode_from_u8(std::uint8_t v) {
    return lr_bgp_cease_subcode_from_u8(v);
}

inline std::uint8_t bgp_cease_subcode_to_u8(std::uint8_t v) {
    return lr_bgp_cease_subcode_to_u8(v);
}

inline const char* bgp_cease_subcode_name(std::uint8_t v) {
    return lr_bgp_cease_subcode_name(v);
}

inline std::uint8_t bgp_message_type_from_u8(std::uint8_t v) {
    return lr_bgp_message_type_from_u8(v);
}

inline std::uint8_t bgp_message_type_to_u8(std::uint8_t v) {
    return lr_bgp_message_type_to_u8(v);
}

inline const char* bgp_message_type_name(std::uint8_t v) {
    return lr_bgp_message_type_name(v);
}

inline std::uint8_t bgp_capability_code_from_u8(std::uint8_t v) {
    return lr_bgp_capability_code_from_u8(v);
}

inline std::uint8_t bgp_capability_code_to_u8(std::uint8_t v) {
    return lr_bgp_capability_code_to_u8(v);
}

inline const char* bgp_capability_code_name(std::uint8_t v) {
    return lr_bgp_capability_code_name(v);
}

inline std::uint16_t bgp_ls_nlri_type_from_u16(std::uint16_t v) {
    return lr_bgp_ls_nlri_type_from_u16(v);
}

inline std::uint16_t bgp_ls_nlri_type_to_u16(std::uint16_t v) {
    return lr_bgp_ls_nlri_type_to_u16(v);
}

inline const char* bgp_ls_nlri_type_name(std::uint16_t v) {
    return lr_bgp_ls_nlri_type_name(v);
}

inline std::uint8_t bgp_as_path_type_from_u8(std::uint8_t v) {
    return lr_bgp_as_path_type_from_u8(v);
}

inline std::uint8_t bgp_as_path_type_to_u8(std::uint8_t v) {
    return lr_bgp_as_path_type_to_u8(v);
}

inline const char* bgp_as_path_type_name(std::uint8_t v) {
    return lr_bgp_as_path_type_name(v);
}

inline std::uint8_t bgp_origin_kind_from_u8(std::uint8_t v) {
    return lr_bgp_origin_kind_from_u8(v);
}

inline std::uint8_t bgp_origin_kind_to_u8(std::uint8_t v) {
    return lr_bgp_origin_kind_to_u8(v);
}

inline const char* bgp_origin_kind_name(std::uint8_t v) {
    return lr_bgp_origin_kind_name(v);
}

inline std::uint8_t bgp_community_kind_from_u8(std::uint8_t v) {
    return lr_bgp_community_kind_from_u8(v);
}

inline std::uint8_t bgp_community_kind_to_u8(std::uint8_t v) {
    return lr_bgp_community_kind_to_u8(v);
}

inline const char* bgp_community_kind_name(std::uint8_t v) {
    return lr_bgp_community_kind_name(v);
}

inline std::uint8_t bgp_route_refresh_subtype_from_u8(std::uint8_t v) {
    return lr_bgp_route_refresh_subtype_from_u8(v);
}

inline std::uint8_t bgp_route_refresh_subtype_to_u8(std::uint8_t v) {
    return lr_bgp_route_refresh_subtype_to_u8(v);
}

inline const char* bgp_route_refresh_subtype_name(std::uint8_t v) {
    return lr_bgp_route_refresh_subtype_name(v);
}

inline std::int32_t bgp_ls_decode_tlv_stream(const std::uint8_t* data, std::uintptr_t len, lr_bgp_ls_tlv_vec_t* out) {
    std::int32_t rc = lr_bgp_ls_decode_tlv_stream(data, len, out);
    if (rc < 0) throw Error(std::string("lr_bgp_ls_decode_tlv_stream failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_ls_encode_tlv_stream(lr_bgp_ls_tlv_vec_t vec, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_ls_encode_tlv_stream(vec, out);
    if (rc < 0) throw Error(std::string("lr_bgp_ls_encode_tlv_stream failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_ls_attr_decode(const std::uint8_t* data, std::uintptr_t len, lr_bgp_ls_attr_t* out) {
    std::int32_t rc = lr_bgp_ls_attr_decode(data, len, out);
    if (rc < 0) throw Error(std::string("lr_bgp_ls_attr_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_bgp_message_t bgp_message_new_open(std::uint32_t my_as, std::uint16_t hold_time, std::uint32_t bgp_id, std::uint8_t as4) {
    return lr_bgp_message_new_open(my_as, hold_time, bgp_id, as4);
}

inline lr_bgp_message_t bgp_message_new_update() {
    return lr_bgp_message_new_update();
}

inline lr_bgp_message_t bgp_message_new_notification(std::uint8_t error_code, std::uint8_t error_subcode, const std::uint8_t* data, std::uintptr_t data_len) {
    return lr_bgp_message_new_notification(error_code, error_subcode, data, data_len);
}

inline lr_bgp_message_t bgp_message_new_notification_from_code(std::uint8_t error_code, std::uint8_t error_subcode, const std::uint8_t* data, std::uintptr_t data_len) {
    return lr_bgp_message_new_notification_from_code(error_code, error_subcode, data, data_len);
}

inline lr_bgp_message_t bgp_message_new_keepalive() {
    return lr_bgp_message_new_keepalive();
}

inline lr_bgp_message_t bgp_message_new_route_refresh(std::uint16_t afi, std::uint8_t safi, std::uint8_t subtype) {
    return lr_bgp_message_new_route_refresh(afi, safi, subtype);
}

inline lr_bgp_message_t bgp_message_new_begin_of_rib(std::uint16_t afi, std::uint8_t safi) {
    return lr_bgp_message_new_begin_of_rib(afi, safi);
}

inline lr_bgp_message_t bgp_message_new_end_of_rib(std::uint16_t afi, std::uint8_t safi) {
    return lr_bgp_message_new_end_of_rib(afi, safi);
}

inline lr_bgp_message_t bgp_message_new_open_auto_as4(std::uint32_t my_as, std::uint16_t hold_time, std::uint32_t bgp_id) {
    return lr_bgp_message_new_open_auto_as4(my_as, hold_time, bgp_id);
}

inline std::uint8_t bgp_attr_type_to_u8(std::uint8_t t) {
    return lr_bgp_attr_type_to_u8(t);
}

inline std::int32_t bgp_attr_type_from_u8(std::uint8_t wire, std::uint8_t* out_canonical) {
    std::int32_t rc = lr_bgp_attr_type_from_u8(wire, out_canonical);
    if (rc < 0) throw Error(std::string("lr_bgp_attr_type_from_u8 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_bgp_as_path_t bgp_as_path_from_sequence(const std::uint32_t* ases, std::uintptr_t count) {
    return lr_bgp_as_path_from_sequence(ases, count);
}

inline lr_bgp_as_path_t bgp_as_path_decode_2(const std::uint8_t* data, std::uintptr_t len) {
    return lr_bgp_as_path_decode_2(data, len);
}

inline lr_bgp_as_path_t bgp_as_path_decode_4(const std::uint8_t* data, std::uintptr_t len) {
    return lr_bgp_as_path_decode_4(data, len);
}

inline std::int32_t bgp_compute_originator_id(std::uint8_t existing_present, const std::uint8_t* existing_addr, std::uint32_t local_bgp_id, std::uint8_t* out_addr, std::uint8_t* out_present) {
    std::int32_t rc = lr_bgp_compute_originator_id(existing_present, existing_addr, local_bgp_id, out_addr, out_present);
    if (rc < 0) throw Error(std::string("lr_bgp_compute_originator_id failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t bgp_cluster_list_has_loop(const std::uint8_t* cluster_list, std::uintptr_t count, std::uint32_t local_cluster) {
    return lr_bgp_cluster_list_has_loop(cluster_list, count, local_cluster);
}

inline std::int32_t bgp_prepend_cluster_id(const std::uint8_t* cluster_list, std::uintptr_t count, std::uint32_t local_cluster, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_prepend_cluster_id(cluster_list, count, local_cluster, out);
    if (rc < 0) throw Error(std::string("lr_bgp_prepend_cluster_id failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_otc_on_receive(std::uint8_t existing_present, std::uint32_t existing_value, std::uint8_t local_role, std::uint32_t peer_as, std::uint32_t* out_value, std::uint8_t* out_present) {
    std::int32_t rc = lr_bgp_otc_on_receive(existing_present, existing_value, local_role, peer_as, out_value, out_present);
    if (rc < 0) throw Error(std::string("lr_bgp_otc_on_receive failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t bgp_otc_can_advertise(std::uint32_t route_otc, std::uint8_t local_role) {
    return lr_bgp_otc_can_advertise(route_otc, local_role);
}

inline void bgp_ext_next_hop_tuple_array_free(struct lr_bgp_ext_next_hop_tuple_t* arr, std::uintptr_t count) {
    lr_bgp_ext_next_hop_tuple_array_free(arr, count);
}

inline std::uint8_t bgp_ext_next_hop_supports(const struct lr_bgp_ext_next_hop_tuple_t* tuples, std::uintptr_t count, std::uint16_t nlri_afi, std::uint8_t nlri_safi, std::uint16_t nh_afi) {
    return lr_bgp_ext_next_hop_supports(tuples, count, nlri_afi, nlri_safi, nh_afi);
}

inline std::int32_t bgp_labeled_nlri_ipv4_implicit_null(const std::uint8_t* prefix_addr, std::uint8_t prefix_len, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_labeled_nlri_ipv4_implicit_null(prefix_addr, prefix_len, out);
    if (rc < 0) throw Error(std::string("lr_bgp_labeled_nlri_ipv4_implicit_null failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bmp_decode(const std::uint8_t* data, std::uintptr_t len, lr_bmp_message_t* out) {
    std::int32_t rc = lr_bmp_decode(data, len, out);
    if (rc < 0) throw Error(std::string("lr_bmp_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bmp_encode(lr_bmp_message_t message, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bmp_encode(message, out);
    if (rc < 0) throw Error(std::string("lr_bmp_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_bmp_message_t bmp_message_route_monitoring(const struct lr_bmp_peer_header_t* peer, const std::uint8_t* bgp_update, std::uintptr_t bgp_len) {
    return lr_bmp_message_route_monitoring(peer, bgp_update, bgp_len);
}

inline lr_bmp_message_t bmp_message_termination(const struct lr_bmp_tlv_t* info, std::uintptr_t count) {
    return lr_bmp_message_termination(info, count);
}

inline lr_bmp_message_t bmp_message_initiation(const struct lr_bmp_tlv_t* info, std::uintptr_t count) {
    return lr_bmp_message_initiation(info, count);
}

inline lr_bmp_message_t bmp_message_peer_down(const struct lr_bmp_peer_header_t* peer, std::uint8_t reason, const std::uint8_t* data, std::uintptr_t data_len) {
    return lr_bmp_message_peer_down(peer, reason, data, data_len);
}

inline lr_bmp_message_t bmp_message_peer_up(const struct lr_bmp_peer_header_t* peer, const std::uint8_t* local_addr, std::uintptr_t local_addr_len, std::uint16_t local_port, std::uint16_t remote_port, const std::uint8_t* sent_open, std::uintptr_t sent_open_len, const std::uint8_t* received_open, std::uintptr_t received_open_len) {
    return lr_bmp_message_peer_up(peer, local_addr, local_addr_len, local_port, remote_port, sent_open, sent_open_len, received_open, received_open_len);
}

inline std::uint8_t bmp_peer_flags_is_ipv6(std::uint8_t peer_flags) {
    return lr_bmp_peer_flags_is_ipv6(peer_flags);
}

inline std::uint8_t bmp_peer_flags_is_post_policy(std::uint8_t peer_flags) {
    return lr_bmp_peer_flags_is_post_policy(peer_flags);
}

inline std::uint8_t bmp_peer_flags_is_legacy_as_path(std::uint8_t peer_flags) {
    return lr_bmp_peer_flags_is_legacy_as_path(peer_flags);
}

inline std::uint8_t bmp_msg_type_from_u8(std::uint8_t v) {
    return lr_bmp_msg_type_from_u8(v);
}

inline std::uint8_t bmp_msg_type_to_u8(std::uint8_t v) {
    return lr_bmp_msg_type_to_u8(v);
}

inline const char* bmp_msg_type_name(std::uint8_t v) {
    return lr_bmp_msg_type_name(v);
}

inline std::uint8_t bmp_peer_type_from_u8(std::uint8_t v) {
    return lr_bmp_peer_type_from_u8(v);
}

inline std::uint8_t bmp_peer_type_to_u8(std::uint8_t v) {
    return lr_bmp_peer_type_to_u8(v);
}

inline const char* bmp_peer_type_name(std::uint8_t v) {
    return lr_bmp_peer_type_name(v);
}

inline std::uint8_t bmp_peer_down_reason_from_u8(std::uint8_t v) {
    return lr_bmp_peer_down_reason_from_u8(v);
}

inline std::uint8_t bmp_peer_down_reason_to_u8(std::uint8_t v) {
    return lr_bmp_peer_down_reason_to_u8(v);
}

inline const char* bmp_peer_down_reason_name(std::uint8_t v) {
    return lr_bmp_peer_down_reason_name(v);
}

inline std::uint8_t bgp_cap_code_from_wire(std::uint8_t wire) {
    return lr_bgp_cap_code_from_wire(wire);
}

inline lr_bgp_capability_t bgp_cap_four_octet_as(std::uint32_t asn) {
    return lr_bgp_cap_four_octet_as(asn);
}

inline std::uint8_t bgp_cap_code(lr_bgp_capability_t cap) {
    return lr_bgp_cap_code(cap);
}

inline std::uintptr_t bgp_cap_value_len(lr_bgp_capability_t cap) {
    return lr_bgp_cap_value_len(cap);
}

inline std::uintptr_t bgp_cap_value(lr_bgp_capability_t cap, std::uint8_t* out, std::uintptr_t cap_size) {
    return lr_bgp_cap_value(cap, out, cap_size);
}

inline std::uint32_t bgp_cap_as_four_octet(lr_bgp_capability_t cap) {
    return lr_bgp_cap_as_four_octet(cap);
}

inline lr_bgp_capability_t bgp_cap_multiprotocol(std::uint16_t afi, std::uint8_t safi) {
    return lr_bgp_cap_multiprotocol(afi, safi);
}

inline std::uint8_t bgp_cap_as_multiprotocol(lr_bgp_capability_t cap, std::uint16_t* out_afi, std::uint8_t* out_safi) {
    return lr_bgp_cap_as_multiprotocol(cap, out_afi, out_safi);
}

inline lr_bgp_capability_t bgp_cap_extended_next_hop(const struct lr_bgp_ext_next_hop_tuple_t* tuples, std::uintptr_t count) {
    return lr_bgp_cap_extended_next_hop(tuples, count);
}

inline std::uintptr_t bgp_cap_extended_next_hop_len(lr_bgp_capability_t cap) {
    return lr_bgp_cap_extended_next_hop_len(cap);
}

inline std::uintptr_t bgp_cap_extended_next_hop_tuples(lr_bgp_capability_t cap, struct lr_bgp_ext_next_hop_tuple_t* out, std::uintptr_t cap_size) {
    return lr_bgp_cap_extended_next_hop_tuples(cap, out, cap_size);
}

inline lr_bgp_capability_t bgp_cap_new(std::uint8_t code, const std::uint8_t* value, std::uintptr_t value_len) {
    return lr_bgp_cap_new(code, value, value_len);
}

inline void bgp_cap_free(lr_bgp_capability_t cap) {
    lr_bgp_cap_free(cap);
}

inline lr_bgp_capability_t bgp_cap_route_refresh() {
    return lr_bgp_cap_route_refresh();
}

inline lr_bgp_capability_t bgp_cap_add_path(const struct lr_bgp_cap_add_path_family_t* families, std::uintptr_t count) {
    return lr_bgp_cap_add_path(families, count);
}

inline std::uintptr_t bgp_cap_as_add_path_len(lr_bgp_capability_t cap) {
    return lr_bgp_cap_as_add_path_len(cap);
}

inline std::uintptr_t bgp_cap_as_add_path(lr_bgp_capability_t cap, struct lr_bgp_cap_add_path_family_t* out, std::uintptr_t cap_size) {
    return lr_bgp_cap_as_add_path(cap, out, cap_size);
}

inline lr_bgp_capability_t bgp_cap_enhanced_rr() {
    return lr_bgp_cap_enhanced_rr();
}

inline lr_bgp_capability_t bgp_cap_graceful_restart(std::uint8_t restart_flags, std::uint16_t restart_time_secs, const struct lr_bgp_cap_gr_family_t* families, std::uintptr_t count) {
    return lr_bgp_cap_graceful_restart(restart_flags, restart_time_secs, families, count);
}

inline std::uint8_t bgp_cap_as_graceful_restart(lr_bgp_capability_t cap, std::uint8_t* out_flags, std::uint16_t* out_time) {
    return lr_bgp_cap_as_graceful_restart(cap, out_flags, out_time);
}

inline std::uintptr_t bgp_cap_as_graceful_restart_families_len(lr_bgp_capability_t cap) {
    return lr_bgp_cap_as_graceful_restart_families_len(cap);
}

inline std::uintptr_t bgp_cap_as_graceful_restart_families(lr_bgp_capability_t cap, struct lr_bgp_cap_gr_family_t* out, std::uintptr_t cap_size) {
    return lr_bgp_cap_as_graceful_restart_families(cap, out, cap_size);
}

inline lr_bgp_capability_t bgp_cap_long_lived_gr(const struct lr_bgp_cap_llgr_family_t* families, std::uintptr_t count) {
    return lr_bgp_cap_long_lived_gr(families, count);
}

inline std::uintptr_t bgp_cap_as_long_lived_gr_len(lr_bgp_capability_t cap) {
    return lr_bgp_cap_as_long_lived_gr_len(cap);
}

inline std::uintptr_t bgp_cap_as_long_lived_gr(lr_bgp_capability_t cap, struct lr_bgp_cap_llgr_family_t* out, std::uintptr_t cap_size) {
    return lr_bgp_cap_as_long_lived_gr(cap, out, cap_size);
}

inline std::int32_t bgp_cap_encode_set(const lr_bgp_capability_t* caps, std::uintptr_t count, lr_bytes_t_handle* out) {
    std::int32_t rc = lr_bgp_cap_encode_set(caps, count, out);
    if (rc < 0) throw Error(std::string("lr_bgp_cap_encode_set failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_cap_decode_set(const std::uint8_t* data, std::uintptr_t len, lr_bgp_capability_array_t* out_caps, std::uintptr_t* out_count) {
    std::int32_t rc = lr_bgp_cap_decode_set(data, len, out_caps, out_count);
    if (rc < 0) throw Error(std::string("lr_bgp_cap_decode_set failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline void bgp_cap_bytes_free(lr_bytes_t_handle b) {
    lr_bgp_cap_bytes_free(b);
}

inline std::uintptr_t bgp_cap_bytes_len(lr_bytes_t_handle b) {
    return lr_bgp_cap_bytes_len(b);
}

inline const std::uint8_t* bgp_cap_bytes_ptr(lr_bytes_t_handle b) {
    return lr_bgp_cap_bytes_ptr(b);
}

inline void bgp_cap_array_free(lr_bgp_capability_array_t arr) {
    lr_bgp_cap_array_free(arr);
}

inline std::int32_t bgp_decode(const std::uint8_t* data, std::uintptr_t len, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_decode(data, len, out);
    if (rc < 0) throw Error(std::string("lr_bgp_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_decode_v2(const std::uint8_t* data, std::uintptr_t len, struct lr_bytes_t* out) {
    std::int32_t rc = lr_ospf_decode_v2(data, len, out);
    if (rc < 0) throw Error(std::string("lr_ospf_decode_v2 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t babel_decode(const std::uint8_t* data, std::uintptr_t len, struct lr_bytes_t* out) {
    std::int32_t rc = lr_babel_decode(data, len, out);
    if (rc < 0) throw Error(std::string("lr_babel_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_encode_ipv4_nlri(const struct lr_prefix_t* prefixes, std::uintptr_t count, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_encode_ipv4_nlri(prefixes, count, out);
    if (rc < 0) throw Error(std::string("lr_bgp_encode_ipv4_nlri failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_decode_ipv4_nlri(const std::uint8_t* data, std::uintptr_t len, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_decode_ipv4_nlri(data, len, out);
    if (rc < 0) throw Error(std::string("lr_bgp_decode_ipv4_nlri failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline struct lr_asn_t asn_new(std::uint32_t value) {
    return lr_asn_new(value);
}

inline struct lr_router_id_t router_id_from_u32(std::uint32_t value) {
    return lr_router_id_from_u32(value);
}

inline IpAddr* ip_addr_from_bytes(const std::uint8_t* bytes, std::uintptr_t len) {
    return lr_ip_addr_from_bytes(bytes, len);
}

inline std::int32_t ip_net_into_inner(const struct lr_prefix_t* net, struct lr_prefix_t* out) {
    std::int32_t rc = lr_ip_net_into_inner(net, out);
    if (rc < 0) throw Error(std::string("lr_ip_net_into_inner failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t damping_default_config(struct lr_damping_config_t* out) {
    std::int32_t rc = lr_damping_default_config(out);
    if (rc < 0) throw Error(std::string("lr_damping_default_config failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t damping_config_new(std::uint32_t additive_incr, std::uint32_t suppress_threshold, std::uint32_t reuse_threshold, std::uint32_t upper_limit, std::uint64_t decay_interval_s, double decay_factor_active, double decay_factor_withdrawn, struct lr_damping_config_t* out) {
    std::int32_t rc = lr_damping_config_new(additive_incr, suppress_threshold, reuse_threshold, upper_limit, decay_interval_s, decay_factor_active, decay_factor_withdrawn, out);
    if (rc < 0) throw Error(std::string("lr_damping_config_new failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t damping_config_validate(const struct lr_damping_config_t* cfg) {
    std::int32_t rc = lr_damping_config_validate(cfg);
    if (rc < 0) throw Error(std::string("lr_damping_config_validate failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline void damping_config_free(struct lr_damping_config_t _cfg) {
    lr_damping_config_free(_cfg);
}

inline std::uint32_t abi_version() {
    return lr_abi_version();
}

inline std::int32_t policy_peephole_optimize(const std::uint8_t* data, std::uintptr_t len, struct lr_bytes_t* out) {
    std::int32_t rc = lr_policy_peephole_optimize(data, len, out);
    if (rc < 0) throw Error(std::string("lr_policy_peephole_optimize failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t policy_lexer_tokenize(const char* src, struct lr_bytes_t* out) {
    std::int32_t rc = lr_policy_lexer_tokenize(src, out);
    if (rc < 0) throw Error(std::string("lr_policy_lexer_tokenize failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_filter_t policy_parse_filter(const char* name, const char* src) {
    return lr_policy_parse_filter(name, src);
}

inline struct lr_ldp_id_t ldp_id_new(const std::uint8_t* lsr_id, std::uint16_t label_space) {
    return lr_ldp_id_new(lsr_id, label_space);
}

inline std::int32_t ldp_id_to_bytes(struct lr_ldp_id_t id, std::uint8_t* out) {
    std::int32_t rc = lr_ldp_id_to_bytes(id, out);
    if (rc < 0) throw Error(std::string("lr_ldp_id_to_bytes failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline struct lr_ldp_id_t ldp_id_from_bytes(const std::uint8_t* bytes) {
    return lr_ldp_id_from_bytes(bytes);
}

inline std::int32_t ldp_encode_hello_pdu(struct lr_ldp_id_t sender, std::uint32_t message_id, std::uint16_t hold_time, std::uint8_t target, struct lr_bytes_t* out) {
    std::int32_t rc = lr_ldp_encode_hello_pdu(sender, message_id, hold_time, target, out);
    if (rc < 0) throw Error(std::string("lr_ldp_encode_hello_pdu failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ldp_decode(const std::uint8_t* data, std::uintptr_t len, lr_ldp_pdu_t* out) {
    std::int32_t rc = lr_ldp_decode(data, len, out);
    if (rc < 0) throw Error(std::string("lr_ldp_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint16_t ldp_message_type_from_u16(std::uint16_t v) {
    return lr_ldp_message_type_from_u16(v);
}

inline std::uint16_t ldp_message_type_to_u16(std::uint16_t v) {
    return lr_ldp_message_type_to_u16(v);
}

inline const char* ldp_message_type_name(std::uint16_t v) {
    return lr_ldp_message_type_name(v);
}

inline std::uint16_t ldp_tlv_type_from_u16(std::uint16_t v) {
    return lr_ldp_tlv_type_from_u16(v);
}

inline std::uint16_t ldp_tlv_type_to_u16(std::uint16_t v) {
    return lr_ldp_tlv_type_to_u16(v);
}

inline const char* ldp_tlv_type_name(std::uint16_t v) {
    return lr_ldp_tlv_type_name(v);
}

inline std::uint8_t ldp_advertisement_mode_from_u8(std::uint8_t v) {
    return lr_ldp_advertisement_mode_from_u8(v);
}

inline std::uint8_t ldp_advertisement_mode_to_u8(std::uint8_t v) {
    return lr_ldp_advertisement_mode_to_u8(v);
}

inline const char* ldp_advertisement_mode_name(std::uint8_t v) {
    return lr_ldp_advertisement_mode_name(v);
}

inline std::int32_t ldp_compare_transport_addrs(std::uint8_t a_is_v6, const std::uint8_t* a, std::uint8_t b_is_v6, const std::uint8_t* b) {
    std::int32_t rc = lr_ldp_compare_transport_addrs(a_is_v6, a, b_is_v6, b);
    if (rc < 0) throw Error(std::string("lr_ldp_compare_transport_addrs failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ldp_role_for(std::uint8_t local_is_v6, const std::uint8_t* local, std::uint8_t remote_is_v6, const std::uint8_t* remote) {
    std::int32_t rc = lr_ldp_role_for(local_is_v6, local, remote_is_v6, remote);
    if (rc < 0) throw Error(std::string("lr_ldp_role_for failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_ldp_fec_t ldp_fec_new_wildcard() {
    return lr_ldp_fec_new_wildcard();
}

inline lr_ldp_fec_t ldp_fec_new_prefix(const std::uint8_t* prefix_v4, const std::uint8_t* prefix_v6, std::uint8_t prefix_len) {
    return lr_ldp_fec_new_prefix(prefix_v4, prefix_v6, prefix_len);
}

inline std::uint32_t ldp_status_code_new(std::uint32_t code) {
    return lr_ldp_status_code_new(code);
}

inline std::uint8_t ldp_status_code_is_fatal(std::uint32_t code) {
    return lr_ldp_status_code_is_fatal(code);
}

inline std::uint8_t ldp_status_code_is_forward(std::uint32_t code) {
    return lr_ldp_status_code_is_forward(code);
}

inline std::int32_t mpls_label_stack_decode_3octet_count(const std::uint8_t* data, std::uintptr_t len, std::uintptr_t count, lr_mpls_label_stack_t* out) {
    std::int32_t rc = lr_mpls_label_stack_decode_3octet_count(data, len, count, out);
    if (rc < 0) throw Error(std::string("lr_mpls_label_stack_decode_3octet_count failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_mpls_label_t mpls_label_new_value(std::uint32_t value) {
    return lr_mpls_label_new_value(value);
}

inline std::uint8_t mpls_label_is_valid_value(std::uint32_t value) {
    return lr_mpls_label_is_valid_value(value);
}

inline lr_mpls_label_stack_t mpls_label_stack_from_vec(const lr_mpls_label_t* labels, std::uintptr_t count) {
    return lr_mpls_label_stack_from_vec(labels, count);
}

inline const char* mpls_label_stack_error_name(std::int32_t v) {
    return lr_mpls_label_stack_error_name(v);
}

inline std::int32_t mpls_stack_last_err_code() {
    std::int32_t rc = lr_mpls_stack_last_err_code();
    if (rc < 0) throw Error(std::string("lr_mpls_stack_last_err_code failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t mrt_decode(const std::uint8_t* data, std::uintptr_t len, lr_mrt_record_t* out) {
    std::int32_t rc = lr_mrt_decode(data, len, out);
    if (rc < 0) throw Error(std::string("lr_mrt_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t mrt_encode_peer_index_table(std::uint32_t timestamp, std::uint32_t collector_bgp_id, const char* view_name, const struct lr_mrt_peer_entry_t* peers, std::uintptr_t peer_count, struct lr_bytes_t* out) {
    std::int32_t rc = lr_mrt_encode_peer_index_table(timestamp, collector_bgp_id, view_name, peers, peer_count, out);
    if (rc < 0) throw Error(std::string("lr_mrt_encode_peer_index_table failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t mrt_encode_rib_table(std::uint32_t timestamp, std::uint32_t sequence, const std::uint8_t* prefix_addr, std::uint8_t prefix_len, std::uint8_t is_ipv6, std::uint8_t add_path, const struct lr_mrt_rib_entry_t* entries, std::uintptr_t entry_count, struct lr_bytes_t* out) {
    std::int32_t rc = lr_mrt_encode_rib_table(timestamp, sequence, prefix_addr, prefix_len, is_ipv6, add_path, entries, entry_count, out);
    if (rc < 0) throw Error(std::string("lr_mrt_encode_rib_table failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t mrt_walk_attributes(const struct lr_mrt_rib_entry_t* entry, struct lr_mrt_attr_summary_t* out_summary, std::uint8_t* as_path_buf, std::uintptr_t as_path_cap, std::uint8_t* communities_buf, std::uintptr_t communities_cap) {
    std::int32_t rc = lr_mrt_walk_attributes(entry, out_summary, as_path_buf, as_path_cap, communities_buf, communities_cap);
    if (rc < 0) throw Error(std::string("lr_mrt_walk_attributes failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_mrt_record_t mrt_record_bgp4mp_message(std::uint32_t peer_as, std::uint32_t local_as, std::uint16_t ifindex, std::uint16_t af, const std::uint8_t* peer_addr, std::uintptr_t peer_addr_len, const std::uint8_t* local_addr, std::uintptr_t local_addr_len, const std::uint8_t* message, std::uintptr_t message_len) {
    return lr_mrt_record_bgp4mp_message(peer_as, local_as, ifindex, af, peer_addr, peer_addr_len, local_addr, local_addr_len, message, message_len);
}

inline lr_mrt_record_t mrt_record_bgp4mp_state_change(std::uint32_t peer_as, std::uint32_t local_as, std::uint16_t ifindex, std::uint16_t af, const std::uint8_t* peer_addr, std::uintptr_t peer_addr_len, const std::uint8_t* local_addr, std::uintptr_t local_addr_len, std::uint16_t old_state, std::uint16_t new_state) {
    return lr_mrt_record_bgp4mp_state_change(peer_as, local_as, ifindex, af, peer_addr, peer_addr_len, local_addr, local_addr_len, old_state, new_state);
}

inline std::int32_t mrt_encode_attributes(lr_attributes_t attrs, struct lr_bytes_t* out) {
    std::int32_t rc = lr_mrt_encode_attributes(attrs, out);
    if (rc < 0) throw Error(std::string("lr_mrt_encode_attributes failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_decode_v2_packet(const std::uint8_t* data, std::uintptr_t len, lr_ospf_packet_t* out) {
    std::int32_t rc = lr_ospf_decode_v2_packet(data, len, out);
    if (rc < 0) throw Error(std::string("lr_ospf_decode_v2_packet failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_decode_v3_packet(const std::uint8_t* data, std::uintptr_t len, lr_ospf_packet_t* out) {
    std::int32_t rc = lr_ospf_decode_v3_packet(data, len, out);
    if (rc < 0) throw Error(std::string("lr_ospf_decode_v3_packet failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_encode_packet(lr_ospf_packet_t packet, struct lr_bytes_t* out) {
    std::int32_t rc = lr_ospf_encode_packet(packet, out);
    if (rc < 0) throw Error(std::string("lr_ospf_encode_packet failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_finalize_v2_packet(std::uint8_t* bytes, std::uintptr_t len) {
    return lr_ospf_finalize_v2_packet(bytes, len);
}

inline std::uintptr_t ospf_finalize_v2_stream(std::uint8_t* bytes, std::uintptr_t len) {
    return lr_ospf_finalize_v2_stream(bytes, len);
}

inline std::uint8_t ospf_v2_packet_checksum_ok(const std::uint8_t* bytes, std::uintptr_t len) {
    return lr_ospf_v2_packet_checksum_ok(bytes, len);
}

inline std::uint8_t ospf_v3_packet_checksum_ok(const std::uint8_t* bytes, std::uintptr_t len, const std::uint8_t* src, const std::uint8_t* dst) {
    return lr_ospf_v3_packet_checksum_ok(bytes, len, src, dst);
}

inline std::uint8_t ospf_finalize_v3_packet(std::uint8_t* bytes, std::uintptr_t len, const std::uint8_t* src, const std::uint8_t* dst) {
    return lr_ospf_finalize_v3_packet(bytes, len, src, dst);
}

inline std::uintptr_t ospf_finalize_v3_stream(std::uint8_t* bytes, std::uintptr_t len, const std::uint8_t* src, const std::uint8_t* dst) {
    return lr_ospf_finalize_v3_stream(bytes, len, src, dst);
}

inline std::int32_t ospf_summary_lsa_id_for(const std::uint8_t* prefix_v4, const std::uint8_t* prefix_v6, std::uint8_t prefix_len, const std::uint32_t* existing, std::uintptr_t count, std::uint32_t* out) {
    std::int32_t rc = lr_ospf_summary_lsa_id_for(prefix_v4, prefix_v6, prefix_len, existing, count, out);
    if (rc < 0) throw Error(std::string("lr_ospf_summary_lsa_id_for failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_originate_summary_lsa(std::uint32_t router_id, lr_ospf_summary_dest_t dest, const std::uint32_t* prev_seq, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_originate_summary_lsa(router_id, dest, prev_seq, out);
    if (rc < 0) throw Error(std::string("lr_ospf_originate_summary_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_flush_summary_lsa(lr_ospf_lsa_box_t existing, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_flush_summary_lsa(existing, out);
    if (rc < 0) throw Error(std::string("lr_ospf_flush_summary_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_originate_v3_inter_area_prefix_lsa(std::uint32_t router_id, std::uint32_t ls_id, lr_ospf_summary_dest_t dest, const std::uint32_t* prev_seq, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_originate_v3_inter_area_prefix_lsa(router_id, ls_id, dest, prev_seq, out);
    if (rc < 0) throw Error(std::string("lr_ospf_originate_v3_inter_area_prefix_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_originate_nssa_lsa(std::uint32_t router_id, lr_ospf_external_dest_t dest, const std::uint32_t* prev_seq, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_originate_nssa_lsa(router_id, dest, prev_seq, out);
    if (rc < 0) throw Error(std::string("lr_ospf_originate_nssa_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_flush_nssa_lsa(lr_ospf_lsa_box_t existing, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_flush_nssa_lsa(existing, out);
    if (rc < 0) throw Error(std::string("lr_ospf_flush_nssa_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_originate_nssa_default_lsa(std::uint32_t router_id, lr_ospf_nssa_default_t default_dest, const std::uint32_t* prev_seq, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_originate_nssa_default_lsa(router_id, default_dest, prev_seq, out);
    if (rc < 0) throw Error(std::string("lr_ospf_originate_nssa_default_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_is_elected_translator(lr_ospf_lsdb_t lsdb, std::uint32_t router_id) {
    return lr_ospf_is_elected_translator(lsdb, router_id);
}

inline std::uint8_t ospf_is_elected_translator_with_reachability(lr_ospf_lsdb_t lsdb, std::uint32_t router_id, const std::uint32_t* reachable, std::uintptr_t reachable_count) {
    return lr_ospf_is_elected_translator_with_reachability(lsdb, router_id, reachable, reachable_count);
}

inline std::uint8_t ospf_nssa_p_bit_set(lr_ospf_lsa_box_t lsa) {
    return lr_ospf_nssa_p_bit_set(lsa);
}

inline lr_ospf_nssa_route_vec_t ospf_nssa_routes(lr_ospf_lsdb_t lsdb, lr_ospf_spf_result_t spf_result, struct lr_ospf_nssa_calc_opts_t opts) {
    return lr_ospf_nssa_routes(lsdb, spf_result, opts);
}

inline lr_ospf_external_route_v3_vec_t ospf_nssa_routes_v3(lr_ospf_lsdb_t lsdb, lr_ospf_spf_v3_result_t spf_result, struct lr_ospf_nssa_calc_opts_t opts) {
    return lr_ospf_nssa_routes_v3(lsdb, spf_result, opts);
}

inline lr_ospf_external_route_v3_vec_t ospf_nssa_routes_v3_extended(lr_ospf_lsdb_t lsdb, lr_ospf_spf_v3_result_t spf_result, struct lr_ospf_nssa_calc_opts_t opts) {
    return lr_ospf_nssa_routes_v3_extended(lsdb, spf_result, opts);
}

inline std::uint16_t ospf_au_type_from_u16(std::uint16_t wire) {
    return lr_ospf_au_type_from_u16(wire);
}

inline std::uint16_t ospf_au_type_to_u16(std::uint16_t value) {
    return lr_ospf_au_type_to_u16(value);
}

inline const char* ospf_au_type_name(std::uint16_t value) {
    return lr_ospf_au_type_name(value);
}

inline std::uint8_t ospf_crypto_algorithm_to_u8(std::uint8_t value) {
    return lr_ospf_crypto_algorithm_to_u8(value);
}

inline std::uint8_t ospf_crypto_algorithm_from_u8(std::uint8_t value) {
    return lr_ospf_crypto_algorithm_from_u8(value);
}

inline const char* ospf_crypto_algorithm_name(std::uint8_t value) {
    return lr_ospf_crypto_algorithm_name(value);
}

inline std::uintptr_t ospf_crypto_algorithm_digest_len(std::uint8_t value) {
    return lr_ospf_crypto_algorithm_digest_len(value);
}

inline std::uintptr_t ospf_crypto_algorithm_trailer_len(std::uint8_t value) {
    return lr_ospf_crypto_algorithm_trailer_len(value);
}

inline std::uint32_t ospf_hello_network_mask(lr_ospf_packet_t p) {
    return lr_ospf_hello_network_mask(p);
}

inline std::uint32_t ospf_hello_interface_id(lr_ospf_packet_t p) {
    return lr_ospf_hello_interface_id(p);
}

inline std::uint16_t ospf_hello_interval(lr_ospf_packet_t p) {
    return lr_ospf_hello_interval(p);
}

inline std::uint32_t ospf_hello_options(lr_ospf_packet_t p) {
    return lr_ospf_hello_options(p);
}

inline std::uint8_t ospf_hello_priority(lr_ospf_packet_t p) {
    return lr_ospf_hello_priority(p);
}

inline std::uint32_t ospf_hello_dead_interval(lr_ospf_packet_t p) {
    return lr_ospf_hello_dead_interval(p);
}

inline std::uint32_t ospf_hello_dr(lr_ospf_packet_t p) {
    return lr_ospf_hello_dr(p);
}

inline std::uint32_t ospf_hello_bdr(lr_ospf_packet_t p) {
    return lr_ospf_hello_bdr(p);
}

inline std::uintptr_t ospf_hello_neighbor_count(lr_ospf_packet_t p) {
    return lr_ospf_hello_neighbor_count(p);
}

inline std::uint32_t ospf_hello_neighbor_at(lr_ospf_packet_t p, std::uintptr_t index) {
    return lr_ospf_hello_neighbor_at(p, index);
}

inline std::uint16_t ospf_db_desc_mtu(lr_ospf_packet_t p) {
    return lr_ospf_db_desc_mtu(p);
}

inline std::uint32_t ospf_db_desc_options(lr_ospf_packet_t p) {
    return lr_ospf_db_desc_options(p);
}

inline std::uint8_t ospf_db_desc_flags(lr_ospf_packet_t p) {
    return lr_ospf_db_desc_flags(p);
}

inline std::uint32_t ospf_db_desc_seq(lr_ospf_packet_t p) {
    return lr_ospf_db_desc_seq(p);
}

inline std::uintptr_t ospf_db_desc_lsa_header_count(lr_ospf_packet_t p) {
    return lr_ospf_db_desc_lsa_header_count(p);
}

inline std::int32_t ospf_db_desc_lsa_header_at(lr_ospf_packet_t p, std::uintptr_t index, struct lr_ospf_lsa_hdr_t* out) {
    std::int32_t rc = lr_ospf_db_desc_lsa_header_at(p, index, out);
    if (rc < 0) throw Error(std::string("lr_ospf_db_desc_lsa_header_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint32_t ospf_ls_update_lsa_count(lr_ospf_packet_t p) {
    return lr_ospf_ls_update_lsa_count(p);
}

inline std::uintptr_t ospf_ls_update_lsa_len(lr_ospf_packet_t p) {
    return lr_ospf_ls_update_lsa_len(p);
}

inline lr_ospf_db_exchange_t ospf_db_exchange_with_version(std::uint32_t router_id, std::uint32_t area_id, std::uint16_t iface_mtu, std::uint8_t version) {
    return lr_ospf_db_exchange_with_version(router_id, area_id, iface_mtu, version);
}

inline void ospf_db_exchange_packet_array_free(lr_ospf_packet_t* packets, std::uintptr_t count) {
    lr_ospf_db_exchange_packet_array_free(packets, count);
}

inline void ospf_db_exchange_step_free(struct lr_ospf_exchange_step_t* step) {
    lr_ospf_db_exchange_step_free(step);
}

inline std::int32_t ospf_packet_type_from_u8(std::uint8_t v) {
    std::int32_t rc = lr_ospf_packet_type_from_u8(v);
    if (rc < 0) throw Error(std::string("lr_ospf_packet_type_from_u8 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline const char* ospf_packet_type_name(std::uint8_t v) {
    return lr_ospf_packet_type_name(v);
}

inline std::int32_t ospf_version_from_u8(std::uint8_t v) {
    std::int32_t rc = lr_ospf_version_from_u8(v);
    if (rc < 0) throw Error(std::string("lr_ospf_version_from_u8 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline const char* ospf_neighbor_state_name(std::uint8_t state) {
    return lr_ospf_neighbor_state_name(state);
}

inline const char* ospf_if_state_name(std::uint8_t state) {
    return lr_ospf_if_state_name(state);
}

inline const char* ospf_db_exchange_phase_name(std::uint8_t phase) {
    return lr_ospf_db_exchange_phase_name(phase);
}

inline std::uint8_t ospf_external_metric_type_e_bit(std::uint8_t t) {
    return lr_ospf_external_metric_type_e_bit(t);
}

inline std::uint8_t ospf_external_metric_type_from_e_bit(std::uint8_t e_bit) {
    return lr_ospf_external_metric_type_from_e_bit(e_bit);
}

inline std::int32_t ospf_grace_tlv_type_from_u16(std::uint16_t v) {
    std::int32_t rc = lr_ospf_grace_tlv_type_from_u16(v);
    if (rc < 0) throw Error(std::string("lr_ospf_grace_tlv_type_from_u16 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_grace_reason_from_u8(std::uint8_t v) {
    std::int32_t rc = lr_ospf_grace_reason_from_u8(v);
    if (rc < 0) throw Error(std::string("lr_ospf_grace_reason_from_u8 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint16_t ospf_router_lsa_flags_to_word(std::uint8_t virtual_link, std::uint8_t asbr, std::uint8_t border) {
    return lr_ospf_router_lsa_flags_to_word(virtual_link, asbr, border);
}

inline std::int32_t ospf_router_lsa_flags_from_word(std::uint16_t word, std::uint8_t* out_v, std::uint8_t* out_e, std::uint8_t* out_b) {
    std::int32_t rc = lr_ospf_router_lsa_flags_from_word(word, out_v, out_e, out_b);
    if (rc < 0) throw Error(std::string("lr_ospf_router_lsa_flags_from_word failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_lsa_type_v2_from_u8(std::uint8_t v) {
    return lr_ospf_lsa_type_v2_from_u8(v);
}

inline std::uint8_t ospf_lsa_type_v2_to_u8(std::uint8_t v) {
    return lr_ospf_lsa_type_v2_to_u8(v);
}

inline const char* ospf_lsa_type_v2_name(std::uint8_t v) {
    return lr_ospf_lsa_type_v2_name(v);
}

inline std::uint16_t ospf_lsa_type_v3_from_u16(std::uint16_t v) {
    return lr_ospf_lsa_type_v3_from_u16(v);
}

inline std::uint16_t ospf_lsa_type_v3_to_u16(std::uint16_t v) {
    return lr_ospf_lsa_type_v3_to_u16(v);
}

inline const char* ospf_lsa_type_v3_name(std::uint16_t v) {
    return lr_ospf_lsa_type_v3_name(v);
}

inline std::uint8_t ospf_router_link_type_from_u8(std::uint8_t v) {
    return lr_ospf_router_link_type_from_u8(v);
}

inline std::uint8_t ospf_router_link_type_to_u8(std::uint8_t v) {
    return lr_ospf_router_link_type_to_u8(v);
}

inline const char* ospf_router_link_type_name(std::uint8_t v) {
    return lr_ospf_router_link_type_name(v);
}

inline std::int32_t ospf_originate_external_lsa(std::uint32_t router_id, lr_ospf_external_dest_t dest, const std::uint32_t* prev_seq, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_originate_external_lsa(router_id, dest, prev_seq, out);
    if (rc < 0) throw Error(std::string("lr_ospf_originate_external_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_flush_external_lsa(lr_ospf_lsa_box_t existing, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_flush_external_lsa(existing, out);
    if (rc < 0) throw Error(std::string("lr_ospf_flush_external_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_originate_summary_asbr_lsa(std::uint32_t router_id, lr_ospf_asbr_dest_t asbr_dest, const std::uint32_t* prev_seq, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_originate_summary_asbr_lsa(router_id, asbr_dest, prev_seq, out);
    if (rc < 0) throw Error(std::string("lr_ospf_originate_summary_asbr_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_ospf_external_route_vec_t ospf_external_routes(lr_ospf_lsdb_t lsdb, lr_ospf_spf_result_t spf_result) {
    return lr_ospf_external_routes(lsdb, spf_result);
}

inline lr_ospf_external_route_v3_vec_t ospf_external_routes_v3(lr_ospf_lsdb_t lsdb, lr_ospf_spf_v3_result_t spf_result) {
    return lr_ospf_external_routes_v3(lsdb, spf_result);
}

inline lr_ospf_external_route_v3_vec_t ospf_external_routes_v3_extended(lr_ospf_lsdb_t lsdb, lr_ospf_spf_v3_result_t spf_result) {
    return lr_ospf_external_routes_v3_extended(lsdb, spf_result);
}

inline std::uint8_t ospf_interface_action_kind(lr_ospf_if_action_t a) {
    return lr_ospf_interface_action_kind(a);
}

inline std::int32_t ospf_interface_action_peer_state_name(lr_ospf_if_action_t a, std::uint8_t* out, std::uintptr_t cap) {
    std::int32_t rc = lr_ospf_interface_action_peer_state_name(a, out, cap);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_action_peer_state_name failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline void ospf_interface_action_free(lr_ospf_if_action_t a) {
    lr_ospf_interface_action_free(a);
}

inline void ospf_interface_action_array_free(lr_ospf_if_action_t* array, std::uintptr_t count) {
    lr_ospf_interface_action_array_free(array, count);
}

inline std::int32_t ospf_elect(const struct lr_ospf_elector_t* electors, std::uintptr_t count, std::uint32_t self_router_id, std::uint32_t self_ip, std::uint8_t self_priority, std::uint32_t self_stated_dr, std::uint32_t self_stated_bdr, std::uint32_t* out_dr, std::uint32_t* out_bdr) {
    std::int32_t rc = lr_ospf_elect(electors, count, self_router_id, self_ip, self_priority, self_stated_dr, self_stated_bdr, out_dr, out_bdr);
    if (rc < 0) throw Error(std::string("lr_ospf_elect failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_elect_v3(const struct lr_ospf_v3_elector_t* electors, std::uintptr_t count, std::uint32_t self_router_id, std::uint8_t self_priority, std::uint32_t self_stated_dr, std::uint32_t self_stated_bdr, std::uint32_t* out_dr, std::uint32_t* out_bdr) {
    std::int32_t rc = lr_ospf_elect_v3(electors, count, self_router_id, self_priority, self_stated_dr, self_stated_bdr, out_dr, out_bdr);
    if (rc < 0) throw Error(std::string("lr_ospf_elect_v3 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint32_t ospf_clamp_grace_period(std::uint32_t secs) {
    return lr_ospf_clamp_grace_period(secs);
}

inline std::uint32_t ospf_mask_to_prefix_len(std::uint32_t mask) {
    return lr_ospf_mask_to_prefix_len(mask);
}

inline std::uint32_t ospf_prefix_len_to_mask(std::uint8_t len) {
    return lr_ospf_prefix_len_to_mask(len);
}

inline std::uint16_t ospf_grace_lsa_type() {
    return lr_ospf_grace_lsa_type();
}

inline std::uint32_t ospf_opaque_lsa_id(std::uint8_t opaque_type, std::uint32_t opaque_id) {
    return lr_ospf_opaque_lsa_id(opaque_type, opaque_id);
}

inline std::int32_t ospf_unpack_opaque_lsa_id(std::uint32_t link_state_id, std::uint8_t* out_type, std::uint32_t* out_id) {
    std::int32_t rc = lr_ospf_unpack_opaque_lsa_id(link_state_id, out_type, out_id);
    if (rc < 0) throw Error(std::string("lr_ospf_unpack_opaque_lsa_id failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_with_grace_restart_capable(std::uint8_t options) {
    return lr_ospf_with_grace_restart_capable(options);
}

inline std::uint8_t ospf_is_grace_restart_capable(std::uint8_t options) {
    return lr_ospf_is_grace_restart_capable(options);
}

inline std::int32_t ospf_interface_address_tlv(std::uint8_t is_v6, const std::uint8_t* addr, std::uint8_t* out_v4_present, std::uint8_t* out_v4, std::uint8_t* out_v6_present, std::uint8_t* out_v6) {
    std::int32_t rc = lr_ospf_interface_address_tlv(is_v6, addr, out_v4_present, out_v4, out_v6_present, out_v6);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_address_tlv failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_encode_summary_lsa_body(std::uint32_t network_mask, std::uint32_t metric, struct lr_bytes_t* out) {
    std::int32_t rc = lr_ospf_encode_summary_lsa_body(network_mask, metric, out);
    if (rc < 0) throw Error(std::string("lr_ospf_encode_summary_lsa_body failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_decode_summary_lsa_body(const std::uint8_t* data, std::uintptr_t len, std::uint32_t* out_mask, std::uint32_t* out_metric) {
    std::int32_t rc = lr_ospf_decode_summary_lsa_body(data, len, out_mask, out_metric);
    if (rc < 0) throw Error(std::string("lr_ospf_decode_summary_lsa_body failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_encode_as_external_body(std::uint32_t network_mask, std::uint32_t metric, std::uint8_t external_type2, const std::uint8_t* forwarding_addr_v4, std::uint32_t external_route_tag, struct lr_bytes_t* out) {
    std::int32_t rc = lr_ospf_encode_as_external_body(network_mask, metric, external_type2, forwarding_addr_v4, external_route_tag, out);
    if (rc < 0) throw Error(std::string("lr_ospf_encode_as_external_body failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_decode_as_external_body(const std::uint8_t* data, std::uintptr_t len, std::uint32_t* out_mask, std::uint32_t* out_metric, std::uint8_t* out_external_type2, std::uint8_t* out_forwarding_addr_v4, std::uint32_t* out_external_route_tag) {
    std::int32_t rc = lr_ospf_decode_as_external_body(data, len, out_mask, out_metric, out_external_type2, out_forwarding_addr_v4, out_external_route_tag);
    if (rc < 0) throw Error(std::string("lr_ospf_decode_as_external_body failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_decode_router_links(const std::uint8_t* data, std::uintptr_t len, std::uintptr_t* out_count, struct lr_ospf_router_link_t ** out_array) {
    std::int32_t rc = lr_ospf_decode_router_links(data, len, out_count, out_array);
    if (rc < 0) throw Error(std::string("lr_ospf_decode_router_links failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline void ospf_router_link_array_free(struct lr_ospf_router_link_t* arr, std::uintptr_t count) {
    lr_ospf_router_link_array_free(arr, count);
}

inline std::int32_t ospf_router_lsa_flags_byte(const std::uint8_t* data, std::uintptr_t len, std::uint8_t* out) {
    std::int32_t rc = lr_ospf_router_lsa_flags_byte(data, len, out);
    if (rc < 0) throw Error(std::string("lr_ospf_router_lsa_flags_byte failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_encode_v3_inter_area_prefix_body(std::uint8_t is_v6, const std::uint8_t* prefix_addr, std::uint8_t prefix_len, std::uint32_t metric, struct lr_bytes_t* out) {
    std::int32_t rc = lr_ospf_encode_v3_inter_area_prefix_body(is_v6, prefix_addr, prefix_len, metric, out);
    if (rc < 0) throw Error(std::string("lr_ospf_encode_v3_inter_area_prefix_body failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_decode_v3_inter_area_prefix_body(const std::uint8_t* data, std::uintptr_t len, std::uint8_t* out_prefix_len, std::uint32_t* out_metric, std::uint8_t* out_prefix_addr) {
    std::int32_t rc = lr_ospf_decode_v3_inter_area_prefix_body(data, len, out_prefix_len, out_metric, out_prefix_addr);
    if (rc < 0) throw Error(std::string("lr_ospf_decode_v3_inter_area_prefix_body failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_is_e_lsa_type(std::uint16_t ls_type) {
    return lr_ospf_is_e_lsa_type(ls_type);
}

inline std::int32_t ospf_walk_e_lsa_tlvs(const std::uint8_t* data, std::uintptr_t len, std::uintptr_t* out_count, struct lr_ospf_e_lsa_tlv_t ** out_array) {
    std::int32_t rc = lr_ospf_walk_e_lsa_tlvs(data, len, out_count, out_array);
    if (rc < 0) throw Error(std::string("lr_ospf_walk_e_lsa_tlvs failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline void ospf_e_lsa_tlv_array_free(struct lr_ospf_e_lsa_tlv_t* arr, std::uintptr_t count) {
    lr_ospf_e_lsa_tlv_array_free(arr, count);
}

inline std::uint8_t ospf_srv6_behavior_valid_for_end_sid(std::uint16_t behavior) {
    return lr_ospf_srv6_behavior_valid_for_end_sid(behavior);
}

inline std::uint8_t ospf_lsa_maxage_flush(lr_ospf_lsa_box_t lsa, lr_ospf_lsa_box_t* out) {
    return lr_ospf_lsa_maxage_flush(lsa, out);
}

inline void ospf_lsa_header_free(lr_ospf_lsa_hdr_box_t h) {
    lr_ospf_lsa_header_free(h);
}

inline std::int32_t ospf_originate_router_lsa(std::uint32_t router_id, std::uint8_t flags_byte, const lr_ospf_router_lsa_link_t* links, std::uintptr_t count, const std::uint32_t* prev_seq, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_originate_router_lsa(router_id, flags_byte, links, count, prev_seq, out);
    if (rc < 0) throw Error(std::string("lr_ospf_originate_router_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_originate_network_lsa(std::uint32_t dr_router_id, std::uint32_t dr_addr, std::uint32_t mask, const std::uint32_t* attached_routers, std::uintptr_t count, const std::uint32_t* prev_seq, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_originate_network_lsa(dr_router_id, dr_addr, mask, attached_routers, count, prev_seq, out);
    if (rc < 0) throw Error(std::string("lr_ospf_originate_network_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_ospf_spf_result_t ospf_spf_run(lr_ospf_lsdb_t lsdb, std::uint32_t router_id) {
    return lr_ospf_spf_run(lsdb, router_id);
}

inline std::uintptr_t ospf_spf_route_count(lr_ospf_spf_result_t r) {
    return lr_ospf_spf_route_count(r);
}

inline std::int32_t ospf_spf_route_at(lr_ospf_spf_result_t r, std::uintptr_t index, struct lr_ospf_spf_route_t* out) {
    std::int32_t rc = lr_ospf_spf_route_at(r, index, out);
    if (rc < 0) throw Error(std::string("lr_ospf_spf_route_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t ospf_spf_summary_count(lr_ospf_lsdb_t lsdb, lr_ospf_spf_result_t r) {
    return lr_ospf_spf_summary_count(lsdb, r);
}

inline std::int32_t ospf_spf_summary_at(lr_ospf_lsdb_t lsdb, lr_ospf_spf_result_t r, std::uintptr_t index, struct lr_ospf_spf_route_t* out) {
    std::int32_t rc = lr_ospf_spf_summary_at(lsdb, r, index, out);
    if (rc < 0) throw Error(std::string("lr_ospf_spf_summary_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_ospf_spf_v3_result_t ospf_spf_v3_run(lr_ospf_lsdb_t lsdb, std::uint32_t router_id) {
    return lr_ospf_spf_v3_run(lsdb, router_id);
}

inline lr_ospf_spf_v3_result_t ospf_spf_v3_extended_run(lr_ospf_lsdb_t lsdb, std::uint32_t router_id) {
    return lr_ospf_spf_v3_extended_run(lsdb, router_id);
}

inline std::uintptr_t ospf_spf_v3_route_count(lr_ospf_spf_v3_result_t r) {
    return lr_ospf_spf_v3_route_count(r);
}

inline std::int32_t ospf_spf_v3_route_at(lr_ospf_spf_v3_result_t r, std::uintptr_t index, struct lr_ospf_spf_route_t* out) {
    std::int32_t rc = lr_ospf_spf_v3_route_at(r, index, out);
    if (rc < 0) throw Error(std::string("lr_ospf_spf_v3_route_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t ospf_spf_v3_summary_count(lr_ospf_lsdb_t lsdb, lr_ospf_spf_v3_result_t r) {
    return lr_ospf_spf_v3_summary_count(lsdb, r);
}

inline std::int32_t ospf_spf_v3_summary_at(lr_ospf_lsdb_t lsdb, lr_ospf_spf_v3_result_t r, std::uintptr_t index, struct lr_ospf_spf_route_t* out) {
    std::int32_t rc = lr_ospf_spf_v3_summary_at(lsdb, r, index, out);
    if (rc < 0) throw Error(std::string("lr_ospf_spf_v3_summary_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t ospf_spf_v3_locator_count(lr_ospf_spf_v3_result_t r) {
    return lr_ospf_spf_v3_locator_count(r);
}

inline std::int32_t ospf_spf_v3_locator_at(lr_ospf_spf_v3_result_t r, std::uintptr_t index, struct lr_ospf_spf_route_t* out) {
    std::int32_t rc = lr_ospf_spf_v3_locator_at(r, index, out);
    if (rc < 0) throw Error(std::string("lr_ospf_spf_v3_locator_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_spf_v3_locator_route_type_at(lr_ospf_spf_v3_result_t r, std::uintptr_t index) {
    return lr_ospf_spf_v3_locator_route_type_at(r, index);
}

inline std::uint64_t ospf_spf_v3_locator_internal_cost_at(lr_ospf_spf_v3_result_t r, std::uintptr_t index) {
    return lr_ospf_spf_v3_locator_internal_cost_at(r, index);
}

inline std::int32_t ospf_sr_remote_label(std::uint32_t srgb_base, std::uint32_t srgb_range, std::uint32_t sid, std::uint8_t flags, std::uint32_t* out, std::uint8_t* out_present) {
    std::int32_t rc = lr_ospf_sr_remote_label(srgb_base, srgb_range, sid, flags, out, out_present);
    if (rc < 0) throw Error(std::string("lr_ospf_sr_remote_label failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_sr_encode_ri_lsa_body(std::uint32_t srgb_base, std::uint32_t srgb_range, struct lr_bytes_t* out) {
    std::int32_t rc = lr_ospf_sr_encode_ri_lsa_body(srgb_base, srgb_range, out);
    if (rc < 0) throw Error(std::string("lr_ospf_sr_encode_ri_lsa_body failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_sr_decode_ri_lsa_body(const std::uint8_t* data, std::uintptr_t len, std::uint32_t* out_srgb_base, std::uint32_t* out_srgb_range, std::uint8_t* out_present) {
    std::int32_t rc = lr_ospf_sr_decode_ri_lsa_body(data, len, out_srgb_base, out_srgb_range, out_present);
    if (rc < 0) throw Error(std::string("lr_ospf_sr_decode_ri_lsa_body failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_sr_opaque_type_from_lsid(std::uint32_t link_state_id) {
    return lr_ospf_sr_opaque_type_from_lsid(link_state_id);
}

inline lr_osroute_t osroute_connect() {
    return lr_osroute_connect();
}

inline lr_osroute_t osroute_connect_stub() {
    return lr_osroute_connect_stub();
}

inline const char* osroute_platform_name() {
    return lr_osroute_platform_name();
}

inline struct lr_gtsm_t gtsm_single_hop() {
    return lr_gtsm_single_hop();
}

inline struct lr_gtsm_t gtsm_multihop(std::uint8_t hops) {
    return lr_gtsm_multihop(hops);
}

inline struct lr_gtsm_t gtsm_disabled() {
    return lr_gtsm_disabled();
}

inline std::uint8_t gtsm_outbound_ttl(struct lr_gtsm_t g) {
    return lr_gtsm_outbound_ttl(g);
}

inline std::uint8_t gtsm_min_ttl(struct lr_gtsm_t g) {
    return lr_gtsm_min_ttl(g);
}

inline std::uint8_t gtsm_is_disabled(struct lr_gtsm_t g) {
    return lr_gtsm_is_disabled(g);
}

inline std::int32_t gtsm_mode(struct lr_gtsm_t g) {
    std::int32_t rc = lr_gtsm_mode(g);
    if (rc < 0) throw Error(std::string("lr_gtsm_mode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t tcp_ao_key_symmetric(std::uint8_t id, const std::uint8_t* key, std::uintptr_t key_len, struct lr_tcp_ao_key_t* out) {
    std::int32_t rc = lr_tcp_ao_key_symmetric(id, key, key_len, out);
    if (rc < 0) throw Error(std::string("lr_tcp_ao_key_symmetric failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t tcp_ao_key_new(std::uint8_t send_id, std::uint8_t recv_id, const std::uint8_t* key, std::uintptr_t key_len, struct lr_tcp_ao_key_t* out) {
    std::int32_t rc = lr_tcp_ao_key_new(send_id, recv_id, key, key_len, out);
    if (rc < 0) throw Error(std::string("lr_tcp_ao_key_new failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t tcp_ao_key_read(const struct lr_tcp_ao_key_t* key, std::uint8_t* out_send_id, std::uint8_t* out_recv_id, std::uintptr_t* out_key_len) {
    std::int32_t rc = lr_tcp_ao_key_read(key, out_send_id, out_recv_id, out_key_len);
    if (rc < 0) throw Error(std::string("lr_tcp_ao_key_read failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int64_t tcp_ao_key_copy(const struct lr_tcp_ao_key_t* key, std::uint8_t* out_buf, std::uintptr_t cap) {
    return lr_tcp_ao_key_copy(key, out_buf, cap);
}

inline lr_tcp_auth_t tcp_auth_new_none() {
    return lr_tcp_auth_new_none();
}

inline lr_tcp_auth_t tcp_auth_new_md5(const std::uint8_t* key, std::uintptr_t key_len) {
    return lr_tcp_auth_new_md5(key, key_len);
}

inline lr_tcp_auth_t tcp_auth_new_ao(const struct lr_tcp_ao_key_t* keys, std::uintptr_t keys_count, std::int32_t algorithm, std::uint8_t mac_len) {
    return lr_tcp_auth_new_ao(keys, keys_count, algorithm, mac_len);
}

inline std::uint32_t osroute_prefix_mask(std::uint8_t prefix_len) {
    return lr_osroute_prefix_mask(prefix_len);
}

inline std::int32_t osroute_check_source_compatibility(std::uint8_t local_is_v6, const std::uint8_t* local, std::uint8_t peer_is_v6, const std::uint8_t* peer, std::uint8_t* out_kind) {
    std::int32_t rc = lr_osroute_check_source_compatibility(local_is_v6, local, peer_is_v6, peer, out_kind);
    if (rc < 0) throw Error(std::string("lr_osroute_check_source_compatibility failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t gtsm_error_is_kernel_unsupported(std::int32_t err_code) {
    return lr_gtsm_error_is_kernel_unsupported(err_code);
}

inline std::uint8_t tcp_auth_error_is_kernel_unsupported(std::int32_t err_code) {
    return lr_tcp_auth_error_is_kernel_unsupported(err_code);
}

inline std::uint32_t osroute_ifindex_of(const char* interface) {
    return lr_osroute_ifindex_of(interface);
}

inline std::uint32_t osroute_ipv6_ifindex_of(const char* interface) {
    return lr_osroute_ipv6_ifindex_of(interface);
}

inline std::int32_t osroute_interface_v4_addrs(const char* interface, std::uintptr_t* out_count, struct lr_osroute_interface_v4_addr_t ** out_array) {
    std::int32_t rc = lr_osroute_interface_v4_addrs(interface, out_count, out_array);
    if (rc < 0) throw Error(std::string("lr_osroute_interface_v4_addrs failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline void osroute_interface_v4_addr_array_free(struct lr_osroute_interface_v4_addr_t* arr, std::uintptr_t count) {
    lr_osroute_interface_v4_addr_array_free(arr, count);
}

inline std::int32_t osroute_interface_v6_addrs(const char* interface, std::uintptr_t* out_count, struct lr_osroute_interface_v6_addr_t ** out_array) {
    std::int32_t rc = lr_osroute_interface_v6_addrs(interface, out_count, out_array);
    if (rc < 0) throw Error(std::string("lr_osroute_interface_v6_addrs failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline void osroute_interface_v6_addr_array_free(struct lr_osroute_interface_v6_addr_t* arr, std::uintptr_t count) {
    lr_osroute_interface_v6_addr_array_free(arr, count);
}

inline std::uint8_t osroute_mpls_enabled() {
    return lr_osroute_mpls_enabled();
}

inline std::uint8_t osroute_seg6_enabled() {
    return lr_osroute_seg6_enabled();
}

inline std::uint8_t osroute_ttl_check_enforced() {
    return lr_osroute_ttl_check_enforced();
}

inline lr_policy_chain_t policy_chain(lr_policy_t p) {
    return lr_policy_chain(p);
}

inline std::int32_t policy_set_bind_import(lr_resolver_t r, std::uint64_t session, const char* map_name) {
    std::int32_t rc = lr_policy_set_bind_import(r, session, map_name);
    if (rc < 0) throw Error(std::string("lr_policy_set_bind_import failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t policy_set_bind_export(lr_resolver_t r, std::uint64_t session, const char* map_name) {
    std::int32_t rc = lr_policy_set_bind_export(r, session, map_name);
    if (rc < 0) throw Error(std::string("lr_policy_set_bind_export failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t policy_set_validate(lr_resolver_t r) {
    std::int32_t rc = lr_policy_set_validate(r);
    if (rc < 0) throw Error(std::string("lr_policy_set_validate failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t bgp_otc_role_from_u8(std::uint8_t v) {
    return lr_bgp_otc_role_from_u8(v);
}

inline std::uint8_t bgp_otc_role_to_u8(std::uint8_t role) {
    return lr_bgp_otc_role_to_u8(role);
}

inline std::uint8_t bgp_otc_role_is_upstream(std::uint8_t role) {
    return lr_bgp_otc_role_is_upstream(role);
}

inline std::uint8_t bgp_otc_role_is_route_server(std::uint8_t role) {
    return lr_bgp_otc_role_is_route_server(role);
}

inline lr_bgp_otc_t bgp_otc_decode(const std::uint8_t* data, std::uintptr_t len) {
    return lr_bgp_otc_decode(data, len);
}

inline std::uint8_t bgp_peer_role_from_asns(std::uint32_t local_as, std::uint32_t peer_as, const std::uint32_t* confed, std::uintptr_t confed_count) {
    return lr_bgp_peer_role_from_asns(local_as, peer_as, confed, confed_count);
}

inline std::uint8_t bgp_peer_role_is_internal(std::uint8_t role) {
    return lr_bgp_peer_role_is_internal(role);
}

inline std::uint8_t bgp_peer_role_is_external(std::uint8_t role) {
    return lr_bgp_peer_role_is_external(role);
}

inline std::uint8_t bgp_peer_role_prepends_as_path(std::uint8_t role) {
    return lr_bgp_peer_role_prepends_as_path(role);
}

inline std::uint8_t bgp_peer_role_rewrites_next_hop(std::uint8_t role) {
    return lr_bgp_peer_role_rewrites_next_hop(role);
}

inline std::uint32_t bgp_cluster_id_from_u32(std::uint32_t v) {
    return lr_bgp_cluster_id_from_u32(v);
}

inline std::int32_t bgp_cluster_id_to_v4_bytes(std::uint32_t cluster_id, std::uint8_t* out) {
    std::int32_t rc = lr_bgp_cluster_id_to_v4_bytes(cluster_id, out);
    if (rc < 0) throw Error(std::string("lr_bgp_cluster_id_to_v4_bytes failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint32_t mpls_platform_labels() {
    return lr_mpls_platform_labels();
}

inline std::int32_t rtr_pdu_decode(const std::uint8_t* data, std::uintptr_t len, lr_rtr_pdu_t* out_pdu, std::uint8_t* out_version, std::uintptr_t* out_consumed) {
    std::int32_t rc = lr_rtr_pdu_decode(data, len, out_pdu, out_version, out_consumed);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_rtr_pdu_t rtr_pdu_serial_notify(std::uint16_t session_id, std::uint32_t serial) {
    return lr_rtr_pdu_serial_notify(session_id, serial);
}

inline lr_rtr_pdu_t rtr_pdu_serial_query(std::uint16_t session_id, std::uint32_t serial) {
    return lr_rtr_pdu_serial_query(session_id, serial);
}

inline lr_rtr_pdu_t rtr_pdu_reset_query() {
    return lr_rtr_pdu_reset_query();
}

inline lr_rtr_pdu_t rtr_pdu_cache_response(std::uint16_t session_id) {
    return lr_rtr_pdu_cache_response(session_id);
}

inline lr_rtr_pdu_t rtr_pdu_cache_reset() {
    return lr_rtr_pdu_cache_reset();
}

inline lr_rtr_pdu_t rtr_pdu_ipv4_prefix(std::uint8_t announce, const std::uint8_t* prefix_v4, std::uint8_t prefix_len, std::uint8_t max_length, std::uint32_t asn) {
    return lr_rtr_pdu_ipv4_prefix(announce, prefix_v4, prefix_len, max_length, asn);
}

inline lr_rtr_pdu_t rtr_pdu_ipv6_prefix(std::uint8_t announce, const std::uint8_t* prefix_v6, std::uint8_t prefix_len, std::uint8_t max_length, std::uint32_t asn) {
    return lr_rtr_pdu_ipv6_prefix(announce, prefix_v6, prefix_len, max_length, asn);
}

inline lr_rtr_pdu_t rtr_pdu_end_of_data(std::uint16_t session_id, std::uint32_t serial, std::uint32_t refresh_interval, std::uint32_t retry_interval, std::uint32_t expire_interval) {
    return lr_rtr_pdu_end_of_data(session_id, serial, refresh_interval, retry_interval, expire_interval);
}

inline lr_rtr_pdu_t rtr_pdu_router_key(std::uint8_t announce, const std::uint8_t* ski, std::uint32_t asn, const std::uint8_t* spki, std::uintptr_t spki_len) {
    return lr_rtr_pdu_router_key(announce, ski, asn, spki, spki_len);
}

inline lr_rtr_pdu_t rtr_pdu_error_report(std::uint16_t error_code, const std::uint8_t* erroneous_pdu, std::uintptr_t erroneous_pdu_len, const char* error_text) {
    return lr_rtr_pdu_error_report(error_code, erroneous_pdu, erroneous_pdu_len, error_text);
}

inline lr_rtr_pdu_t rtr_pdu_aspa(std::uint8_t announce, std::uint32_t customer_asn, const std::uint32_t* providers, std::uintptr_t providers_count) {
    return lr_rtr_pdu_aspa(announce, customer_asn, providers, providers_count);
}

inline std::int32_t rtr_pdu_type_name(std::uint8_t ty, const char ** out_name) {
    std::int32_t rc = lr_rtr_pdu_type_name(ty, out_name);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_type_name failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t rtr_pdu_type_min_len(std::uint8_t ty, std::uintptr_t* out) {
    std::int32_t rc = lr_rtr_pdu_type_min_len(ty, out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_type_min_len failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t rtr_pdu_type_from_u8(std::uint8_t ty, std::uint8_t* out) {
    std::int32_t rc = lr_rtr_pdu_type_from_u8(ty, out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_type_from_u8 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t rtr_error_code_name(std::uint16_t code, const char ** out_name) {
    std::int32_t rc = lr_rtr_error_code_name(code, out_name);
    if (rc < 0) throw Error(std::string("lr_rtr_error_code_name failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t rtr_error_code_is_fatal(std::uint16_t code, std::uint8_t* out) {
    std::int32_t rc = lr_rtr_error_code_is_fatal(code, out);
    if (rc < 0) throw Error(std::string("lr_rtr_error_code_is_fatal failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t rtr_error_code_from_u16(std::uint16_t code) {
    std::int32_t rc = lr_rtr_error_code_from_u16(code);
    if (rc < 0) throw Error(std::string("lr_rtr_error_code_from_u16 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline const char* seg6_route_err_name(std::int32_t code) {
    return lr_seg6_route_err_name(code);
}

inline lr_session_config_t session_config_bgp(std::uint32_t local_as, std::uint32_t peer_as, std::uint32_t local_bgp_id) {
    return lr_session_config_bgp(local_as, peer_as, local_bgp_id);
}

inline lr_session_config_t session_config_ospfv2(std::uint32_t router_id, std::uint32_t area_id) {
    return lr_session_config_ospfv2(router_id, area_id);
}

inline lr_session_config_t session_config_ospfv3(std::uint32_t router_id, std::uint32_t area_id) {
    return lr_session_config_ospfv3(router_id, area_id);
}

inline lr_session_config_t session_config_babel(const std::uint8_t* addr, std::uintptr_t addr_len) {
    return lr_session_config_babel(addr, addr_len);
}

inline const char* router_ospf_network_type_name(std::int32_t v) {
    return lr_router_ospf_network_type_name(v);
}

inline const char* router_session_error_kind_name(std::int32_t v) {
    return lr_router_session_error_kind_name(v);
}

inline std::int32_t srv6_encode_srh(const std::uint8_t* data, std::uintptr_t len, struct lr_bytes_t* out) {
    std::int32_t rc = lr_srv6_encode_srh(data, len, out);
    if (rc < 0) throw Error(std::string("lr_srv6_encode_srh failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t srv6_decode_srh(const std::uint8_t* data, std::uintptr_t len, struct lr_bytes_t* out) {
    std::int32_t rc = lr_srv6_decode_srh(data, len, out);
    if (rc < 0) throw Error(std::string("lr_srv6_decode_srh failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t srv6_behavior_name(std::uint16_t wire, char* out_name, std::uintptr_t name_cap) {
    return lr_srv6_behavior_name(wire, out_name, name_cap);
}

inline const char* srv6_sid_parse_error_name(std::int32_t v) {
    return lr_srv6_sid_parse_error_name(v);
}

inline const char* srv6_locator_parse_error_name(std::int32_t v) {
    return lr_srv6_locator_parse_error_name(v);
}

inline std::int32_t srv6_srh_err_code() {
    std::int32_t rc = lr_srv6_srh_err_code();
    if (rc < 0) throw Error(std::string("lr_srv6_srh_err_code failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_origin_decode(const std::uint8_t* data, std::uintptr_t len, std::uint8_t* out) {
    std::int32_t rc = lr_bgp_well_known_origin_decode(data, len, out);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_origin_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_origin_encode(std::uint8_t kind, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_well_known_origin_encode(kind, out);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_origin_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_next_hop_decode(const std::uint8_t* data, std::uintptr_t len, std::uint8_t* out_is_ipv6, std::uint8_t* out_addr) {
    std::int32_t rc = lr_bgp_well_known_next_hop_decode(data, len, out_is_ipv6, out_addr);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_next_hop_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_next_hop_encode(std::uint8_t is_ipv6, const std::uint8_t* addr, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_well_known_next_hop_encode(is_ipv6, addr, out);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_next_hop_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_med_decode(const std::uint8_t* data, std::uintptr_t len, std::uint32_t* out) {
    std::int32_t rc = lr_bgp_well_known_med_decode(data, len, out);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_med_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_med_encode(std::uint32_t value, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_well_known_med_encode(value, out);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_med_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_local_pref_decode(const std::uint8_t* data, std::uintptr_t len, std::uint32_t* out) {
    std::int32_t rc = lr_bgp_well_known_local_pref_decode(data, len, out);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_local_pref_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_local_pref_encode(std::uint32_t value, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_well_known_local_pref_encode(value, out);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_local_pref_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_aggregator_decode(const std::uint8_t* data, std::uintptr_t len, std::uint32_t* out_asn, std::uint8_t* out_speaker) {
    std::int32_t rc = lr_bgp_well_known_aggregator_decode(data, len, out_asn, out_speaker);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_aggregator_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_aggregator_encode_4(std::uint32_t asn, const std::uint8_t* speaker, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_well_known_aggregator_encode_4(asn, speaker, out);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_aggregator_encode_4 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_originator_id_decode(const std::uint8_t* data, std::uintptr_t len, std::uint32_t* out_bgp_id) {
    std::int32_t rc = lr_bgp_well_known_originator_id_decode(data, len, out_bgp_id);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_originator_id_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_originator_id_encode(std::uint32_t bgp_id, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_well_known_originator_id_encode(bgp_id, out);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_originator_id_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_cluster_list_decode(const std::uint8_t* data, std::uintptr_t len, std::uint32_t* out_clusters, std::uintptr_t cap, std::uintptr_t* out_count) {
    std::int32_t rc = lr_bgp_well_known_cluster_list_decode(data, len, out_clusters, cap, out_count);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_cluster_list_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_cluster_list_encode(const std::uint32_t* clusters, std::uintptr_t count, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_well_known_cluster_list_encode(clusters, count, out);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_cluster_list_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_aigp_decode(const std::uint8_t* data, std::uintptr_t len, std::uint64_t* out_metric) {
    std::int32_t rc = lr_bgp_well_known_aigp_decode(data, len, out_metric);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_aigp_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_aigp_encode(std::uint64_t metric, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_well_known_aigp_encode(metric, out);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_aigp_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_pmsi_tunnel_decode(const std::uint8_t* data, std::uintptr_t len, std::uint8_t* out_flags, std::uint8_t* out_tunnel_type, std::uint32_t* out_label, struct lr_bytes_t* out_tunnel_id) {
    std::int32_t rc = lr_bgp_well_known_pmsi_tunnel_decode(data, len, out_flags, out_tunnel_type, out_label, out_tunnel_id);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_pmsi_tunnel_decode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_well_known_pmsi_tunnel_encode(std::uint8_t flags, std::uint8_t tunnel_type, std::uint32_t label, const std::uint8_t* tunnel_id, std::uintptr_t tunnel_id_len, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_well_known_pmsi_tunnel_encode(flags, tunnel_type, label, tunnel_id, tunnel_id_len, out);
    if (rc < 0) throw Error(std::string("lr_bgp_well_known_pmsi_tunnel_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline AdjRibInHandle make_adjribin_new() {
    auto p = lr_adj_rib_in_new();
    if (!p) throw Error(std::string("lr_adj_rib_in_new returned null"));
    return AdjRibInHandle(p);
}

inline AdjRibOutHandle make_adjribout_new() {
    auto p = lr_adj_rib_out_new();
    if (!p) throw Error(std::string("lr_adj_rib_out_new returned null"));
    return AdjRibOutHandle(p);
}

inline AttributesHandle make_attributes_new() {
    auto p = lr_attributes_new();
    if (!p) throw Error(std::string("lr_attributes_new returned null"));
    return AttributesHandle(p);
}

inline BabelAckReqHandle make_babelackreq_new(std::uint16_t nonce, std::uint16_t interval_cs) {
    auto p = lr_babel_ack_req_new(nonce, interval_cs);
    if (!p) throw Error(std::string("lr_babel_ack_req_new returned null"));
    return BabelAckReqHandle(p);
}

inline BabelAckHandle make_babelack_new(std::uint16_t opaque) {
    auto p = lr_babel_ack_new(opaque);
    if (!p) throw Error(std::string("lr_babel_ack_new returned null"));
    return BabelAckHandle(p);
}

inline BabelCodecHandle make_babelcodec_new() {
    auto p = lr_babel_codec_new();
    if (!p) throw Error(std::string("lr_babel_codec_new returned null"));
    return BabelCodecHandle(p);
}

inline BabelHelloHandle make_babelhello_new(std::uint16_t seqno, std::uint16_t interval_cs) {
    auto p = lr_babel_hello_new(seqno, interval_cs);
    if (!p) throw Error(std::string("lr_babel_hello_new returned null"));
    return BabelHelloHandle(p);
}

inline BabelIhuHandle make_babelihu_new(std::uint16_t rxcost, std::uint16_t interval_cs) {
    auto p = lr_babel_ihu_new(rxcost, interval_cs);
    if (!p) throw Error(std::string("lr_babel_ihu_new returned null"));
    return BabelIhuHandle(p);
}

inline BabelMacKeyHandle make_babelmackey_new(std::int32_t algorithm, const std::uint8_t* secret, std::uintptr_t secret_len) {
    auto p = lr_babel_mac_key_new(algorithm, secret, secret_len);
    if (!p) throw Error(std::string("lr_babel_mac_key_new returned null"));
    return BabelMacKeyHandle(p);
}

inline BabelNeighborHandle make_babelneighbor_new(const std::uint8_t* addr_v4, const std::uint8_t* addr_v6, std::uint64_t now_ms) {
    auto p = lr_babel_neighbor_new(addr_v4, addr_v6, now_ms);
    if (!p) throw Error(std::string("lr_babel_neighbor_new returned null"));
    return BabelNeighborHandle(p);
}

inline BabelPacketCounterHandle make_babelpacketcounter_new(const std::uint8_t* index, std::uintptr_t index_len, std::uint32_t initial) {
    auto p = lr_babel_packet_counter_new(index, index_len, initial);
    if (!p) throw Error(std::string("lr_babel_packet_counter_new returned null"));
    return BabelPacketCounterHandle(p);
}

inline BabelReplayProtectionHandle make_babelreplayprotection_new() {
    auto p = lr_babel_replay_protection_new();
    if (!p) throw Error(std::string("lr_babel_replay_protection_new returned null"));
    return BabelReplayProtectionHandle(p);
}

inline BabelRouteKeyHandle make_babelroutekey_new(std::uint8_t dest_is_ipv6, const std::uint8_t* dest_addr, std::uint8_t dest_prefix_len, std::uint8_t source_present, std::uint8_t source_is_ipv6, const std::uint8_t* source_addr, std::uint8_t source_prefix_len, const std::uint8_t* router_id) {
    auto p = lr_babel_route_key_new(dest_is_ipv6, dest_addr, dest_prefix_len, source_present, source_is_ipv6, source_addr, source_prefix_len, router_id);
    if (!p) throw Error(std::string("lr_babel_route_key_new returned null"));
    return BabelRouteKeyHandle(p);
}

inline BabelRouteTableHandle make_babelroutetable_new() {
    auto p = lr_babel_route_table_new();
    if (!p) throw Error(std::string("lr_babel_route_table_new returned null"));
    return BabelRouteTableHandle(p);
}

inline BabelRouterIdHandle make_babelrouterid_new(const std::uint8_t* bytes) {
    auto p = lr_babel_router_id_new(bytes);
    if (!p) throw Error(std::string("lr_babel_router_id_new returned null"));
    return BabelRouterIdHandle(p);
}

inline BabelSeqnoRequestHandle make_babelseqnorequest_new(const std::uint8_t* prefix_v4, const std::uint8_t* prefix_v6, std::uint8_t prefix_len, std::uint16_t seqno, const std::uint8_t* router_id, std::uint8_t hop_count) {
    auto p = lr_babel_seqno_request_new(prefix_v4, prefix_v6, prefix_len, seqno, router_id, hop_count);
    if (!p) throw Error(std::string("lr_babel_seqno_request_new returned null"));
    return BabelSeqnoRequestHandle(p);
}

inline BabelTlvHandle make_babeltlv_new(std::uint8_t kind, const std::uint8_t* value, std::uintptr_t value_len) {
    auto p = lr_babel_tlv_new(kind, value, value_len);
    if (!p) throw Error(std::string("lr_babel_tlv_new returned null"));
    return BabelTlvHandle(p);
}

inline BabelUpdateHandle make_babelupdate_new(std::uint8_t prefix_len_bits, const std::uint8_t* prefix, std::uintptr_t prefix_len_bytes, std::uint16_t seqno, std::uint16_t metric) {
    auto p = lr_babel_update_new(prefix_len_bits, prefix, prefix_len_bytes, seqno, metric);
    if (!p) throw Error(std::string("lr_babel_update_new returned null"));
    return BabelUpdateHandle(p);
}

inline BfdAuthKeyHandle make_bfdauthkey_new(std::uint8_t key_id, const std::uint8_t* secret, std::uintptr_t secret_len) {
    auto p = lr_bfd_auth_key_new(key_id, secret, secret_len);
    if (!p) throw Error(std::string("lr_bfd_auth_key_new returned null"));
    return BfdAuthKeyHandle(p);
}

inline BfdConfigHandle make_bfdconfig_new(std::uint8_t detect_mult, std::uint32_t desired_min_tx_interval_us, std::uint32_t required_min_rx_interval_us, std::uint32_t required_min_echo_interval_us, std::uint8_t role) {
    auto p = lr_bfd_config_new(detect_mult, desired_min_tx_interval_us, required_min_rx_interval_us, required_min_echo_interval_us, role);
    if (!p) throw Error(std::string("lr_bfd_config_new returned null"));
    return BfdConfigHandle(p);
}

inline BfdKeyedAuthHandle make_bfdkeyedauth_new(std::int32_t algorithm, std::uint8_t key_id, const std::uint8_t* secret, std::uintptr_t secret_len) {
    auto p = lr_bfd_keyed_auth_new(algorithm, key_id, secret, secret_len);
    if (!p) throw Error(std::string("lr_bfd_keyed_auth_new returned null"));
    return BfdKeyedAuthHandle(p);
}

inline BfdPacketHandle make_bfdpacket_new() {
    auto p = lr_bfd_packet_new();
    if (!p) throw Error(std::string("lr_bfd_packet_new returned null"));
    return BfdPacketHandle(p);
}

inline BgpAsPathHandle make_bgpaspath_new() {
    auto p = lr_bgp_as_path_new();
    if (!p) throw Error(std::string("lr_bgp_as_path_new returned null"));
    return BgpAsPathHandle(p);
}

inline BgpCodecHandle make_bgpcodec_new() {
    auto p = lr_bgp_codec_new();
    if (!p) throw Error(std::string("lr_bgp_codec_new returned null"));
    return BgpCodecHandle(p);
}

inline BgpCommunityHandle make_bgpcommunity_new(std::uint16_t asn, std::uint16_t value) {
    auto p = lr_bgp_community_new(asn, value);
    if (!p) throw Error(std::string("lr_bgp_community_new returned null"));
    return BgpCommunityHandle(p);
}

inline BgpConfedConfigHandle make_bgpconfedconfig_new(const std::uint32_t* members, std::uintptr_t count, std::uint32_t confederation_id) {
    auto p = lr_bgp_confed_config_new(members, count, confederation_id);
    if (!p) throw Error(std::string("lr_bgp_confed_config_new returned null"));
    return BgpConfedConfigHandle(p);
}

inline BgpExtCommunityHandle make_bgpextcommunity_new(std::uint8_t kind, std::uint8_t subtype, const std::uint8_t* value) {
    auto p = lr_bgp_ext_community_new(kind, subtype, value);
    if (!p) throw Error(std::string("lr_bgp_ext_community_new returned null"));
    return BgpExtCommunityHandle(p);
}

inline BgpLargeCommunityHandle make_bgplargecommunity_new(std::uint32_t global_admin, std::uint32_t local_data1, std::uint32_t local_data2) {
    auto p = lr_bgp_large_community_new(global_admin, local_data1, local_data2);
    if (!p) throw Error(std::string("lr_bgp_large_community_new returned null"));
    return BgpLargeCommunityHandle(p);
}

inline BgpLsAttrHandle make_bgplsattr_new() {
    auto p = lr_bgp_ls_attr_new();
    if (!p) throw Error(std::string("lr_bgp_ls_attr_new returned null"));
    return BgpLsAttrHandle(p);
}

inline BgpLsTlvHandle make_bgplstlv_new(std::uint16_t tlv_type, const std::uint8_t* value, std::uintptr_t value_len) {
    auto p = lr_bgp_ls_tlv_new(tlv_type, value, value_len);
    if (!p) throw Error(std::string("lr_bgp_ls_tlv_new returned null"));
    return BgpLsTlvHandle(p);
}

inline BgpOtcHandle make_bgpotc_new(std::uint32_t asn) {
    auto p = lr_bgp_otc_new(asn);
    if (!p) throw Error(std::string("lr_bgp_otc_new returned null"));
    return BgpOtcHandle(p);
}

inline BgpPathAttrsHandle make_bgppathattrs_new() {
    auto p = lr_bgp_path_attrs_new();
    if (!p) throw Error(std::string("lr_bgp_path_attrs_new returned null"));
    return BgpPathAttrsHandle(p);
}

inline BgpPeerConfigHandle make_bgppeerconfig_new(std::uint32_t local_as, std::uint32_t peer_as, const std::uint8_t* local_bgp_id) {
    auto p = lr_bgp_peer_config_new(local_as, peer_as, local_bgp_id);
    if (!p) throw Error(std::string("lr_bgp_peer_config_new returned null"));
    return BgpPeerConfigHandle(p);
}

inline BgpPeerHandle make_bgppeer_new(std::uint32_t local_as, std::uint32_t peer_as, std::uint32_t local_bgp_id, std::uint16_t hold_time, std::uint16_t keepalive, std::uint8_t asn4) {
    auto p = lr_bgp_peer_new(local_as, peer_as, local_bgp_id, hold_time, keepalive, asn4);
    if (!p) throw Error(std::string("lr_bgp_peer_new returned null"));
    return BgpPeerHandle(p);
}

inline BgpPeerTopologyHandle make_bgppeertopology_new(std::uint8_t role, std::uint8_t rr_client, std::uint8_t rs_client, std::uint8_t otc_role) {
    auto p = lr_bgp_peer_topology_new(role, rr_client, rs_client, otc_role);
    if (!p) throw Error(std::string("lr_bgp_peer_topology_new returned null"));
    return BgpPeerTopologyHandle(p);
}

inline BgpRrConfigHandle make_bgprrconfig_new(std::uint32_t cluster_id, std::uint8_t enabled) {
    auto p = lr_bgp_rr_config_new(cluster_id, enabled);
    if (!p) throw Error(std::string("lr_bgp_rr_config_new returned null"));
    return BgpRrConfigHandle(p);
}

inline BgpRsConfigHandle make_bgprsconfig_new(std::uint8_t client, const char* inbound_policy, const char* outbound_policy) {
    auto p = lr_bgp_rs_config_new(client, inbound_policy, outbound_policy);
    if (!p) throw Error(std::string("lr_bgp_rs_config_new returned null"));
    return BgpRsConfigHandle(p);
}

inline BmpCodecHandle make_bmpcodec_new() {
    auto p = lr_bmp_codec_new();
    if (!p) throw Error(std::string("lr_bmp_codec_new returned null"));
    return BmpCodecHandle(p);
}

inline DampingTableHandle make_dampingtable_new(const struct lr_damping_config_t* cfg) {
    auto p = lr_damping_table_new(cfg);
    if (!p) throw Error(std::string("lr_damping_table_new returned null"));
    return DampingTableHandle(p);
}

inline LdpDiscoveryConfigHandle make_ldpdiscoveryconfig_new(std::uint32_t local_lsr_id, std::uint16_t local_label_space) {
    auto p = lr_ldp_discovery_config_new(local_lsr_id, local_label_space);
    if (!p) throw Error(std::string("lr_ldp_discovery_config_new returned null"));
    return LdpDiscoveryConfigHandle(p);
}

inline LdpEngineConfigHandle make_ldpengineconfig_new(std::uint32_t local_id_lsr, std::uint16_t local_id_label_space, const std::uint8_t* transport_addr_v4) {
    auto p = lr_ldp_engine_config_new(local_id_lsr, local_id_label_space, transport_addr_v4);
    if (!p) throw Error(std::string("lr_ldp_engine_config_new returned null"));
    return LdpEngineConfigHandle(p);
}

inline LdpLabelStoreHandle make_ldplabelstore_new() {
    auto p = lr_ldp_label_store_new();
    if (!p) throw Error(std::string("lr_ldp_label_store_new returned null"));
    return LdpLabelStoreHandle(p);
}

inline LdpLabelHandle make_ldplabel_new(std::uint32_t value) {
    auto p = lr_ldp_label_new(value);
    if (!p) throw Error(std::string("lr_ldp_label_new returned null"));
    return LdpLabelHandle(p);
}

inline LdpSessionHandle make_ldpsession_new(std::uint32_t local_lsr_id, std::uint16_t local_label_space, std::uint32_t peer_lsr_id, std::uint16_t peer_label_space, std::uint16_t keepalive_time, std::uint16_t max_pdu_len) {
    auto p = lr_ldp_session_new(local_lsr_id, local_label_space, peer_lsr_id, peer_label_space, keepalive_time, max_pdu_len);
    if (!p) throw Error(std::string("lr_ldp_session_new returned null"));
    return LdpSessionHandle(p);
}

inline LdpTransitHandle make_ldptransit_new(std::uint32_t label_min, std::uint32_t label_max, const std::uint32_t* reserved, std::uintptr_t reserved_count) {
    auto p = lr_ldp_transit_new(label_min, label_max, reserved, reserved_count);
    if (!p) throw Error(std::string("lr_ldp_transit_new returned null"));
    return LdpTransitHandle(p);
}

inline LocRibHandle make_locrib_new() {
    auto p = lr_loc_rib_new();
    if (!p) throw Error(std::string("lr_loc_rib_new returned null"));
    return LocRibHandle(p);
}

inline MemoryConnHandle make_memoryconn_new() {
    auto p = lr_memory_conn_new();
    if (!p) throw Error(std::string("lr_memory_conn_new returned null"));
    return MemoryConnHandle(p);
}

inline MplsLabelStackHandle make_mplslabelstack_new() {
    auto p = lr_mpls_label_stack_new();
    if (!p) throw Error(std::string("lr_mpls_label_stack_new returned null"));
    return MplsLabelStackHandle(p);
}

inline MplsLabelHandle make_mplslabel_new(std::uint32_t value) {
    auto p = lr_mpls_label_new(value);
    if (!p) throw Error(std::string("lr_mpls_label_new returned null"));
    return MplsLabelHandle(p);
}

inline MplsLabelHandle make_mplslabel_try_new(std::uint32_t value) {
    auto p = lr_mpls_label_try_new(value);
    if (!p) throw Error(std::string("lr_mpls_label_try_new returned null"));
    return MplsLabelHandle(p);
}

inline MrtReaderHandle make_mrtreader_new() {
    auto p = lr_mrt_reader_new();
    if (!p) throw Error(std::string("lr_mrt_reader_new returned null"));
    return MrtReaderHandle(p);
}

inline MrtRibDumpHandle make_mrtribdump_new(std::uint32_t collector_bgp_id, const char* view_name) {
    auto p = lr_mrt_rib_dump_new(collector_bgp_id, view_name);
    if (!p) throw Error(std::string("lr_mrt_rib_dump_new returned null"));
    return MrtRibDumpHandle(p);
}

inline OspfAsbrDestHandle make_ospfasbrdest_new(std::uint32_t asbr, std::uint32_t metric) {
    auto p = lr_ospf_asbr_dest_new(asbr, metric);
    if (!p) throw Error(std::string("lr_ospf_asbr_dest_new returned null"));
    return OspfAsbrDestHandle(p);
}

inline OspfCryptoAuthHandle make_ospfcryptoauth_new(std::uint8_t key_id, const std::uint8_t* key, std::uintptr_t key_len) {
    auto p = lr_ospf_crypto_auth_new(key_id, key, key_len);
    if (!p) throw Error(std::string("lr_ospf_crypto_auth_new returned null"));
    return OspfCryptoAuthHandle(p);
}

inline OspfDbExchangeHandle make_ospfdbexchange_new(std::uint32_t router_id, std::uint32_t area_id, std::uint16_t iface_mtu) {
    auto p = lr_ospf_db_exchange_new(router_id, area_id, iface_mtu);
    if (!p) throw Error(std::string("lr_ospf_db_exchange_new returned null"));
    return OspfDbExchangeHandle(p);
}

inline OspfExternalDestHandle make_ospfexternaldest_new(const std::uint8_t* prefix_v4, const std::uint8_t* prefix_v6, std::uint8_t prefix_len, std::uint32_t metric, std::int32_t metric_type) {
    auto p = lr_ospf_external_dest_new(prefix_v4, prefix_v6, prefix_len, metric, metric_type);
    if (!p) throw Error(std::string("lr_ospf_external_dest_new returned null"));
    return OspfExternalDestHandle(p);
}

inline OspfHelperEntryHandle make_ospfhelperentry_new() {
    auto p = lr_ospf_helper_entry_new();
    if (!p) throw Error(std::string("lr_ospf_helper_entry_new returned null"));
    return OspfHelperEntryHandle(p);
}

inline OspfInterfaceHandle make_ospfinterface_new(std::uint32_t area_id) {
    auto p = lr_ospf_interface_new(area_id);
    if (!p) throw Error(std::string("lr_ospf_interface_new returned null"));
    return OspfInterfaceHandle(p);
}

inline OspfLsdbHandle make_ospflsdb_new() {
    auto p = lr_ospf_lsdb_new();
    if (!p) throw Error(std::string("lr_ospf_lsdb_new returned null"));
    return OspfLsdbHandle(p);
}

inline OspfNeighborHandle make_ospfneighbor_new(std::uint32_t router_id) {
    auto p = lr_ospf_neighbor_new(router_id);
    if (!p) throw Error(std::string("lr_ospf_neighbor_new returned null"));
    return OspfNeighborHandle(p);
}

inline OspfNssaDefaultHandle make_ospfnssadefault_new(std::uint32_t metric) {
    auto p = lr_ospf_nssa_default_new(metric);
    if (!p) throw Error(std::string("lr_ospf_nssa_default_new returned null"));
    return OspfNssaDefaultHandle(p);
}

inline OspfRetransmitHandle make_ospfretransmit_new() {
    auto p = lr_ospf_retransmit_new();
    if (!p) throw Error(std::string("lr_ospf_retransmit_new returned null"));
    return OspfRetransmitHandle(p);
}

inline OspfRouterLsaLinkHandle make_ospfrouterlsalink_new(std::int32_t link_kind, std::uint32_t field1, std::uint32_t field2, std::uint8_t field3, std::uint16_t metric) {
    auto p = lr_ospf_router_lsa_link_new(link_kind, field1, field2, field3, metric);
    if (!p) throw Error(std::string("lr_ospf_router_lsa_link_new returned null"));
    return OspfRouterLsaLinkHandle(p);
}

inline OspfSimplePasswordHandle make_ospfsimplepassword_new(const std::uint8_t* password, std::uintptr_t password_len) {
    auto p = lr_ospf_simple_password_new(password, password_len);
    if (!p) throw Error(std::string("lr_ospf_simple_password_new returned null"));
    return OspfSimplePasswordHandle(p);
}

inline OspfSummaryDestHandle make_ospfsummarydest_new(const std::uint8_t* prefix_v4, const std::uint8_t* prefix_v6, std::uint8_t prefix_len, std::uint32_t metric) {
    auto p = lr_ospf_summary_dest_new(prefix_v4, prefix_v6, prefix_len, metric);
    if (!p) throw Error(std::string("lr_ospf_summary_dest_new returned null"));
    return OspfSummaryDestHandle(p);
}

inline OspfV3AuthHandle make_ospfv3auth_new(std::uint16_t sa_id, const std::uint8_t* key, std::uintptr_t key_len) {
    auto p = lr_ospf_v3_auth_new(sa_id, key, key_len);
    if (!p) throw Error(std::string("lr_ospf_v3_auth_new returned null"));
    return OspfV3AuthHandle(p);
}

inline OspfV3ExternalDestHandle make_ospfv3externaldest_new(const std::uint8_t* prefix_v4, const std::uint8_t* prefix_v6, std::uint8_t prefix_len, std::uint32_t metric, std::uint8_t metric_type2) {
    auto p = lr_ospf_v3_external_dest_new(prefix_v4, prefix_v6, prefix_len, metric, metric_type2);
    if (!p) throw Error(std::string("lr_ospf_v3_external_dest_new returned null"));
    return OspfV3ExternalDestHandle(p);
}

inline PeerHealthTableHandle make_peerhealthtable_new(const struct lr_peer_health_config_t* cfg) {
    auto p = lr_peer_health_table_new(cfg);
    if (!p) throw Error(std::string("lr_peer_health_table_new returned null"));
    return PeerHealthTableHandle(p);
}

inline PolicyChainHandle make_policychain_new() {
    auto p = lr_policy_chain_new();
    if (!p) throw Error(std::string("lr_policy_chain_new returned null"));
    return PolicyChainHandle(p);
}

inline PolicyHandle make_policy_new(const char* name) {
    auto p = lr_policy_new(name);
    if (!p) throw Error(std::string("lr_policy_new returned null"));
    return PolicyHandle(p);
}

inline PrefixListHandle make_prefixlist_new() {
    auto p = lr_prefix_list_new();
    if (!p) throw Error(std::string("lr_prefix_list_new returned null"));
    return PrefixListHandle(p);
}

inline ReadBufHandle make_readbuf_new(const std::uint8_t* data, std::uintptr_t len) {
    auto p = lr_read_buf_new(data, len);
    if (!p) throw Error(std::string("lr_read_buf_new returned null"));
    return ReadBufHandle(p);
}

inline ResolverHandle make_resolver_new() {
    auto p = lr_resolver_new();
    if (!p) throw Error(std::string("lr_resolver_new returned null"));
    return ResolverHandle(p);
}

inline RibMuxHandle make_ribmux_new() {
    auto p = lr_rib_mux_new();
    if (!p) throw Error(std::string("lr_rib_mux_new returned null"));
    return RibMuxHandle(p);
}

inline RoaStoreHandle make_roastore_new() {
    auto p = lr_roa_store_new();
    if (!p) throw Error(std::string("lr_roa_store_new returned null"));
    return RoaStoreHandle(p);
}

inline RoaTableBuilderHandle make_roatablebuilder_new() {
    auto p = lr_roa_table_builder_new();
    if (!p) throw Error(std::string("lr_roa_table_builder_new returned null"));
    return RoaTableBuilderHandle(p);
}

inline RoaTableHandle make_roatable_new() {
    auto p = lr_roa_table_new();
    if (!p) throw Error(std::string("lr_roa_table_new returned null"));
    return RoaTableHandle(p);
}

inline RouteMapHandle make_routemap_new() {
    auto p = lr_route_map_new();
    if (!p) throw Error(std::string("lr_route_map_new returned null"));
    return RouteMapHandle(p);
}

inline RouterHandle make_router_new() {
    auto p = lr_router_new();
    if (!p) throw Error(std::string("lr_router_new returned null"));
    return RouterHandle(p);
}

inline RtrClientHandle make_rtrclient_new() {
    auto p = lr_rtr_client_new();
    if (!p) throw Error(std::string("lr_rtr_client_new returned null"));
    return RtrClientHandle(p);
}

inline SafetyNetHandle make_safetynet_new(std::uint32_t local_as) {
    auto p = lr_safety_net_new(local_as);
    if (!p) throw Error(std::string("lr_safety_net_new returned null"));
    return SafetyNetHandle(p);
}

inline Seg6RouteHandle make_seg6route_new(struct lr_prefix_t prefix, lr_srv6_srh_t srh) {
    auto p = lr_seg6_route_new(prefix, srh);
    if (!p) throw Error(std::string("lr_seg6_route_new returned null"));
    return Seg6RouteHandle(p);
}

inline Srv6LocatorHandle make_srv6locator_new(const std::uint8_t* addr, std::uint8_t block_bits) {
    auto p = lr_srv6_locator_new(addr, block_bits);
    if (!p) throw Error(std::string("lr_srv6_locator_new returned null"));
    return Srv6LocatorHandle(p);
}

inline Srv6SidHandle make_srv6sid_new(const std::uint8_t* octets) {
    auto p = lr_srv6_sid_new(octets);
    if (!p) throw Error(std::string("lr_srv6_sid_new returned null"));
    return Srv6SidHandle(p);
}

inline Srv6SrhHandle make_srv6srh_new(const std::uint8_t* data, std::uintptr_t count) {
    auto p = lr_srv6_srh_new(data, count);
    if (!p) throw Error(std::string("lr_srv6_srh_new returned null"));
    return Srv6SrhHandle(p);
}

inline TimerQueueHandle make_timerqueue_new() {
    auto p = lr_timer_queue_new();
    if (!p) throw Error(std::string("lr_timer_queue_new returned null"));
    return TimerQueueHandle(p);
}

inline WriteBufHandle make_writebuf_new(std::uintptr_t cap) {
    auto p = lr_write_buf_new(cap);
    if (!p) throw Error(std::string("lr_write_buf_new returned null"));
    return WriteBufHandle(p);
}

inline BgpCapabilityHandle make_bgpcapnew(std::uint8_t code, const std::uint8_t* value, std::uintptr_t value_len) {
    auto p = lr_bgp_cap_new(code, value, value_len);
    if (!p) throw Error(std::string("lr_bgp_cap_new returned null"));
    return BgpCapabilityHandle(p);
}

inline std::int32_t mrt_encode_attributes(AttributesHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_mrt_encode_attributes(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_mrt_encode_attributes failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t encode_authenticated(BabelCodecHandle const& h, lr_babel_frame_t frame, lr_babel_pseudo_header_t pseudo_header, lr_babel_mac_key_t key, lr_babel_packet_counter_t counter, struct lr_bytes_t* out) {
    std::int32_t rc = lr_babel_codec_encode_authenticated(h.get(), frame, pseudo_header, key, counter, out);
    if (rc < 0) throw Error(std::string("lr_babel_codec_encode_authenticated failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t decode_authenticated_slice(BabelCodecHandle const& h, const std::uint8_t* packet, std::uintptr_t len, lr_babel_pseudo_header_t pseudo_header, const lr_babel_mac_key_t* keys, std::uintptr_t keys_count, lr_babel_replay_protection_t replay, lr_babel_frame_t* out) {
    std::int32_t rc = lr_babel_codec_decode_authenticated_slice(h.get(), packet, len, pseudo_header, keys, keys_count, replay, out);
    if (rc < 0) throw Error(std::string("lr_babel_codec_decode_authenticated_slice failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t pack_frames(BabelCodecHandle const& h, lr_babel_frame_t frame, std::uintptr_t max_body_len, lr_babel_frame_array_t* out_array) {
    std::int32_t rc = lr_babel_codec_pack_frames(h.get(), frame, max_body_len, out_array);
    if (rc < 0) throw Error(std::string("lr_babel_codec_pack_frames failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t len(BabelFrameArrayHandle const& h) {
    return lr_babel_frame_array_len(h.get());
}

inline lr_babel_frame_t at(BabelFrameArrayHandle const& h, std::uintptr_t index) {
    return lr_babel_frame_array_at(h.get(), index);
}

inline std::int32_t address(BabelIhuHandle const& h, std::uint8_t* octets_out, std::uint8_t* present_out) {
    std::int32_t rc = lr_babel_ihu_address(h.get(), octets_out, present_out);
    if (rc < 0) throw Error(std::string("lr_babel_ihu_address failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t insert_timed(BabelRouteTableHandle const& h, lr_babel_route_t route, std::uint16_t interval_cs, std::uint64_t now_ms) {
    std::int32_t rc = lr_babel_route_table_insert_timed(h.get(), route, interval_cs, now_ms);
    if (rc < 0) throw Error(std::string("lr_babel_route_table_insert_timed failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ae(BabelUpdateHandle const& h) {
    return lr_babel_update_ae(h.get());
}

inline std::uint8_t flags(BabelUpdateHandle const& h) {
    return lr_babel_update_flags(h.get());
}

inline std::uint8_t prefix_len(BabelUpdateHandle const& h) {
    return lr_babel_update_prefix_len(h.get());
}

inline std::uint8_t omitted(BabelUpdateHandle const& h) {
    return lr_babel_update_omitted(h.get());
}

inline std::uint16_t interval_cs(BabelUpdateHandle const& h) {
    return lr_babel_update_interval_cs(h.get());
}

inline std::uint16_t seqno(BabelUpdateHandle const& h) {
    return lr_babel_update_seqno(h.get());
}

inline std::uint16_t metric(BabelUpdateHandle const& h) {
    return lr_babel_update_metric(h.get());
}

inline std::uintptr_t prefix(BabelUpdateHandle const& h, std::uint8_t* out, std::uintptr_t out_len) {
    return lr_babel_update_prefix(h.get(), out, out_len);
}

inline std::uintptr_t prefix_len_bytes(BabelUpdateHandle const& h) {
    return lr_babel_update_prefix_len_bytes(h.get());
}

inline std::uint8_t src_prefix_len(BabelUpdateHandle const& h) {
    return lr_babel_update_src_prefix_len(h.get());
}

inline std::uintptr_t src_prefix(BabelUpdateHandle const& h, std::uint8_t* out, std::uintptr_t out_len) {
    return lr_babel_update_src_prefix(h.get(), out, out_len);
}

inline std::int32_t set_ae(BabelUpdateHandle const& h, std::uint8_t ae) {
    std::int32_t rc = lr_babel_update_set_ae(h.get(), ae);
    if (rc < 0) throw Error(std::string("lr_babel_update_set_ae failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_flags(BabelUpdateHandle const& h, std::uint8_t flags) {
    std::int32_t rc = lr_babel_update_set_flags(h.get(), flags);
    if (rc < 0) throw Error(std::string("lr_babel_update_set_flags failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_omitted(BabelUpdateHandle const& h, std::uint8_t omitted) {
    std::int32_t rc = lr_babel_update_set_omitted(h.get(), omitted);
    if (rc < 0) throw Error(std::string("lr_babel_update_set_omitted failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_interval_cs(BabelUpdateHandle const& h, std::uint16_t interval_cs) {
    std::int32_t rc = lr_babel_update_set_interval_cs(h.get(), interval_cs);
    if (rc < 0) throw Error(std::string("lr_babel_update_set_interval_cs failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t encode(BabelUpdateHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_babel_update_encode(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_babel_update_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t detect_mult(BfdConfigHandle const& h) {
    return lr_bfd_config_detect_mult(h.get());
}

inline std::uint8_t role(BfdConfigHandle const& h) {
    return lr_bfd_config_role(h.get());
}

inline std::uint32_t desired_min_tx_interval(BfdConfigHandle const& h) {
    return lr_bfd_config_desired_min_tx_interval(h.get());
}

inline std::uint32_t required_min_rx_interval(BfdConfigHandle const& h) {
    return lr_bfd_config_required_min_rx_interval(h.get());
}

inline std::uint32_t required_min_echo_interval(BfdConfigHandle const& h) {
    return lr_bfd_config_required_min_echo_interval(h.get());
}

inline std::int32_t set_detect_mult(BfdConfigHandle const& h, std::uint8_t value) {
    std::int32_t rc = lr_bfd_config_set_detect_mult(h.get(), value);
    if (rc < 0) throw Error(std::string("lr_bfd_config_set_detect_mult failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_desired_min_tx_interval(BfdConfigHandle const& h, std::uint32_t value) {
    std::int32_t rc = lr_bfd_config_set_desired_min_tx_interval(h.get(), value);
    if (rc < 0) throw Error(std::string("lr_bfd_config_set_desired_min_tx_interval failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_required_min_rx_interval(BfdConfigHandle const& h, std::uint32_t value) {
    std::int32_t rc = lr_bfd_config_set_required_min_rx_interval(h.get(), value);
    if (rc < 0) throw Error(std::string("lr_bfd_config_set_required_min_rx_interval failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_required_min_echo_interval(BfdConfigHandle const& h, std::uint32_t value) {
    std::int32_t rc = lr_bfd_config_set_required_min_echo_interval(h.get(), value);
    if (rc < 0) throw Error(std::string("lr_bfd_config_set_required_min_echo_interval failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_role(BfdConfigHandle const& h, std::uint8_t role) {
    std::int32_t rc = lr_bfd_config_set_role(h.get(), role);
    if (rc < 0) throw Error(std::string("lr_bfd_config_set_role failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_auth_key(BfdConfigHandle const& h, const std::uint8_t* password, std::uintptr_t password_len) {
    std::int32_t rc = lr_bfd_config_set_auth_key(h.get(), password, password_len);
    if (rc < 0) throw Error(std::string("lr_bfd_config_set_auth_key failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t has_auth_key(BfdConfigHandle const& h) {
    return lr_bfd_config_has_auth_key(h.get());
}

inline lr_bfd_session_t bfd_session_new(BfdConfigHandle const& h, std::uint32_t my_disc) {
    return lr_bfd_session_new(h.get(), my_disc);
}

inline std::uint8_t kind(BfdSessionEventHandle const& h) {
    return lr_bfd_session_event_kind(h.get());
}

inline std::int32_t state_change_fields(BfdSessionEventHandle const& h, std::uint8_t* out_from, std::uint8_t* out_to, std::uint8_t* out_diag) {
    std::int32_t rc = lr_bfd_session_event_state_change_fields(h.get(), out_from, out_to, out_diag);
    if (rc < 0) throw Error(std::string("lr_bfd_session_event_state_change_fields failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

// lr_bfd_session_set_keyed_auth: the `auth` handle is consumed by the C ABI
// on success - do not free it after this call.
inline std::int32_t set_keyed_auth(BfdSessionHandle const& h, lr_bfd_keyed_auth_t auth) {
    std::int32_t rc = lr_bfd_session_set_keyed_auth(h.get(), auth);
    if (rc < 0) throw Error(std::string("lr_bfd_session_set_keyed_auth failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t keyed_auth_present(BfdSessionHandle const& h) {
    return lr_bfd_session_keyed_auth_present(h.get());
}

inline std::int32_t update_timers(BfdSessionHandle const& h, std::uint64_t now_ms, std::uint32_t desired_min_tx, std::uint32_t required_min_rx, std::uint8_t detect_mult, lr_bfd_session_event_t ** out_array, std::uintptr_t* out_count) {
    std::int32_t rc = lr_bfd_session_update_timers(h.get(), now_ms, desired_min_tx, required_min_rx, detect_mult, out_array, out_count);
    if (rc < 0) throw Error(std::string("lr_bfd_session_update_timers failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t remote_detect_mult(BfdSessionHandle const& h) {
    return lr_bfd_session_remote_detect_mult(h.get());
}

inline std::uint8_t poll_active(BfdSessionHandle const& h) {
    return lr_bfd_session_poll_active(h.get());
}

inline std::uint8_t remote_diag(BfdSessionHandle const& h) {
    return lr_bfd_session_remote_diag(h.get());
}

inline std::uint8_t state(BfdSessionHandle const& h) {
    return lr_bfd_session_state(h.get());
}

inline std::uint8_t is_up(BfdSessionHandle const& h) {
    return lr_bfd_session_is_up(h.get());
}

inline std::uint32_t my_discriminator(BfdSessionHandle const& h) {
    return lr_bfd_session_my_discriminator(h.get());
}

inline std::uint32_t remote_discriminator(BfdSessionHandle const& h) {
    return lr_bfd_session_remote_discriminator(h.get());
}

inline std::uint8_t local_diag(BfdSessionHandle const& h) {
    return lr_bfd_session_local_diag(h.get());
}

inline std::uint8_t remote_state(BfdSessionHandle const& h) {
    return lr_bfd_session_remote_state(h.get());
}

inline std::uint32_t tx_interval_us(BfdSessionHandle const& h) {
    return lr_bfd_session_tx_interval_us(h.get());
}

inline std::uint64_t detection_time_us(BfdSessionHandle const& h) {
    return lr_bfd_session_detection_time_us(h.get());
}

inline std::int32_t drain_outgoing(BfdSessionHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bfd_session_drain_outgoing(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bfd_session_drain_outgoing failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t feed_bytes(BfdSessionHandle const& h, std::uint64_t now_ms, const std::uint8_t* data, std::uintptr_t len, lr_bfd_session_event_t ** out_array, std::uintptr_t* out_count) {
    std::int32_t rc = lr_bfd_session_feed_bytes(h.get(), now_ms, data, len, out_array, out_count);
    if (rc < 0) throw Error(std::string("lr_bfd_session_feed_bytes failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t tick(BfdSessionHandle const& h, std::uint64_t now_ms, lr_bfd_session_event_t ** out_array, std::uintptr_t* out_count) {
    std::int32_t rc = lr_bfd_session_tick(h.get(), now_ms, out_array, out_count);
    if (rc < 0) throw Error(std::string("lr_bfd_session_tick failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t start(BfdSessionHandle const& h, std::uint64_t now_ms, lr_bfd_session_event_t ** out_array, std::uintptr_t* out_count) {
    std::int32_t rc = lr_bfd_session_start(h.get(), now_ms, out_array, out_count);
    if (rc < 0) throw Error(std::string("lr_bfd_session_start failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t admin_down(BfdSessionHandle const& h, std::uint64_t now_ms, lr_bfd_session_event_t ** out_array, std::uintptr_t* out_count) {
    std::int32_t rc = lr_bfd_session_admin_down(h.get(), now_ms, out_array, out_count);
    if (rc < 0) throw Error(std::string("lr_bfd_session_admin_down failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_demand(BfdSessionHandle const& h, std::uint8_t demand, std::uint64_t now_ms, lr_bfd_session_event_t ** out_array, std::uintptr_t* out_count) {
    std::int32_t rc = lr_bfd_session_set_demand(h.get(), demand, now_ms, out_array, out_count);
    if (rc < 0) throw Error(std::string("lr_bfd_session_set_demand failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t demand(BfdSessionHandle const& h) {
    return lr_bfd_session_demand(h.get());
}

inline std::uintptr_t length(BgpAsPathHandle const& h) {
    return lr_bgp_as_path_length(h.get());
}

inline std::uintptr_t length_with_confed(BgpAsPathHandle const& h) {
    return lr_bgp_as_path_length_with_confed(h.get());
}

inline std::uintptr_t as_sequence(BgpAsPathHandle const& h, std::uint32_t* out, std::uintptr_t cap) {
    return lr_bgp_as_path_as_sequence(h.get(), out, cap);
}

inline std::uintptr_t segment_count(BgpAsPathHandle const& h) {
    return lr_bgp_as_path_segment_count(h.get());
}

inline std::int32_t segment_at(BgpAsPathHandle const& h, std::uintptr_t index, std::uint8_t* out_kind, std::uintptr_t* out_count) {
    std::int32_t rc = lr_bgp_as_path_segment_at(h.get(), index, out_kind, out_count);
    if (rc < 0) throw Error(std::string("lr_bgp_as_path_segment_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t segment_ases(BgpAsPathHandle const& h, std::uintptr_t index, std::uint32_t* out, std::uintptr_t cap) {
    return lr_bgp_as_path_segment_ases(h.get(), index, out, cap);
}

inline std::int32_t prepend(BgpAsPathHandle const& h, std::uint32_t as_) {
    std::int32_t rc = lr_bgp_as_path_prepend(h.get(), as_);
    if (rc < 0) throw Error(std::string("lr_bgp_as_path_prepend failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t prepend_confed(BgpAsPathHandle const& h, std::uint32_t as_) {
    std::int32_t rc = lr_bgp_as_path_prepend_confed(h.get(), as_);
    if (rc < 0) throw Error(std::string("lr_bgp_as_path_prepend_confed failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t strip_confed(BgpAsPathHandle const& h) {
    std::int32_t rc = lr_bgp_as_path_strip_confed(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_as_path_strip_confed failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t has_confed(BgpAsPathHandle const& h) {
    return lr_bgp_as_path_has_confed(h.get());
}

inline std::uint8_t loop_check(BgpAsPathHandle const& h, std::uint32_t my_as) {
    return lr_bgp_as_path_loop_check(h.get(), my_as);
}

inline std::int32_t encode_2(BgpAsPathHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_as_path_encode_2(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bgp_as_path_encode_2 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t encode_4(BgpAsPathHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_as_path_encode_4(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bgp_as_path_encode_4 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t bgp_cap_code(BgpCapabilityHandle const& h) {
    return lr_bgp_cap_code(h.get());
}

inline std::uintptr_t bgp_cap_value_len(BgpCapabilityHandle const& h) {
    return lr_bgp_cap_value_len(h.get());
}

inline std::uintptr_t bgp_cap_value(BgpCapabilityHandle const& h, std::uint8_t* out, std::uintptr_t cap_size) {
    return lr_bgp_cap_value(h.get(), out, cap_size);
}

inline std::uint32_t bgp_cap_as_four_octet(BgpCapabilityHandle const& h) {
    return lr_bgp_cap_as_four_octet(h.get());
}

inline std::uint8_t bgp_cap_as_multiprotocol(BgpCapabilityHandle const& h, std::uint16_t* out_afi, std::uint8_t* out_safi) {
    return lr_bgp_cap_as_multiprotocol(h.get(), out_afi, out_safi);
}

inline std::uintptr_t bgp_cap_extended_next_hop_len(BgpCapabilityHandle const& h) {
    return lr_bgp_cap_extended_next_hop_len(h.get());
}

inline std::uintptr_t bgp_cap_extended_next_hop_tuples(BgpCapabilityHandle const& h, struct lr_bgp_ext_next_hop_tuple_t* out, std::uintptr_t cap_size) {
    return lr_bgp_cap_extended_next_hop_tuples(h.get(), out, cap_size);
}

inline std::uintptr_t bgp_cap_as_add_path_len(BgpCapabilityHandle const& h) {
    return lr_bgp_cap_as_add_path_len(h.get());
}

inline std::uintptr_t bgp_cap_as_add_path(BgpCapabilityHandle const& h, struct lr_bgp_cap_add_path_family_t* out, std::uintptr_t cap_size) {
    return lr_bgp_cap_as_add_path(h.get(), out, cap_size);
}

inline std::uint8_t bgp_cap_as_graceful_restart(BgpCapabilityHandle const& h, std::uint8_t* out_flags, std::uint16_t* out_time) {
    return lr_bgp_cap_as_graceful_restart(h.get(), out_flags, out_time);
}

inline std::uintptr_t bgp_cap_as_graceful_restart_families_len(BgpCapabilityHandle const& h) {
    return lr_bgp_cap_as_graceful_restart_families_len(h.get());
}

inline std::uintptr_t bgp_cap_as_graceful_restart_families(BgpCapabilityHandle const& h, struct lr_bgp_cap_gr_family_t* out, std::uintptr_t cap_size) {
    return lr_bgp_cap_as_graceful_restart_families(h.get(), out, cap_size);
}

inline std::uintptr_t bgp_cap_as_long_lived_gr_len(BgpCapabilityHandle const& h) {
    return lr_bgp_cap_as_long_lived_gr_len(h.get());
}

inline std::uintptr_t bgp_cap_as_long_lived_gr(BgpCapabilityHandle const& h, struct lr_bgp_cap_llgr_family_t* out, std::uintptr_t cap_size) {
    return lr_bgp_cap_as_long_lived_gr(h.get(), out, cap_size);
}

inline std::int32_t set_asn4(BgpCodecHandle const& h, std::uint8_t asn4) {
    std::int32_t rc = lr_bgp_codec_set_asn4(h.get(), asn4);
    if (rc < 0) throw Error(std::string("lr_bgp_codec_set_asn4 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t asn4_active(BgpCodecHandle const& h) {
    return lr_bgp_codec_asn4_active(h.get());
}

inline std::int32_t set_add_path(BgpCodecHandle const& h, const struct lr_afi_safi_t* tx, std::uintptr_t tx_count, const struct lr_afi_safi_t* rx, std::uintptr_t rx_count) {
    std::int32_t rc = lr_bgp_codec_set_add_path(h.get(), tx, tx_count, rx, rx_count);
    if (rc < 0) throw Error(std::string("lr_bgp_codec_set_add_path failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t decode_slice(BgpCodecHandle const& h, const std::uint8_t* data, std::uintptr_t len, lr_bgp_message_t* out) {
    std::int32_t rc = lr_bgp_codec_decode_slice(h.get(), data, len, out);
    if (rc < 0) throw Error(std::string("lr_bgp_codec_decode_slice failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t encode_vec(BgpCodecHandle const& h, lr_bgp_message_t msg, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_codec_encode_vec(h.get(), msg, out);
    if (rc < 0) throw Error(std::string("lr_bgp_codec_encode_vec failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint32_t as_u32(BgpCommunityHandle const& h) {
    return lr_bgp_community_as_u32(h.get());
}

inline std::uint16_t asn(BgpCommunityHandle const& h) {
    return lr_bgp_community_asn(h.get());
}

inline std::uint16_t value(BgpCommunityHandle const& h) {
    return lr_bgp_community_value(h.get());
}

inline std::int32_t kind(BgpCommunityHandle const& h) {
    std::int32_t rc = lr_bgp_community_kind(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_community_kind failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t contains(BgpConfedConfigHandle const& h, std::uint32_t asn) {
    return lr_bgp_confed_config_contains(h.get(), asn);
}

inline std::uint32_t external_as(BgpConfedConfigHandle const& h) {
    return lr_bgp_confed_config_external_as(h.get());
}

inline std::uintptr_t member_count(BgpConfedConfigHandle const& h) {
    return lr_bgp_confed_config_member_count(h.get());
}

inline std::uint32_t member_at(BgpConfedConfigHandle const& h, std::uintptr_t index) {
    return lr_bgp_confed_config_member_at(h.get(), index);
}

inline std::uint8_t kind(BgpExtCommunityHandle const& h) {
    return lr_bgp_ext_community_kind(h.get());
}

inline std::uint8_t subtype(BgpExtCommunityHandle const& h) {
    return lr_bgp_ext_community_subtype(h.get());
}

inline std::uint64_t global(BgpExtCommunityHandle const& h) {
    return lr_bgp_ext_community_global(h.get());
}

inline std::uint32_t local(BgpExtCommunityHandle const& h) {
    return lr_bgp_ext_community_local(h.get());
}

inline std::int32_t value(BgpExtCommunityHandle const& h, std::uint8_t* out) {
    std::int32_t rc = lr_bgp_ext_community_value(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bgp_ext_community_value failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t len(BgpLsAttrHandle const& h) {
    return lr_bgp_ls_attr_len(h.get());
}

inline std::uint8_t is_empty(BgpLsAttrHandle const& h) {
    return lr_bgp_ls_attr_is_empty(h.get());
}

inline std::uintptr_t value_len(BgpLsAttrHandle const& h) {
    return lr_bgp_ls_attr_value_len(h.get());
}

inline std::int32_t encode(BgpLsAttrHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_ls_attr_encode(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bgp_ls_attr_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t find(BgpLsAttrHandle const& h, std::uint16_t ty, std::uintptr_t* out_index) {
    std::int32_t rc = lr_bgp_ls_attr_find(h.get(), ty, out_index);
    if (rc < 0) throw Error(std::string("lr_bgp_ls_attr_find failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t tlv_count(BgpLsAttrHandle const& h) {
    return lr_bgp_ls_attr_tlv_count(h.get());
}

inline std::uint16_t tlv_type_at(BgpLsAttrHandle const& h, std::uintptr_t index) {
    return lr_bgp_ls_attr_tlv_type_at(h.get(), index);
}

inline std::uintptr_t tlv_len_at(BgpLsAttrHandle const& h, std::uintptr_t index) {
    return lr_bgp_ls_attr_tlv_len_at(h.get(), index);
}

inline std::int32_t encode_tlv_at(BgpLsAttrHandle const& h, std::uintptr_t index, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_ls_attr_encode_tlv_at(h.get(), index, out);
    if (rc < 0) throw Error(std::string("lr_bgp_ls_attr_encode_tlv_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint16_t type(BgpLsTlvHandle const& h) {
    return lr_bgp_ls_tlv_type(h.get());
}

inline std::uintptr_t value_len(BgpLsTlvHandle const& h) {
    return lr_bgp_ls_tlv_value_len(h.get());
}

inline std::int32_t value(BgpLsTlvHandle const& h, std::uint8_t* out, std::uintptr_t cap) {
    std::int32_t rc = lr_bgp_ls_tlv_value(h.get(), out, cap);
    if (rc < 0) throw Error(std::string("lr_bgp_ls_tlv_value failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bgp_ls_encode_tlv_stream(BgpLsTlvVecHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_ls_encode_tlv_stream(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bgp_ls_encode_tlv_stream failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t len(BgpLsTlvVecHandle const& h) {
    return lr_bgp_ls_tlv_vec_len(h.get());
}

inline lr_bgp_ls_tlv_t at(BgpLsTlvVecHandle const& h, std::uintptr_t index) {
    return lr_bgp_ls_tlv_vec_at(h.get(), index);
}

inline std::int32_t encode(BgpOtcHandle const& h, std::uint8_t* out) {
    std::int32_t rc = lr_bgp_otc_encode(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bgp_otc_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint32_t value(BgpOtcHandle const& h) {
    return lr_bgp_otc_value(h.get());
}

inline std::uint8_t is_set(BgpOtcHandle const& h) {
    return lr_bgp_otc_is_set(h.get());
}

inline std::uint32_t local_as(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_local_as(h.get());
}

inline std::uint32_t peer_as(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_peer_as(h.get());
}

inline std::int32_t local_bgp_id(BgpPeerConfigHandle const& h, std::uint32_t* out) {
    std::int32_t rc = lr_bgp_peer_config_local_bgp_id(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_config_local_bgp_id failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint16_t hold_time(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_hold_time(h.get());
}

inline std::uint16_t keepalive(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_keepalive(h.get());
}

inline std::uint8_t asn4(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_asn4(h.get());
}

inline std::uint8_t route_refresh(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_route_refresh(h.get());
}

inline std::uint8_t enhanced_rr(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_enhanced_rr(h.get());
}

inline std::uint8_t graceful_restart(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_graceful_restart(h.get());
}

inline std::uint16_t graceful_restart_time(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_graceful_restart_time(h.get());
}

inline std::uint8_t long_lived(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_long_lived(h.get());
}

inline std::uint32_t long_lived_stale_time(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_long_lived_stale_time(h.get());
}

inline std::uint8_t is_rr_client(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_is_rr_client(h.get());
}

inline std::uint8_t is_rs_client(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_is_rs_client(h.get());
}

inline std::uint8_t default_ipv4_unicast(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_default_ipv4_unicast(h.get());
}

inline std::uint8_t add_path(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_add_path(h.get());
}

inline std::uint8_t is_ebgp(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_is_ebgp(h.get());
}

inline std::uint16_t keepalive_interval(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_keepalive_interval(h.get());
}

inline std::uint8_t ipv4_unicast_active(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_ipv4_unicast_active(h.get());
}

inline std::uint8_t peer_role(BgpPeerConfigHandle const& h) {
    return lr_bgp_peer_config_peer_role(h.get());
}

inline std::int32_t set_hold_time(BgpPeerConfigHandle const& h, std::uint16_t hold_time) {
    std::int32_t rc = lr_bgp_peer_config_set_hold_time(h.get(), hold_time);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_config_set_hold_time failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_keepalive(BgpPeerConfigHandle const& h, std::uint16_t keepalive) {
    std::int32_t rc = lr_bgp_peer_config_set_keepalive(h.get(), keepalive);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_config_set_keepalive failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_asn4(BgpPeerConfigHandle const& h, std::uint8_t asn4) {
    std::int32_t rc = lr_bgp_peer_config_set_asn4(h.get(), asn4);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_config_set_asn4 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_rr_client(BgpPeerConfigHandle const& h, std::uint8_t enabled) {
    std::int32_t rc = lr_bgp_peer_config_set_rr_client(h.get(), enabled);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_config_set_rr_client failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_graceful_restart(BgpPeerConfigHandle const& h, std::uint8_t enabled) {
    std::int32_t rc = lr_bgp_peer_config_set_graceful_restart(h.get(), enabled);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_config_set_graceful_restart failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t state(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_state(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_state failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t is_established(BgpPeerHandle const& h) {
    return lr_bgp_peer_is_established(h.get());
}

inline std::int32_t peer_bgp_id(BgpPeerHandle const& h, std::uint32_t* out) {
    std::int32_t rc = lr_bgp_peer_peer_bgp_id(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_peer_bgp_id failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t peer_as(BgpPeerHandle const& h, std::uint32_t* out) {
    std::int32_t rc = lr_bgp_peer_peer_as(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_peer_as failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint16_t negotiated_hold_time(BgpPeerHandle const& h) {
    return lr_bgp_peer_negotiated_hold_time(h.get());
}

inline std::int32_t feed_bytes(BgpPeerHandle const& h, const std::uint8_t* data, std::uintptr_t len) {
    std::int32_t rc = lr_bgp_peer_feed_bytes(h.get(), data, len);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_feed_bytes failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t drain_outgoing(BgpPeerHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bgp_peer_drain_outgoing(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_drain_outgoing failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_manual_start(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_step_manual_start(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_step_manual_start failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_manual_stop(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_step_manual_stop(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_step_manual_stop failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_transport_open(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_step_transport_open(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_step_transport_open failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_transport_fatal(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_step_transport_fatal(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_step_transport_fatal failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_transport_close(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_step_transport_close(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_step_transport_close failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_timer_connect_retry(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_step_timer_connect_retry(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_step_timer_connect_retry failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_timer_hold_expired(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_step_timer_hold_expired(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_step_timer_hold_expired failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_timer_keepalive(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_step_timer_keepalive(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_step_timer_keepalive failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_timer_idle_hold(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_step_timer_idle_hold(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_step_timer_idle_hold failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t advertise(BgpPeerHandle const& h, lr_route_t route) {
    std::int32_t rc = lr_bgp_peer_advertise(h.get(), route);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_advertise failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t advertise_with_originator(BgpPeerHandle const& h, lr_route_t route, std::uint8_t originator_bgp_id_present, const std::uint8_t* originator_bgp_id_addr) {
    std::int32_t rc = lr_bgp_peer_advertise_with_originator(h.get(), route, originator_bgp_id_present, originator_bgp_id_addr);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_advertise_with_originator failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t advertise_reflected(BgpPeerHandle const& h, lr_route_t route, std::uint8_t originator_bgp_id_present, const std::uint8_t* originator_bgp_id_addr, std::uint8_t origin_is_rr_client) {
    std::int32_t rc = lr_bgp_peer_advertise_reflected(h.get(), route, originator_bgp_id_present, originator_bgp_id_addr, origin_is_rr_client);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_advertise_reflected failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t withdraw(BgpPeerHandle const& h, const struct lr_prefix_t* prefixes, std::uintptr_t count, std::uint16_t family_afi, std::uint8_t family_safi) {
    std::int32_t rc = lr_bgp_peer_withdraw(h.get(), prefixes, count, family_afi, family_safi);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_withdraw failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t send_end_of_rib(BgpPeerHandle const& h, std::uint16_t family_afi, std::uint8_t family_safi) {
    std::int32_t rc = lr_bgp_peer_send_end_of_rib(h.get(), family_afi, family_safi);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_send_end_of_rib failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t message_stats(BgpPeerHandle const& h, struct lr_bgp_peer_message_stats_t* out) {
    std::int32_t rc = lr_bgp_peer_message_stats(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_message_stats failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint16_t hold_time(BgpPeerHandle const& h) {
    return lr_bgp_peer_hold_time(h.get());
}

inline std::uint16_t keepalive(BgpPeerHandle const& h) {
    return lr_bgp_peer_keepalive(h.get());
}

inline std::uint32_t local_as(BgpPeerHandle const& h) {
    return lr_bgp_peer_local_as(h.get());
}

inline std::uint8_t asn4(BgpPeerHandle const& h) {
    return lr_bgp_peer_asn4(h.get());
}

inline std::uint8_t ipv4_unicast_active(BgpPeerHandle const& h) {
    return lr_bgp_peer_ipv4_unicast_active(h.get());
}

inline std::uint8_t is_rr_client(BgpPeerHandle const& h) {
    return lr_bgp_peer_is_rr_client(h.get());
}

inline std::uint8_t is_rs_client(BgpPeerHandle const& h) {
    return lr_bgp_peer_is_rs_client(h.get());
}

inline std::int32_t role(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_role(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_role failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t route_refresh_negotiated(BgpPeerHandle const& h) {
    return lr_bgp_peer_route_refresh_negotiated(h.get());
}

inline std::uint8_t enhanced_route_refresh_negotiated(BgpPeerHandle const& h) {
    return lr_bgp_peer_enhanced_route_refresh_negotiated(h.get());
}

inline std::uint8_t add_path_negotiated(BgpPeerHandle const& h) {
    return lr_bgp_peer_add_path_negotiated(h.get());
}

inline std::uint8_t add_path_tx_for(BgpPeerHandle const& h, lr_nlri_family_t family) {
    return lr_bgp_peer_add_path_tx_for(h.get(), family);
}

inline std::uint8_t add_path_rx_for(BgpPeerHandle const& h, lr_nlri_family_t family) {
    return lr_bgp_peer_add_path_rx_for(h.get(), family);
}

inline std::uint8_t extended_next_hop_for(BgpPeerHandle const& h, std::uint16_t nlri_afi, std::uint8_t nlri_safi, std::uint16_t nexthop_afi) {
    return lr_bgp_peer_extended_next_hop_for(h.get(), nlri_afi, nlri_safi, nexthop_afi);
}

inline std::int32_t negotiated_graceful_restart_time(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_negotiated_graceful_restart_time(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_negotiated_graceful_restart_time failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t llgr_negotiated(BgpPeerHandle const& h) {
    return lr_bgp_peer_llgr_negotiated(h.get());
}

inline std::uint32_t negotiated_llgr_stale_time(BgpPeerHandle const& h, lr_nlri_family_t family) {
    return lr_bgp_peer_negotiated_llgr_stale_time(h.get(), family);
}

inline std::uint8_t received_cease_collision(BgpPeerHandle const& h) {
    return lr_bgp_peer_received_cease_collision(h.get());
}

inline std::uint8_t notification_received(BgpPeerHandle const& h) {
    return lr_bgp_peer_notification_received(h.get());
}

inline std::uint8_t request_route_refresh(BgpPeerHandle const& h, lr_nlri_family_t family) {
    return lr_bgp_peer_request_route_refresh(h.get(), family);
}

inline std::uint8_t begin_enhanced_route_refresh(BgpPeerHandle const& h, lr_nlri_family_t family) {
    return lr_bgp_peer_begin_enhanced_route_refresh(h.get(), family);
}

inline std::uint8_t end_enhanced_route_refresh(BgpPeerHandle const& h, lr_nlri_family_t family) {
    return lr_bgp_peer_end_enhanced_route_refresh(h.get(), family);
}

inline std::int32_t enqueue_notification(BgpPeerHandle const& h, std::uint8_t code, std::uint8_t subcode) {
    std::int32_t rc = lr_bgp_peer_enqueue_notification(h.get(), code, subcode);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_enqueue_notification failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t reset(BgpPeerHandle const& h) {
    std::int32_t rc = lr_bgp_peer_reset(h.get());
    if (rc < 0) throw Error(std::string("lr_bgp_peer_reset failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t advertised_tuples(BgpPeerHandle const& h, std::uintptr_t* out_count, struct lr_bgp_ext_next_hop_tuple_t ** out_array) {
    std::int32_t rc = lr_bgp_peer_advertised_tuples(h.get(), out_count, out_array);
    if (rc < 0) throw Error(std::string("lr_bgp_peer_advertised_tuples failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t role(BgpPeerTopologyHandle const& h) {
    return lr_bgp_peer_topology_role(h.get());
}

inline std::uint8_t rr_client(BgpPeerTopologyHandle const& h) {
    return lr_bgp_peer_topology_rr_client(h.get());
}

inline std::uint8_t rs_client(BgpPeerTopologyHandle const& h) {
    return lr_bgp_peer_topology_rs_client(h.get());
}

inline std::uint8_t otc_role(BgpPeerTopologyHandle const& h) {
    return lr_bgp_peer_topology_otc_role(h.get());
}

inline std::uint8_t can_advertise(BgpPeerTopologyHandle const& h, lr_bgp_peer_topology_t from, lr_bgp_otc_t route_otc, std::uint8_t local_is_reflector) {
    return lr_bgp_peer_topology_can_advertise(h.get(), from, route_otc, local_is_reflector);
}

inline std::uint32_t cluster_id(BgpRrConfigHandle const& h) {
    return lr_bgp_rr_config_cluster_id(h.get());
}

inline std::uint8_t enabled(BgpRrConfigHandle const& h) {
    return lr_bgp_rr_config_enabled(h.get());
}

inline std::uint8_t client(BgpRsConfigHandle const& h) {
    return lr_bgp_rs_config_client(h.get());
}

inline std::uintptr_t strip_count(BgpRsConfigHandle const& h) {
    return lr_bgp_rs_config_strip_count(h.get());
}

inline std::uint32_t strip_at(BgpRsConfigHandle const& h, std::uintptr_t index) {
    return lr_bgp_rs_config_strip_at(h.get(), index);
}

inline std::uintptr_t add_count(BgpRsConfigHandle const& h) {
    return lr_bgp_rs_config_add_count(h.get());
}

inline std::uint32_t add_at(BgpRsConfigHandle const& h, std::uintptr_t index) {
    return lr_bgp_rs_config_add_at(h.get(), index);
}

inline std::int32_t decode_slice(BmpCodecHandle const& h, const std::uint8_t* data, std::uintptr_t len, lr_bmp_message_t* out) {
    std::int32_t rc = lr_bmp_codec_decode_slice(h.get(), data, len, out);
    if (rc < 0) throw Error(std::string("lr_bmp_codec_decode_slice failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t feed(BmpCodecHandle const& h, const std::uint8_t* data, std::uintptr_t len) {
    std::int32_t rc = lr_bmp_codec_feed(h.get(), data, len);
    if (rc < 0) throw Error(std::string("lr_bmp_codec_feed failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t next_message(BmpCodecHandle const& h, lr_bmp_message_t* out) {
    std::int32_t rc = lr_bmp_codec_next_message(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bmp_codec_next_message failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t encode_vec(BmpCodecHandle const& h, lr_bmp_message_t m, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bmp_codec_encode_vec(h.get(), m, out);
    if (rc < 0) throw Error(std::string("lr_bmp_codec_encode_vec failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t bmp_encode(BmpMessageHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bmp_encode(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bmp_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t type(BmpMessageHandle const& h) {
    return lr_bmp_message_type(h.get());
}

inline std::uint8_t peer_present(BmpMessageHandle const& h) {
    return lr_bmp_message_peer_present(h.get());
}

inline std::int32_t peer_header(BmpMessageHandle const& h, struct lr_bmp_peer_header_t* out) {
    std::int32_t rc = lr_bmp_message_peer_header(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bmp_message_peer_header failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t payload_len(BmpMessageHandle const& h) {
    return lr_bmp_message_payload_len(h.get());
}

inline std::int32_t payload(BmpMessageHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_bmp_message_payload(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_bmp_message_payload failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t bgp_cap_bytes_len(BytesTHandle const& h) {
    return lr_bgp_cap_bytes_len(h.get());
}

inline const std::uint8_t* bgp_cap_bytes_ptr(BytesTHandle const& h) {
    return lr_bgp_cap_bytes_ptr(h.get());
}

inline std::int32_t config(DampingTableHandle const& h, struct lr_damping_config_t* out) {
    std::int32_t rc = lr_damping_table_config(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_damping_table_config failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t on_withdraw(DampingTableHandle const& h, const struct lr_prefix_t* prefix, std::uint64_t now_s) {
    std::int32_t rc = lr_damping_table_on_withdraw(h.get(), prefix, now_s);
    if (rc < 0) throw Error(std::string("lr_damping_table_on_withdraw failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t on_announce(DampingTableHandle const& h, const struct lr_prefix_t* prefix, std::uint64_t now_s) {
    std::int32_t rc = lr_damping_table_on_announce(h.get(), prefix, now_s);
    if (rc < 0) throw Error(std::string("lr_damping_table_on_announce failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t is_suppressed(DampingTableHandle const& h, const struct lr_prefix_t* prefix) {
    std::int32_t rc = lr_damping_table_is_suppressed(h.get(), prefix);
    if (rc < 0) throw Error(std::string("lr_damping_table_is_suppressed failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int64_t decay_all(DampingTableHandle const& h, std::uint64_t now_s, struct lr_prefix_t* out_reactivated, std::uintptr_t cap) {
    return lr_damping_table_decay_all(h.get(), now_s, out_reactivated, cap);
}

inline std::int32_t forget(DampingTableHandle const& h, const struct lr_prefix_t* prefix) {
    std::int32_t rc = lr_damping_table_forget(h.get(), prefix);
    if (rc < 0) throw Error(std::string("lr_damping_table_forget failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t len(DampingTableHandle const& h) {
    return lr_damping_table_len(h.get());
}

inline std::int32_t at(DampingTableHandle const& h, std::uintptr_t index, struct lr_damping_entry_t* out) {
    std::int32_t rc = lr_damping_table_at(h.get(), index, out);
    if (rc < 0) throw Error(std::string("lr_damping_table_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_transport_v4(LdpDiscoveryConfigHandle const& h, const std::uint8_t* addr) {
    std::int32_t rc = lr_ldp_discovery_config_set_transport_v4(h.get(), addr);
    if (rc < 0) throw Error(std::string("lr_ldp_discovery_config_set_transport_v4 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_transport_v6(LdpDiscoveryConfigHandle const& h, const std::uint8_t* addr) {
    std::int32_t rc = lr_ldp_discovery_config_set_transport_v6(h.get(), addr);
    if (rc < 0) throw Error(std::string("lr_ldp_discovery_config_set_transport_v6 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_link_hello_hold(LdpDiscoveryConfigHandle const& h, std::uint16_t hold) {
    std::int32_t rc = lr_ldp_discovery_config_set_link_hello_hold(h.get(), hold);
    if (rc < 0) throw Error(std::string("lr_ldp_discovery_config_set_link_hello_hold failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_targeted_hello_hold(LdpDiscoveryConfigHandle const& h, std::uint16_t hold) {
    std::int32_t rc = lr_ldp_discovery_config_set_targeted_hello_hold(h.get(), hold);
    if (rc < 0) throw Error(std::string("lr_ldp_discovery_config_set_targeted_hello_hold failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_prefer_ipv6(LdpDiscoveryConfigHandle const& h, std::uint8_t prefer_ipv6) {
    std::int32_t rc = lr_ldp_discovery_config_set_prefer_ipv6(h.get(), prefer_ipv6);
    if (rc < 0) throw Error(std::string("lr_ldp_discovery_config_set_prefer_ipv6 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_accept_targeted(LdpDiscoveryConfigHandle const& h, std::uint8_t accept) {
    std::int32_t rc = lr_ldp_discovery_config_set_accept_targeted(h.get(), accept);
    if (rc < 0) throw Error(std::string("lr_ldp_discovery_config_set_accept_targeted failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_ldp_discovery_t ldp_discovery_new(LdpDiscoveryConfigHandle const& h) {
    return lr_ldp_discovery_new(h.get());
}

inline std::uintptr_t adjacency_count(LdpDiscoveryHandle const& h) {
    return lr_ldp_discovery_adjacency_count(h.get());
}

inline std::int32_t adjacency_at(LdpDiscoveryHandle const& h, std::uintptr_t index, struct lr_ldp_hello_adjacency_t* out) {
    std::int32_t rc = lr_ldp_discovery_adjacency_at(h.get(), index, out);
    if (rc < 0) throw Error(std::string("lr_ldp_discovery_adjacency_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t adjacency_for_peer(LdpDiscoveryHandle const& h, std::uint32_t peer_lsr_id, std::uint16_t peer_label_space, struct lr_ldp_hello_adjacency_t* out) {
    std::int32_t rc = lr_ldp_discovery_adjacency_for_peer(h.get(), peer_lsr_id, peer_label_space, out);
    if (rc < 0) throw Error(std::string("lr_ldp_discovery_adjacency_for_peer failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t remove_adjacencies_for_peer(LdpDiscoveryHandle const& h, std::uint32_t peer_lsr_id, std::uint16_t peer_label_space) {
    std::int32_t rc = lr_ldp_discovery_remove_adjacencies_for_peer(h.get(), peer_lsr_id, peer_label_space);
    if (rc < 0) throw Error(std::string("lr_ldp_discovery_remove_adjacencies_for_peer failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t tick(LdpDiscoveryHandle const& h, std::uint64_t now_ms) {
    return lr_ldp_discovery_tick(h.get(), now_ms);
}

inline std::uintptr_t outgoing_count(LdpDiscoveryHandle const& h) {
    return lr_ldp_discovery_outgoing_count(h.get());
}

inline std::int32_t set_transport_addr_v6(LdpEngineConfigHandle const& h, const std::uint8_t* transport_addr_v6) {
    std::int32_t rc = lr_ldp_engine_config_set_transport_addr_v6(h.get(), transport_addr_v6);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_set_transport_addr_v6 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_prefer_ipv6(LdpEngineConfigHandle const& h, std::uint8_t prefer_ipv6) {
    std::int32_t rc = lr_ldp_engine_config_set_prefer_ipv6(h.get(), prefer_ipv6);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_set_prefer_ipv6 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_keepalive_time(LdpEngineConfigHandle const& h, std::uint16_t keepalive_time) {
    std::int32_t rc = lr_ldp_engine_config_set_keepalive_time(h.get(), keepalive_time);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_set_keepalive_time failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_max_pdu_len(LdpEngineConfigHandle const& h, std::uint16_t max_pdu_len) {
    std::int32_t rc = lr_ldp_engine_config_set_max_pdu_len(h.get(), max_pdu_len);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_set_max_pdu_len failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_advertisement(LdpEngineConfigHandle const& h, std::int32_t advertisement) {
    std::int32_t rc = lr_ldp_engine_config_set_advertisement(h.get(), advertisement);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_set_advertisement failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_link_hello_hold(LdpEngineConfigHandle const& h, std::uint16_t hold) {
    std::int32_t rc = lr_ldp_engine_config_set_link_hello_hold(h.get(), hold);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_set_link_hello_hold failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_targeted_hello_hold(LdpEngineConfigHandle const& h, std::uint16_t hold) {
    std::int32_t rc = lr_ldp_engine_config_set_targeted_hello_hold(h.get(), hold);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_set_targeted_hello_hold failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_accept_targeted(LdpEngineConfigHandle const& h, std::uint8_t accept) {
    std::int32_t rc = lr_ldp_engine_config_set_accept_targeted(h.get(), accept);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_set_accept_targeted failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_loop_detection(LdpEngineConfigHandle const& h, std::uint8_t enabled, std::uint8_t path_vector_limit) {
    std::int32_t rc = lr_ldp_engine_config_set_loop_detection(h.get(), enabled, path_vector_limit);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_set_loop_detection failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_label_range(LdpEngineConfigHandle const& h, std::uint32_t label_min, std::uint32_t label_max) {
    std::int32_t rc = lr_ldp_engine_config_set_label_range(h.get(), label_min, label_max);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_set_label_range failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t add_targeted_peer(LdpEngineConfigHandle const& h, const std::uint8_t* addr_v4, const std::uint8_t* addr_v6) {
    std::int32_t rc = lr_ldp_engine_config_add_targeted_peer(h.get(), addr_v4, addr_v6);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_add_targeted_peer failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t add_interface_address(LdpEngineConfigHandle const& h, const std::uint8_t* addr_v4, const std::uint8_t* addr_v6) {
    std::int32_t rc = lr_ldp_engine_config_add_interface_address(h.get(), addr_v4, addr_v6);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_add_interface_address failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t add_reserved_label(LdpEngineConfigHandle const& h, std::uint32_t label) {
    std::int32_t rc = lr_ldp_engine_config_add_reserved_label(h.get(), label);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_config_add_reserved_label failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline LdpEngineHandle ldp_engine_new(LdpEngineConfigHandle& h) {
    auto p = lr_ldp_engine_new(h.release());
    if (!p) throw Error(std::string("lr_ldp_engine_new returned null"));
    return LdpEngineHandle(p);
}

inline std::int32_t feed_udp(LdpEngineHandle const& h, std::uint64_t now_ms, const std::uint8_t* from_v4, const std::uint8_t* from_v6, const std::uint8_t* data, std::uintptr_t len) {
    std::int32_t rc = lr_ldp_engine_feed_udp(h.get(), now_ms, from_v4, from_v6, data, len);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_feed_udp failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t on_connected(LdpEngineHandle const& h, std::uint64_t now_ms, std::uint64_t conn, std::uint32_t peer_lsr, std::uint16_t peer_label_space) {
    std::int32_t rc = lr_ldp_engine_on_connected(h.get(), now_ms, conn, peer_lsr, peer_label_space);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_on_connected failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t on_connect_failed(LdpEngineHandle const& h, std::uint32_t peer_lsr, std::uint16_t peer_label_space) {
    std::int32_t rc = lr_ldp_engine_on_connect_failed(h.get(), peer_lsr, peer_label_space);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_on_connect_failed failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t on_accepted(LdpEngineHandle const& h, std::uint64_t conn, const std::uint8_t* local_addr_v4, const std::uint8_t* local_addr_v6) {
    std::int32_t rc = lr_ldp_engine_on_accepted(h.get(), conn, local_addr_v4, local_addr_v6);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_on_accepted failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t feed_tcp(LdpEngineHandle const& h, std::uint64_t now_ms, std::uint64_t conn, const std::uint8_t* data, std::uintptr_t len) {
    std::int32_t rc = lr_ldp_engine_feed_tcp(h.get(), now_ms, conn, data, len);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_feed_tcp failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t on_closed(LdpEngineHandle const& h, std::uint64_t now_ms, std::uint64_t conn) {
    std::int32_t rc = lr_ldp_engine_on_closed(h.get(), now_ms, conn);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_on_closed failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t tick(LdpEngineHandle const& h, std::uint64_t now_ms) {
    std::int32_t rc = lr_ldp_engine_tick(h.get(), now_ms);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_tick failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t advertise_mapping(LdpEngineHandle const& h, const std::uint8_t* prefix_v4, const std::uint8_t* prefix_v6, std::uint8_t prefix_len, std::uint32_t label_value) {
    std::int32_t rc = lr_ldp_engine_advertise_mapping(h.get(), prefix_v4, prefix_v6, prefix_len, label_value);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_advertise_mapping failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t withdraw_mapping(LdpEngineHandle const& h, const std::uint8_t* prefix_v4, const std::uint8_t* prefix_v6, std::uint8_t prefix_len) {
    std::int32_t rc = lr_ldp_engine_withdraw_mapping(h.get(), prefix_v4, prefix_v6, prefix_len);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_withdraw_mapping failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t send_link_hello(LdpEngineHandle const& h, const std::uint8_t* dest_v4, const std::uint8_t* dest_v6) {
    std::int32_t rc = lr_ldp_engine_send_link_hello(h.get(), dest_v4, dest_v6);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_send_link_hello failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t shutdown_peer(LdpEngineHandle const& h, std::uint64_t now_ms, std::uint32_t peer_lsr, std::uint16_t peer_label_space) {
    std::int32_t rc = lr_ldp_engine_shutdown_peer(h.get(), now_ms, peer_lsr, peer_label_space);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_shutdown_peer failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t drain_udp(LdpEngineHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_ldp_engine_drain_udp(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_drain_udp failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t drain_tcp(LdpEngineHandle const& h, std::uint64_t conn, struct lr_bytes_t* out) {
    std::int32_t rc = lr_ldp_engine_drain_tcp(h.get(), conn, out);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_drain_tcp failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t drain_tcp_all(LdpEngineHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_ldp_engine_drain_tcp_all(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_drain_tcp_all failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t transit_label_of(LdpEngineHandle const& h, const std::uint8_t* prefix_v4, const std::uint8_t* prefix_v6, std::uint8_t prefix_len, std::uint32_t* out_label) {
    std::int32_t rc = lr_ldp_engine_transit_label_of(h.get(), prefix_v4, prefix_v6, prefix_len, out_label);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_transit_label_of failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t transit_label_count(LdpEngineHandle const& h) {
    return lr_ldp_engine_transit_label_count(h.get());
}

inline std::int32_t transit_next_hop(LdpEngineHandle const& h, const std::uint8_t* prefix_v4, const std::uint8_t* prefix_v6, std::uint8_t prefix_len, std::uint32_t* out_nh_lsr, std::uint16_t* out_nh_label_space, std::uint32_t* out_out_label) {
    std::int32_t rc = lr_ldp_engine_transit_next_hop(h.get(), prefix_v4, prefix_v6, prefix_len, out_nh_lsr, out_nh_label_space, out_out_label);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_transit_next_hop failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t adjacency_count(LdpEngineHandle const& h) {
    return lr_ldp_engine_adjacency_count(h.get());
}

inline std::int32_t adjacency_at(LdpEngineHandle const& h, std::uintptr_t index, std::uint32_t* out_peer_lsr, std::uint16_t* out_peer_label_space, std::int32_t* out_kind, std::uint8_t* out_source_is_ipv6, std::uint8_t* source_addr, std::uint8_t* out_transport_is_ipv6, std::uint8_t* transport_addr, std::uint32_t* out_hold_time_secs, std::uint64_t* out_last_seen_ms, std::uint8_t* out_config_seq_present, std::uint32_t* out_config_seq, std::uint8_t* out_dual_stack_present, std::uint8_t* out_dual_stack_prefer_ipv6) {
    std::int32_t rc = lr_ldp_engine_adjacency_at(h.get(), index, out_peer_lsr, out_peer_label_space, out_kind, out_source_is_ipv6, source_addr, out_transport_is_ipv6, transport_addr, out_hold_time_secs, out_last_seen_ms, out_config_seq_present, out_config_seq, out_dual_stack_present, out_dual_stack_prefer_ipv6);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_adjacency_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t session_state(LdpEngineHandle const& h, std::uint32_t peer_lsr, std::uint16_t peer_label_space) {
    std::int32_t rc = lr_ldp_engine_session_state(h.get(), peer_lsr, peer_label_space);
    if (rc < 0) throw Error(std::string("lr_ldp_engine_session_state failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t take_events(LdpEngineHandle const& h, struct lr_ldp_engine_event_t* out, std::uintptr_t cap) {
    return lr_ldp_engine_take_events(h.get(), out, cap);
}

inline std::uint8_t is_wildcard(LdpFecHandle const& h) {
    return lr_ldp_fec_is_wildcard(h.get());
}

inline std::int32_t single_prefix(LdpFecHandle const& h, std::uint8_t* octets_out, std::uint8_t* prefix_len_out, std::uint8_t* present_out) {
    std::int32_t rc = lr_ldp_fec_single_prefix(h.get(), octets_out, prefix_len_out, present_out);
    if (rc < 0) throw Error(std::string("lr_ldp_fec_single_prefix failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t learn(LdpLabelStoreHandle const& h, std::uint32_t peer_lsr_id, std::uint16_t peer_label_space, const std::uint8_t* prefix_addr, std::uint8_t is_ipv6, std::uint8_t prefix_len, std::uint32_t label) {
    return lr_ldp_label_store_learn(h.get(), peer_lsr_id, peer_label_space, prefix_addr, is_ipv6, prefix_len, label);
}

inline std::uint8_t unlearn(LdpLabelStoreHandle const& h, std::uint32_t peer_lsr_id, std::uint16_t peer_label_space, const std::uint8_t* prefix_addr, std::uint8_t is_ipv6, std::uint8_t prefix_len, std::uint32_t* out_label) {
    return lr_ldp_label_store_unlearn(h.get(), peer_lsr_id, peer_label_space, prefix_addr, is_ipv6, prefix_len, out_label);
}

inline std::uint8_t label_from(LdpLabelStoreHandle const& h, std::uint32_t peer_lsr_id, std::uint16_t peer_label_space, const std::uint8_t* prefix_addr, std::uint8_t is_ipv6, std::uint8_t prefix_len, std::uint32_t* out_label) {
    return lr_ldp_label_store_label_from(h.get(), peer_lsr_id, peer_label_space, prefix_addr, is_ipv6, prefix_len, out_label);
}

inline std::uintptr_t unlearn_peer(LdpLabelStoreHandle const& h, std::uint32_t peer_lsr_id, std::uint16_t peer_label_space) {
    return lr_ldp_label_store_unlearn_peer(h.get(), peer_lsr_id, peer_label_space);
}

inline std::uintptr_t unlearn_by_label(LdpLabelStoreHandle const& h, std::uint32_t peer_lsr_id, std::uint16_t peer_label_space, std::uint32_t label, struct lr_ldp_prefix_t* out_prefixes, std::uintptr_t cap) {
    return lr_ldp_label_store_unlearn_by_label(h.get(), peer_lsr_id, peer_label_space, label, out_prefixes, cap);
}

inline std::uintptr_t unlearn_all_from(LdpLabelStoreHandle const& h, std::uint32_t peer_lsr_id, std::uint16_t peer_label_space, struct lr_ldp_prefix_t* out_prefixes, std::uintptr_t cap) {
    return lr_ldp_label_store_unlearn_all_from(h.get(), peer_lsr_id, peer_label_space, out_prefixes, cap);
}

inline std::uint8_t advertise(LdpLabelStoreHandle const& h, const std::uint8_t* prefix_addr, std::uint8_t is_ipv6, std::uint8_t prefix_len, std::uint32_t label, std::uint32_t* out_previous) {
    return lr_ldp_label_store_advertise(h.get(), prefix_addr, is_ipv6, prefix_len, label, out_previous);
}

inline std::uint8_t withdraw_advertised(LdpLabelStoreHandle const& h, const std::uint8_t* prefix_addr, std::uint8_t is_ipv6, std::uint8_t prefix_len, std::uint32_t* out_label) {
    return lr_ldp_label_store_withdraw_advertised(h.get(), prefix_addr, is_ipv6, prefix_len, out_label);
}

inline std::uint8_t advertised_label(LdpLabelStoreHandle const& h, const std::uint8_t* prefix_addr, std::uint8_t is_ipv6, std::uint8_t prefix_len, std::uint32_t* out_label) {
    return lr_ldp_label_store_advertised_label(h.get(), prefix_addr, is_ipv6, prefix_len, out_label);
}

inline std::uint32_t value(LdpLabelHandle const& h) {
    return lr_ldp_label_value(h.get());
}

inline std::uint8_t is_valid(LdpLabelHandle const& h) {
    return lr_ldp_label_is_valid(h.get());
}

inline struct lr_ldp_id_t sender(LdpPduHandle const& h) {
    return lr_ldp_pdu_sender(h.get());
}

inline std::uint16_t version(LdpPduHandle const& h) {
    return lr_ldp_pdu_version(h.get());
}

inline std::uintptr_t message_count(LdpPduHandle const& h) {
    return lr_ldp_pdu_message_count(h.get());
}

inline std::uint16_t message_type_at(LdpPduHandle const& h, std::uintptr_t index) {
    return lr_ldp_pdu_message_type_at(h.get(), index);
}

inline std::uint32_t message_id_at(LdpPduHandle const& h, std::uintptr_t index) {
    return lr_ldp_pdu_message_id_at(h.get(), index);
}

inline std::uint8_t message_u_bit_at(LdpPduHandle const& h, std::uintptr_t index) {
    return lr_ldp_pdu_message_u_bit_at(h.get(), index);
}

inline std::int32_t state(LdpSessionHandle const& h) {
    std::int32_t rc = lr_ldp_session_state(h.get());
    if (rc < 0) throw Error(std::string("lr_ldp_session_state failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t is_operational(LdpSessionHandle const& h) {
    return lr_ldp_session_is_operational(h.get());
}

inline std::int32_t start(LdpSessionHandle const& h, std::uint64_t now_ms) {
    std::int32_t rc = lr_ldp_session_start(h.get(), now_ms);
    if (rc < 0) throw Error(std::string("lr_ldp_session_start failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t drain_outgoing(LdpSessionHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_ldp_session_drain_outgoing(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_ldp_session_drain_outgoing failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t peer(LdpSessionHandle const& h, struct lr_ldp_id_t* out) {
    std::int32_t rc = lr_ldp_session_peer(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_ldp_session_peer failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t negotiated(LdpSessionHandle const& h, std::uint16_t* out_keepalive, std::uint16_t* out_max_pdu_len) {
    std::int32_t rc = lr_ldp_session_negotiated(h.get(), out_keepalive, out_max_pdu_len);
    if (rc < 0) throw Error(std::string("lr_ldp_session_negotiated failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t tick(LdpSessionHandle const& h, std::uint64_t now_ms) {
    std::int32_t rc = lr_ldp_session_tick(h.get(), now_ms);
    if (rc < 0) throw Error(std::string("lr_ldp_session_tick failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t transport_closed(LdpSessionHandle const& h) {
    std::int32_t rc = lr_ldp_session_transport_closed(h.get());
    if (rc < 0) throw Error(std::string("lr_ldp_session_transport_closed failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t shutdown(LdpSessionHandle const& h, std::uint64_t now_ms) {
    std::int32_t rc = lr_ldp_session_shutdown(h.get(), now_ms);
    if (rc < 0) throw Error(std::string("lr_ldp_session_shutdown failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t feed_pdu(LdpSessionHandle const& h, lr_ldp_pdu_t pdu, std::uint64_t now_ms) {
    std::int32_t rc = lr_ldp_session_feed_pdu(h.get(), pdu, now_ms);
    if (rc < 0) throw Error(std::string("lr_ldp_session_feed_pdu failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t send_label_mapping(LdpSessionHandle const& h, std::uint32_t message_id, lr_ldp_fec_t fec, lr_ldp_label_t label) {
    std::int32_t rc = lr_ldp_session_send_label_mapping(h.get(), message_id, fec, label);
    if (rc < 0) throw Error(std::string("lr_ldp_session_send_label_mapping failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t send_label_withdraw(LdpSessionHandle const& h, std::uint32_t message_id, lr_ldp_fec_t fec, lr_ldp_label_t label) {
    std::int32_t rc = lr_ldp_session_send_label_withdraw(h.get(), message_id, fec, label);
    if (rc < 0) throw Error(std::string("lr_ldp_session_send_label_withdraw failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t send_label_request(LdpSessionHandle const& h, std::uint32_t message_id, lr_ldp_fec_t fec) {
    std::int32_t rc = lr_ldp_session_send_label_request(h.get(), message_id, fec);
    if (rc < 0) throw Error(std::string("lr_ldp_session_send_label_request failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t send_label_release(LdpSessionHandle const& h, std::uint32_t message_id, lr_ldp_fec_t fec, lr_ldp_label_t label, std::uint32_t status_code) {
    std::int32_t rc = lr_ldp_session_send_label_release(h.get(), message_id, fec, label, status_code);
    if (rc < 0) throw Error(std::string("lr_ldp_session_send_label_release failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t send_address_message(LdpSessionHandle const& h, const std::uint8_t* addrs, std::uintptr_t count, std::uint8_t is_ipv6) {
    std::int32_t rc = lr_ldp_session_send_address_message(h.get(), addrs, count, is_ipv6);
    if (rc < 0) throw Error(std::string("lr_ldp_session_send_address_message failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t enqueue_notification(LdpSessionHandle const& h, std::uint32_t status_code, std::uint32_t msg_id, std::uint16_t msg_type) {
    std::int32_t rc = lr_ldp_session_enqueue_notification(h.get(), status_code, msg_id, msg_type);
    if (rc < 0) throw Error(std::string("lr_ldp_session_enqueue_notification failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t take_events(LdpSessionHandle const& h, struct lr_ldp_session_event_t* out, std::uintptr_t cap) {
    return lr_ldp_session_take_events(h.get(), out, cap);
}

inline std::uint8_t label_of(LdpTransitHandle const& h, const std::uint8_t* prefix_addr, std::uint8_t is_ipv6, std::uint8_t prefix_len, std::uint32_t* out_label) {
    return lr_ldp_transit_label_of(h.get(), prefix_addr, is_ipv6, prefix_len, out_label);
}

inline std::uint8_t is_allocated(LdpTransitHandle const& h, const std::uint8_t* prefix_addr, std::uint8_t is_ipv6, std::uint8_t prefix_len) {
    return lr_ldp_transit_is_allocated(h.get(), prefix_addr, is_ipv6, prefix_len);
}

inline std::uintptr_t allocated_count(LdpTransitHandle const& h) {
    return lr_ldp_transit_allocated_count(h.get());
}

inline std::uint8_t allocate(LdpTransitHandle const& h, const std::uint8_t* prefix_addr, std::uint8_t is_ipv6, std::uint8_t prefix_len, std::uint32_t* out_label) {
    return lr_ldp_transit_allocate(h.get(), prefix_addr, is_ipv6, prefix_len, out_label);
}

inline std::uint8_t release(LdpTransitHandle const& h, const std::uint8_t* prefix_addr, std::uint8_t is_ipv6, std::uint8_t prefix_len, std::uint32_t* out_label) {
    return lr_ldp_transit_release(h.get(), prefix_addr, is_ipv6, prefix_len, out_label);
}

inline std::uint8_t all_reserved(MplsLabelStackHandle const& h) {
    return lr_mpls_label_stack_all_reserved(h.get());
}

inline std::uint8_t contains(MplsLabelStackHandle const& h, lr_mpls_label_t label) {
    return lr_mpls_label_stack_contains(h.get(), label);
}

inline std::int32_t into_vec(MplsLabelStackHandle& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_mpls_label_stack_into_vec(h.release(), out);
    if (rc < 0) throw Error(std::string("lr_mpls_label_stack_into_vec failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t decode_slice(MrtReaderHandle const& h, const std::uint8_t* data, std::uintptr_t len, lr_mrt_record_t* out) {
    std::int32_t rc = lr_mrt_reader_decode_slice(h.get(), data, len, out);
    if (rc < 0) throw Error(std::string("lr_mrt_reader_decode_slice failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t feed(MrtReaderHandle const& h, const std::uint8_t* data, std::uintptr_t len) {
    std::int32_t rc = lr_mrt_reader_feed(h.get(), data, len);
    if (rc < 0) throw Error(std::string("lr_mrt_reader_feed failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t next_record(MrtReaderHandle const& h, lr_mrt_record_t* out) {
    std::int32_t rc = lr_mrt_reader_next_record(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_mrt_reader_next_record failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t type(MrtRecordHandle const& h) {
    return lr_mrt_record_type(h.get());
}

inline std::uint8_t is_rib(MrtRecordHandle const& h) {
    return lr_mrt_record_is_rib(h.get());
}

inline std::int32_t unknown_subtype(MrtRecordHandle const& h, std::uint16_t* out_msg_type, std::uint16_t* out_subtype) {
    std::int32_t rc = lr_mrt_record_unknown_subtype(h.get(), out_msg_type, out_subtype);
    if (rc < 0) throw Error(std::string("lr_mrt_record_unknown_subtype failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t peer_index_table_summary(MrtRecordHandle const& h, std::uint32_t* out_collector_bgp_id, std::uintptr_t* out_view_name_len, std::uintptr_t* out_peer_count) {
    return lr_mrt_record_peer_index_table_summary(h.get(), out_collector_bgp_id, out_view_name_len, out_peer_count);
}

inline std::uintptr_t peer_index_table_view_name(MrtRecordHandle const& h, std::uint8_t* out, std::uintptr_t out_len) {
    return lr_mrt_record_peer_index_table_view_name(h.get(), out, out_len);
}

inline std::uint8_t peer_index_table_peer_at(MrtRecordHandle const& h, std::uintptr_t index, struct lr_mrt_peer_entry_t* out) {
    return lr_mrt_record_peer_index_table_peer_at(h.get(), index, out);
}

inline std::uint8_t rib_table_summary(MrtRecordHandle const& h, std::uint32_t* out_sequence, struct lr_prefix_t* out_prefix, std::uint8_t* out_add_path, std::uintptr_t* out_entry_count) {
    return lr_mrt_record_rib_table_summary(h.get(), out_sequence, out_prefix, out_add_path, out_entry_count);
}

inline std::uint8_t rib_table_entry_at(MrtRecordHandle const& h, std::uintptr_t index, struct lr_mrt_rib_entry_t* out) {
    return lr_mrt_record_rib_table_entry_at(h.get(), index, out);
}

inline std::uint16_t add_peer(MrtRibDumpHandle const& h, struct lr_mrt_peer_entry_t peer) {
    return lr_mrt_rib_dump_add_peer(h.get(), peer);
}

inline std::int32_t add_table(MrtRibDumpHandle const& h, std::uint32_t sequence, const std::uint8_t* prefix_addr, std::uint8_t prefix_len, std::uint8_t is_ipv6, std::uint8_t add_path, const struct lr_mrt_rib_entry_t* entries, std::uintptr_t entry_count) {
    std::int32_t rc = lr_mrt_rib_dump_add_table(h.get(), sequence, prefix_addr, prefix_len, is_ipv6, add_path, entries, entry_count);
    if (rc < 0) throw Error(std::string("lr_mrt_rib_dump_add_table failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t encode(MrtRibDumpHandle const& h, std::uint32_t timestamp, struct lr_bytes_t* out) {
    std::int32_t rc = lr_mrt_rib_dump_encode(h.get(), timestamp, out);
    if (rc < 0) throw Error(std::string("lr_mrt_rib_dump_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint32_t asbr(OspfAsbrDestHandle const& h) {
    return lr_ospf_asbr_dest_asbr(h.get());
}

inline std::uint32_t metric(OspfAsbrDestHandle const& h) {
    return lr_ospf_asbr_dest_metric(h.get());
}

inline std::int32_t with_sha1(OspfCryptoAuthHandle const& h) {
    std::int32_t rc = lr_ospf_crypto_auth_with_sha1(h.get());
    if (rc < 0) throw Error(std::string("lr_ospf_crypto_auth_with_sha1 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t key_id(OspfCryptoAuthHandle const& h) {
    return lr_ospf_crypto_auth_key_id(h.get());
}

inline std::uint8_t algorithm(OspfCryptoAuthHandle const& h) {
    return lr_ospf_crypto_auth_algorithm(h.get());
}

inline std::uint32_t crypto_seq(OspfCryptoAuthHandle const& h) {
    return lr_ospf_crypto_auth_crypto_seq(h.get());
}

inline std::int32_t advance_seq(OspfCryptoAuthHandle const& h) {
    std::int32_t rc = lr_ospf_crypto_auth_advance_seq(h.get());
    if (rc < 0) throw Error(std::string("lr_ospf_crypto_auth_advance_seq failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t key(OspfCryptoAuthHandle const& h, std::uint8_t* out, std::uintptr_t out_len) {
    return lr_ospf_crypto_auth_key(h.get(), out, out_len);
}

inline std::uintptr_t key_len(OspfCryptoAuthHandle const& h) {
    return lr_ospf_crypto_auth_key_len(h.get());
}

inline std::int32_t with_rxmt_interval(OspfDbExchangeHandle const& h, std::uint64_t ms) {
    std::int32_t rc = lr_ospf_db_exchange_with_rxmt_interval(h.get(), ms);
    if (rc < 0) throw Error(std::string("lr_ospf_db_exchange_with_rxmt_interval failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint64_t rxmt_interval_ms(OspfDbExchangeHandle const& h) {
    return lr_ospf_db_exchange_rxmt_interval_ms(h.get());
}

inline std::int32_t phase(OspfDbExchangeHandle const& h) {
    std::int32_t rc = lr_ospf_db_exchange_phase(h.get());
    if (rc < 0) throw Error(std::string("lr_ospf_db_exchange_phase failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t is_full(OspfDbExchangeHandle const& h) {
    return lr_ospf_db_exchange_is_full(h.get());
}

inline std::uint8_t started(OspfDbExchangeHandle const& h) {
    return lr_ospf_db_exchange_started(h.get());
}

inline std::int32_t restart(OspfDbExchangeHandle const& h, std::uint32_t seq) {
    std::int32_t rc = lr_ospf_db_exchange_restart(h.get(), seq);
    if (rc < 0) throw Error(std::string("lr_ospf_db_exchange_restart failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_ospf_packet_t initial_db_desc(OspfDbExchangeHandle const& h, std::uint32_t seq, std::uint64_t now_ms) {
    return lr_ospf_db_exchange_initial_db_desc(h.get(), seq, now_ms);
}

inline std::int32_t poll(OspfDbExchangeHandle const& h, std::uint64_t now_ms, lr_ospf_packet_t ** out_packets, std::uintptr_t* out_count) {
    std::int32_t rc = lr_ospf_db_exchange_poll(h.get(), now_ms, out_packets, out_count);
    if (rc < 0) throw Error(std::string("lr_ospf_db_exchange_poll failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_ospf_packet_t take_ls_request(OspfDbExchangeHandle const& h, std::uint64_t now_ms) {
    return lr_ospf_db_exchange_take_ls_request(h.get(), now_ms);
}

inline std::uintptr_t pending_requests(OspfDbExchangeHandle const& h) {
    return lr_ospf_db_exchange_pending_requests(h.get());
}

inline std::int32_t on_db_desc_packet(OspfDbExchangeHandle const& h, lr_ospf_neighbor_t neighbor, lr_ospf_lsdb_t lsdb, const std::uint8_t* data, std::uintptr_t len, std::uint64_t now_ms, struct lr_ospf_exchange_step_t* out) {
    std::int32_t rc = lr_ospf_db_exchange_on_db_desc_packet(h.get(), neighbor, lsdb, data, len, now_ms, out);
    if (rc < 0) throw Error(std::string("lr_ospf_db_exchange_on_db_desc_packet failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t on_ls_request_packet(OspfDbExchangeHandle const& h, lr_ospf_neighbor_t neighbor, lr_ospf_lsdb_t lsdb, const std::uint8_t* data, std::uintptr_t len, std::uint64_t now_ms, struct lr_ospf_exchange_step_t* out) {
    std::int32_t rc = lr_ospf_db_exchange_on_ls_request_packet(h.get(), neighbor, lsdb, data, len, now_ms, out);
    if (rc < 0) throw Error(std::string("lr_ospf_db_exchange_on_ls_request_packet failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t on_ls_update_packet(OspfDbExchangeHandle const& h, lr_ospf_neighbor_t neighbor, const std::uint8_t* data, std::uintptr_t len, struct lr_ospf_exchange_step_t* out) {
    std::int32_t rc = lr_ospf_db_exchange_on_ls_update_packet(h.get(), neighbor, data, len, out);
    if (rc < 0) throw Error(std::string("lr_ospf_db_exchange_on_ls_update_packet failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t prefix(OspfExternalDestHandle const& h, std::uint8_t* octets_out, std::uint8_t* prefix_len_out) {
    std::int32_t rc = lr_ospf_external_dest_prefix(h.get(), octets_out, prefix_len_out);
    if (rc < 0) throw Error(std::string("lr_ospf_external_dest_prefix failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t prefix(OspfExternalRouteHandle const& h, std::uint8_t* octets_out, std::uint8_t* prefix_len_out) {
    std::int32_t rc = lr_ospf_external_route_prefix(h.get(), octets_out, prefix_len_out);
    if (rc < 0) throw Error(std::string("lr_ospf_external_route_prefix failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint64_t metric(OspfExternalRouteHandle const& h) {
    return lr_ospf_external_route_metric(h.get());
}

inline std::int32_t metric_type(OspfExternalRouteHandle const& h) {
    std::int32_t rc = lr_ospf_external_route_metric_type(h.get());
    if (rc < 0) throw Error(std::string("lr_ospf_external_route_metric_type failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint64_t internal_cost(OspfExternalRouteHandle const& h) {
    return lr_ospf_external_route_internal_cost(h.get());
}

inline std::uint32_t asbr(OspfExternalRouteHandle const& h) {
    return lr_ospf_external_route_asbr(h.get());
}

inline std::int32_t border_router(OspfExternalRouteHandle const& h, std::uint8_t* present, std::uint32_t* border_router) {
    std::int32_t rc = lr_ospf_external_route_border_router(h.get(), present, border_router);
    if (rc < 0) throw Error(std::string("lr_ospf_external_route_border_router failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint32_t forwarding_addr(OspfExternalRouteHandle const& h) {
    return lr_ospf_external_route_forwarding_addr(h.get());
}

inline std::int32_t next_hop(OspfExternalRouteHandle const& h, std::uint8_t* octets_out, std::uint8_t* present_out) {
    std::int32_t rc = lr_ospf_external_route_next_hop(h.get(), octets_out, present_out);
    if (rc < 0) throw Error(std::string("lr_ospf_external_route_next_hop failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint32_t tag(OspfExternalRouteHandle const& h) {
    return lr_ospf_external_route_tag(h.get());
}

inline std::int32_t prefix(OspfExternalRouteV3Handle const& h, std::uint8_t* octets_out, std::uint8_t* prefix_len_out) {
    std::int32_t rc = lr_ospf_external_route_v3_prefix(h.get(), octets_out, prefix_len_out);
    if (rc < 0) throw Error(std::string("lr_ospf_external_route_v3_prefix failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint64_t metric(OspfExternalRouteV3Handle const& h) {
    return lr_ospf_external_route_v3_metric(h.get());
}

inline std::int32_t metric_type(OspfExternalRouteV3Handle const& h) {
    std::int32_t rc = lr_ospf_external_route_v3_metric_type(h.get());
    if (rc < 0) throw Error(std::string("lr_ospf_external_route_v3_metric_type failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint64_t internal_cost(OspfExternalRouteV3Handle const& h) {
    return lr_ospf_external_route_v3_internal_cost(h.get());
}

inline std::uint32_t asbr(OspfExternalRouteV3Handle const& h) {
    return lr_ospf_external_route_v3_asbr(h.get());
}

inline std::int32_t border_router(OspfExternalRouteV3Handle const& h, std::uint8_t* present, std::uint32_t* border_router) {
    std::int32_t rc = lr_ospf_external_route_v3_border_router(h.get(), present, border_router);
    if (rc < 0) throw Error(std::string("lr_ospf_external_route_v3_border_router failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t next_hop(OspfExternalRouteV3Handle const& h, std::uint8_t* octets_out, std::uint8_t* present_out) {
    std::int32_t rc = lr_ospf_external_route_v3_next_hop(h.get(), octets_out, present_out);
    if (rc < 0) throw Error(std::string("lr_ospf_external_route_v3_next_hop failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t route_tag(OspfExternalRouteV3Handle const& h, std::uint8_t* present, std::uint32_t* tag) {
    std::int32_t rc = lr_ospf_external_route_v3_route_tag(h.get(), present, tag);
    if (rc < 0) throw Error(std::string("lr_ospf_external_route_v3_route_tag failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t len(OspfExternalRouteV3VecHandle const& h) {
    return lr_ospf_external_route_v3_vec_len(h.get());
}

inline lr_ospf_external_route_v3_t at(OspfExternalRouteV3VecHandle const& h, std::uintptr_t index) {
    return lr_ospf_external_route_v3_vec_at(h.get(), index);
}

inline std::uintptr_t len(OspfExternalRouteVecHandle const& h) {
    return lr_ospf_external_route_vec_len(h.get());
}

inline lr_ospf_external_route_t at(OspfExternalRouteVecHandle const& h, std::uintptr_t index) {
    return lr_ospf_external_route_vec_at(h.get(), index);
}

inline std::uint8_t is_active(OspfHelperEntryHandle const& h) {
    return lr_ospf_helper_entry_is_active(h.get());
}

inline std::uint64_t grace_deadline_ms(OspfHelperEntryHandle const& h) {
    return lr_ospf_helper_entry_grace_deadline_ms(h.get());
}

inline std::uint32_t last_period_secs(OspfHelperEntryHandle const& h) {
    return lr_ospf_helper_entry_last_period_secs(h.get());
}

inline std::uint8_t ospf_interface_action_kind(OspfIfActionHandle const& h) {
    return lr_ospf_interface_action_kind(h.get());
}

inline std::int32_t ospf_interface_action_peer_state_name(OspfIfActionHandle const& h, std::uint8_t* out, std::uintptr_t cap) {
    std::int32_t rc = lr_ospf_interface_action_peer_state_name(h.get(), out, cap);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_action_peer_state_name failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t state(OspfInterfaceHandle const& h) {
    return lr_ospf_interface_state(h.get());
}

inline std::uint8_t priority(OspfInterfaceHandle const& h) {
    return lr_ospf_interface_priority(h.get());
}

inline std::uint16_t hello_interval(OspfInterfaceHandle const& h) {
    return lr_ospf_interface_hello_interval(h.get());
}

inline std::uint32_t dead_interval(OspfInterfaceHandle const& h) {
    return lr_ospf_interface_dead_interval(h.get());
}

inline std::uint32_t dr(OspfInterfaceHandle const& h) {
    return lr_ospf_interface_dr(h.get());
}

inline std::uint32_t bdr(OspfInterfaceHandle const& h) {
    return lr_ospf_interface_bdr(h.get());
}

inline std::uint32_t area_id(OspfInterfaceHandle const& h) {
    return lr_ospf_interface_area_id(h.get());
}

inline std::uint32_t router_id(OspfInterfaceHandle const& h) {
    return lr_ospf_interface_router_id(h.get());
}

inline std::uint32_t ip(OspfInterfaceHandle const& h) {
    return lr_ospf_interface_ip(h.get());
}

inline std::int32_t set_priority(OspfInterfaceHandle const& h, std::uint8_t priority) {
    std::int32_t rc = lr_ospf_interface_set_priority(h.get(), priority);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_set_priority failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_hello_interval(OspfInterfaceHandle const& h, std::uint16_t hello_interval) {
    std::int32_t rc = lr_ospf_interface_set_hello_interval(h.get(), hello_interval);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_set_hello_interval failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_dead_interval(OspfInterfaceHandle const& h, std::uint32_t dead_interval) {
    std::int32_t rc = lr_ospf_interface_set_dead_interval(h.get(), dead_interval);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_set_dead_interval failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_router_id(OspfInterfaceHandle const& h, std::uint32_t router_id) {
    std::int32_t rc = lr_ospf_interface_set_router_id(h.get(), router_id);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_set_router_id failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_ip(OspfInterfaceHandle const& h, std::uint32_t ip) {
    std::int32_t rc = lr_ospf_interface_set_ip(h.get(), ip);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_set_ip failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_interface_up(OspfInterfaceHandle const& h, lr_ospf_if_action_t ** out_array, std::uintptr_t* out_count) {
    std::int32_t rc = lr_ospf_interface_step_interface_up(h.get(), out_array, out_count);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_step_interface_up failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_interface_down(OspfInterfaceHandle const& h, lr_ospf_if_action_t ** out_array, std::uintptr_t* out_count) {
    std::int32_t rc = lr_ospf_interface_step_interface_down(h.get(), out_array, out_count);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_step_interface_down failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_wait_timer(OspfInterfaceHandle const& h, lr_ospf_if_action_t ** out_array, std::uintptr_t* out_count) {
    std::int32_t rc = lr_ospf_interface_step_wait_timer(h.get(), out_array, out_count);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_step_wait_timer failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_backup_seen(OspfInterfaceHandle const& h, lr_ospf_if_action_t ** out_array, std::uintptr_t* out_count) {
    std::int32_t rc = lr_ospf_interface_step_backup_seen(h.get(), out_array, out_count);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_step_backup_seen failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_neighbor_change(OspfInterfaceHandle const& h, const struct lr_ospf_elector_t* electors, std::uintptr_t count, lr_ospf_if_action_t ** out_array, std::uintptr_t* out_count) {
    std::int32_t rc = lr_ospf_interface_step_neighbor_change(h.get(), electors, count, out_array, out_count);
    if (rc < 0) throw Error(std::string("lr_ospf_interface_step_neighbor_change failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_flush_summary_lsa(OspfLsaBoxHandle const& h, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_flush_summary_lsa(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_ospf_flush_summary_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_flush_nssa_lsa(OspfLsaBoxHandle const& h, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_flush_nssa_lsa(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_ospf_flush_nssa_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_nssa_p_bit_set(OspfLsaBoxHandle const& h) {
    return lr_ospf_nssa_p_bit_set(h.get());
}

inline std::int32_t ospf_flush_external_lsa(OspfLsaBoxHandle const& h, lr_ospf_lsa_box_t* out) {
    std::int32_t rc = lr_ospf_flush_external_lsa(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_ospf_flush_external_lsa failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_lsa_maxage_flush(OspfLsaBoxHandle const& h, lr_ospf_lsa_box_t* out) {
    return lr_ospf_lsa_maxage_flush(h.get(), out);
}

inline std::uint8_t ospf_is_elected_translator(OspfLsdbHandle const& h, std::uint32_t router_id) {
    return lr_ospf_is_elected_translator(h.get(), router_id);
}

inline std::uint8_t ospf_is_elected_translator_with_reachability(OspfLsdbHandle const& h, std::uint32_t router_id, const std::uint32_t* reachable, std::uintptr_t reachable_count) {
    return lr_ospf_is_elected_translator_with_reachability(h.get(), router_id, reachable, reachable_count);
}

inline lr_ospf_nssa_route_vec_t ospf_nssa_routes(OspfLsdbHandle const& h, lr_ospf_spf_result_t spf_result, struct lr_ospf_nssa_calc_opts_t opts) {
    return lr_ospf_nssa_routes(h.get(), spf_result, opts);
}

inline lr_ospf_external_route_v3_vec_t ospf_nssa_routes_v3(OspfLsdbHandle const& h, lr_ospf_spf_v3_result_t spf_result, struct lr_ospf_nssa_calc_opts_t opts) {
    return lr_ospf_nssa_routes_v3(h.get(), spf_result, opts);
}

inline lr_ospf_external_route_v3_vec_t ospf_nssa_routes_v3_extended(OspfLsdbHandle const& h, lr_ospf_spf_v3_result_t spf_result, struct lr_ospf_nssa_calc_opts_t opts) {
    return lr_ospf_nssa_routes_v3_extended(h.get(), spf_result, opts);
}

inline lr_ospf_external_route_vec_t ospf_external_routes(OspfLsdbHandle const& h, lr_ospf_spf_result_t spf_result) {
    return lr_ospf_external_routes(h.get(), spf_result);
}

inline lr_ospf_external_route_v3_vec_t ospf_external_routes_v3(OspfLsdbHandle const& h, lr_ospf_spf_v3_result_t spf_result) {
    return lr_ospf_external_routes_v3(h.get(), spf_result);
}

inline lr_ospf_external_route_v3_vec_t ospf_external_routes_v3_extended(OspfLsdbHandle const& h, lr_ospf_spf_v3_result_t spf_result) {
    return lr_ospf_external_routes_v3_extended(h.get(), spf_result);
}

inline lr_ospf_spf_result_t ospf_spf_run(OspfLsdbHandle const& h, std::uint32_t router_id) {
    return lr_ospf_spf_run(h.get(), router_id);
}

inline std::uintptr_t ospf_spf_summary_count(OspfLsdbHandle const& h, lr_ospf_spf_result_t r) {
    return lr_ospf_spf_summary_count(h.get(), r);
}

inline std::int32_t ospf_spf_summary_at(OspfLsdbHandle const& h, lr_ospf_spf_result_t r, std::uintptr_t index, struct lr_ospf_spf_route_t* out) {
    std::int32_t rc = lr_ospf_spf_summary_at(h.get(), r, index, out);
    if (rc < 0) throw Error(std::string("lr_ospf_spf_summary_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_ospf_spf_v3_result_t ospf_spf_v3_run(OspfLsdbHandle const& h, std::uint32_t router_id) {
    return lr_ospf_spf_v3_run(h.get(), router_id);
}

inline lr_ospf_spf_v3_result_t ospf_spf_v3_extended_run(OspfLsdbHandle const& h, std::uint32_t router_id) {
    return lr_ospf_spf_v3_extended_run(h.get(), router_id);
}

inline std::uintptr_t ospf_spf_v3_summary_count(OspfLsdbHandle const& h, lr_ospf_spf_v3_result_t r) {
    return lr_ospf_spf_v3_summary_count(h.get(), r);
}

inline std::int32_t ospf_spf_v3_summary_at(OspfLsdbHandle const& h, lr_ospf_spf_v3_result_t r, std::uintptr_t index, struct lr_ospf_spf_route_t* out) {
    std::int32_t rc = lr_ospf_spf_v3_summary_at(h.get(), r, index, out);
    if (rc < 0) throw Error(std::string("lr_ospf_spf_v3_summary_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_ospf_sr_db_t ospf_sr_db_new(OspfLsdbHandle const& h) {
    return lr_ospf_sr_db_new(h.get());
}

inline lr_ospf_srv6_db_t ospf_srv6_db_new(OspfLsdbHandle const& h) {
    return lr_ospf_srv6_db_new(h.get());
}

inline std::int32_t state(OspfNeighborHandle const& h) {
    std::int32_t rc = lr_ospf_neighbor_state(h.get());
    if (rc < 0) throw Error(std::string("lr_ospf_neighbor_state failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_hello_seen(OspfNeighborHandle const& h, std::uint32_t dr, std::uint32_t bdr, std::uint8_t priority) {
    std::int32_t rc = lr_ospf_neighbor_step_hello_seen(h.get(), dr, bdr, priority);
    if (rc < 0) throw Error(std::string("lr_ospf_neighbor_step_hello_seen failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_adj_ok(OspfNeighborHandle const& h, std::uint8_t proceed) {
    std::int32_t rc = lr_ospf_neighbor_step_adj_ok(h.get(), proceed);
    if (rc < 0) throw Error(std::string("lr_ospf_neighbor_step_adj_ok failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_one_way(OspfNeighborHandle const& h) {
    std::int32_t rc = lr_ospf_neighbor_step_one_way(h.get());
    if (rc < 0) throw Error(std::string("lr_ospf_neighbor_step_one_way failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t step_kill(OspfNeighborHandle const& h) {
    std::int32_t rc = lr_ospf_neighbor_step_kill(h.get());
    if (rc < 0) throw Error(std::string("lr_ospf_neighbor_step_kill failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_encode_packet(OspfPacketHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_ospf_encode_packet(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_ospf_encode_packet failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t version(OspfPacketHandle const& h) {
    return lr_ospf_packet_version(h.get());
}

inline std::uint8_t type(OspfPacketHandle const& h) {
    return lr_ospf_packet_type(h.get());
}

inline std::uint32_t router_id(OspfPacketHandle const& h) {
    return lr_ospf_packet_router_id(h.get());
}

inline std::uint32_t area_id(OspfPacketHandle const& h) {
    return lr_ospf_packet_area_id(h.get());
}

inline std::uint8_t body_kind(OspfPacketHandle const& h) {
    return lr_ospf_packet_body_kind(h.get());
}

inline std::uint32_t ospf_hello_network_mask(OspfPacketHandle const& h) {
    return lr_ospf_hello_network_mask(h.get());
}

inline std::uint32_t ospf_hello_interface_id(OspfPacketHandle const& h) {
    return lr_ospf_hello_interface_id(h.get());
}

inline std::uint16_t ospf_hello_interval(OspfPacketHandle const& h) {
    return lr_ospf_hello_interval(h.get());
}

inline std::uint32_t ospf_hello_options(OspfPacketHandle const& h) {
    return lr_ospf_hello_options(h.get());
}

inline std::uint8_t ospf_hello_priority(OspfPacketHandle const& h) {
    return lr_ospf_hello_priority(h.get());
}

inline std::uint32_t ospf_hello_dead_interval(OspfPacketHandle const& h) {
    return lr_ospf_hello_dead_interval(h.get());
}

inline std::uint32_t ospf_hello_dr(OspfPacketHandle const& h) {
    return lr_ospf_hello_dr(h.get());
}

inline std::uint32_t ospf_hello_bdr(OspfPacketHandle const& h) {
    return lr_ospf_hello_bdr(h.get());
}

inline std::uintptr_t ospf_hello_neighbor_count(OspfPacketHandle const& h) {
    return lr_ospf_hello_neighbor_count(h.get());
}

inline std::uint32_t ospf_hello_neighbor_at(OspfPacketHandle const& h, std::uintptr_t index) {
    return lr_ospf_hello_neighbor_at(h.get(), index);
}

inline std::uint16_t ospf_db_desc_mtu(OspfPacketHandle const& h) {
    return lr_ospf_db_desc_mtu(h.get());
}

inline std::uint32_t ospf_db_desc_options(OspfPacketHandle const& h) {
    return lr_ospf_db_desc_options(h.get());
}

inline std::uint8_t ospf_db_desc_flags(OspfPacketHandle const& h) {
    return lr_ospf_db_desc_flags(h.get());
}

inline std::uint32_t ospf_db_desc_seq(OspfPacketHandle const& h) {
    return lr_ospf_db_desc_seq(h.get());
}

inline std::uintptr_t ospf_db_desc_lsa_header_count(OspfPacketHandle const& h) {
    return lr_ospf_db_desc_lsa_header_count(h.get());
}

inline std::int32_t ospf_db_desc_lsa_header_at(OspfPacketHandle const& h, std::uintptr_t index, struct lr_ospf_lsa_hdr_t* out) {
    std::int32_t rc = lr_ospf_db_desc_lsa_header_at(h.get(), index, out);
    if (rc < 0) throw Error(std::string("lr_ospf_db_desc_lsa_header_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint32_t ospf_ls_update_lsa_count(OspfPacketHandle const& h) {
    return lr_ospf_ls_update_lsa_count(h.get());
}

inline std::uintptr_t ospf_ls_update_lsa_len(OspfPacketHandle const& h) {
    return lr_ospf_ls_update_lsa_len(h.get());
}

inline std::uint8_t recovering(OspfRestartTrackerHandle const& h) {
    return lr_ospf_restart_tracker_recovering(h.get());
}

inline std::uint64_t grace_deadline_ms(OspfRestartTrackerHandle const& h) {
    return lr_ospf_restart_tracker_grace_deadline_ms(h.get());
}

inline std::uintptr_t password(OspfSimplePasswordHandle const& h, std::uint8_t* out) {
    return lr_ospf_simple_password_password(h.get(), out);
}

inline std::uintptr_t ospf_spf_route_count(OspfSpfResultHandle const& h) {
    return lr_ospf_spf_route_count(h.get());
}

inline std::int32_t ospf_spf_route_at(OspfSpfResultHandle const& h, std::uintptr_t index, struct lr_ospf_spf_route_t* out) {
    std::int32_t rc = lr_ospf_spf_route_at(h.get(), index, out);
    if (rc < 0) throw Error(std::string("lr_ospf_spf_route_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t ospf_spf_v3_route_count(OspfSpfV3ResultHandle const& h) {
    return lr_ospf_spf_v3_route_count(h.get());
}

inline std::int32_t ospf_spf_v3_route_at(OspfSpfV3ResultHandle const& h, std::uintptr_t index, struct lr_ospf_spf_route_t* out) {
    std::int32_t rc = lr_ospf_spf_v3_route_at(h.get(), index, out);
    if (rc < 0) throw Error(std::string("lr_ospf_spf_v3_route_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t ospf_spf_v3_locator_count(OspfSpfV3ResultHandle const& h) {
    return lr_ospf_spf_v3_locator_count(h.get());
}

inline std::int32_t ospf_spf_v3_locator_at(OspfSpfV3ResultHandle const& h, std::uintptr_t index, struct lr_ospf_spf_route_t* out) {
    std::int32_t rc = lr_ospf_spf_v3_locator_at(h.get(), index, out);
    if (rc < 0) throw Error(std::string("lr_ospf_spf_v3_locator_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_spf_v3_locator_route_type_at(OspfSpfV3ResultHandle const& h, std::uintptr_t index) {
    return lr_ospf_spf_v3_locator_route_type_at(h.get(), index);
}

inline std::uint64_t ospf_spf_v3_locator_internal_cost_at(OspfSpfV3ResultHandle const& h, std::uintptr_t index) {
    return lr_ospf_spf_v3_locator_internal_cost_at(h.get(), index);
}

inline std::uint32_t metric(OspfSummaryDestHandle const& h) {
    return lr_ospf_summary_dest_metric(h.get());
}

inline std::int32_t prefix(OspfSummaryDestHandle const& h, std::uint8_t* octets_out, std::uint8_t* prefix_len_out) {
    std::int32_t rc = lr_ospf_summary_dest_prefix(h.get(), octets_out, prefix_len_out);
    if (rc < 0) throw Error(std::string("lr_ospf_summary_dest_prefix failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t with_sha1(OspfV3AuthHandle const& h) {
    std::int32_t rc = lr_ospf_v3_auth_with_sha1(h.get());
    if (rc < 0) throw Error(std::string("lr_ospf_v3_auth_with_sha1 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t with_source(OspfV3AuthHandle const& h, const std::uint8_t* source) {
    std::int32_t rc = lr_ospf_v3_auth_with_source(h.get(), source);
    if (rc < 0) throw Error(std::string("lr_ospf_v3_auth_with_source failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint16_t sa_id(OspfV3AuthHandle const& h) {
    return lr_ospf_v3_auth_sa_id(h.get());
}

inline std::uint8_t algorithm(OspfV3AuthHandle const& h) {
    return lr_ospf_v3_auth_algorithm(h.get());
}

inline std::uintptr_t trailer_len(OspfV3AuthHandle const& h) {
    return lr_ospf_v3_auth_trailer_len(h.get());
}

inline std::uintptr_t key(OspfV3AuthHandle const& h, std::uint8_t* out, std::uintptr_t out_len) {
    return lr_ospf_v3_auth_key(h.get(), out, out_len);
}

inline std::uintptr_t key_len(OspfV3AuthHandle const& h) {
    return lr_ospf_v3_auth_key_len(h.get());
}

inline std::int32_t add_route(OsrouteHandle const& h, const struct lr_prefix_t* prefix, const std::uint8_t* next_hop, std::uintptr_t next_hop_len, std::uint32_t if_index) {
    std::int32_t rc = lr_osroute_add_route(h.get(), prefix, next_hop, next_hop_len, if_index);
    if (rc < 0) throw Error(std::string("lr_osroute_add_route failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t add_route_tagged(OsrouteHandle const& h, const struct lr_prefix_t* prefix, const std::uint8_t* next_hop, std::uintptr_t next_hop_len, std::uint32_t if_index, std::int32_t protocol) {
    std::int32_t rc = lr_osroute_add_route_tagged(h.get(), prefix, next_hop, next_hop_len, if_index, protocol);
    if (rc < 0) throw Error(std::string("lr_osroute_add_route_tagged failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t add_blackhole_route(OsrouteHandle const& h, const struct lr_prefix_t* prefix) {
    std::int32_t rc = lr_osroute_add_blackhole_route(h.get(), prefix);
    if (rc < 0) throw Error(std::string("lr_osroute_add_blackhole_route failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t delete_route(OsrouteHandle const& h, const struct lr_prefix_t* prefix) {
    std::int32_t rc = lr_osroute_delete_route(h.get(), prefix);
    if (rc < 0) throw Error(std::string("lr_osroute_delete_route failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int64_t list_routes_count(OsrouteHandle const& h) {
    return lr_osroute_list_routes_count(h.get());
}

inline std::int64_t list_routes(OsrouteHandle const& h, struct lr_kernel_route_t* out, std::uintptr_t cap) {
    return lr_osroute_list_routes(h.get(), out, cap);
}

inline std::int32_t has_route(OsrouteHandle const& h, const struct lr_prefix_t* prefix) {
    std::int32_t rc = lr_osroute_has_route(h.get(), prefix);
    if (rc < 0) throw Error(std::string("lr_osroute_has_route failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t account_update(PeerHealthTableHandle const& h, std::uint64_t peer_id, std::uint16_t afi, std::uint8_t safi, std::uint64_t now_ms) {
    return lr_peer_health_table_account_update(h.get(), peer_id, afi, safi, now_ms);
}

inline std::uint8_t account_withdraw(PeerHealthTableHandle const& h, std::uint64_t peer_id, std::uint16_t afi, std::uint8_t safi, std::uint64_t now_ms) {
    return lr_peer_health_table_account_withdraw(h.get(), peer_id, afi, safi, now_ms);
}

inline std::uint8_t tier(PeerHealthTableHandle const& h, std::uint64_t peer_id, std::uint16_t afi, std::uint8_t safi) {
    return lr_peer_health_table_tier(h.get(), peer_id, afi, safi);
}

inline std::uintptr_t tick(PeerHealthTableHandle const& h, std::uint64_t now_ms) {
    return lr_peer_health_table_tick(h.get(), now_ms);
}

inline std::uintptr_t session_count(PeerHealthTableHandle const& h) {
    return lr_peer_health_table_session_count(h.get());
}

inline std::uint32_t degraded_count(PeerHealthTableHandle const& h) {
    return lr_peer_health_table_degraded_count(h.get());
}

inline std::int32_t session_snapshot(PeerHealthTableHandle const& h, std::uint64_t peer_id, std::uint16_t afi, std::uint8_t safi, struct lr_peer_health_session_t* out) {
    std::int32_t rc = lr_peer_health_table_session_snapshot(h.get(), peer_id, afi, safi, out);
    if (rc < 0) throw Error(std::string("lr_peer_health_table_session_snapshot failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t push(PolicyChainHandle const& h, lr_route_map_t map) {
    std::int32_t rc = lr_policy_chain_push(h.get(), map);
    if (rc < 0) throw Error(std::string("lr_policy_chain_push failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t evaluate(PolicyChainHandle const& h, lr_route_t route, lr_resolver_t resolver) {
    return lr_policy_chain_evaluate(h.get(), route, resolver);
}

inline std::uintptr_t len(PolicyChainHandle const& h) {
    return lr_policy_chain_len(h.get());
}

inline const char* name(PolicyHandle const& h) {
    return lr_policy_name(h.get());
}

inline lr_policy_chain_t chain(PolicyHandle const& h) {
    return lr_policy_chain(h.get());
}

inline std::int32_t list_id(ResolverHandle const& h, std::int32_t kind, const char* name) {
    std::int32_t rc = lr_resolver_list_id(h.get(), kind, name);
    if (rc < 0) throw Error(std::string("lr_resolver_list_id failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t route_map_count(ResolverHandle const& h) {
    return lr_resolver_route_map_count(h.get());
}

inline std::uintptr_t route_map_names(ResolverHandle const& h, char* out_buf, std::uintptr_t* out_offsets, std::uintptr_t* out_lens, std::uintptr_t cap) {
    return lr_resolver_route_map_names(h.get(), out_buf, out_offsets, out_lens, cap);
}

inline std::int32_t push_route_map_entry(ResolverHandle const& h, const char* name, lr_route_map_t map) {
    std::int32_t rc = lr_resolver_push_route_map_entry(h.get(), name, map);
    if (rc < 0) throw Error(std::string("lr_resolver_push_route_map_entry failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t policy_set_bind_import(ResolverHandle const& h, std::uint64_t session, const char* map_name) {
    std::int32_t rc = lr_policy_set_bind_import(h.get(), session, map_name);
    if (rc < 0) throw Error(std::string("lr_policy_set_bind_import failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t policy_set_bind_export(ResolverHandle const& h, std::uint64_t session, const char* map_name) {
    std::int32_t rc = lr_policy_set_bind_export(h.get(), session, map_name);
    if (rc < 0) throw Error(std::string("lr_policy_set_bind_export failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t policy_set_validate(ResolverHandle const& h) {
    std::int32_t rc = lr_policy_set_validate(h.get());
    if (rc < 0) throw Error(std::string("lr_policy_set_validate failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t clear_rtr(RoaStoreHandle const& h) {
    std::int32_t rc = lr_roa_store_clear_rtr(h.get());
    if (rc < 0) throw Error(std::string("lr_roa_store_clear_rtr failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t len(RoaStoreHandle const& h) {
    return lr_roa_store_len(h.get());
}

inline std::int32_t add_static(RoaStoreHandle const& h, const struct lr_roa_entry_t* entry) {
    std::int32_t rc = lr_roa_store_add_static(h.get(), entry);
    if (rc < 0) throw Error(std::string("lr_roa_store_add_static failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t remove_static(RoaStoreHandle const& h, const struct lr_roa_entry_t* entry) {
    std::int32_t rc = lr_roa_store_remove_static(h.get(), entry);
    if (rc < 0) throw Error(std::string("lr_roa_store_remove_static failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uintptr_t static_len(RoaStoreHandle const& h) {
    return lr_roa_store_static_len(h.get());
}

inline std::uintptr_t rtr_len(RoaStoreHandle const& h) {
    return lr_roa_store_rtr_len(h.get());
}

inline std::int32_t provenance_of(RoaStoreHandle const& h, const struct lr_roa_entry_t* entry, std::uint8_t* out) {
    std::int32_t rc = lr_roa_store_provenance_of(h.get(), entry, out);
    if (rc < 0) throw Error(std::string("lr_roa_store_provenance_of failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t provenance_of_checked(RoaStoreHandle const& h, const struct lr_roa_entry_t* entry, std::uint8_t* out) {
    std::int32_t rc = lr_roa_store_provenance_of_checked(h.get(), entry, out);
    if (rc < 0) throw Error(std::string("lr_roa_store_provenance_of_checked failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t add(RoaTableBuilderHandle const& h, const char* prefix, std::uint8_t max_length, std::uint32_t asn) {
    std::int32_t rc = lr_roa_table_builder_add(h.get(), prefix, max_length, asn);
    if (rc < 0) throw Error(std::string("lr_roa_table_builder_add failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t add_entry(RoaTableBuilderHandle const& h, struct lr_roa_entry_t entry) {
    std::int32_t rc = lr_roa_table_builder_add_entry(h.get(), entry);
    if (rc < 0) throw Error(std::string("lr_roa_table_builder_add_entry failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline RoaTableHandle build(RoaTableBuilderHandle& h) {
    auto p = lr_roa_table_builder_build(h.release());
    if (!p) throw Error(std::string("lr_roa_table_builder_build returned null"));
    return RoaTableHandle(p);
}

inline std::uintptr_t len(RoaTableHandle const& h) {
    return lr_roa_table_len(h.get());
}

inline std::uint8_t is_empty(RoaTableHandle const& h) {
    return lr_roa_table_is_empty(h.get());
}

inline std::uint8_t validate(RoaTableHandle const& h, const std::uint8_t* addr, std::uint8_t is_ipv6, std::uint8_t prefix_len, std::uint32_t origin_as, std::uint8_t has_origin) {
    return lr_roa_table_validate(h.get(), addr, is_ipv6, prefix_len, origin_as, has_origin);
}

inline std::int32_t entry_at(RoaTableHandle const& h, std::uintptr_t index, std::uint8_t* out_addr, std::uint8_t* out_is_ipv6, std::uint8_t* out_prefix_len, std::uint8_t* out_max_length, std::uint32_t* out_asn) {
    std::int32_t rc = lr_roa_table_entry_at(h.get(), index, out_addr, out_is_ipv6, out_prefix_len, out_max_length, out_asn);
    if (rc < 0) throw Error(std::string("lr_roa_table_entry_at failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t best_path_compare(RouteHandle const& h, lr_route_t b, struct lr_best_path_config_t cfg) {
    std::int32_t rc = lr_best_path_compare(h.get(), b, cfg);
    if (rc < 0) throw Error(std::string("lr_best_path_compare failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t best_path_compare_multipath(RouteHandle const& h, lr_route_t b, struct lr_best_path_config_t cfg) {
    std::int32_t rc = lr_best_path_compare_multipath(h.get(), b, cfg);
    if (rc < 0) throw Error(std::string("lr_best_path_compare_multipath failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t best_path_compare_out(RouteHandle const& h, lr_route_t b, struct lr_best_path_config_t cfg, std::int32_t* out) {
    std::int32_t rc = lr_best_path_compare_out(h.get(), b, cfg, out);
    if (rc < 0) throw Error(std::string("lr_best_path_compare_out failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t best_path_compare_multipath_out(RouteHandle const& h, lr_route_t b, struct lr_best_path_config_t cfg, std::int32_t* out) {
    std::int32_t rc = lr_best_path_compare_multipath_out(h.get(), b, cfg, out);
    if (rc < 0) throw Error(std::string("lr_best_path_compare_multipath_out failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_route_t clone(RouteHandle const& h) {
    return lr_route_clone(h.get());
}

inline std::int32_t lrxp_store_kind(RouteHandle const& h, std::uint8_t* out, std::uint8_t* out_present) {
    std::int32_t rc = lr_route_lrxp_store_kind(h.get(), out, out_present);
    if (rc < 0) throw Error(std::string("lr_route_lrxp_store_kind failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t lrxp_verified(RouteHandle const& h, std::uint8_t* out) {
    std::int32_t rc = lr_route_lrxp_verified(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_route_lrxp_verified failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t lrxp_partial_transit(RouteHandle const& h, std::uint8_t* out) {
    std::int32_t rc = lr_route_lrxp_partial_transit(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_route_lrxp_partial_transit failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t lrxp_hint_rank(RouteHandle const& h, std::uint8_t* out) {
    std::int32_t rc = lr_route_lrxp_hint_rank(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_route_lrxp_hint_rank failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t lrxp_hint_damp_fom(RouteHandle const& h, std::uint16_t* out) {
    std::int32_t rc = lr_route_lrxp_hint_damp_fom(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_route_lrxp_hint_damp_fom failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t lrxp_hint_igp_cost(RouteHandle const& h, std::uint32_t* out) {
    std::int32_t rc = lr_route_lrxp_hint_igp_cost(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_route_lrxp_hint_igp_cost failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t lrxp_policy_role(RouteHandle const& h, std::uint8_t* out) {
    std::int32_t rc = lr_route_lrxp_policy_role(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_route_lrxp_policy_role failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t lrxp_origin_as(RouteHandle const& h, std::uint32_t* out) {
    std::int32_t rc = lr_route_lrxp_origin_as(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_route_lrxp_origin_as failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t lrxp_origin_max_valid_len(RouteHandle const& h, std::uint8_t* out) {
    std::int32_t rc = lr_route_lrxp_origin_max_valid_len(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_route_lrxp_origin_max_valid_len failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t lrxp_origin_expiry(RouteHandle const& h, std::uint32_t* out) {
    std::int32_t rc = lr_route_lrxp_origin_expiry(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_route_lrxp_origin_expiry failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t add_bgp_session(RouterHandle const& h, std::uint32_t local_as, std::uint32_t peer_as, std::uint32_t local_bgp_id, std::uint16_t hold_time, std::uint16_t keepalive, std::uint8_t asn4, std::uint64_t* out_handle) {
    std::int32_t rc = lr_router_add_bgp_session(h.get(), local_as, peer_as, local_bgp_id, hold_time, keepalive, asn4, out_handle);
    if (rc < 0) throw Error(std::string("lr_router_add_bgp_session failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t start_session(RouterHandle const& h, std::uint64_t session) {
    std::int32_t rc = lr_router_start_session(h.get(), session);
    if (rc < 0) throw Error(std::string("lr_router_start_session failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t close_session(RouterHandle const& h, std::uint64_t session) {
    std::int32_t rc = lr_router_close_session(h.get(), session);
    if (rc < 0) throw Error(std::string("lr_router_close_session failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t shutdown_session(RouterHandle const& h, std::uint64_t session) {
    std::int32_t rc = lr_router_shutdown_session(h.get(), session);
    if (rc < 0) throw Error(std::string("lr_router_shutdown_session failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t reset_session(RouterHandle const& h, std::uint64_t session) {
    std::int32_t rc = lr_router_reset_session(h.get(), session);
    if (rc < 0) throw Error(std::string("lr_router_reset_session failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t deconfigure_session(RouterHandle const& h, std::uint64_t session) {
    std::int32_t rc = lr_router_deconfigure_session(h.get(), session);
    if (rc < 0) throw Error(std::string("lr_router_deconfigure_session failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t remove_redistribution_pipe(RouterHandle const& h, std::int32_t source, std::int32_t target) {
    std::int32_t rc = lr_router_remove_redistribution_pipe(h.get(), source, target);
    if (rc < 0) throw Error(std::string("lr_router_remove_redistribution_pipe failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t adj_rib_in_snapshot(RouterHandle const& h, std::uint64_t session, struct lr_bytes_t* out) {
    std::int32_t rc = lr_router_adj_rib_in_snapshot(h.get(), session, out);
    if (rc < 0) throw Error(std::string("lr_router_adj_rib_in_snapshot failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ospf_set_area_type(RouterHandle const& h, std::uint32_t area_id, std::int32_t kind) {
    std::int32_t rc = lr_router_ospf_set_area_type(h.get(), area_id, kind);
    if (rc < 0) throw Error(std::string("lr_router_ospf_set_area_type failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_ospf_sr_receive(RouterHandle const& h, std::uint8_t on) {
    std::int32_t rc = lr_router_set_ospf_sr_receive(h.get(), on);
    if (rc < 0) throw Error(std::string("lr_router_set_ospf_sr_receive failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_sr_receive(RouterHandle const& h) {
    return lr_router_ospf_sr_receive(h.get());
}

inline std::int32_t set_ospf_srv6_receive(RouterHandle const& h, std::uint8_t on) {
    std::int32_t rc = lr_router_set_ospf_srv6_receive(h.get(), on);
    if (rc < 0) throw Error(std::string("lr_router_set_ospf_srv6_receive failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_srv6_receive(RouterHandle const& h) {
    return lr_router_ospf_srv6_receive(h.get());
}

inline std::int32_t set_ospf_v3_extended_lsas(RouterHandle const& h, std::uint8_t on) {
    std::int32_t rc = lr_router_set_ospf_v3_extended_lsas(h.get(), on);
    if (rc < 0) throw Error(std::string("lr_router_set_ospf_v3_extended_lsas failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t ospf_v3_extended_lsas(RouterHandle const& h) {
    return lr_router_ospf_v3_extended_lsas(h.get());
}

inline std::int32_t set_mrai(RouterHandle const& h, std::uint64_t session, std::uint64_t interval_ms) {
    std::int32_t rc = lr_router_set_mrai(h.get(), session, interval_ms);
    if (rc < 0) throw Error(std::string("lr_router_set_mrai failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_add_path(RouterHandle const& h, std::uint64_t session, std::uint8_t enabled) {
    std::int32_t rc = lr_router_set_add_path(h.get(), session, enabled);
    if (rc < 0) throw Error(std::string("lr_router_set_add_path failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_add_path_max_paths(RouterHandle const& h, std::uint32_t max_paths) {
    std::int32_t rc = lr_router_set_add_path_max_paths(h.get(), max_paths);
    if (rc < 0) throw Error(std::string("lr_router_set_add_path_max_paths failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_ebgp_requires_policy(RouterHandle const& h, std::uint8_t enabled) {
    std::int32_t rc = lr_router_set_ebgp_requires_policy(h.get(), enabled);
    if (rc < 0) throw Error(std::string("lr_router_set_ebgp_requires_policy failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_enforce_first_as(RouterHandle const& h, std::uint8_t enabled) {
    std::int32_t rc = lr_router_set_enforce_first_as(h.get(), enabled);
    if (rc < 0) throw Error(std::string("lr_router_set_enforce_first_as failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_session_policy(RouterHandle const& h, std::uint64_t session, std::uint8_t import, std::uint8_t export_) {
    std::int32_t rc = lr_router_set_session_policy(h.get(), session, import, export_);
    if (rc < 0) throw Error(std::string("lr_router_set_session_policy failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_default_ipv4_unicast(RouterHandle const& h, std::uint64_t session, std::uint8_t enabled) {
    std::int32_t rc = lr_router_set_default_ipv4_unicast(h.get(), session, enabled);
    if (rc < 0) throw Error(std::string("lr_router_set_default_ipv4_unicast failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_local_as_tolerance(RouterHandle const& h, std::uint64_t session, std::uint32_t tolerance) {
    std::int32_t rc = lr_router_set_local_as_tolerance(h.get(), session, tolerance);
    if (rc < 0) throw Error(std::string("lr_router_set_local_as_tolerance failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_soft_reconfig_inbound(RouterHandle const& h, std::uint64_t session, std::uint8_t enabled) {
    std::int32_t rc = lr_router_set_soft_reconfig_inbound(h.get(), session, enabled);
    if (rc < 0) throw Error(std::string("lr_router_set_soft_reconfig_inbound failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int64_t soft_reconfig_inbound(RouterHandle const& h, std::uint64_t session) {
    return lr_router_soft_reconfig_inbound(h.get(), session);
}

inline std::int32_t request_route_refresh(RouterHandle const& h, std::uint64_t session, std::uint16_t afi, std::uint8_t safi) {
    std::int32_t rc = lr_router_request_route_refresh(h.get(), session, afi, safi);
    if (rc < 0) throw Error(std::string("lr_router_request_route_refresh failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t originate_labeled_v4(RouterHandle const& h, const std::uint8_t* prefix_addr, std::uint8_t prefix_len, const std::uint32_t* labels, std::uintptr_t n_labels, const std::uint8_t* next_hop) {
    std::int32_t rc = lr_router_originate_labeled_v4(h.get(), prefix_addr, prefix_len, labels, n_labels, next_hop);
    if (rc < 0) throw Error(std::string("lr_router_originate_labeled_v4 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t originate_labeled_v6(RouterHandle const& h, const std::uint8_t* prefix_addr, std::uint8_t prefix_len, const std::uint32_t* labels, std::uintptr_t n_labels, const std::uint8_t* next_hop) {
    std::int32_t rc = lr_router_originate_labeled_v6(h.get(), prefix_addr, prefix_len, labels, n_labels, next_hop);
    if (rc < 0) throw Error(std::string("lr_router_originate_labeled_v6 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int64_t rib_len(RouterHandle const& h) {
    return lr_router_rib_len(h.get());
}

inline std::int32_t rib_dump(RouterHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_router_rib_dump(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_router_rib_dump failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t sessions_dump(RouterHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_router_sessions_dump(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_router_sessions_dump failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t add_roa_entry(RouterHandle const& h, const std::uint8_t* prefix_v4, const std::uint8_t* prefix_v6, std::uint8_t prefix_len, std::uint8_t max_length, std::uint32_t asn) {
    std::int32_t rc = lr_router_add_roa_entry(h.get(), prefix_v4, prefix_v6, prefix_len, max_length, asn);
    if (rc < 0) throw Error(std::string("lr_router_add_roa_entry failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t set_roa_validate(RouterHandle const& h, std::uint8_t enable) {
    std::int32_t rc = lr_router_set_roa_validate(h.get(), enable);
    if (rc < 0) throw Error(std::string("lr_router_set_roa_validate failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t babel_take_ack_requests(RouterHandle const& h, std::uint64_t session, struct lr_ip_addr_t* out_peers, std::uint16_t* out_opaques, std::uintptr_t cap, std::uintptr_t* out_count) {
    std::int32_t rc = lr_router_babel_take_ack_requests(h.get(), session, out_peers, out_opaques, cap, out_count);
    if (rc < 0) throw Error(std::string("lr_router_babel_take_ack_requests failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t babel_take_seqno_forwards(RouterHandle const& h, std::uint64_t session, struct lr_babel_unicast_seqno_request_t* out, std::uintptr_t cap, std::uintptr_t* out_count) {
    std::int32_t rc = lr_router_babel_take_seqno_forwards(h.get(), session, out, cap, out_count);
    if (rc < 0) throw Error(std::string("lr_router_babel_take_seqno_forwards failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t babel_take_generated_seqno_requests(RouterHandle const& h, std::uint64_t session, struct lr_babel_unicast_seqno_request_t* out, std::uintptr_t cap, std::uintptr_t* out_count) {
    std::int32_t rc = lr_router_babel_take_generated_seqno_requests(h.get(), session, out, cap, out_count);
    if (rc < 0) throw Error(std::string("lr_router_babel_take_generated_seqno_requests failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t encode(RtrPduHandle const& h, std::uint8_t version, struct lr_bytes_t* out) {
    std::int32_t rc = lr_rtr_pdu_encode(h.get(), version, out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_encode failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t encode_vec(RtrPduHandle const& h, std::uint8_t version, struct lr_bytes_t* out) {
    std::int32_t rc = lr_rtr_pdu_encode_vec(h.get(), version, out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_encode_vec failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t type(RtrPduHandle const& h, std::uint8_t* out) {
    std::int32_t rc = lr_rtr_pdu_type(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_type failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t min_version(RtrPduHandle const& h, std::uint8_t* out) {
    std::int32_t rc = lr_rtr_pdu_min_version(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_min_version failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t session_id(RtrPduHandle const& h, std::uint16_t* out) {
    std::int32_t rc = lr_rtr_pdu_session_id(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_session_id failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t serial(RtrPduHandle const& h, std::uint32_t* out) {
    std::int32_t rc = lr_rtr_pdu_serial(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_serial failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t announce(RtrPduHandle const& h, std::uint8_t* out) {
    std::int32_t rc = lr_rtr_pdu_announce(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_announce failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ipv4_prefix_fields(RtrPduHandle const& h, std::uint8_t* out_prefix_v4, std::uint8_t* out_prefix_len, std::uint8_t* out_max_length, std::uint32_t* out_asn) {
    std::int32_t rc = lr_rtr_pdu_ipv4_prefix_fields(h.get(), out_prefix_v4, out_prefix_len, out_max_length, out_asn);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_ipv4_prefix_fields failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t ipv6_prefix_fields(RtrPduHandle const& h, std::uint8_t* out_prefix_v6, std::uint8_t* out_prefix_len, std::uint8_t* out_max_length, std::uint32_t* out_asn) {
    std::int32_t rc = lr_rtr_pdu_ipv6_prefix_fields(h.get(), out_prefix_v6, out_prefix_len, out_max_length, out_asn);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_ipv6_prefix_fields failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t end_of_data_intervals(RtrPduHandle const& h, std::uint8_t* out_present, std::uint32_t* out_refresh, std::uint32_t* out_retry, std::uint32_t* out_expire) {
    std::int32_t rc = lr_rtr_pdu_end_of_data_intervals(h.get(), out_present, out_refresh, out_retry, out_expire);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_end_of_data_intervals failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t router_key_fields(RtrPduHandle const& h, std::uint8_t* out_ski, std::uint32_t* out_asn, struct lr_bytes_t* out_spki) {
    std::int32_t rc = lr_rtr_pdu_router_key_fields(h.get(), out_ski, out_asn, out_spki);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_router_key_fields failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t error_code(RtrPduHandle const& h, std::uint16_t* out) {
    std::int32_t rc = lr_rtr_pdu_error_code(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_error_code failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t erroneous_pdu(RtrPduHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_rtr_pdu_erroneous_pdu(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_erroneous_pdu failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t error_text(RtrPduHandle const& h, struct lr_bytes_t* out) {
    std::int32_t rc = lr_rtr_pdu_error_text(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_error_text failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t customer_asn(RtrPduHandle const& h, std::uint32_t* out) {
    std::int32_t rc = lr_rtr_pdu_customer_asn(h.get(), out);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_customer_asn failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t providers(RtrPduHandle const& h, std::uint32_t* out_providers, std::uintptr_t cap, std::uintptr_t* out_count) {
    std::int32_t rc = lr_rtr_pdu_providers(h.get(), out_providers, cap, out_count);
    if (rc < 0) throw Error(std::string("lr_rtr_pdu_providers failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline SafetyNetHandle with_local_addr(SafetyNetHandle& h, const std::uint8_t* addr_v4, const std::uint8_t* addr_v6) {
    auto p = lr_safety_net_with_local_addr(h.release(), addr_v4, addr_v6);
    if (!p) throw Error(std::string("lr_safety_net_with_local_addr returned null"));
    return SafetyNetHandle(p);
}

inline std::int32_t check(SafetyNetHandle const& h, lr_route_t route, std::uint8_t is_ebgp) {
    std::int32_t rc = lr_safety_net_check(h.get(), route, is_ebgp);
    if (rc < 0) throw Error(std::string("lr_safety_net_check failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t config_enabled(SafetyNetHandle const& h) {
    std::int32_t rc = lr_safety_net_config_enabled(h.get());
    if (rc < 0) throw Error(std::string("lr_safety_net_config_enabled failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t config_set_enabled(SafetyNetHandle const& h, std::uint8_t enabled) {
    std::int32_t rc = lr_safety_net_config_set_enabled(h.get(), enabled);
    if (rc < 0) throw Error(std::string("lr_safety_net_config_set_enabled failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t config_get_bool(SafetyNetHandle const& h, std::int32_t field) {
    std::int32_t rc = lr_safety_net_config_get_bool(h.get(), field);
    if (rc < 0) throw Error(std::string("lr_safety_net_config_get_bool failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t config_set_bool(SafetyNetHandle const& h, std::int32_t field, std::uint8_t value) {
    std::int32_t rc = lr_safety_net_config_set_bool(h.get(), field, value);
    if (rc < 0) throw Error(std::string("lr_safety_net_config_set_bool failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint64_t config_get_u64(SafetyNetHandle const& h, std::int32_t field) {
    return lr_safety_net_config_get_u64(h.get(), field);
}

inline std::int32_t config_set_u64(SafetyNetHandle const& h, std::int32_t field, std::uint64_t value) {
    std::int32_t rc = lr_safety_net_config_set_u64(h.get(), field, value);
    if (rc < 0) throw Error(std::string("lr_safety_net_config_set_u64 failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::int32_t check_violation(SafetyNetHandle const& h, lr_route_t route, std::uint8_t is_ebgp) {
    std::int32_t rc = lr_safety_net_check_violation(h.get(), route, is_ebgp);
    if (rc < 0) throw Error(std::string("lr_safety_net_check_violation failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline lr_session_config_t with_mp_families(SessionConfigHandle const& h, const struct lr_afi_safi_t* families, std::uintptr_t count) {
    return lr_session_config_with_mp_families(h.get(), families, count);
}

inline lr_session_config_t with_add_path(SessionConfigHandle const& h) {
    return lr_session_config_with_add_path(h.get());
}

inline lr_session_config_t with_extended_next_hop(SessionConfigHandle const& h) {
    return lr_session_config_with_extended_next_hop(h.get());
}

inline lr_session_config_t with_extended_next_hop_tuple(SessionConfigHandle const& h, std::uint16_t nlri_afi, std::uint8_t nlri_safi, std::uint16_t nexthop_afi) {
    return lr_session_config_with_extended_next_hop_tuple(h.get(), nlri_afi, nlri_safi, nexthop_afi);
}

inline lr_session_config_t with_graceful_restart(SessionConfigHandle const& h, std::uint16_t restart_time_secs) {
    return lr_session_config_with_graceful_restart(h.get(), restart_time_secs);
}

inline lr_session_config_t with_graceful_restart_state(SessionConfigHandle const& h, bool state) {
    return lr_session_config_with_graceful_restart_state(h.get(), state);
}

inline lr_session_config_t with_long_lived_gr(SessionConfigHandle const& h, std::uint32_t stale_time_secs) {
    return lr_session_config_with_long_lived_gr(h.get(), stale_time_secs);
}

inline lr_session_config_t with_llgr_max_stale_time(SessionConfigHandle const& h, std::uint32_t cap_secs) {
    return lr_session_config_with_llgr_max_stale_time(h.get(), cap_secs);
}

inline lr_session_config_t with_mrai_ms(SessionConfigHandle const& h, std::uint64_t mrai_ms) {
    return lr_session_config_with_mrai_ms(h.get(), mrai_ms);
}

inline lr_session_config_t with_route_reflector_client(SessionConfigHandle const& h) {
    return lr_session_config_with_route_reflector_client(h.get());
}

inline lr_session_config_t with_maximum_prefix(SessionConfigHandle const& h, std::uint32_t limit, std::int32_t action) {
    return lr_session_config_with_maximum_prefix(h.get(), limit, action);
}

inline lr_session_config_t with_maximum_prefix_threshold(SessionConfigHandle const& h, std::uint8_t pct) {
    return lr_session_config_with_maximum_prefix_threshold(h.get(), pct);
}

inline lr_session_config_t with_maximum_prefix_restart_time(SessionConfigHandle const& h, std::uint32_t secs) {
    return lr_session_config_with_maximum_prefix_restart_time(h.get(), secs);
}

inline const std::uint8_t* as_ptr(Srv6SidHandle const& h) {
    return lr_srv6_sid_as_ptr(h.get());
}

inline std::int32_t kind(TcpAuthHandle const& h) {
    std::int32_t rc = lr_tcp_auth_kind(h.get());
    if (rc < 0) throw Error(std::string("lr_tcp_auth_kind failed: ") + (lr_last_error() ? lr_last_error() : "unknown"));
    return rc;
}

inline std::uint8_t is_none(TcpAuthHandle const& h) {
    return lr_tcp_auth_is_none(h.get());
}

} // namespace gen

// ===== END GENERATED ADDITIONS =====

} // namespace librouting

