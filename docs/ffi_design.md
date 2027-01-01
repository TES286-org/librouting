# FFI design - `lr-ffi`

Read this before adding an entry point to `crates/lr-ffi`, or before
embedding the library from C and needing to know why the ABI is shaped
the way it is. The embedder-facing guides are [`bindings/c.md`](bindings/c.md),
[`bindings/cpp.md`](bindings/cpp.md), [`bindings/go.md`](bindings/go.md)
and [`bindings/python.md`](bindings/python.md); this page is the design
rationale behind them.

The source of truth is [`crates/lr-ffi/src/`](../crates/lr-ffi/src/) and
the header it generates, [`include/lr_ffi.h`](../include/lr_ffi.h).

## 1. Layering

`lr-ffi` is a thin `extern "C"` wrapper over the Rust crates. It owns no
protocol state: every entry point locks the underlying `DefaultRouter`
(or a dedicated handle) and delegates to the library.

```text
+-----------------------------+
| C / C++ / Go / Python       |
| embedder                    |
+--------------+--------------+
               | extern "C"
+--------------v--------------+
| lr-ffi                      |
| panic barrier, handle       |
| types, cbindgen header      |
+--------------+--------------+
               | Rust calls
+--------------v--------------+
| lr-router, lr-bgp, lr-ospf, |
| lr-babel, lr-policy,        |
| lr-mpls, lr-srv6, lr-core   |
+-----------------------------+
```

[`crates/lr-ffi/Cargo.toml`](../crates/lr-ffi/Cargo.toml) sets
`crate-type = ["cdylib", "staticlib", "rlib"]`. The `cdylib` produces
`liblr_ffi.so` / `lr_ffi.dll` / `liblr_ffi.dylib` for dynamic linking,
the `staticlib` produces `liblr_ffi.a`, and the `rlib` lets another Rust
crate use the handle types without going through the C ABI.

## 2. The panic barrier

**Contract: a Rust panic never unwinds across the C ABI.** C does not
understand Rust unwinding, so a panic that reaches a C frame is
undefined behaviour under `extern "C"`.

Every entry point that executes protocol or handle code wraps its body
in `guarded`
([`crates/lr-ffi/src/lib.rs`](../crates/lr-ffi/src/lib.rs)), which runs
the body inside `catch_unwind` with `AssertUnwindSafe` and returns a
fallback when the body panics. The handful of constant and peek-only
exports (`lr_abi_version`, the last-error peekers, the error-code
tables) return without the barrier - none of them runs code that can
pan. On a caught panic:

1. `set_last_error` records `"panic caught in FFI"` in the thread-local
   last-error string.
2. The entry point returns its documented panic value:
   - `-4` for `int32_t` and `int64_t` returns.
   - `NULL` for pointer returns, such as `lr_router_new`.
   - `0` for `usize` and `u32` returns.
   - nothing for `void` returns.

`LR_ERR_PANIC` in [`crates/lr-ffi/src/error.rs`](../crates/lr-ffi/src/error.rs)
is the Rust name for `-4`. It is a Rust `pub const`, not a macro in the C
header - see section 4.

### What the barrier does not catch

- **A library error.** A `Result::Err` is an ordinary return value, not a
  panic. The entry point maps it to a negative code and sets the
  last-error string to the `Display` form of the error.
- **A deadlock.** `Mutex::lock` blocks under contention; it does not
  panic and the barrier cannot interrupt it.
- **`abort`, `SIGFPE` and stack overflow.** `catch_unwind` catches
  unwinding panics only. `[profile.release] panic = "abort"` in
  [`Cargo.toml`](../Cargo.toml) means a panic in a release build
  terminates the process. `[profile.dev]` leaves the default `unwind`,
  so the barrier is what `cargo test` exercises.

`cargo test -p lr-ffi` exercises the barrier directly. The C and C++
harnesses in `tests/ffi/` exercise the compiled surface in the
`ffi-bindings` job of [`.github/workflows/ci.yml`](../.github/workflows/ci.yml).

## 3. The `lr_bytes_t` ownership model

**Contract: every `lr_bytes_t` an entry point fills is owned by the
caller and is released with `lr_bytes_free`.**

`lr_bytes_t` is a `#[repr(C)]` struct mirroring a `Vec<u8>`:

```c
typedef struct lr_bytes_t {
    uint8_t *ptr;
    uintptr_t len;
    uintptr_t cap;
} lr_bytes_t;
```

`lr_bytes_t::from_vec` `std::mem::forget`s the `Vec` and hands the
embedder `ptr`, `len` and `cap`. `lr_bytes_free` reconstructs the `Vec`
from all three fields and drops it
([`crates/lr-ffi/src/handle.rs`](../crates/lr-ffi/src/handle.rs)).
It releases the buffer, not the struct that holds it: an out-parameter
usually lives on the caller's stack, and a wrapper that allocated the
struct on the heap deletes it after the call (the C++ `librouting::Bytes`
handle does exactly that).

Rules for the embedder:

1. **Never `free` the `ptr`.** `lr_bytes_free` needs `cap` to release the
   allocation correctly.
2. **Read the return code before reading the struct.** An entry point
   signals failure with a negative return code; the `lr_bytes_t` it was
   given may be untouched.
3. **Free the bytes once you have copied what you need.** They do not
   point into the router, so holding them is not itself unsafe, but the
   copies add up.
4. **A NULL `lr_bytes_t *` is valid input** to `lr_bytes_free`,
   `lr_bytes_len` and `lr_bytes_ptr`.
5. **The pointer is valid until `lr_bytes_free`.** A second free is a
   double free.

The C++ wrapper, the Go binding and the Python binding free the buffer
for you; `crates/lr-ffi/src/handle.rs` is the reference implementation
of the convention.

## 4. The cbindgen pipeline

**Contract: `include/lr_ffi.h` is generated by `cbindgen` from
[`crates/lr-ffi/build.rs`](../crates/lr-ffi/build.rs).** Do not edit the
header by hand; the next `cargo build -p lr-ffi` overwrites it.

The pipeline:

1. `cargo build -p lr-ffi` runs `build.rs`.
2. `build.rs` builds a `cbindgen::Config`:
   - `language: C`. C++ consumers include the same header, wrapped in
     `extern "C"` by [`include/librouting.hpp`](../include/librouting.hpp).
   - `include_guard: "LR_FFI_H"`.
   - `export.exclude` for `LrError` and `lr_error_t`. cbindgen emits
     `LrError` as a C23 fixed-width enum whose pre-C23 fallback
     (`typedef int32_t LrError`) conflicts with the enum definition. No
     entry point uses the type - they return plain `int32_t` - so the
     exclusion keeps the header portable.
   - `after_includes`: the `#define` blocks for `LR_PROTO_*`,
     `LR_METRIC_*`, `LR_EVENT_*` and `LR_MAX_PREFIX_*`. cbindgen cannot
     derive those from Rust `pub const` values.
3. `cbindgen::generate_with_config` parses the Rust AST and writes the
   header.
4. When `DOCS_RS` is set, `build.rs` returns before writing: the docs.rs
   filesystem is read-only and the header is not needed there.

If cbindgen fails, `build.rs` prints `cargo:warning=cbindgen failed: ...`
and the build continues against the header already on disk.

Doc comments on exported items travel into `include/lr_ffi.h`, and the
comments in `include/librouting.hpp` and the binding docs mirror parts
of the same surface. They follow [`STYLE.md`](STYLE.md): describe the
current contract and safety terms, cite RFC sections, and leave out
bug history, parenthetical asides and tracking identifiers. After
changing an FFI doc comment, run `cargo build -p lr-ffi` and sync the
hand-written copies in `include/librouting.hpp` and the binding docs;
`scripts/gen_cpp.py` owns only the generated addition block in the C++
header, so edit hand-written comments outside that block directly and
do not edit the generated C header by hand.

### What the header defines beyond the exported items

`after_includes` defines the `LR_PROTO_*`, `LR_METRIC_*`, `LR_EVENT_*`
and `LR_MAX_PREFIX_*` blocks, and the `LR_ERR_*` return codes that the
entry points' own doc comments refer to. Every one of them is a
preprocessor macro rather than an enum, so the set can grow without
breaking a C consumer.

There is deliberately no `LR_ERR_ABI_MISMATCH`: error values reach C
as `int32_t` return codes plus `lr_last_error()`, and section 10 gives the
convention. The header *does* define `LR_ABI_VERSION` - the constant
`lr_abi_version()` returns at runtime, generated from
`lr_core::ABI_VERSION` by `build.rs`, so it cannot drift from the
library the header was built with. Adding a macro to `after_includes`
is an additive header change, which the ABI freeze allows.

## 5. The opaque-handle pattern

Every Rust object exposed to C is an opaque handle: a `#[repr(C)]` struct
whose only field is `_private: [u8; 0]`, behind a
`pub type lr_*_t = *mut Opaque*` alias. C sees a forward declaration, so
it can hold the pointer but never dereference it.

```rust
#[repr(C)]
pub struct OpaqueRouter {
    _private: [u8; 0],
}
pub type lr_router_t = *mut OpaqueRouter;
```

`box_router` boxes a `Mutex<DefaultRouter>` and returns the raw pointer;
`unbox_router` rebuilds the `Box` and drops it
([`crates/lr-ffi/src/handle.rs`](../crates/lr-ffi/src/handle.rs)).

Opaque handles buy two things. The C side never depends on a struct
layout, so adding a field to `DefaultRouter` cannot break the ABI. And
every mutation goes through an entry point that takes the lock and runs
the panic barrier, so the C side cannot reach the internals at all.

### The handle zoo

| Handle | Rust payload | Synchronisation |
| --- | --- | --- |
| `lr_router_t` | `Box<Mutex<DefaultRouter>>` | `Mutex` |
| `lr_roa_store_t` | `Box<lr_bgp::RoaStore>` | none |
| `lr_damping_t` | `Box<Arc<Mutex<DampingTable>>>` | `Arc<Mutex>` |
| `lr_route_t` | `Box<Route>` | none |
| `lr_prefix_list_t` | `Box<PrefixList>` | none |
| `lr_route_map_t` | `Box<RouteMap>` | none |
| `lr_resolver_t` | `Box<PolicySet>` | none |
| `lr_filter_t` | `Box<CompiledFilter>` | none |

`lr_router_t` wraps a `Mutex` because the router is the shared state every
entry point touches. `lr_roa_store_t` needs no lock: `RoaStore` is
already `Send + Sync`, and validation reads a read-locked `Arc` snapshot.
The policy objects are single-threaded by construction - the embedder
builds one, hands it to the router or evaluates it, and does not share it.

### The destroy contract

`lr_router_destroy` and every other `lr_*_free` / `lr_*_destroy`:

1. **Must not run concurrently with any other call on the same handle.**
   The `Mutex` is not reentrant, and a destroy that overlaps a call in
   flight is a use-after-free.
2. **Must not be called from a thread that holds the handle's lock** - for
   example from a hook or sink that runs under `lock_router`.
3. **Must not be called twice.** A double destroy is a double free.

`unbox_router` documents the contract; nothing in the FFI layer enforces
it, so the obligation is the one `free(3)` puts on a C program.
`lr_router_destroy` does not drain or flush: it drops the boxed `Mutex`
with all session state, RIBs and queued output. An embedder that needs a
graceful teardown drains and ticks first
([`crates/lr-ffi/src/handle.rs`](../crates/lr-ffi/src/handle.rs)).

## 6. The non-reentrant lock hazard

Every `lr_router_*` entry point holds the `Mutex<DefaultRouter>` for the
whole call, including while import and export hooks run and while the BMP
sink writes. `std::sync::Mutex` is **not reentrant**, so a hook that
calls _any_ `lr_router_*` function for the same router on the same thread
deadlocks on the second acquisition.

The rule for hook authors:

> Never call back into the FFI from code that runs under the router
> lock. Collect the work you need and call back only after the entry
> point returns.

The daemon's own hooks follow this rule: they read route attributes
through the `FilterContext` trait rather than through the FFI. An
embedder that needs to override individual accessors uses the
`lr_filter_context_t` callback table, whose callbacks run under the same
lock and must not re-enter it either.

A panic while the lock is held poisons the mutex. From then on
`lock_router` returns `None` and every entry point on that router fails.
The barrier in section 2 prevents most panics from reaching that state, but a
panic that originates outside Rust cannot be recovered from - treat the
handle as poisoned. `lock_router` carries the full note
([`crates/lr-ffi/src/handle.rs`](../crates/lr-ffi/src/handle.rs)).

## 7. The embedder main loop

The library performs no I/O. The embedder owns the transport and the
clock, and drives each session with three calls:

| Call | What it does |
| --- | --- |
| `lr_router_feed_input` | Inbound bytes from the peer into the session |
| `lr_router_drain_output` | Bytes the session wants sent to the peer |
| `lr_router_tick` | Advance the router clock to `now_ms` |

```c
/* now_ms comes from your monotonic millisecond clock. */
for (;;) {
    lr_router_tick(r, monotonic_ms());

    /* Drain until empty: one lr_bytes_t per call, freed after sending. */
    lr_bytes_t out = {0};
    if (lr_router_drain_output(r, session, &out) == 0) {
        send_to_peer(session, lr_bytes_ptr(&out), lr_bytes_len(&out));
    }
    lr_bytes_free(&out);

    /* React to router events. */
    lr_event_t events[16];
    int32_t n = lr_router_poll_events(r, events, 16);
    for (int32_t i = 0; i < n; i++) {
        handle_event(&events[i]);
    }

    /* Your transport: call lr_router_feed_input for each read. */
    poll_transports(r);
}
```

- **One clock.** `lr_router_tick` takes milliseconds; `lr_damping_decay`
  takes seconds. Convert from a single monotonic source.
- **Drain until empty** before sleeping, so nothing waits for the next
  wake-up.
- **`lr_router_poll_events` requeues what did not fit** and returns the
  number of events written, so a small buffer loses nothing. Transport
  events never surface: outgoing bytes ride `lr_router_drain_output` and
  timers are internal.
- **`lr_router_start_session` starts the protocol FSM** once the
  transport is connected. Nothing reaches the wire before that call.

## 8. Thread safety, per handle

| Handle | Concurrency |
| --- | --- |
| `lr_router_t` | Calls serialise on the internal `Mutex`; the lock is not reentrant (section 6) and destroy must not overlap |
| `lr_roa_store_t` | `Send + Sync`; validation reads a snapshot and never blocks a writer |
| `lr_damping_t` | `Arc<Mutex<DampingTable>>` shared with the import hook, so decay may run on another thread |
| Policy objects | No lock; build and use on one thread at a time |

Two consequences matter to an embedder.

An `lr_router_t` is safe to call from several threads in the sense that the
calls serialise rather than corrupt each other, but the deadlock and destroy
rules in section 5 and section 6 mean the practical design is one thread per
router. `lr_damping_decay` is the exception worth using from a second thread:
the damping table is behind its own `Arc<Mutex>`, and destroying the handle
releases only the embedder's reference while the hook keeps its own.

Every stateful handle outside the table - the BGP peer, the incremental
codec families, the Babel tables, the LDP discovery and engine - is
confined to one thread: the Rust object behind it carries mutable state
with no lock (`lr_bgp_peer_t` is a plain `&mut` borrow away from a data
race), so calls from two threads at once are undefined behaviour. The
stateless entry points - the one-shot decoders, the address helpers -
retain no state between calls, so any thread may call them. The
per-handle doc comments in the header restate the rule where it bites.

The last-error string is thread-local
([`crates/lr-ffi/src/error.rs`](../crates/lr-ffi/src/error.rs)), so
`lr_last_error()` reports the most recent failure on the calling thread
and never a failure from another thread.

## 9. What is not exposed, and why

### The OSPF and Babel engines

`lr_router_add_ospf_session`, `lr_router_add_ospfv3_session`,
`lr_router_add_ospf_session_ext` and `lr_router_add_babel_session` are
exposed. Each builds a `SessionConfig` and hands it to the router, which
is the path the daemon takes. The engines are not exposed: the I/O loops
are daemon-driven, because the daemon owns the sockets, the timers and
the thread. An entry point for an engine would advertise a capability the
library does not have, since an embedder cannot run one without also
writing the daemon's loop.

### LDP, BMP, BFD and MRT

The codecs and the state machines are exposed. `lr-ffi` depends on
every codec crate
([`crates/lr-ffi/Cargo.toml`](../crates/lr-ffi/Cargo.toml)), so the
LDP codec (`lr_ldp_decode`) plus its discovery and engine state
(`lr_ldp_discovery_*`, `lr_ldp_engine_*`), the BMP codec family
(`lr_bmp_decode`, `lr_bmp_codec_*`), the BFD packet and auth surface
(`lr_bfd_decode`, `lr_bfd_auth_*`) and the MRT reader and encoders
(`lr_mrt_decode`, `lr_mrt_reader_*`, `lr_mrt_encode_*`) are all
reachable through the C ABI.

What is not exposed is the engines' I/O. The LDP engine, the BFD
supervisor and the BMP collector are daemon-driven: the daemon owns
the sockets, the timers and the thread. No entry point advertises a
capability the library does not have - an embedder driving the LDP
engine through the C ABI feeds it datagrams and ticks it, the same
contract the daemon's loop keeps. Read
[`include/lr_ffi.h`](../include/lr_ffi.h) for the current entry point
list rather than a list copied here.

### The exchange-plane surface

The `exchange-plane` feature lives in three crates -
[`lr-bgp`](../crates/lr-bgp/Cargo.toml) (the wire codec),
[`lr-policy`](../crates/lr-policy/Cargo.toml) (the filter DSL surface)
and
[`lr-router`](../crates/lr-router/Cargo.toml) (forwards to
`lr-bgp/exchange-plane`). The daemon's `exchange-plane` feature turns on
all three. The wire format rides IANA experimental code points, so the
C ABI does not expose it: it is daemon-only by design. See
[`research/EXCHANGE-PLANE.md`](research/EXCHANGE-PLANE.md).

## 10. The error model

Every entry point returns `int32_t` or `int64_t`: `0` on success and a
negative value on failure. A handful of calls use a positive result that
is not a failure - `lr_router_withdraw_v4` and `lr_router_uninstall_static_v4`
return `1` when the prefix was not locally originated or was not static,
`lr_router_request_route_refresh` returns `1` when a refresh was queued,
and `lr_damping_decay` and `lr_router_soft_reconfig_inbound` return a
count.

Read the return code first, then `lr_last_error()` for the text:

```c
uint64_t session = 0;
if (lr_router_add_bgp_session(r, 64512, 64513, bid, 90, 0, 1, &session) != 0) {
    fprintf(stderr, "add_bgp_session: %s\n", lr_last_error());
    return 1;
}
```

`lr_last_error()` returns a NUL-terminated UTF-8 string that is valid
until the next FFI call on the same thread - copy it if you need to keep
it. It is empty when no call has failed on that thread.

`crates/lr-ffi/src/error.rs` names the values on the Rust side, and the
header defines the matching `LR_ERR_*` macros:

| Value | macro | `LrError` variant |
| --- | --- | --- |
| `0` | `LR_ERR_OK` | `Ok` |
| `-1` | `LR_ERR_NULL` | `Null` |
| `-2` | `LR_ERR_INVALID_HANDLE` | `InvalidHandle` |
| `-3` | `LR_ERR_BAD_UTF8` | `BadUtf8` |
| `-4` | `LR_ERR_PANIC` | `Panic` |
| `-5` | `LR_ERR_CODEC` | `Codec` (codec-class entry points only) |
| `-6` | `LR_ERR_OTHER` | `Other` |

The enum itself is not exported to C (section 4), so the macros are the C-side
contract. Two names need care:

- **`-3`** is also the documented code for a malformed argument on many
  entry points, not only for a string that was not valid UTF-8.
- **`-5`** is `LR_ERR_CODEC`. It is **not** a general
  error code: only the codec-class entry points return it for their own
  encode/decode failures - the SRv6 SRH pair, the wire decoders
  (`lr_bgp_decode`, `lr_bfd_decode`, `lr_ospf_decode_*`, `lr_babel_*`,
  `lr_ldp_decode`, `lr_bmp_decode`), the `lr_*_codec_*` /
  `lr_mrt_reader_*` families, the packet feeders and the
  `lr_bgp_encode_*` builder family, as their doc comments in the
  header state. There is no `AbiMismatch` variant and no entry point
  performs a compatibility check - the ABI check is the embedder's,
  below.

### Checking the ABI version

`lr_abi_version()` returns `lr_core::ABI_VERSION`
([`crates/lr-core/src/lib.rs`](../crates/lr-core/src/lib.rs)), and the
header defines the same value as the `LR_ABI_VERSION` macro (`build.rs`
generates it from `lr_core::ABI_VERSION`, so the constant cannot drift
from the library). An embedder that cares calls `lr_abi_version()` at
startup and compares it against the macro the header it compiled
against carries. A mismatch means the loaded shared library was built
from different source than the header; nothing resets or degrades on
its own - the embedder decides what to do.
