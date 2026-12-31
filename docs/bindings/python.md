# Python binding guide

`bindings/lr-python` uses cffi against the C ABI. `librouting.Router` is a
context manager that owns a router instance, sessions are integer
handles, and bytes flow through `feed_input` / `drain_output`. Read this
if you are embedding the library in a Python program.

The ABI underneath is documented in [`c.md`](c.md), and the design
rationale in [`../ffi_design.md`](../ffi_design.md).

Build the shared library once, then install the binding (editable mode is
enough for local work):

```sh
cargo build --release -p lr-ffi
pip install -e bindings/lr-python
```

## How the library is found

[`_ffi.py`](../../bindings/lr-python/src/librouting/_ffi.py) resolves the
shared library, then `dlopen`s that absolute path. It tries, in order:

1. **The `LIBROUTING_LIB` environment variable**, taken as the path to the
   library file itself, not to a directory:

   ```sh
   export LIBROUTING_LIB=/opt/librouting/liblr_ffi.so
   ```

2. **A parent-directory search.** Starting from the directory that holds
   `_ffi.py`, it walks up and looks for
   `<dir>/target/release/liblr_ffi.so`, `.dylib` then `.a`, and then the
   same names under `target/debug`. From an editable install inside this
   repository that walk reaches the workspace root, so a plain
   `cargo build --release -p lr-ffi` is enough.

If neither finds a file, importing raises `RuntimeError("librouting
shared library not found. Set LIBROUTING_LIB.")`. No `LD_LIBRARY_PATH`
is consulted - the loader is handed an absolute path, so the dynamic
linker's search path is irrelevant.

## A first program

```python
#!/usr/bin/env python3
"""librouting quickstart: originate a prefix and show the RIB."""

import librouting

with librouting.Router() as router:
    session = router.add_bgp_session(
        local_as=64512,
        peer_as=64513,
        local_bgp_id=0x0A000001,  # 10.0.0.1
    )
    router.set_local_address(session, "192.0.2.1")
    router.start_session(session)

    # Originate 203.0.113.0/24 with next-hop-self.
    router.originate_v4("203.0.113.0/24", next_hop="192.0.2.1")

    # The OPEN the session wants on the wire (send it to the peer).
    wire = router.drain_output(session)
    print("wire bytes:", wire.hex())

    # Timers are embedder-driven: pump tick() with a monotonic clock.
    router.tick(0)

    print(router.rib_dump())
```

Run it with `python3 quickstart.py`, with `LIBROUTING_LIB` set only if
the parent-directory search cannot find the library.

## Error handling

The C ABI returns `int32_t` and stores the reason in a thread-local
string. The binding translates both: it raises `librouting.LrError`,
whose message names the failing C function, the return code and the C
message:

```python
from librouting import LrError, last_error

try:
    router.originate_v4("203.0.113.0/24", next_hop="192.0.2.1")
except LrError as exc:
    # e.g. "lr_router_originate_v4 failed (rc=-3): ..."
    print(f"originate failed: {exc}")
    print(f"raw last error: {last_error()}")
```

`LrError` derives from `Exception` and adds nothing to it - there is no
error-code attribute, so parse the message or call `last_error()`
directly. `librouting.last_error()` returns the C-side string for the
current thread.

Two silent-success shapes to watch for, because they are not exceptions:

- **`Router.start_session`, `Router.feed_input` and `Router.tick` return
  `None`.** A non-zero C code raises, so there is nothing to check.
- **`originate_labeled_v4` / `_v6` and `withdraw_v4` / `_v6` return
  `None`**; `withdraw` treats "the prefix was not locally originated" as
  a no-op rather than an error. `Router.soft_reconfig_inbound` returns a
  route count. `RoaStore.validate` returns one of `ROA_VALID`,
  `ROA_NOT_FOUND` or `ROA_INVALID` and raises only on a genuine failure.

A few entry points answer a negative value that is a result, not a
failure - the generated wrappers of these return it instead of raising:
the ordering comparators (`best_path_compare`,
`best_path_compare_multipath`, `route_selector_compare`, and Go's
`BestPathCompare` method family) answer -1 for "first operand
preferred" with 0 for a tie and 1 for the reverse, and
`BgpPeer.negotiated_graceful_restart_time` answers -1 when the peer did
not advertise the graceful-restart capability (RFC 4724 section 4) - a
state, not a failure. The status-only `*_out` variants of the
comparators raise on every negative code and report the ordering
through their out parameter, so callers that must tell a NULL-handle
refusal from the -1 ordering use those.

## Resource management

`Router` is a context manager: `__enter__` returns the router and
`__exit__` calls `lr_router_destroy`. It also defines `__del__`, so an
unreferenced router is destroyed at collection time. Use `with` so the
native state goes away at a known point.

`RoaStore` follows the same pattern and adds `__len__` and `validate`.
The policy objects in
[`policy.py`](../../bindings/lr-python/src/librouting/policy.py) -
`Route`, `PrefixList`, `RouteMap`, `Resolver`, `CompiledFilter` - hold
their own handles and are freed the same way.

The FFI destroy contract forbids destroying a handle while another call
is in flight ([`../ffi_design.md`](../ffi_design.md) section 5), so keep the
router referenced while any session handle is live and let the `with`
block, not the collector, close it.

### Same-handle returns and destructor spellings

The `SessionConfig.with_*` methods (`with_add_path`,
`with_extended_next_hop`, `with_mrai_ms`, ...) mutate the receiver and
return the same C handle, so the returned wrapper adopts nothing: the
receiver's own `__del__` stays the single owner. Chaining is safe, but
only the wrapper you started from owns the handle - do not call
`free()` on a chained wrapper.

The generated layer resolves a handle's destructor by spelling as well
as by name: `Osroute.free()` releases the backend
(`lr_osroute_destroy`), and the alias handle `OspfNssaRouteVec` frees
through the external-route-vec destructor it typedefs. A `free()`
clears the pointer, so a later `__del__` cannot release a second time.

## Running the tests

`bindings/lr-python/tests/test_librouting.py` exercises the same surface
against the real library and doubles as a runnable script:

```sh
python3 -m pytest bindings/lr-python/tests -v
python3 bindings/lr-python/tests/test_librouting.py
```

The `ffi-bindings` job of
[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) runs both,
after `cargo build --release -p lr-ffi`.

## Keeping the cdef in step with the header

Unlike the Go and C++ layers, which compile against
[`include/lr_ffi.h`](../../include/lr_ffi.h) directly, cffi learns the
struct layouts from the declarations copied into `_ffi.py`'s `_HEADER`
cdef. That copy is a transcription, so it can drift: a struct whose
copy drops a trailing inline array makes cffi allocate a buffer
smaller than the C side writes. Two rules keep it honest:

* after changing a struct in the header, mirror the change in the
  `_HEADER` cdef (a named `#define` dimension may appear as the
  resolved number);
* run the gate before opening the pull request:

  ```sh
  python3 scripts/abi_cdef_check.py
  ```

  It re-parses the header and compares every shared struct's ordered
  field list - names, resolved array dimensions, function pointers.
  The `abi-export` CI job runs it on every pull request.
  `bindings/lr-python/tests/test_ffi_layout.py` pins the three structs
  that carry inline arrays and drives them end to end.

## API map

| Area | Names |
| --- | --- |
| Lifecycle | `Router`, `abi_version`, `last_error`, `LrError` |
| BGP sessions | `add_bgp_session`, `start_session`, `set_session_policy` |
| OSPF / Babel | `add_ospf_session`, `add_ospfv3_session`, `add_babel_session` |
| Data plane | `feed_input`, `drain_output`, `tick`, `poll_events` |
| Session knobs | `set_mp_families`, `set_extended_next_hop`, `set_add_path`, `set_add_path_max_paths`, `set_mrai`, `set_local_address` |
| RFC 8212 posture | `set_ebgp_requires_policy`, `set_enforce_first_as`, `set_default_ipv4_unicast`, `set_local_as_tolerance` |
| Soft reconfiguration | `set_soft_reconfig_inbound`, `soft_reconfig_inbound` |
| Local routes | `originate_v4`/`_v6`, `originate_labeled_v4`/`_v6`, `withdraw_v4`/`_v6`, `install_static_v4`/`_v6`, `uninstall_static_v4`/`_v6` |
| Redistribution | `add_redistribution_pipe`, `add_aggregate`, `remove_aggregate`, `PROTO_*`, `METRIC_*` |
| ROA | `RoaStore`, `add_roa_entry`, `set_roa_validate`, `ROA_*` |
| Damping | `set_damping`, `Damping` |
| Policy objects | `Route`, `PrefixList`, `RouteMap`, `Resolver`, `Match`, `Set`, `AsPathFilter`, `CommunityEntry` |
| Filter DSL | `compile_filter`, `CompiledFilter`, `FILTER_*` |
| Codecs | `codec.encode_keepalive`, `encode_open`, `encode_notification`, `encode_update_withdraw_v4`, `encode_update_announce_v4`, `decode_bgp`, `decode_ospf_v2`, `decode_babel`, `encode_srv6_srh`, `decode_srv6_srh` |
| Codecs (parsed-form BGP inspection) | `codec.BgpMessage`, `codec.BGP_MSG_*`, `codec.BGP_RR_SUBTYPE_*` |
| Diagnostics | `rib_len`, `rib_dump`, `sessions_dump`, `mpls_platform_labels` |

The `codec.BgpMessage` class wraps the opaque `lr_bgp_message_t`
handle. Decode wire bytes once via `BgpMessage.decode(data)`, then
read the variant fields with the `kind` / `open_*` /
`notification_*` / `route_refresh_*` / `update_*` accessors. The
handle is single-owner; `__del__`, `__enter__` / `__exit__` and an
explicit `close()` all free it. Use it as a context manager:

```python
import librouting

wire = librouting.encode_open(4_200_000_000, 180, "10.0.0.1", as4=True)
with librouting.BgpMessage.decode(wire) as m:
    assert m.kind() == librouting.BGP_MSG_OPEN
    assert m.open_my_as() == 4_200_000_000  # unwraps AS_TRANS
    assert m.open_param_count() == 1
    ptype, pvalue = m.open_param_at(0)
    # pvalue[0] == 65 -> RFC 6793 Four-Octet-AS capability code.
```

`add_bgp_session` takes the full graceful-restart knob set:
`hold_time`, `keepalive`, `asn4`, `graceful_restart`, `gr_restart_time`
(RFC 4724), `long_lived_gr` and `llgr_stale_time` (RFC 9494), and
`llgr_max_stale_time`, the local cap on the peer's advertised stale time
(RFC 9494 section 4.2). LLGR requires GR, so `long_lived_gr` with
`graceful_restart` off advertises nothing.
