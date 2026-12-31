# BFD API (`lr-bfd`, `lr-osroute`)

Read this page if you are running BFD sessions: the codec and session
FSM live in `lr-bfd`, and the sockets that carry the datagrams live in
`lr-osroute::bfd_transport`.

No extra feature is needed. The socket helpers need `std` and a real
UDP stack, so they are not usable under `no_std`.

## Example

`BfdSession` owns its codec, state, timers and outbound buffer. The
embedder supplies the clock: pass the current `Instant` to every call,
including `feed_bytes`, so the detection timer anchors to packet
arrival rather than to a polling interval.

```rust
use lr_bfd::{BfdConfig, BfdSession, SessionRole};
use lr_core::time::Instant;

let cfg = BfdConfig {
    detect_mult: 3,
    desired_min_tx_interval: 100_000,   // microseconds
    required_min_rx_interval: 100_000,
    role: SessionRole::Active,          // RFC 5881 section 3: both sides Active
    ..Default::default()
};
let mut session = BfdSession::new(cfg, 0x1111_1111); // our discriminator
let _ = session.start(Instant(0));

// Inbound datagram: the codec applies the section 6.8.6 MUST-discard rules and
// drives the section 6.8.6 state machine (Down+Init -> Up, Init+Init -> Up).
let events = session.feed_bytes(Instant::from_millis(120), &datagram);
let outbound = session.drain_outgoing();

// Every tick: periodic transmit plus detection expiry.
let events = session.tick(Instant::from_millis(200));

// Change the intervals while Up: Poll/Final confirmation (section 6.5).
// The detect multiplier rides along and takes effect without a
// Poll sequence (section 6.8.4: the peer derives its detection time from
// each packet's Detect Mult field).
let events = session.update_timers(Instant::from_millis(200), 200_000, 200_000, 3);
```

`feed_bytes` and `tick` return `Vec<BfdSessionEvent>`:
`StateChanged { from, to, diag }`, `PeerDiagnostic`, `Timeout`,
`AuthFailed` and `OutboundQueued`. `drain_outgoing` returns the bytes
that are ready; after `OutboundQueued` there is always something to
drain.

The intervals follow RFC 5880: the detection time is the peer's detect
multiplier times `max(required rx, peer desired tx)` (section 6.8.4); the
transmit interval is `max(desired tx, peer required rx)` (section 6.8.7)
jittered down by 0-25% and floored at one second while the session is
not Up (section 6.8.3). `tx_interval_us()` exposes the current value for
diagnostics. An interval change while Up goes through Poll/Final
confirmation via `update_timers(now, desired_tx_us,
required_rx_us, detect_mult)`; the multiplier itself is not a
negotiated interval - the next packet carries it and the peer's
detection time follows from the packet it holds last (section 6.8.4).

The sockets. One shared receive socket demultiplexes every session by
the Your Discriminator in the packet; each session transmits from its
own ephemeral port:

```rust
use lr_core::addr::IpAddr;
use lr_osroute::bfd_transport::{BfdMode, BfdRxSocket, BfdTxSocket};

let rx = BfdRxSocket::bind(Some(local), BfdMode::SingleHop)?;
let tx = BfdTxSocket::bind_session(Some(local), BfdMode::SingleHop)?;
let datagram = rx.recv_from(&mut buf)?; // None when nothing is pending
```

`BfdMode::SingleHop` is port 3784 with TTL 255 on transmit and a receive-side
TTL filter (RFC 5881 section 4/section 5). `BfdMode::Multihop` is port 4784 with
the default TTL and no receive-side check (RFC 5883 section 3). The receive
socket discards a single-hop datagram whose received TTL is below 255 before it
reaches the session FSM, and returns the TTL alongside the packet for
diagnostics. `BfdTxSocket` picks a source port from the RFC 5881 section 4
range.

## Configuration

| Knob | Default | Effect |
| --- | --- | --- |
| `detect_mult` | 3 | Missed packets tolerated before the session is Down (section 6.8.4) |
| `desired_min_tx_interval` | 1 000 000 us | What we ask to transmit at |
| `required_min_rx_interval` | 1 000 000 us | What we can receive at |
| `required_min_echo_interval` | 0 | 0 disables the echo function |
| `role` | `SessionRole::Active` | Passive waits for the peer's first packet (section 6.1) |
| `auth_key` | none | RFC 5880 section 4.2 Simple Password authentication section |

`SessionRole::Active` sends with `your_disc = 0` until a packet carrying
our discriminator arrives. Single-hop BFD requires both sides to be
Active.

## Administrative shutdown

`admin_down(now)` takes the session to AdminDown (section 6.8.16) and keeps
transmitting Control packets carrying the AdminDown state for a
Detection Time - the peer learns the shutdown from the packet instead
of from a detect-time expiry, which it could not tell apart from a
link failure. The window runs at the one-second idle floor with a
five-packet margin; `start(now)` ends it. A session that was never
started sends nothing. The Rust entry point is
`BfdSession::admin_down(now: Instant)`; over the C ABI the matching
`lr_bfd_session_admin_down(s, now_ms, ...)` takes the same
millisecond clock the other session entry points use.

## Demand mode (RFC 5880 6.6)

`set_demand(now, true)` installs local Demand mode: once both systems
are Up the session's Control packets carry the Demand (D) bit and the
peer ceases its periodic transmission at our request. The bit change
rides a Poll Sequence (the RFC requires one, and a poll is exempt
from the suppression our own D bit caused, so it is what carries the
change), the receive-based detection timer suspends while the peer is
legitimately silent, and the 6.8.4 Demand-mode detection window - the
local detect multiplier over the local transmit interval - bounds the
poll: no Final within it and the session goes Down with Control
Detection Time Expired. Demand mode defers detection, it does not
remove it.

`set_demand(now, false)` clears the mode, polls again, and re-arms
Asynchronous detection immediately - no peer packet will arrive to
re-arm it, since the peer was silent at our request. `demand()` reads
the installed state. The daemon's BGP fast-fail integration stays in
Asynchronous mode (it exists to consume the failure signal); the
surface is for embedders driving sessions directly:

```rust
use lr_bfd::BfdSession;
use lr_core::time::Instant;

let mut session: BfdSession = /* from the examples above */;
let events = session.set_demand(Instant(1_000), true);
// The first event carries the poll's packet (P and D bits set).
```

Over the C ABI the matching entry points are
`lr_bfd_session_set_demand(s, demand, now_ms, ...)` and
`lr_bfd_session_demand(s)`.

## Authentication

`BfdConfig::auth_key` installs RFC 5880 section 4.2 Simple Password auth: the
session signs every outbound packet with the section and discards
every inbound packet whose section does not match the configured key
ID and password.

For the keyed-hash types (RFC 5880 section 4.3 / section 4.4 - Keyed MD5,
Meticulous Keyed MD5, Keyed SHA1, Meticulous Keyed SHA1), install a
[`BfdKeyedAuth`](../../crates/lr-bfd/src/keyed_auth.rs) on the session after
construction:

```rust
use lr_bfd::{
    keyed_auth::{BfdKeyedAuth, KeyedAuthAlgorithm},
    BfdConfig, BfdSession, SessionRole,
};
use lr_core::time::Instant;

let cfg = BfdConfig {
    detect_mult: 3,
    desired_min_tx_interval: 100_000,
    required_min_rx_interval: 100_000,
    role: SessionRole::Active,
    ..Default::default()
};
let mut session = BfdSession::new(cfg, 0x1111_1111);
// Install Meticulous Keyed SHA1 with key ID 1 and a 16-byte secret.
let auth = BfdKeyedAuth::new(1, KeyedAuthAlgorithm::MeticulousKeyedSha1,
    b"shared-secret-16b".to_vec()).unwrap();
session.set_keyed_auth(Some(auth));
let _ = session.start(Instant(0));
```

The session then signs every outbound packet (the shared key is
placed in the digest field, the hash is computed over the full
packet, and the digest replaces the key before transmission) and
verifies every inbound packet (the digest field is replaced with
the shared key, the hash is recomputed and compared against the
received digest). Anti-replay is enforced: the sequence number must
lie within the circular `[last, last + 3*DetectMult]` range for the
non-Meticulous types, or `[last+1, last + 3*DetectMult]` for the
Meticulous types. `BfdSession::set_keyed_auth(None)` clears the
keyed-hash auth and reverts to whatever Simple Password (if any) is
configured on `BfdConfig::auth_key`.

## RFCs

- RFC 5880 - the base protocol: session states (section 6.1), Poll/Final
  (section 6.5), timer negotiation and the transmit floor (section 6.8.3),
  detection time (section 6.8.4), the state machine and its MUST-discard rules
  (section 6.8.6), jitter (section 6.8.7), Simple Password authentication
  (section 4.2 / section 6.7.2), Keyed MD5 / Meticulous Keyed MD5 authentication
  (section 4.3 / section 6.7.3), Keyed SHA1 / Meticulous Keyed SHA1
  authentication (section 4.4 / section 6.7.4).
- RFC 5881 - single-hop BFD: the port and the requirement that both sides be
  Active (section 3), the source-port range and TTL 255 (section 4), the
  receive-side TTL check (section 5).
- RFC 5883 - multihop BFD: port 4784, no TTL check, no echo (section 3).

## See also

- [`router.md`](router.md) - event delivery and session introspection.
- [`ldp-mpls.md`](ldp-mpls.md) - the other `lr-osroute` transport in
  this documentation set.
- [`../examples/`](../examples/) - a BFD integration walkthrough.
