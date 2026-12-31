#!/usr/bin/env python3
"""Craft Babel (RFC 8966) TLV frames for interop tests.

The lr-daemon's own Babel stack is the codec under test, so we cannot
use it to generate the stimulus packets - that would be testing the
codec against itself. This helper emits the wire bytes for the small
set of frames the interop suite needs:

  teach <router-id-hex> <ae> <plen> <prefix-bytes-hex> <seqno> <metric>
      A frame carrying Hello + IHU + RouterId + NextHop + Update that
      teaches one route. The IHU is required: babeld/BIRD accept no
      Update from a neighbour that has not sent an IHU yet (txcost
      stays infinite).

  retract-wildcard
      A frame with a single AE 0, metric 0xFFFF Update - the RFC 8966
      section 4.6.9 wildcard retraction that flushes every route this
      neighbour taught us.

  retract-prefix <ae> <plen> <prefix-bytes-hex>
      A frame with a single per-prefix retraction (metric 0xFFFF).

  ackreq <opaque> <interval-cs>
      A neighbour frame carrying Hello + wildcard IHU + an
      Acknowledgment Request (RFC 8966 section 4.6.3) - the stimulus for the
      receiver's unicast Acknowledgment answer (section 4.6.4).

  seqno-request <rid-hex> <ae> <plen> <prefix-hex> <seqno> <hop-count>
      A frame carrying Hello + a Seqno Request (RFC 8966 section 4.6.11)
      naming a foreign router-id - the stimulus for the receiver's
      section 3.8.1.2 answer/forward decision.

Frames are written to stdout as raw bytes; the test harness sends
them via `nc -u` or a small Python UDP socket to the daemon's babel
port. The Hello/IHU/RouterId/NextHop TLVs are the same shape the
daemon itself emits, so the daemon's reception path sees a frame
indistinguishable from a real peer's.

Usage:
  babel_send.py teach <rid-hex> <ae> <plen> <prefix-hex> <seqno> <metric> > frame.bin
  babel_send.py retract-wildcard > frame.bin
  babel_send.py retract-prefix <ae> <plen> <prefix-hex> > frame.bin
  babel_send.py compression-poison <rid-hex> <seed-ae> > frame.bin
"""
import struct
import sys

# Babel TLV type IDs (RFC 8966 section 4.4).
TLV_PAD1 = 0
TLV_PADN = 1
TLV_ACK_REQ = 2
TLV_ACK = 3
TLV_HELLO = 4
TLV_IHU = 5
TLV_ROUTER_ID = 6
TLV_NEXT_HOP = 7
TLV_UPDATE = 8
TLV_ROUTE_REQUEST = 9
TLV_SEQNO_REQUEST = 10


def tlv(kind: int, body: bytes) -> bytes:
    """Encode one TLV: type(1) + length(1) + body(length)."""
    assert len(body) <= 0xFF, f"TLV body too long: {len(body)}"
    return bytes([kind, len(body)]) + body


def hello(seqno: int, interval_cs: int) -> bytes:
    """Hello TLV (section 4.6.5): Flags(2) + Seqno(2) + Interval(2).

    The two-octet Flags field is the RFC 8966 addition over RFC 6126
    (the Unicast flag lives in it); lr and BIRD both read the body as
    Flags first, so the four-octet pre-8966 form decodes as nothing.
    """
    return tlv(TLV_HELLO, struct.pack(">HHH", 0, seqno, interval_cs))


def ihu(ae: int, rxcost: int, interval_cs: int, address: bytes) -> bytes:
    """IHU TLV (section 4.6.6): AE(1) + Reserved(1) + Rxcost(2) + Interval(2) + Address."""
    return tlv(TLV_IHU, struct.pack(">BxHH", ae, rxcost, interval_cs) + address)


def router_id(rid: bytes) -> bytes:
    """Router-Id TLV (section 4.6.7): Reserved(2, MUST be 0) + Router-Id(8).

    RFC 8966 spells the 10-octet body with a two-octet Reserved field
    ahead of the router-id (the pre-8966 shape, RFC 6126, was the bare
    8-octet id). lr's codec and BIRD both reject the short form, so a
    frame teaching routes must carry the Reserved octets or every
    Update after it is dropped for having no router-id.
    """
    assert len(rid) == 8, f"router-id must be 8 bytes, got {len(rid)}"
    return tlv(TLV_ROUTER_ID, b"\x00\x00" + rid)


def next_hop(ae: int, address: bytes) -> bytes:
    """Next Hop TLV (section 4.6.8): AE(1) + Reserved(1) + Address."""
    return tlv(TLV_NEXT_HOP, struct.pack(">Bx", ae) + address)


def update(ae: int, flags: int, plen: int, omitted: int,
           interval_cs: int, seqno: int, metric: int,
           prefix: bytes, src_prefix: bytes = b"", src_plen: int = 0) -> bytes:
    """Update TLV (section 4.6.9).

    Body: AE(1) + Flags(1) + Plen(1) + Omitted(1) + Interval(2) +
    Seqno(2) + Metric(2) + Prefix(ceil(Plen/8) - Omitted).
    """
    body = struct.pack(">BBBBHHH", ae, flags, plen, omitted,
                       interval_cs, seqno, metric) + prefix
    if src_plen > 0:
        # RFC 9079 Source Prefix sub-TLV (type 128, mandatory bit set).
        sub = bytes([128, len(src_prefix) + 1, src_plen]) + src_prefix
        body += sub
    return tlv(TLV_UPDATE, body)


def ack_req(opaque: int, interval_cs: int) -> bytes:
    """Acknowledgment Request TLV (section 4.6.3): Reserved(2) + Opaque(2) + Interval(2)."""
    return tlv(TLV_ACK_REQ, struct.pack(">xxHH", opaque, interval_cs))


def seqno_request(ae: int, plen: int, seqno: int, hop_count: int,
                   rid: bytes, prefix: bytes) -> bytes:
    """Seqno-Request TLV (section 4.6.11):
    AE(1) + Plen(1) + Seqno(2) + Hop Count(1) + Reserved(1) + Router-Id(8) + Prefix.
    """
    assert len(rid) == 8, f"router-id must be 8 bytes, got {len(rid)}"
    body = struct.pack(">BBHBB", ae, plen, seqno, hop_count, 0) + rid + prefix
    return tlv(TLV_SEQNO_REQUEST, body)


def frame(tlvs: list[bytes]) -> bytes:
    """A Babel frame (RFC 8966 section 4.2): magic(1) + version(1) + body-length(2, BE) + body.

    The 4-byte header is mandatory - the daemon's codec rejects packets
    without it (`ParseError::invalid(0, "babel.header.magic")`).
    """
    body = b"".join(tlvs)
    assert len(body) <= 0xFFFF, f"babel body too long: {len(body)}"
    return bytes([0x2A, 0x02]) + struct.pack(">H", len(body)) + body


def parse_prefix_hex(s: str) -> bytes:
    """Parse a hex string like 'fd000286011e0006' into raw bytes."""
    s = s.replace(":", "").replace(" ", "")
    if len(s) % 2 != 0:
        raise SystemExit(f"prefix hex must have even length: {s!r}")
    return bytes.fromhex(s)


def parse_rid_hex(s: str) -> bytes:
    """Parse an 8-byte router-id hex string like '00000000ac170a61'."""
    b = parse_prefix_hex(s)
    if len(b) != 8:
        raise SystemExit(f"router-id must be 8 bytes (16 hex chars), got {len(b)}")
    return b


def cmd_teach(args: list[str]) -> bytes:
    """teach <rid-hex> <ae> <plen> <prefix-hex> <seqno> <metric>

    The IHU is the wildcard form (RFC 8966 section 4.6.6, AE 0): a Babel
    speaker addresses its IHUs per neighbour on a shared medium, and a
    receiver drops an IHU naming any address other than its own - an
    IHU addressed to the all-zeros address is "for someone else" to
    every implementation (babeld's AE_WILDCARD gate, BIRD's
    babel_read_ihu, lr's destination gate). The wildcard applies to
    the link as a whole, which is what a single-neighbour lab wants.

    The frame carries no Next Hop TLV: RFC 8966 section 3.5.3 makes the
    announcer's source address the next hop of last resort, so the
    Update installs via the datagram sender without either side
    needing to know the addresses up front.
    """
    if len(args) != 6:
        raise SystemExit("teach needs: <rid-hex> <ae> <plen> <prefix-hex> <seqno> <metric>")
    rid = parse_rid_hex(args[0])
    ae = int(args[1])
    plen = int(args[2])
    prefix = parse_prefix_hex(args[3])
    seqno = int(args[4])
    metric = int(args[5])
    return frame([
        hello(1, 100),                      # 1 s Hello interval
        ihu(0, 96, 300, b""),               # wildcard IHU: rxcost 96, 3 s
        router_id(rid),
        update(ae, 0, plen, 0, 300, seqno, metric, prefix),
    ])


def cmd_retract_wildcard(args: list[str]) -> bytes:
    """retract-wildcard - AE 0, metric 0xFFFF (RFC 8966 section 4.6.9)."""
    if args:
        raise SystemExit("retract-wildcard takes no arguments")
    return frame([
        update(0, 0, 0, 0, 0, 0, 0xFFFF, b""),
    ])


def cmd_retract_prefix(args: list[str]) -> bytes:
    """retract-prefix <ae> <plen> <prefix-hex> - per-prefix retraction."""
    if len(args) != 3:
        raise SystemExit("retract-prefix needs: <ae> <plen> <prefix-hex>")
    ae = int(args[0])
    plen = int(args[1])
    prefix = parse_prefix_hex(args[2])
    return frame([
        update(ae, 0, plen, 0, 0, 0, 0xFFFF, prefix),
    ])


def cmd_ackreq(args: list[str]) -> bytes:
    """ackreq <opaque> <interval-cs> - an Acknowledgment Request.

    The frame is a full neighbour frame (Hello + wildcard IHU) so the
    daemon's reception path sees the same shape a real peer sends;
    the AckReq TLV rides behind them (section 4.6.3: the receiver MUST answer
    with an Acknowledgment TLV before the interval elapses).
    """
    if len(args) != 2:
        raise SystemExit("ackreq needs: <opaque> <interval-cs>")
    opaque = int(args[0])
    interval_cs = int(args[1])
    return frame([
        hello(1, 100),
        ihu(0, 96, 300, b""),
        ack_req(opaque, interval_cs),
    ])


def cmd_seqno_request(args: list[str]) -> bytes:
    """seqno-request <rid-hex> <ae> <plen> <prefix-hex> <seqno> <hop-count>

    A Seqno Request naming a foreign router-id (section 4.6.11) - the
    stimulus for the receiver's section 3.8.1.2 decision: answer from a
    satisfying route, or forward along a route it holds with the hop
    count decremented.
    """
    if len(args) != 6:
        raise SystemExit(
            "seqno-request needs: <rid-hex> <ae> <plen> <prefix-hex> <seqno> <hop-count>")
    rid = parse_rid_hex(args[0])
    ae = int(args[1])
    plen = int(args[2])
    prefix = parse_prefix_hex(args[3])
    seqno = int(args[4])
    hop_count = int(args[5])
    return frame([
        hello(1, 100),
        seqno_request(ae, plen, seqno, hop_count, rid, prefix),
    ])


def cmd_compression_poison(args: list[str]) -> bytes:
    """compression-poison <rid-hex> <seed-ae>

    A neighbour frame pairing an Update of an AE the receiver skips
    (AE 3, link-local IPv6, or an unknown AE) carrying the Prefix flag
    with an AE 2 Update whose Omitted > 0 - the stimulus for RFC 8966
    section 4.5.2's "same address encoding" rule. The skipped AE's Update
    must not seed the v6 default prefix, so the compressed AE 2 Update
    fails to expand and installs nothing; pre-fix, the expansion
    glued the seed's leading octets onto the compressed Update's
    in-band octets and installed a prefix the peer never announced
    (fd10:2:8601:1e00::/64 here).
    """
    if len(args) != 2:
        raise SystemExit("compression-poison needs: <rid-hex> <seed-ae>")
    rid = parse_rid_hex(args[0])
    seed_ae = int(args[1])
    return frame([
        hello(1, 100),
        ihu(0, 96, 300, b""),
        router_id(rid),
        # The seed: fd10:127:286:6::/64-shaped octets under a skipped AE,
        # with the Prefix flag (0x80) that would save them as the AE's
        # default prefix.
        update(seed_ae, 0x80, 64, 0, 300, 5, 100,
               bytes.fromhex("fd10012702860006")),
        # The compressed follow-up: an AE 2 /64 omitting the first two
        # octets - legal only against a v6 default prefix the same
        # packet saved (section 4.5.2).
        update(2, 0, 64, 2, 300, 6, 100, bytes.fromhex("000286011e00")),
    ])


COMMANDS = {
    "teach": cmd_teach,
    "retract-wildcard": cmd_retract_wildcard,
    "retract-prefix": cmd_retract_prefix,
    "ackreq": cmd_ackreq,
    "seqno-request": cmd_seqno_request,
    "compression-poison": cmd_compression_poison,
}


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        print(__doc__, file=sys.stderr)
        return 2
    cmd = sys.argv[1]
    body = COMMANDS[cmd](sys.argv[2:])
    # Write raw bytes to stdout.
    sys.stdout.buffer.write(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
