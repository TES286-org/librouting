//! RFC 7166 authentication trailer for OSPFv3.
//!
//! OSPFv3 removed the authentication fields from the header (they were
//! replaced by the Instance ID). RFC 7166 re-introduces authentication
//! by appending a trailer to every OSPFv3 packet, carried after the
//! body (and after the optional LLS data block) and NOT covered by the
//! OSPF checksum.
//!
//! # Wire format (RFC 7166 section 4.1)
//!
//! ```text
//!  OSPFv3 header (16 bytes, RFC 5340 section A.3.1)
//!    byte 14 carries the Instance ID - the v3 header has no
//!    authentication fields of its own (that is the gap RFC 7166
//!    fills with the trailer below)
//!  OSPFv3 body
//!  [optional LLS data block]
//!  Authentication trailer (16-octet fixed header + digest):
//!    +0   Authentication Type   (u16, big-endian)   - 1 = HMAC
//!    +2   Auth Data Len         (u16, big-endian)   - length of the
//!                                                      ENTIRE trailer,
//!                                                      fixed header
//!                                                      included (16 + L)
//!    +4   Reserved              (u16)               - 0
//!    +6   Security Association ID (u16)             - 16-bit SA ID
//!    +8   Cryptographic Sequence Number (u64, big-endian)
//!   +16   Authentication Data   (L octets)
//! ```
//!
//! # MAC computation (RFC 7166 section 4.5)
//!
//! ```text
//! Ks = K || OSPFv3 Cryptographic Protocol ID (2 octets, value 1)
//! Ko = Ks padded/truncated to L octets (longer keys are hashed)
//! Apad = IPv6 source address (16 octets) || 0x878FE1F3 repeated
//!        ((L - 16) / 4) times
//! First-Hash  = H(Ko XOR Ipad || (OSPFv3 Packet + LLS data block +
//!                                 Authentication Trailer filled with Apad))
//! Second-Hash = H(Ko XOR Opad || First-Hash)
//! ```
//!
//! The OSPFv3 header checksum is not calculated when the Authentication
//! Trailer is used (RFC 7166 section 4.2), so the checksum field is zeroed in
//! the MAC input. The IPv6 source address is embedded in Apad (section 2.3) -
//! there is no separate IPv6 pseudo-header.

use core::fmt;

use crate::auth::crypto::CryptoAlgorithm;

/// Fixed Authentication Trailer header: Auth Type(2) + Auth Data Len(2)
/// + Reserved(2) + SA ID(2) + Crypto Seq(8) = 16 octets.
const V3_TRAILER_HEADER: usize = 16;
/// Authentication Type value for HMAC cryptographic authentication
/// (RFC 7166 section 4.1).
pub const V3_AUTH_TYPE_HMAC: u16 = 1;
/// OSPFv3 Cryptographic Protocol ID appended to the key (RFC 7166 section 4.4).
const OSPFV3_CRYPTO_PROTOCOL_ID: u16 = 1;

/// The Apad value (RFC 7166 section 4.5): the IPv6 source address (16 octets)
/// followed by `0x878FE1F3` repeated `(L - 16) / 4` times - always L
/// octets. It fills the Authentication Data field while the MAC is
/// computed.
fn apad(source_v6: [u8; 16], digest_len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(digest_len);
    v.extend_from_slice(&source_v6);
    for _ in 0..(digest_len - 16) / 4 {
        v.extend_from_slice(&0x878f_e1f3u32.to_be_bytes());
    }
    v
}

/// OSPFv3 authentication configuration (RFC 7166).
///
/// The trailer uses a 64-bit cryptographic sequence number and a 16-bit
/// Security Association ID; the MAC algorithm set is the same as
/// RFC 5709.
#[derive(Debug, Clone)]
pub struct V3Auth {
    /// Security Association ID (RFC 7166 section 4.1, 16 bits). Identifies the
    /// key the receiver should use to verify the digest.
    pub sa_id: u16,
    /// Shared secret.
    pub key: Vec<u8>,
    /// MAC algorithm (HMAC-SHA-1 or HMAC-SHA-256).
    pub algorithm: CryptoAlgorithm,
    /// Monotonic 64-bit cryptographic sequence number.
    pub crypto_seq: u64,
    /// IPv6 source address of the OSPFv3 packets; embedded in Apad so
    /// the source is protected by the digest (RFC 7166 section 2.3).
    pub source_v6: [u8; 16],
    /// Last sequence number recorded per sending neighbor and packet
    /// type (anti-replay, RFC 7166 section 4.6: the packet is dropped when
    /// its sequence number is less than **or equal to** the last
    /// accepted "OSPFv3 packet of the same OSPFv3 type" from that
    /// neighbor, so both the neighbor identity and the type key the
    /// record). [`V3Auth::verify`] records under the configured
    /// `source_v6`; [`V3Auth::verify_with_source`] under the received
    /// packet's source.
    peer_seqs: std::collections::HashMap<V3ReplayKey, u64>,
}

/// The per-neighbor, per-packet-type replay record key (RFC 7166
/// section 4.6).
type V3ReplayKey = ([u8; 16], u8);

impl V3Auth {
    /// Create a new v3 auth instance with HMAC-SHA-256 (the recommended
    /// default per RFC 5709 section 3).
    pub fn new(sa_id: u16, key: Vec<u8>) -> Self {
        Self {
            sa_id,
            key,
            algorithm: CryptoAlgorithm::HmacSha256,
            crypto_seq: 0,
            source_v6: [0u8; 16],
            peer_seqs: std::collections::HashMap::new(),
        }
    }

    /// RFC 7166 section 4.6's anti-replay record is per sending neighbor;
    /// the RFC 2328 section D.5.3 reset rule the v3 model inherits applies to
    /// it the same way - the record is "set to zero whenever the
    /// neighbor's state transitions to 'Down'". The record lives in
    /// this shared table (keyed by the sender's IPv6 source and the
    /// OSPFv3 packet type) rather than in a per-neighbor struct a
    /// Down transition would discard, so the reset is an explicit
    /// call from the driver when the neighbor dies.
    pub fn forget_peer(&mut self, src: [u8; 16]) {
        self.peer_seqs.retain(|(s, _), _| *s != src);
    }

    /// Use HMAC-SHA-1 instead of the default SHA-256.
    pub fn with_sha1(mut self) -> Self {
        self.algorithm = CryptoAlgorithm::HmacSha1;
        self
    }

    /// Set the IPv6 source address that will be protected via Apad.
    pub fn with_source(mut self, source: [u8; 16]) -> Self {
        self.source_v6 = source;
        self
    }

    /// Advance the cryptographic sequence number for the next packet.
    pub fn advance_seq(&mut self) {
        self.crypto_seq = self.crypto_seq.wrapping_add(1);
    }

    /// Carry the runtime sequence state of a superseded instance
    /// across a rebuild. RFC 7166 section 4.6 drops a packet whose sequence
    /// number is not greater than the last one accepted from that
    /// neighbour for that packet type - the record is keyed by
    /// neighbour and type, not by the Security Association, so a
    /// configuration change that rebuilds the instance (a new
    /// algorithm, secret or SA ID) must not restart the sending
    /// sequence or the per-neighbour records: peers keep their
    /// records across the change and would discard the new
    /// instance's packets as replays. The sending sequence takes the
    /// larger of the two values; each recorded sequence keeps the
    /// larger of the two.
    pub fn carry_sequence_state_from(&mut self, previous: &V3Auth) {
        self.crypto_seq = self.crypto_seq.max(previous.crypto_seq);
        for (key, seq) in &previous.peer_seqs {
            let recorded = self.peer_seqs.entry(*key).or_insert(0);
            *recorded = (*recorded).max(*seq);
        }
    }

    /// The trailer length this configuration produces: the 16-octet
    /// fixed header plus the digest. The Auth Data Len field carries
    /// exactly this value (RFC 7166 section 4.1: "the length of the
    /// Authentication Trailer (AT), including both the 16-octet fixed
    /// header and the variable-length message digest").
    pub fn trailer_len(&self) -> usize {
        V3_TRAILER_HEADER + self.algorithm.digest_len()
    }

    /// Build the authentication trailer for an OSPFv3 packet (RFC 7166
    /// section 4.3).
    ///
    /// `packet` is the full OSPFv3 packet (header + body) as it will
    /// appear on the wire - the checksum field is zeroed for the MAC
    /// input (RFC 7166 section 4.2 omits the header checksum when the AT is
    /// used). `lls` is the optional Link-Local Signaling data block
    /// (RFC 5613), or an empty slice when none is present.
    ///
    /// The Apad that fills the digest slot during the MAC computation
    /// is built from [`V3Auth::source_v6`] (see [`apad`]). A daemon
    /// that sends from a per-interface link-local source can either
    /// build one [`V3Auth`] per interface (the builder pattern's
    /// [`V3Auth::with_source`] sets the field at construction time) or
    /// share one daemon-wide instance and pass the source explicitly
    /// via [`V3Auth::sign_trailer_with_source`].
    pub fn sign_trailer(&self, packet: &[u8], lls: &[u8]) -> Vec<u8> {
        let l = self.algorithm.digest_len();
        let mut trailer_with_apad = Vec::with_capacity(self.trailer_len());
        trailer_with_apad.extend_from_slice(&V3_AUTH_TYPE_HMAC.to_be_bytes());
        trailer_with_apad.extend_from_slice(&(self.trailer_len() as u16).to_be_bytes());
        trailer_with_apad.extend_from_slice(&0u16.to_be_bytes()); // Reserved
        trailer_with_apad.extend_from_slice(&self.sa_id.to_be_bytes());
        trailer_with_apad.extend_from_slice(&self.crypto_seq.to_be_bytes());
        trailer_with_apad.extend_from_slice(&apad(self.source_v6, l));

        let digest = self.compute_mac(packet, lls, &trailer_with_apad);

        let mut trailer = trailer_with_apad;
        trailer.truncate(V3_TRAILER_HEADER);
        trailer.extend_from_slice(&digest);
        trailer
    }

    /// Same as [`V3Auth::sign_trailer`] but with the IPv6 source
    /// address (the one embedded in Apad, RFC 7166 section 4.5) passed
    /// explicitly - a daemon that shares one [`V3Auth`] across
    /// multiple interfaces (each with its own link-local source) can
    /// stamp the per-interface source on every call instead of
    /// keeping a separate [`V3Auth`] per interface.
    ///
    /// Like [`V3Auth::sign_trailer`] this method takes `&self` and
    /// does not advance the cryptographic sequence number - the
    /// caller is responsible for calling [`V3Auth::advance_seq`] (a
    /// `&mut self` operation) between packets so the next trailer
    /// carries a strictly larger `crypto_seq` (RFC 7166 section 4.6 anti-
    /// replay). The `source_v6` field of `self` is left untouched so
    /// the next call with a different interface's source sees the
    /// same instance state (only the per-packet Apad differs).
    pub fn sign_trailer_with_source(
        &self,
        packet: &[u8],
        lls: &[u8],
        source_v6: [u8; 16],
    ) -> Vec<u8> {
        let l = self.algorithm.digest_len();
        let mut trailer_with_apad = Vec::with_capacity(self.trailer_len());
        trailer_with_apad.extend_from_slice(&V3_AUTH_TYPE_HMAC.to_be_bytes());
        trailer_with_apad.extend_from_slice(&(self.trailer_len() as u16).to_be_bytes());
        trailer_with_apad.extend_from_slice(&0u16.to_be_bytes()); // Reserved
        trailer_with_apad.extend_from_slice(&self.sa_id.to_be_bytes());
        trailer_with_apad.extend_from_slice(&self.crypto_seq.to_be_bytes());
        trailer_with_apad.extend_from_slice(&apad(source_v6, l));

        let digest = self.compute_mac(packet, lls, &trailer_with_apad);

        let mut trailer = trailer_with_apad;
        trailer.truncate(V3_TRAILER_HEADER);
        trailer.extend_from_slice(&digest);
        trailer
    }

    /// Compute the MAC (RFC 7166 section 4.5): the First-Hash runs over the
    /// OSPFv3 packet (checksum zeroed) + the LLS data block + the
    /// Authentication Trailer filled with Apad.
    fn compute_mac(&self, packet: &[u8], lls: &[u8], trailer_with_apad: &[u8]) -> Vec<u8> {
        let l = self.algorithm.digest_len();
        // Ks = K || OSPFv3 Cryptographic Protocol ID (section 4.4).
        let mut ks = self.key.clone();
        ks.extend_from_slice(&OSPFV3_CRYPTO_PROTOCOL_ID.to_be_bytes());
        // Ko: always L octets (section 4.5 (1)). Longer keys are folded through
        // the hash; shorter keys are zero-padded.
        let mut ko = vec![0u8; l];
        if ks.len() > l {
            let digest = self.algorithm.hash(&ks);
            ko.copy_from_slice(&digest[..l]);
        } else {
            ko[..ks.len()].copy_from_slice(&ks);
        }

        // Zero the OSPFv3 header checksum (offset 12..14) - the checksum
        // is omitted when the AT is used (section 4.2).
        let mut buf = packet.to_vec();
        if buf.len() >= 14 {
            buf[12] = 0;
            buf[13] = 0;
        }
        buf.extend_from_slice(lls);
        buf.extend_from_slice(trailer_with_apad);

        self.algorithm.hmac(&ko, &buf)
    }

    /// Verify a received OSPFv3 packet's authentication trailer. Returns
    /// `true` when the Authentication Type, SA ID and MAC match and the
    /// sequence number is strictly greater than the last-seen value
    /// (anti-replay, RFC 7166 section 4.6).
    ///
    /// `packet` is the OSPFv3 packet (header + body, without the
    /// trailer); `lls` the optional LLS data block; `trailer` the
    /// appended authentication trailer.
    ///
    /// The single-neighbor spelling: the replay record keys on the
    /// configured `source_v6` and the packet's type. Use
    /// [`V3Auth::verify_with_source`] when one instance serves
    /// several neighbors.
    pub fn verify(&mut self, packet: &[u8], lls: &[u8], trailer: &[u8]) -> bool {
        self.verify_with_source(packet, lls, trailer, self.source_v6)
    }

    /// The per-sending-neighbor spelling of [`V3Auth::verify`]: the
    /// IPv6 source address (the one embedded in Apad, RFC 7166 section 4.5)
    /// is passed explicitly as the *received packet's* source (the
    /// peer's link-local) - a daemon sharing one [`V3Auth`] across a
    /// multi-access segment keys each neighbor's replay record by its
    /// own source address.
    ///
    /// The anti-replay record keys on `(source, packet type)`
    /// (RFC 7166 section 4.6: a packet is dropped when its sequence number is
    /// less than **or equal to** the last accepted OSPFv3 packet "of
    /// the same OSPFv3 packet type" from that neighbor). Like
    /// [`V3Auth::verify`] this method takes `&mut self` because it
    /// advances the neighbor's record on success. The `source_v6`
    /// field of `self` is left untouched so a subsequent sign call
    /// still sees the daemon's configured source.
    pub fn verify_with_source(
        &mut self,
        packet: &[u8],
        lls: &[u8],
        trailer: &[u8],
        source_v6: [u8; 16],
    ) -> bool {
        if trailer.len() < V3_TRAILER_HEADER {
            return false;
        }
        let auth_type = u16::from_be_bytes([trailer[0], trailer[1]]);
        if auth_type != V3_AUTH_TYPE_HMAC {
            return false;
        }
        let auth_data_len = u16::from_be_bytes([trailer[2], trailer[3]]) as usize;
        if auth_data_len != trailer.len() || auth_data_len != self.trailer_len() {
            return false;
        }
        let sa_id = u16::from_be_bytes([trailer[6], trailer[7]]);
        if sa_id != self.sa_id {
            return false;
        }
        // The OSPFv3 packet type (RFC 5340 section A.3.1, header byte 1)
        // keys the replay record together with the source.
        if packet.len() < 2 {
            return false;
        }
        let packet_type = packet[1];
        let peer_seq = u64::from_be_bytes([
            trailer[8],
            trailer[9],
            trailer[10],
            trailer[11],
            trailer[12],
            trailer[13],
            trailer[14],
            trailer[15],
        ]);
        // Anti-replay per RFC 7166 section 4.6: the 64-bit sequence number
        // "MUST be greater than the sequence number in the last
        // accepted OSPFv3 packet of the same OSPFv3 packet type from
        // the sending OSPFv3 neighbor" - OSPFv3 is deliberately
        // STRICTER than the OSPFv2 rule (RFC 2328 section D.5.3(2) discards
        // only strictly-lower values, so a byte-identical v2
        // retransmission verifies). The v3 sender increments the
        // sequence for every packet it sends, so equality is a replay
        // here. The first packet of a (neighbor, type) pair (including
        // a seq-0 one) bootstraps its record.
        let key = (source_v6, packet_type);
        if let Some(last) = self.peer_seqs.get(&key) {
            if peer_seq <= *last {
                return false;
            }
        }

        let l = self.algorithm.digest_len();
        let mut trailer_with_apad = trailer.to_vec();
        trailer_with_apad.truncate(V3_TRAILER_HEADER);
        trailer_with_apad.extend_from_slice(&apad(source_v6, l));
        let expected_mac = self.compute_mac(packet, lls, &trailer_with_apad);
        let received_mac = &trailer[V3_TRAILER_HEADER..];
        // Constant-time digest comparison, same rationale as the v2
        // path: the answer must not leak how many octets matched.
        if !lr_core::util::ct::constant_time_eq(received_mac, &expected_mac) {
            return false;
        }
        self.peer_seqs.insert(key, peer_seq);
        true
    }
}

impl PartialEq for V3Auth {
    fn eq(&self, other: &Self) -> bool {
        self.sa_id == other.sa_id
            && self.key == other.key
            && self.algorithm == other.algorithm
            && self.crypto_seq == other.crypto_seq
            && self.source_v6 == other.source_v6
    }
}

impl Eq for V3Auth {}

impl fmt::Display for V3Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ospfv3-auth(sa={}, {}, seq={})",
            self.sa_id, self.algorithm, self.crypto_seq
        )
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn carry_sequence_state_from_keeps_the_sending_sequence_and_records() {
        // RFC 7166 section 4.6: the replay record is keyed by neighbour and
        // packet type, not by the Security Association - a rebuild
        // (new SA ID, secret or algorithm) must carry the sequence
        // state or peers discard the new packets as replays.
        let mut previous = V3Auth::new(1, b"old".to_vec());
        previous.crypto_seq = 9_000_000_000;
        previous.peer_seqs.insert(
            ([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 1),
            800,
        );
        previous.peer_seqs.insert(
            ([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], 4),
            90,
        );
        let mut fresh = V3Auth::new(2, b"new".to_vec()).with_sha1();
        fresh.carry_sequence_state_from(&previous);
        assert_eq!(fresh.crypto_seq, 9_000_000_000);
        assert_eq!(fresh.algorithm, CryptoAlgorithm::HmacSha1);
        assert_eq!(
            fresh.sa_id, 2,
            "the SA identity comes from the fresh instance"
        );
        assert_eq!(
            fresh
                .peer_seqs
                .get(&([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 1)),
            Some(&800)
        );
        assert_eq!(
            fresh
                .peer_seqs
                .get(&([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], 4)),
            Some(&90)
        );
    }
    use super::*;

    fn make_v3_packet() -> Vec<u8> {
        make_v3_packet_of_type(1)
    }

    /// A minimal 24-byte OSPFv3 header of the given packet type
    /// (1 Hello, 4 LS Update, ...) with no body.
    fn make_v3_packet_of_type(kind: u8) -> Vec<u8> {
        let mut h = vec![0u8; 24];
        h[0] = 3; // version 3
        h[1] = kind;
        h[2..4].copy_from_slice(&24u16.to_be_bytes()); // length
        h[4..8].copy_from_slice(&1u32.to_be_bytes()); // router id
        h[8..12].copy_from_slice(&0u32.to_be_bytes()); // area id
        h[12..14].copy_from_slice(&0u16.to_be_bytes()); // checksum (zeroed)
        h[14..16].copy_from_slice(&0u16.to_be_bytes()); // instance id
        h
    }

    fn src() -> [u8; 16] {
        [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    }

    #[test]
    fn sha256_trailer_length() {
        let auth = V3Auth::new(1, b"key".to_vec());
        // 16 fixed header + 32 digest = 48
        assert_eq!(auth.trailer_len(), 48);
    }

    #[test]
    fn sha1_trailer_length() {
        let auth = V3Auth::new(1, b"key".to_vec()).with_sha1();
        // 16 fixed header + 20 digest = 36
        assert_eq!(auth.trailer_len(), 36);
    }

    #[test]
    fn trailer_layout_matches_rfc7166() {
        // RFC 7166 section 4.1 (Figure 3): Authentication Type(2) | Auth Data
        // Len(2) | Reserved(2) | SA ID(2) | Crypto Seq(8) | Auth Data,
        // with Auth Data Len = the ENTIRE trailer length (16 + digest).
        let auth = V3Auth::new(7, b"key".to_vec()).with_source(src());
        let packet = make_v3_packet();
        let trailer = auth.sign_trailer(&packet, &[]);
        assert_eq!(
            &trailer[0..2],
            &1u16.to_be_bytes(),
            "Authentication Type = 1"
        );
        assert_eq!(
            &trailer[2..4],
            &(auth.trailer_len() as u16).to_be_bytes(),
            "Auth Data Len covers the entire trailer"
        );
        assert_eq!(&trailer[4..6], &[0, 0], "Reserved");
        assert_eq!(&trailer[6..8], &7u16.to_be_bytes(), "SA ID (16-bit)");
        assert_eq!(&trailer[8..16], &0u64.to_be_bytes(), "Crypto Seq");
        assert_eq!(trailer.len(), 16 + 32, "SHA-256 digest appended");
    }

    #[test]
    fn sign_and_verify_roundtrip_sha256() {
        let auth = V3Auth::new(1, b"shared-secret".to_vec()).with_source(src());
        let packet = make_v3_packet();
        let trailer = auth.sign_trailer(&packet, &[]);
        assert_eq!(trailer.len(), 48);

        let mut verifier = V3Auth::new(1, b"shared-secret".to_vec()).with_source(src());
        assert!(verifier.verify(&packet, &[], &trailer), "MAC must verify");
    }

    #[test]
    fn forget_peer_clears_the_replay_record() {
        // RFC 7166 section 4.6's record is per sending neighbor; the RFC
        // 2328 section D.5.3 reset rule the v3 model inherits clears it when
        // the neighbor's state transitions to "Down". The 64-bit v3
        // sequence never rolls in practice, but a restarted peer
        // (sequence from its own clock) lands in the same spot: every
        // fresh packet compares below or equal to the stale record
        // until the record resets with the adjacency.
        let key = b"shared-secret".to_vec();
        let a = src();
        let b = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let mut high = V3Auth::new(1, key.clone());
        high.crypto_seq = 1_000;
        let mut rolled = V3Auth::new(1, key.clone());
        rolled.crypto_seq = 0;
        let mut verifier = V3Auth::new(1, key.clone());
        let packet = make_v3_packet();

        // A high-sequence packet from source a is accepted and
        // recorded; the rolled one (0 <= 1000) reads as a replay.
        let t_high = high.sign_trailer_with_source(&packet, &[], a);
        assert!(verifier.verify_with_source(&packet, &[], &t_high, a));
        let t_rolled = rolled.sign_trailer_with_source(&packet, &[], a);
        assert!(!verifier.verify_with_source(&packet, &[], &t_rolled, a));

        // The neighbor went Down and back up: the record resets and
        // the rolled packet bootstraps a fresh one.
        verifier.forget_peer(a);
        assert!(verifier.verify_with_source(&packet, &[], &t_rolled, a));

        // Another peer's record is untouched by a's reset: source b
        // keeps its recorded 1000, so a lower sequence from b is
        // still a replay.
        let t_b = high.sign_trailer_with_source(&packet, &[], b);
        assert!(verifier.verify_with_source(&packet, &[], &t_b, b));
        verifier.forget_peer(a);
        let t_b_low = rolled.sign_trailer_with_source(&packet, &[], b);
        assert!(!verifier.verify_with_source(&packet, &[], &t_b_low, b));
    }

    #[test]
    fn sign_and_verify_roundtrip_sha1() {
        let auth = V3Auth::new(1, b"key".to_vec())
            .with_sha1()
            .with_source(src());
        let packet = make_v3_packet();
        let trailer = auth.sign_trailer(&packet, &[]);
        let mut verifier = V3Auth::new(1, b"key".to_vec())
            .with_sha1()
            .with_source(src());
        assert!(verifier.verify(&packet, &[], &trailer));
    }

    #[test]
    fn wrong_key_rejected() {
        let auth = V3Auth::new(1, b"correct".to_vec()).with_source(src());
        let packet = make_v3_packet();
        let trailer = auth.sign_trailer(&packet, &[]);
        let mut verifier = V3Auth::new(1, b"wrong".to_vec()).with_source(src());
        assert!(!verifier.verify(&packet, &[], &trailer));
    }

    #[test]
    fn replay_attack_rejected() {
        // RFC 7166 section 4.6: the sequence number "MUST be greater than the
        // sequence number in the last accepted OSPFv3 packet of the
        // same OSPFv3 packet type" - so both a lower AND an equal
        // sequence are replays (the v3 sender increments on every
        // packet it sends, unlike the v2 sender's non-decreasing rule).
        let mut auth = V3Auth::new(1, b"key".to_vec()).with_source(src());
        auth.crypto_seq = 1000;
        let packet = make_v3_packet();
        let trailer = auth.sign_trailer(&packet, &[]);

        let mut verifier = V3Auth::new(1, b"key".to_vec()).with_source(src());
        assert!(
            verifier.verify(&packet, &[], &trailer),
            "first packet accepted"
        );
        assert!(
            !verifier.verify(&packet, &[], &trailer),
            "equal-sequence replay must be discarded (RFC 7166 section 4.6)"
        );

        let mut old = V3Auth::new(1, b"key".to_vec()).with_source(src());
        old.crypto_seq = 500;
        let old_trailer = old.sign_trailer(&packet, &[]);
        assert!(
            !verifier.verify(&packet, &[], &old_trailer),
            "replayed older packet must be discarded"
        );
    }

    #[test]
    fn replay_records_are_per_neighbor_and_packet_type() {
        // RFC 7166 section 4.6: the sequence number must be greater than the
        // last accepted "OSPFv3 packet of the same OSPFv3 type" from
        // that neighbor - so a shared V3Auth on a multi-access
        // segment keeps one record per (source, packet type), and
        // out-of-order arrival between types (RFC 4222
        // prioritisation) never trips the check.
        let peer_a = src();
        let peer_b = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

        // Neighbor A sends a Hello with sequence 5.
        let mut a = V3Auth::new(1, b"key".to_vec()).with_source(peer_a);
        a.crypto_seq = 5;
        let hello = make_v3_packet();
        let trailer = a.sign_trailer(&hello, &[]);

        let mut verifier = V3Auth::new(1, b"key".to_vec());
        assert!(
            verifier.verify_with_source(&hello, &[], &trailer, peer_a),
            "neighbor A's Hello accepted"
        );
        // The same sequence from neighbor B is not A's replay: B
        // keeps its own record.
        let mut b = V3Auth::new(1, b"key".to_vec()).with_source(peer_b);
        b.crypto_seq = 5;
        let trailer_b = b.sign_trailer(&hello, &[]);
        assert!(
            verifier.verify_with_source(&hello, &[], &trailer_b, peer_b),
            "neighbor B's same-sequence Hello is not a replay of A's"
        );
        // Neighbor A sends an LS Update with the same sequence 5 -
        // a different packet type, so a different record.
        let mut a4 = V3Auth::new(1, b"key".to_vec()).with_source(peer_a);
        a4.crypto_seq = 5;
        let lsu = make_v3_packet_of_type(4);
        let trailer_lsu = a4.sign_trailer(&lsu, &[]);
        assert!(
            verifier.verify_with_source(&lsu, &[], &trailer_lsu, peer_a),
            "a different packet type keeps its own sequence record"
        );
        // An equal-sequence Hello from neighbor A is a replay.
        assert!(
            !verifier.verify_with_source(&hello, &[], &trailer, peer_a),
            "equal-sequence Hello from neighbor A is a replay"
        );
        // A lower-sequence Hello from neighbor B is a replay of B's.
        let mut b4 = V3Auth::new(1, b"key".to_vec()).with_source(peer_b);
        b4.crypto_seq = 4;
        let trailer_b4 = b4.sign_trailer(&hello, &[]);
        assert!(
            !verifier.verify_with_source(&hello, &[], &trailer_b4, peer_b),
            "lower-sequence Hello from neighbor B is a replay"
        );
    }

    #[test]
    fn seq_zero_replay_hole_closed() {
        // A first packet with seq 0 bootstraps; a replayed seq-0 packet
        // is rejected - RFC 7166 section 4.6 requires strictly greater.
        let auth = V3Auth::new(1, b"key".to_vec()).with_source(src());
        let packet = make_v3_packet();
        let trailer = auth.sign_trailer(&packet, &[]);

        let mut verifier = V3Auth::new(1, b"key".to_vec()).with_source(src());
        assert!(
            verifier.verify(&packet, &[], &trailer),
            "first seq-0 accepted"
        );
        assert!(
            !verifier.verify(&packet, &[], &trailer),
            "replayed seq-0 must be rejected"
        );
    }

    #[test]
    fn wrong_sa_id_rejected() {
        let auth = V3Auth::new(1, b"key".to_vec()).with_source(src());
        let packet = make_v3_packet();
        let trailer = auth.sign_trailer(&packet, &[]);
        let mut verifier = V3Auth::new(2, b"key".to_vec()).with_source(src());
        assert!(!verifier.verify(&packet, &[], &trailer));
    }

    #[test]
    fn source_address_protected_via_apad() {
        // RFC 7166 section 2.3/section 4.5: the IPv6 source address is embedded
        // in Apad, so a different source must fail the digest - with no
        // separate pseudo-header involved.
        let src_a = src();
        let mut src_b = src();
        src_b[15] = 9;
        let auth = V3Auth::new(1, b"key".to_vec()).with_source(src_a);
        let packet = make_v3_packet();
        let trailer = auth.sign_trailer(&packet, &[]);

        let mut verifier = V3Auth::new(1, b"key".to_vec()).with_source(src_a);
        assert!(
            verifier.verify(&packet, &[], &trailer),
            "same source verifies"
        );

        let mut verifier2 = V3Auth::new(1, b"key".to_vec()).with_source(src_b);
        assert!(
            !verifier2.verify(&packet, &[], &trailer),
            "different source must fail"
        );
    }

    #[test]
    fn lls_data_block_is_covered() {
        // RFC 7166 section 4.5: the LLS data block is included in the digest.
        let auth = V3Auth::new(1, b"key".to_vec()).with_source(src());
        let packet = make_v3_packet();
        let lls = vec![0x00, 0x02, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF];
        let trailer = auth.sign_trailer(&packet, &lls);
        let mut verifier = V3Auth::new(1, b"key".to_vec()).with_source(src());
        assert!(
            verifier.verify(&packet, &lls, &trailer),
            "same LLS block verifies"
        );
        let mut verifier2 = V3Auth::new(1, b"key".to_vec()).with_source(src());
        assert!(
            !verifier2.verify(&packet, &[], &trailer),
            "missing LLS block must fail"
        );
    }

    #[test]
    fn algorithm_mismatch_rejected() {
        let auth = V3Auth::new(1, b"key".to_vec()).with_source(src()); // SHA-256
        let packet = make_v3_packet();
        let trailer = auth.sign_trailer(&packet, &[]);
        let mut verifier = V3Auth::new(1, b"key".to_vec())
            .with_sha1()
            .with_source(src());
        assert!(!verifier.verify(&packet, &[], &trailer));
    }

    #[test]
    fn malformed_trailer_rejected() {
        let mut verifier = V3Auth::new(1, b"key".to_vec()).with_source(src());
        assert!(!verifier.verify(&[0; 24], &[], &[]));
        assert!(!verifier.verify(&[0; 24], &[], &[0; 5]));
    }

    #[test]
    fn advance_seq() {
        let mut auth = V3Auth::new(1, b"key".to_vec());
        assert_eq!(auth.crypto_seq, 0);
        auth.advance_seq();
        assert_eq!(auth.crypto_seq, 1);
    }

    #[test]
    fn sign_and_verify_with_source_roundtrip() {
        // The `_with_source` variants let a daemon share one V3Auth
        // across multiple interfaces / peers by passing the source
        // per call. The MAC must verify when the same source is
        // passed to sign and verify.
        let src_a = src();
        let auth = V3Auth::new(1, b"shared-secret".to_vec()); // source_v6 = [0;16]
        let packet = make_v3_packet();
        let trailer = auth.sign_trailer_with_source(&packet, &[], src_a);

        let mut verifier = V3Auth::new(1, b"shared-secret".to_vec());
        assert!(
            verifier.verify_with_source(&packet, &[], &trailer, src_a),
            "matching source verifies with the explicit-source variants"
        );
    }

    #[test]
    fn sign_with_source_then_verify_with_default_source_fails() {
        // Verifying with the wrong source (the V3Auth's own
        // source_v6 = [0;16] default) must fail when the trailer was
        // signed with a different source - Apad is built from the
        // source so a mismatch breaks the digest.
        let src_a = src();
        let auth = V3Auth::new(1, b"key".to_vec());
        let packet = make_v3_packet();
        let trailer = auth.sign_trailer_with_source(&packet, &[], src_a);

        let mut verifier = V3Auth::new(1, b"key".to_vec()); // source_v6 = [0;16]
        assert!(
            !verifier.verify(&packet, &[], &trailer),
            "verify with default source must fail when sign used a real source"
        );
    }

    #[test]
    fn sign_with_source_round_trip_with_a_fresh_verifier() {
        // Verify the explicit-source path matches the field-based
        // path: signing with `_with_source(src)` and verifying with
        // the same `src` (set via `with_source` builder) must accept.
        let src_a = src();
        let signer = V3Auth::new(1, b"key".to_vec());
        let packet = make_v3_packet();
        let trailer = signer.sign_trailer_with_source(&packet, &[], src_a);

        let mut verifier = V3Auth::new(1, b"key".to_vec()).with_source(src_a);
        assert!(
            verifier.verify(&packet, &[], &trailer),
            "explicit-source sign + field-source verify round-trips"
        );
    }

    #[test]
    fn sign_with_source_distinct_sources_produce_distinct_trailers() {
        // The Apad is part of the MAC input, so signing the same
        // packet with two different sources must produce different
        // digests - distinct trailers for distinct sources.
        let src_a = src();
        let mut src_b = src();
        src_b[15] = 9;
        let auth = V3Auth::new(1, b"key".to_vec());
        let packet = make_v3_packet();
        let trailer_a = auth.sign_trailer_with_source(&packet, &[], src_a);
        let trailer_b = auth.sign_trailer_with_source(&packet, &[], src_b);
        assert_ne!(
            &trailer_a[V3_TRAILER_HEADER..],
            &trailer_b[V3_TRAILER_HEADER..],
            "distinct sources produce distinct digests"
        );
        // Both verify against their own source.
        let mut verifier = V3Auth::new(1, b"key".to_vec());
        assert!(verifier.verify_with_source(&packet, &[], &trailer_a, src_a));
        let mut verifier = V3Auth::new(1, b"key".to_vec());
        assert!(verifier.verify_with_source(&packet, &[], &trailer_b, src_b));
        // Cross-source verify fails.
        let mut verifier = V3Auth::new(1, b"key".to_vec());
        assert!(!verifier.verify_with_source(&packet, &[], &trailer_a, src_b));
    }
}
