//! Cryptographic authentication for OSPFv2 (RFC 2328 section D.3, RFC 5709).
//!
//! OSPFv2 crypto auth ("AuType 2") appends an authentication trailer to
//! every packet. The 64-bit `auth_data` field in the header carries the
//! reserved zeros, the Key ID, the Auth Data Len and the cryptographic
//! sequence number (RFC 2328 section D.3, Figure 18); the trailer carries the
//! MAC digest itself and nothing else (RFC 5709 section 3.3 (4) - "the length
//! of the Authentication Trailer is always identical to the message
//! digest size").
//!
//! # Wire format
//!
//! ```text
//!  OSPF header (24 bytes)
//!    au_type = 2
//!    auth_data (Figure 18):
//!      +0  0                  (u16, reserved - must be zero)
//!      +2  Key ID             (u8)
//!      +3  Auth Data Len      (u8)  - the *digest length only* (20/32),
//!                                      never the total trailer size
//!      +4  Crypto Sequence    (u32, big-endian)
//!  OSPF body
//!  Authentication trailer (RFC 5709 section 3, not counted in the OSPF length):
//!    +0  Digest            (variable, the algorithm's digest length)
//! ```
//!
//! This is the field order FRR, BIRD and Wireshark all read: FRR's
//! `struct ospf_header` (`ospfd/ospf_packet.h`) spells the union as
//! `zero(2) | key_id | auth_data_len | crypt_seqnum`, BIRD's
//! `ospf_pkt_finalize2` writes `auth->c32.{zero,keyid,len,csn}` in
//! that order, and Wireshark dissects the Key ID at packet byte 18.
//! The Key ID, Auth Data Len and Crypto Sequence Number live in the
//! header only - the trailer after the body is the bare digest.
//!
//! RFC 5709 standardises two algorithms:
//! - HMAC-SHA-1 (digest length 20 bytes)
//! - HMAC-SHA-256 (digest length 32 bytes)
//!
//! # MAC computation (RFC 5709 section 3.3)
//!
//! The MAC is **not** a plain HMAC over the packet:
//!
//! ```text
//! First-Hash  = H(Ko XOR Ipad || (OSPFv2 Packet))
//! Second-Hash = H(Ko XOR Opad || First-Hash)
//! ```
//!
//! where "(OSPFv2 Packet)" is the packet as transmitted **including the
//! Authentication Trailer with its digest field filled with Apad**
//! (`0x878FE1F3` repeated `L/4` times, `L` = digest length), and `Ko`
//! is the secret key padded/truncated to `L` octets (keys longer than
//! `L` are hashed first). This equals standard HMAC with `Ko` as the
//! key, which is how the `hmac` crate is used here.
//!
//! There is no IPv4 pseudo-header in the MAC input: neither RFC 2328
//! section D.3 nor RFC 5709 defines one, and the header is used exactly as
//! transmitted (AuType 2, the RFC 2328 section D.3.1 auth field, and the
//! computed checksum are all covered).

use core::fmt;

use crate::packet::OspfHeader;

/// HMAC-SHA-1 digest length (RFC 5709 section 2.1).
pub const SHA1_DIGEST_LEN: usize = 20;
/// HMAC-SHA-256 digest length (RFC 5709 section 2.2).
pub const SHA256_DIGEST_LEN: usize = 32;

/// The Apad value (RFC 5709 section 3.3): `0x878FE1F3` repeated `L/4` times -
/// always the same length as the digest. It fills the digest field of
/// the Authentication Trailer while the MAC is computed.
fn apad(digest_len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(digest_len);
    for _ in 0..digest_len / 4 {
        v.extend_from_slice(&0x878f_e1f3u32.to_be_bytes());
    }
    v
}

/// Crypto auth algorithm (RFC 5709 section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CryptoAlgorithm {
    /// HMAC-SHA-1 (RFC 5709 section 2.1). Digest length 20.
    HmacSha1,
    /// HMAC-SHA-256 (RFC 5709 section 2.2). Digest length 32.
    HmacSha256,
}

impl CryptoAlgorithm {
    pub fn digest_len(self) -> usize {
        match self {
            Self::HmacSha1 => SHA1_DIGEST_LEN,
            Self::HmacSha256 => SHA256_DIGEST_LEN,
        }
    }

    /// The trailer length this algorithm produces. RFC 5709 section 3.3 (4):
    /// "the length of the Authentication Trailer is always identical
    /// to the message digest size" - the trailer is the bare digest,
    /// because the Key ID, Auth Data Len and Crypto Sequence Number all
    /// live in the OSPF header's auth_data field (RFC 2328 section D.3,
    /// Figure 18).
    pub fn trailer_len(self) -> usize {
        self.digest_len()
    }

    /// Hash `data` with the algorithm's raw hash (used to fold keys longer than
    /// the digest length into `L` octets, RFC 5709 section 3.3 (1)).
    pub(crate) fn hash(self, data: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        match self {
            Self::HmacSha1 => sha1::Sha1::digest(data).to_vec(),
            Self::HmacSha256 => sha2::Sha256::digest(data).to_vec(),
        }
    }

    /// RFC 5709 section 3.3: HMAC with a key prepared to `L` octets (Ko). The
    /// `hmac` crate zero-pads `Ko` to the hash block size and XORs with
    /// Ipad/Opad, which is exactly the `Ko XOR Ipad/Opad` construction.
    pub(crate) fn hmac(self, ko: &[u8], data: &[u8]) -> Vec<u8> {
        use hmac::{Hmac, KeyInit, Mac};
        match self {
            Self::HmacSha1 => {
                let mut mac = Hmac::<sha1::Sha1>::new_from_slice(ko).expect("HMAC accepts any key");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
            Self::HmacSha256 => {
                let mut mac =
                    Hmac::<sha2::Sha256>::new_from_slice(ko).expect("HMAC accepts any key");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
        }
    }
}

impl fmt::Display for CryptoAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::HmacSha1 => "hmac-sha1",
            Self::HmacSha256 => "hmac-sha256",
        })
    }
}

/// OSPFv2 cryptographic authentication configuration (RFC 2328 section D.3 /
/// RFC 5709).
///
/// One [`CryptoAuth`] carries a single Key ID + secret + algorithm; the
/// embedder rotates keys by swapping the instance on the session. The
/// cryptographic sequence number is monotonic per session and MUST be
/// advanced on every packet (RFC 2328 section D.3.2: "a non-decreasing sequence
/// number").
#[derive(Debug, Clone)]
pub struct CryptoAuth {
    /// Key ID (0..=255). Identifies which key the receiver should use to
    /// verify the digest.
    pub key_id: u8,
    /// Shared secret.
    pub key: Vec<u8>,
    /// MAC algorithm.
    pub algorithm: CryptoAlgorithm,
    /// Monotonic cryptographic sequence number. The embedder advances
    /// this; the library signs with the current value and verifies that
    /// received packets are strictly greater than the last-seen value
    /// (RFC 2328 section D.3.3 anti-replay).
    pub crypto_seq: u32,
    /// Last sequence number recorded per sending neighbor (anti-replay,
    /// RFC 2328 section D.5.3(2): the check reads "the cryptographic sequence
    /// number recorded in the sending neighbor's data structure", so
    /// each source address keeps its own record). [`CryptoAuth::verify`]
    /// records under the unspecified-source key; a packet is discarded
    /// only when its sequence number is LESS than the neighbor's
    /// recorded value.
    peer_seqs: std::collections::HashMap<[u8; 4], u32>,
}

impl CryptoAuth {
    /// Create a new crypto auth instance with Key ID 1 and HMAC-SHA-256
    /// (the RFC 5709 default recommendation).
    pub fn new(key_id: u8, key: Vec<u8>) -> Self {
        Self {
            key_id,
            key,
            algorithm: CryptoAlgorithm::HmacSha256,
            crypto_seq: 0,
            peer_seqs: std::collections::HashMap::new(),
        }
    }

    /// Use HMAC-SHA-1 instead of the default SHA-256.
    pub fn with_sha1(mut self) -> Self {
        self.algorithm = CryptoAlgorithm::HmacSha1;
        self
    }

    /// RFC 2328 section D.5.3: the neighbor's recorded cryptographic sequence
    /// number "is initialized to zero, and is also set to zero
    /// whenever the neighbor's state transitions to 'Down'". The
    /// record lives in this shared table (keyed by the sending
    /// neighbor's IPv4 source) rather than in a per-neighbor struct
    /// that a Down transition would discard, so the reset is an
    /// explicit call: the driver forgets the peer when the neighbor
    /// dies. Without it, a peer that rolled its sending sequence back
    /// to 0 (the section D.3 rollover the RFC itself prescribes - the
    /// neighbors reject its packets for RouterDeadInterval and the
    /// adjacencies then re-establish) could never re-establish: every
    /// fresh packet would compare below the stale record forever.
    pub fn forget_peer(&mut self, src: [u8; 4]) {
        self.peer_seqs.remove(&src);
    }

    /// Advance the cryptographic sequence number for the next packet.
    pub fn advance_seq(&mut self) {
        self.crypto_seq = self.crypto_seq.wrapping_add(1);
    }

    /// Carry the runtime sequence state of a superseded instance
    /// across a rebuild. RFC 2328 section D.3.2 requires the cryptographic
    /// sequence number to be non-decreasing, and section D.5.3(2) keys each
    /// neighbour's anti-replay record by its source address -
    /// neither record is a property of the key, so a configuration
    /// change that rebuilds the instance (a new algorithm, secret or
    /// Key ID) must not restart either one: peers keep their replay
    /// records across the change and would discard the new
    /// instance's packets as replays. The sending sequence takes the
    /// larger of the two values; each neighbour's recorded sequence
    /// keeps the larger of the two.
    pub fn carry_sequence_state_from(&mut self, previous: &CryptoAuth) {
        self.crypto_seq = self.crypto_seq.max(previous.crypto_seq);
        for (src, seq) in &previous.peer_seqs {
            let recorded = self.peer_seqs.entry(*src).or_insert(0);
            *recorded = (*recorded).max(*seq);
        }
    }

    /// The AuType value this auth strategy reports (always 2 = crypto).
    pub fn au_type_value(&self) -> u16 {
        2
    }

    /// Build the authentication trailer for a packet.
    ///
    /// `header_bytes` is the 24-byte OSPF header **as it will be
    /// transmitted** - the caller must have set `au_type = 2` and the
    /// RFC 2328 section D.3 (Figure 18) auth field (`0(2) | key_id |
    /// auth_data_len | crypto_seq(4)`) so the MAC input matches what a
    /// peer sees; `body_bytes` is the packet body.
    ///
    /// The MAC is computed per RFC 5709 section 3.3 over the header + body
    /// followed by the trailer's digest field filled with Apad; the
    /// returned trailer is the real digest and nothing else (section 3.3 (4)
    /// -- its length equals the digest size, because the Key ID, Auth
    /// Data Len and Crypto Sequence Number already live in the
    /// header's auth_data field).
    pub fn sign_trailer(&self, header_bytes: &[u8], body_bytes: &[u8]) -> Vec<u8> {
        let l = self.algorithm.digest_len();
        let mut mac_input = Vec::with_capacity(header_bytes.len() + body_bytes.len() + l);
        mac_input.extend_from_slice(header_bytes);
        mac_input.extend_from_slice(body_bytes);
        // The trailer as transmitted: the digest field filled with
        // Apad (RFC 5709 section 3.3 (2) - the First-Hash covers "the OSPFv2
        // Packet" including the Authentication Trailer containing the
        // Apad value).
        mac_input.extend_from_slice(&apad(l));
        self.compute_mac(&mac_input)
    }

    /// Compute the RFC 5709 section 3.3 MAC over the full MAC input (packet
    /// including the trailer filled with Apad).
    fn compute_mac(&self, packet_with_trailer: &[u8]) -> Vec<u8> {
        let l = self.algorithm.digest_len();
        // Ko: always L octets. Keys longer than L are folded through the
        // hash (RFC 5709 section 3.3 (1)); shorter keys are zero-padded.
        let mut ko = vec![0u8; l];
        if self.key.len() > l {
            let digest = self.algorithm.hash(&self.key);
            ko.copy_from_slice(&digest[..l]);
        } else {
            ko[..self.key.len()].copy_from_slice(&self.key);
        }
        self.algorithm.hmac(&ko, packet_with_trailer)
    }

    /// Verify a received packet's authentication trailer. Returns `true`
    /// when the MAC matches and the sequence number is not less than the
    /// last-seen value (anti-replay, RFC 2328 section D.5.3(2)).
    ///
    /// The single-neighbor spelling: the recorded sequence lives under
    /// the unspecified-source key, so this suits an instance that
    /// authenticates exactly one peer. Use [`CryptoAuth::verify_from`]
    /// when one instance serves several neighbors - RFC 2328 section D.5.3(2)
    /// keys the record by the sending neighbor.
    ///
    /// `packet` is the full OSPF packet (header + body, without the
    /// trailer); `trailer` is the appended authentication trailer (the
    /// bare digest, RFC 5709 section 3.3 (4)).
    pub fn verify(&mut self, packet: &[u8], trailer: &[u8]) -> bool {
        self.verify_from(packet, trailer, [0, 0, 0, 0])
    }

    /// The per-sending-neighbor spelling of [`CryptoAuth::verify`]:
    /// `src` is the IPv4 source address the packet arrived from, and
    /// the anti-replay record is kept per source address (RFC 2328
    /// section D.5.3(2) - "the cryptographic sequence number recorded in the
    /// sending neighbor's data structure"). A shared instance can
    /// then authenticate every neighbor on a multi-access segment:
    /// neighbor A's sequence 100 no longer makes neighbor B's
    /// legitimate sequence 1 look like a replay.
    ///
    /// The Key ID, Auth Data Len and Crypto Sequence Number are read
    /// from the header's `auth_data` field (RFC 2328 section D.3, Figure 18:
    /// `0(2) | Key ID | Auth Data Len | Crypto Seq(4)`) - the trailer
    /// after the body carries the digest only.
    pub fn verify_from(&mut self, packet: &[u8], trailer: &[u8], src: [u8; 4]) -> bool {
        if packet.len() < OspfHeader::LEN {
            return false;
        }
        // RFC 2328 section D.5.3(1): locate the configured key by the Key ID
        // the header carries (Figure 18: byte 2 of the auth_data field).
        let key_id = packet[18];
        if key_id != self.key_id {
            return false;
        }
        // RFC 5709 section 3.1: the Auth Data Len field is the digest length
        // only - never the total trailer size.
        let auth_data_len = packet[19] as usize;
        if auth_data_len != self.algorithm.digest_len() {
            return false;
        }
        // RFC 5709 section 3.3 (4): the trailer is the digest alone, so its
        // length must equal the Auth Data Len the header names.
        if trailer.len() != auth_data_len {
            return false;
        }
        let peer_seq = u32::from_be_bytes([packet[20], packet[21], packet[22], packet[23]]);
        // Anti-replay per RFC 2328 section D.5.3(2): the packet is discarded
        // only when the sequence number is LESS than the one recorded
        // for the sending neighbor. An equal sequence number is
        // accepted - a retransmitted DD/LSR/LSU is byte-identical
        // (same crypto_seq, same MAC), so rejecting equality turns one
        // lost packet into a permanent adjacency wedge against any
        // compliant peer (BIRD/FRR/Cisco retransmit verbatim). The very
        // first packet from a source (nothing recorded yet) bootstraps
        // its record.
        if let Some(last) = self.peer_seqs.get(&src) {
            if peer_seq < *last {
                return false;
            }
        }

        // Recompute the MAC over the packet as received plus the
        // trailer's digest field filled with Apad (RFC 5709 section 3.3).
        let l = self.algorithm.digest_len();
        let mut mac_input = packet.to_vec();
        mac_input.extend_from_slice(&apad(l));
        let expected_mac = self.compute_mac(&mac_input);
        // The digest compares in constant time (lr_core::util::ct): a
        // plain slice equality short-circuits at the first mismatching
        // octet, leaking how many leading octets matched.
        if !lr_core::util::ct::constant_time_eq(trailer, &expected_mac) {
            return false;
        }
        self.peer_seqs.insert(src, peer_seq);
        true
    }
}

impl PartialEq for CryptoAuth {
    fn eq(&self, other: &Self) -> bool {
        self.key_id == other.key_id
            && self.key == other.key
            && self.algorithm == other.algorithm
            && self.crypto_seq == other.crypto_seq
    }
}

impl Eq for CryptoAuth {}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_header(au_type: u16, auth_data: u64) -> Vec<u8> {
        let mut h = vec![0u8; 24];
        h[0] = 2; // version
        h[1] = 1; // type = Hello
        h[2..4].copy_from_slice(&24u16.to_be_bytes()); // length (header only)
        h[4..8].copy_from_slice(&1u32.to_be_bytes()); // router id
        h[8..12].copy_from_slice(&0u32.to_be_bytes()); // area id
        h[12..14].copy_from_slice(&0u16.to_be_bytes()); // checksum (zeroed)
        h[14..16].copy_from_slice(&au_type.to_be_bytes());
        h[16..24].copy_from_slice(&auth_data.to_be_bytes());
        h
    }

    /// Build the RFC 2328 section D.3 Figure 18 auth field contents
    /// (`0(2) | key_id(1) | auth_data_len(1) | crypto_seq(4)`) for a
    /// signer.
    fn auth_field(key_id: u8, digest_len: u8, seq: u32) -> u64 {
        let mut v = [0u8; 8];
        v[2] = key_id;
        v[3] = digest_len;
        v[4..8].copy_from_slice(&seq.to_be_bytes());
        u64::from_be_bytes(v)
    }

    #[test]
    fn carry_sequence_state_from_keeps_the_sending_sequence_and_records() {
        // RFC 2328 section D.3.2: the sequence number is non-decreasing
        // across a rebuild, and section D.5.3(2) keys the anti-replay
        // record by neighbour source - a rekey must carry both or
        // every peer discards the new instance's packets as replays.
        let mut previous = CryptoAuth::new(1, b"old".to_vec());
        previous.crypto_seq = 5_000;
        // Record a high received sequence for one neighbour.
        previous.peer_seqs.insert([10, 0, 0, 1], 4_000);
        previous.peer_seqs.insert([10, 0, 0, 2], 300);
        let mut fresh = CryptoAuth::new(2, b"new".to_vec()).with_sha1();
        fresh.carry_sequence_state_from(&previous);
        assert_eq!(
            fresh.crypto_seq, 5_000,
            "the sending sequence never goes backwards"
        );
        assert_eq!(fresh.algorithm, CryptoAlgorithm::HmacSha1);
        assert_eq!(
            fresh.key_id, 2,
            "the key material comes from the fresh instance"
        );
        assert_eq!(fresh.peer_seqs.get(&[10, 0, 0, 1]), Some(&4_000));
        assert_eq!(fresh.peer_seqs.get(&[10, 0, 0, 2]), Some(&300));
    }

    #[test]
    fn carry_sequence_state_from_takes_the_larger_of_both_sides() {
        // The fresh instance may already have advanced (or recorded)
        // past the previous one - the merge keeps the larger value on
        // both the sending sequence and each neighbour's record.
        let mut previous = CryptoAuth::new(1, b"old".to_vec());
        previous.crypto_seq = 10;
        previous.peer_seqs.insert([10, 0, 0, 1], 5);
        let mut fresh = CryptoAuth::new(1, b"new".to_vec());
        fresh.crypto_seq = 20;
        fresh.peer_seqs.insert([10, 0, 0, 1], 2);
        fresh.carry_sequence_state_from(&previous);
        assert_eq!(fresh.crypto_seq, 20);
        assert_eq!(fresh.peer_seqs.get(&[10, 0, 0, 1]), Some(&5));
    }

    #[test]
    fn sha1_digest_length() {
        assert_eq!(CryptoAlgorithm::HmacSha1.digest_len(), 20);
        // RFC 5709 section 3.3 (4): the trailer is the bare digest.
        assert_eq!(CryptoAlgorithm::HmacSha1.trailer_len(), 20);
    }

    #[test]
    fn sha256_digest_length() {
        assert_eq!(CryptoAlgorithm::HmacSha256.digest_len(), 32);
        // RFC 5709 section 3.3 (4): the trailer is the bare digest.
        assert_eq!(CryptoAlgorithm::HmacSha256.trailer_len(), 32);
    }

    #[test]
    fn auth_data_len_field_is_digest_length_not_trailer_size() {
        // RFC 5709 section 3.1: "with NIST SHA-256, the Authentication Data
        // Length is 32 bytes" - the digest length only, carried in the
        // header's auth_data field (Figure 18 byte 3).
        let auth = CryptoAuth::new(1, b"shared-secret".to_vec());
        let seq = 7u32;
        let header = make_header(2, auth_field(1, auth.algorithm.digest_len() as u8, seq));
        let body: Vec<u8> = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let trailer = auth.sign_trailer(&header, &body);
        assert_eq!(
            trailer.len(),
            auth.algorithm.trailer_len(),
            "32 for SHA-256 - the trailer is the digest alone"
        );
        assert_eq!(header[19], auth.algorithm.digest_len() as u8, "field = 32");
        // Verify against a header whose field were the full trailer
        // size - rejected before the MAC check.
        let mut wrong_header = header.clone();
        wrong_header[19] = 38;
        let mut wrong_packet = wrong_header.clone();
        wrong_packet.extend_from_slice(&body);
        let mut verifier = CryptoAuth::new(1, b"shared-secret".to_vec());
        assert!(!verifier.verify(&wrong_packet, &trailer));
    }

    #[test]
    fn figure18_field_order_frr_bird_wireshark() {
        // RFC 2328 section D.3, Figure 18: `0(2) | Key ID | Auth Data Len |
        // Crypto Seq(4)` - the Key ID sits at byte 2 of the auth field
        // (packet byte 18), where FRR's `ospf_header.u.crypt`, BIRD's
        // `ospf_auth2.c32` and Wireshark's dissector all read it.
        let mut auth = CryptoAuth::new(7, b"shared-secret".to_vec());
        auth.crypto_seq = 0x0102_0304;
        let header = make_header(
            2,
            auth_field(7, auth.algorithm.digest_len() as u8, 0x0102_0304),
        );
        assert_eq!(&header[16..18], &[0u8, 0u8], "reserved zeros lead");
        assert_eq!(header[18], 7, "Key ID at auth-field byte 2");
        assert_eq!(header[19], 32, "Auth Data Len at auth-field byte 3");
        assert_eq!(
            u32::from_be_bytes([header[20], header[21], header[22], header[23]]),
            0x0102_0304,
            "Crypto Seq at auth-field bytes 4..8"
        );
        // The daemon's apply path writes this layout; this test pins
        // the shared helper the daemon's assertions lean on.
    }

    #[test]
    fn sign_and_verify_roundtrip_sha256() {
        let auth = CryptoAuth::new(1, b"shared-secret".to_vec());
        let header = make_header(2, auth_field(1, auth.algorithm.digest_len() as u8, 0));
        let body: Vec<u8> = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let trailer = auth.sign_trailer(&header, &body);
        assert_eq!(trailer.len(), auth.algorithm.trailer_len());

        // Verify: packet = header + body, trailer separate.
        let mut packet = header.clone();
        packet.extend_from_slice(&body);
        let mut verifier = CryptoAuth::new(1, b"shared-secret".to_vec());
        assert!(verifier.verify(&packet, &trailer), "MAC must verify");
    }

    #[test]
    fn forget_peer_clears_the_replay_record() {
        // RFC 2328 section D.5.3: the record "is set to zero whenever the
        // neighbor's state transitions to 'Down'" - the recovery path
        // for the section D.3 rollover, where a peer that hit the sequence
        // ceiling resets its sending sequence to 0 and the
        // adjacencies re-establish. Without the reset, the first
        // post-rollover packet (sequence 0, below any stale record)
        // is rejected forever.
        let key = b"shared-secret".to_vec();
        let signer = CryptoAuth::new(1, key.clone());
        let mut verifier = CryptoAuth::new(1, key.clone());
        let src = [10, 0, 0, 1];
        let signed = |signer: &CryptoAuth, seq: u32| {
            let header = make_header(2, auth_field(1, 32, seq));
            let body: Vec<u8> = vec![1, 2, 3];
            let trailer = signer.sign_trailer(&header, &body);
            let mut packet = header;
            packet.extend_from_slice(&body);
            (packet, trailer)
        };

        // A high-sequence packet from the peer is accepted and
        // recorded.
        let (high, high_trailer) = signed(&signer, 1_000);
        assert!(verifier.verify_from(&high, &high_trailer, src));

        // The peer rolls over: its next packet carries sequence 0.
        // While the stale record stands, it reads as a replay
        // (0 < 1000).
        let (rolled, rolled_trailer) = signed(&signer, 0);
        assert!(!verifier.verify_from(&rolled, &rolled_trailer, src));

        // The neighbor went Down and back up: the record resets, and
        // the rolled packet bootstraps a fresh one.
        verifier.forget_peer(src);
        assert!(verifier.verify_from(&rolled, &rolled_trailer, src));

        // Another peer's record is untouched by the reset.
        let (other, other_trailer) = signed(&signer, 500);
        let other_src = [10, 0, 0, 2];
        verifier.forget_peer(src);
        assert!(verifier.verify_from(&other, &other_trailer, other_src));
        let (low, low_trailer) = signed(&signer, 400);
        assert!(!verifier.verify_from(&low, &low_trailer, other_src));
    }

    #[test]
    fn sign_and_verify_roundtrip_sha1() {
        let auth = CryptoAuth::new(1, b"key".to_vec()).with_sha1();
        let header = make_header(2, auth_field(1, auth.algorithm.digest_len() as u8, 42));
        let body: Vec<u8> = vec![1, 2, 3];
        let trailer = auth.sign_trailer(&header, &body);
        let mut packet = header.clone();
        packet.extend_from_slice(&body);
        let mut verifier = CryptoAuth::new(1, b"key".to_vec()).with_sha1();
        assert!(verifier.verify(&packet, &trailer));
    }

    #[test]
    fn wrong_key_rejected() {
        let auth = CryptoAuth::new(1, b"correct-key".to_vec());
        let header = make_header(2, auth_field(1, auth.algorithm.digest_len() as u8, 0));
        let body: Vec<u8> = vec![0xAA];
        let trailer = auth.sign_trailer(&header, &body);
        let mut packet = header.clone();
        packet.extend_from_slice(&body);
        let mut verifier = CryptoAuth::new(1, b"wrong-key".to_vec());
        assert!(!verifier.verify(&packet, &trailer), "wrong key must fail");
    }

    #[test]
    fn older_sequence_replay_rejected() {
        // RFC 2328 section D.5.3(2): only a packet whose crypto sequence is
        // LESS than the recorded one is discarded - a replayed older
        // packet fails the MAC-independent replay check. A same-sequence
        // packet is a legal retransmission (see below).
        let mut auth = CryptoAuth::new(1, b"key".to_vec());
        auth.crypto_seq = 100;
        let header = make_header(2, auth_field(1, auth.algorithm.digest_len() as u8, 100));
        let body: Vec<u8> = vec![0];
        let trailer = auth.sign_trailer(&header, &body);
        let mut packet = header.clone();
        packet.extend_from_slice(&body);

        let mut verifier = CryptoAuth::new(1, b"key".to_vec());
        assert!(verifier.verify(&packet, &trailer), "first packet accepted");

        // A genuinely older packet - sign one with seq 50.
        let mut old = CryptoAuth::new(1, b"key".to_vec());
        old.crypto_seq = 50;
        let old_header = make_header(2, auth_field(1, old.algorithm.digest_len() as u8, 50));
        let old_trailer = old.sign_trailer(&old_header, &body);
        let mut old_packet = old_header.clone();
        old_packet.extend_from_slice(&body);
        assert!(
            !verifier.verify(&old_packet, &old_trailer),
            "replayed older packet must be discarded (section D.5.3(2))"
        );
    }

    #[test]
    fn equal_sequence_retransmission_accepted() {
        // RFC 2328 section D.5.3(2): the discard rule is strictly "less
        // than". A retransmitted DD/LSR/LSU is byte-identical (same
        // crypto_seq, same MAC), so equality must verify - rejecting it
        // wedged every RxmtInterval retransmission against a compliant
        // peer (BIRD/FRR/Cisco) after a single lost packet.
        let mut auth = CryptoAuth::new(1, b"key".to_vec());
        auth.crypto_seq = 100;
        let header = make_header(2, auth_field(1, auth.algorithm.digest_len() as u8, 100));
        let body: Vec<u8> = vec![0];
        let trailer = auth.sign_trailer(&header, &body);
        let mut packet = header.clone();
        packet.extend_from_slice(&body);

        let mut verifier = CryptoAuth::new(1, b"key".to_vec());
        assert!(verifier.verify(&packet, &trailer), "first packet accepted");
        // A higher sequence still advances.
        let mut next = CryptoAuth::new(1, b"key".to_vec());
        next.crypto_seq = 101;
        let next_header = make_header(2, auth_field(1, next.algorithm.digest_len() as u8, 101));
        let next_trailer = next.sign_trailer(&next_header, &body);
        let mut next_packet = next_header.clone();
        next_packet.extend_from_slice(&body);
        assert!(
            verifier.verify(&next_packet, &next_trailer),
            "seq 101 accepted"
        );
        // The byte-identical retransmission of seq 101 also verifies.
        assert!(
            verifier.verify(&next_packet, &next_trailer),
            "retransmission with equal sequence must verify"
        );
    }

    #[test]
    fn replay_records_are_per_sending_neighbor() {
        // RFC 2328 section D.5.3(2): the recorded sequence number lives in
        // the sending neighbor's data structure. With one shared
        // CryptoAuth serving a multi-access segment, neighbor A's
        // sequence 100 must not make neighbor B's legitimate sequence
        // 1 look like a replay - the previous single shared record
        // rejected B's packets (deterministically breaking the
        // adjacency, not approximately).
        let mut a = CryptoAuth::new(1, b"key".to_vec());
        a.crypto_seq = 100;
        let header = make_header(2, auth_field(1, a.algorithm.digest_len() as u8, 100));
        let body: Vec<u8> = vec![0];
        let trailer_a = a.sign_trailer(&header, &body);
        let mut packet_a = header.clone();
        packet_a.extend_from_slice(&body);

        let mut verifier = CryptoAuth::new(1, b"key".to_vec());
        assert!(
            verifier.verify_from(&packet_a, &trailer_a, [10, 0, 0, 1]),
            "neighbor A's packet accepted"
        );

        // Neighbor B - sequence 1, a fresh record of its own.
        let mut b = CryptoAuth::new(1, b"key".to_vec());
        b.crypto_seq = 1;
        let header_b = make_header(2, auth_field(1, b.algorithm.digest_len() as u8, 1));
        let trailer_b = b.sign_trailer(&header_b, &body);
        let mut packet_b = header_b.clone();
        packet_b.extend_from_slice(&body);
        assert!(
            verifier.verify_from(&packet_b, &trailer_b, [10, 0, 0, 2]),
            "neighbor B's low sequence is not a replay of neighbor A's"
        );

        // A replay of neighbor B's sequence 0 (below its own record of
        // 1) is still discarded.
        let mut b0 = CryptoAuth::new(1, b"key".to_vec());
        b0.crypto_seq = 0;
        let header_b0 = make_header(2, auth_field(1, b0.algorithm.digest_len() as u8, 0));
        let trailer_b0 = b0.sign_trailer(&header_b0, &body);
        let mut packet_b0 = header_b0.clone();
        packet_b0.extend_from_slice(&body);
        assert!(
            !verifier.verify_from(&packet_b0, &trailer_b0, [10, 0, 0, 2]),
            "an older sequence from neighbor B is still a replay"
        );

        // Neighbor A's retransmission of its own sequence 100 is a
        // legal equal-sequence retransmission.
        assert!(
            verifier.verify_from(&packet_a, &trailer_a, [10, 0, 0, 1]),
            "neighbor A's equal-sequence retransmission accepted"
        );
        // An older sequence from neighbor A is still a replay.
        let mut a50 = CryptoAuth::new(1, b"key".to_vec());
        a50.crypto_seq = 50;
        let header_a50 = make_header(2, auth_field(1, a50.algorithm.digest_len() as u8, 50));
        let trailer_a50 = a50.sign_trailer(&header_a50, &body);
        let mut packet_a50 = header_a50.clone();
        packet_a50.extend_from_slice(&body);
        assert!(
            !verifier.verify_from(&packet_a50, &trailer_a50, [10, 0, 0, 1]),
            "an older sequence from neighbor A is still a replay"
        );
    }

    #[test]
    fn seq_zero_bootstrap_and_retransmission() {
        // A first packet with seq 0 bootstraps the recorded value
        // (nothing seen yet), and a byte-identical seq-0 retransmission
        // verifies - section D.5.3(2) discards only strictly-lower sequences.
        let auth = CryptoAuth::new(1, b"key".to_vec());
        let header = make_header(2, auth_field(1, auth.algorithm.digest_len() as u8, 0));
        let body: Vec<u8> = vec![0];
        let trailer = auth.sign_trailer(&header, &body);
        let mut packet = header.clone();
        packet.extend_from_slice(&body);

        let mut verifier = CryptoAuth::new(1, b"key".to_vec());
        assert!(
            verifier.verify(&packet, &trailer),
            "first seq-0 packet accepted"
        );
        assert!(
            verifier.verify(&packet, &trailer),
            "retransmitted seq-0 packet accepted as a legal retransmission"
        );
    }

    #[test]
    fn wrong_key_id_rejected() {
        let auth = CryptoAuth::new(1, b"key".to_vec());
        let header = make_header(2, auth_field(1, auth.algorithm.digest_len() as u8, 0));
        let body: Vec<u8> = vec![];
        let trailer = auth.sign_trailer(&header, &body);
        let mut packet = header.clone();
        packet.extend_from_slice(&body);
        let mut verifier = CryptoAuth::new(2, b"key".to_vec()); // different key id
        assert!(!verifier.verify(&packet, &trailer));
    }

    #[test]
    fn algorithm_mismatch_rejected() {
        // Sign with SHA-256, verify with SHA-1 -> digest-length mismatch.
        let auth = CryptoAuth::new(1, b"key".to_vec()); // SHA-256
        let header = make_header(2, auth_field(1, auth.algorithm.digest_len() as u8, 0));
        let body: Vec<u8> = vec![];
        let trailer = auth.sign_trailer(&header, &body);
        let mut packet = header.clone();
        packet.extend_from_slice(&body);
        let mut verifier = CryptoAuth::new(1, b"key".to_vec()).with_sha1();
        assert!(!verifier.verify(&packet, &trailer));
    }

    #[test]
    fn long_key_is_hashed_to_digest_length() {
        // RFC 5709 section 3.3 (1): keys longer than L octets are folded with
        // H(K); both sides must derive the same Ko.
        let long_key =
            b"this-is-a-very-long-shared-secret-key-that-exceeds-thirty-two-bytes!".to_vec();
        let auth = CryptoAuth::new(1, long_key.clone());
        let header = make_header(2, auth_field(1, auth.algorithm.digest_len() as u8, 0));
        let body: Vec<u8> = vec![9, 9, 9];
        let trailer = auth.sign_trailer(&header, &body);
        let mut packet = header.clone();
        packet.extend_from_slice(&body);
        let mut verifier = CryptoAuth::new(1, long_key);
        assert!(verifier.verify(&packet, &trailer));
    }

    #[test]
    fn advance_seq() {
        let mut auth = CryptoAuth::new(1, b"key".to_vec());
        assert_eq!(auth.crypto_seq, 0);
        auth.advance_seq();
        assert_eq!(auth.crypto_seq, 1);
        auth.advance_seq();
        assert_eq!(auth.crypto_seq, 2);
    }

    #[test]
    fn malformed_trailer_rejected() {
        let mut verifier = CryptoAuth::new(1, b"key".to_vec());
        // A header whose Key ID does not match is rejected before the
        // trailer is even examined (RFC 2328 section D.5.3(1)).
        let wrong = make_header(2, auth_field(2, 32, 0));
        assert!(!verifier.verify(&wrong, &[0; 32]), "wrong Key ID");
        // A trailer shorter than the digest the header names.
        let short = make_header(2, auth_field(1, 32, 0));
        assert!(!verifier.verify(&short, &[1]), "truncated trailer");
        assert!(!verifier.verify(&short, &[]), "empty trailer");
    }

    #[test]
    fn mac_input_is_packet_plus_apad() {
        // RFC 5709 section 3.3 (2): the First-Hash covers "the OSPFv2
        // Packet" including the Authentication Trailer containing
        // the Apad value - i.e. HMAC(header || body || Apad), with
        // no Key-ID / length / sequence bytes between the body and
        // the Apad. This pins that layout against the exact input
        // FRR (`EVP_MAC_update(ospfh, length)` then `(apad,
        // hash_length)`) and BIRD (`mac_fill(..., pkt, plen,
        // auth_tail)`) feed, computed here through a direct HMAC
        // instead of the implementation's own path.
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let auth = CryptoAuth::new(3, b"shared-secret".to_vec());
        let header = make_header(2, auth_field(3, auth.algorithm.digest_len() as u8, 99));
        let body: Vec<u8> = vec![0xC0, 0xFF, 0xEE];
        let trailer = auth.sign_trailer(&header, &body);

        let mut packet = header.clone();
        packet.extend_from_slice(&body);
        packet.extend_from_slice(&apad(32));

        let key = b"shared-secret";
        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(&packet);
        let expected: Vec<u8> = mac.finalize().into_bytes().to_vec();
        assert_eq!(trailer.len(), 32, "the trailer is the bare digest");
        assert_eq!(trailer, expected, "HMAC(header || body || Apad)");
    }
}
