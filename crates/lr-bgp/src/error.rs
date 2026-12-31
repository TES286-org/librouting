//! BGP error codes per RFC 4271 section 4.5 and RFC 4486 (Cease subcodes).
//!
//! These map directly to the wire values carried in NOTIFICATION messages.

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BgpErrorCode {
    /// RFC 4271 section 6.1 - Message Header Error
    Header = 1,
    /// RFC 4271 section 6.2 - OPEN Message Error
    Open = 2,
    /// RFC 4271 section 6.3 - UPDATE Message Error
    Update = 3,
    /// RFC 4271 section 6.4 - Hold Timer Expired
    HoldTimerExpired = 4,
    /// RFC 4271 section 6.5 - Finite State Machine Error
    FsmError = 5,
    /// RFC 4271 section 6.6 - Cease / RFC 4486 subcodes
    Cease = 6,
    /// RFC 2918 - Route Refresh
    RouteRefresh = 7,
}

impl BgpErrorCode {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Header,
            2 => Self::Open,
            3 => Self::Update,
            4 => Self::HoldTimerExpired,
            5 => Self::FsmError,
            6 => Self::Cease,
            7 => Self::RouteRefresh,
            _ => return None,
        })
    }
}

impl fmt::Display for BgpErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Header => "Message Header Error",
            Self::Open => "OPEN Message Error",
            Self::Update => "UPDATE Message Error",
            Self::HoldTimerExpired => "Hold Timer Expired",
            Self::FsmError => "Finite State Machine Error",
            Self::Cease => "Cease",
            Self::RouteRefresh => "Route Refresh",
        })
    }
}

/// OPEN subcodes (RFC 4271 section 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BgpOpenErrorSubcode {
    UnsupportedVersion = 1,
    BadPeerAs = 2,
    BadBgpIdentifier = 3,
    UnsupportedOptionalParam = 4,
    AuthenticationFailure = 5,
    UnacceptableHoldTime = 6,
    UnsupportedCapability = 7,
    /// Deprecated subcode 8 - the registry (RFC 9234's cleanup) retired
    /// the draft-era values 8-10, so this implementation never sends
    /// it: an OPEN whose optional-parameters region is internally
    /// inconsistent carries subcode 0 (Unspecific) per RFC 4271 section 4.5.
    /// The variant stays for decoding a received NOTIFICATION that
    /// still names it - a tolerant passthrough, not an endorsement. A
    /// Length field below the 29-octet OPEN minimum is a Header/Bad
    /// Message Length error instead (RFC 4271 section 6.1).
    BadOpenLength = 8,
    /// RFC 9234 section 4.2 - the BGP Role capabilities do not pair, a
    /// strict-mode peer omitted the capability, or the peer sent
    /// conflicting role values.
    RoleMismatch = 11,
}

impl BgpOpenErrorSubcode {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::UnsupportedVersion,
            2 => Self::BadPeerAs,
            3 => Self::BadBgpIdentifier,
            4 => Self::UnsupportedOptionalParam,
            5 => Self::AuthenticationFailure,
            6 => Self::UnacceptableHoldTime,
            7 => Self::UnsupportedCapability,
            8 => Self::BadOpenLength,
            11 => Self::RoleMismatch,
            _ => return None,
        })
    }
}

/// UPDATE subcodes (RFC 4271 section 4.5 / section 6.3, values 1-11; RFC 7606
/// revises the handling of 1-5).
///
/// The registry order below mirrors RFC 4271 section 4.5 exactly:
/// 8 = Invalid NEXT_HOP, 9 = Optional Attribute Error,
/// 10 = Invalid Network Field, 11 = Malformed AS_PATH. Subcode 7 is
/// deprecated (RFC 4271 Appendix A); nothing beyond 11 is assigned,
/// so `from_u8` maps those to `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BgpUpdateErrorSubcode {
    MalformedAttributeList = 1,
    UnrecognizedWellKnownAttribute = 2,
    MissingWellKnownAttribute = 3,
    AttributeFlagsError = 4,
    AttributeLengthError = 5,
    InvalidOriginAttribute = 6,
    /// Deprecated by RFC 7606 section 6.
    AttributeDiscontinuedDeprecated = 7,
    InvalidNextHop = 8,
    OptionalAttributeError = 9,
    InvalidNetworkField = 10,
    MalformedAsPath = 11,
}

impl BgpUpdateErrorSubcode {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::MalformedAttributeList,
            2 => Self::UnrecognizedWellKnownAttribute,
            3 => Self::MissingWellKnownAttribute,
            4 => Self::AttributeFlagsError,
            5 => Self::AttributeLengthError,
            6 => Self::InvalidOriginAttribute,
            7 => Self::AttributeDiscontinuedDeprecated,
            8 => Self::InvalidNextHop,
            9 => Self::OptionalAttributeError,
            10 => Self::InvalidNetworkField,
            11 => Self::MalformedAsPath,
            _ => return None,
        })
    }
}

/// Header subcodes (RFC 4271 section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BgpHeaderErrorSubcode {
    ConnectionNotSynchronized = 1,
    BadMessageLength = 2,
    BadMessageType = 3,
}

impl BgpHeaderErrorSubcode {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::ConnectionNotSynchronized,
            2 => Self::BadMessageLength,
            3 => Self::BadMessageType,
            _ => return None,
        })
    }
}

/// Cease subcodes (RFC 4486).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BgpCeaseSubcode {
    MaximumPrefixes = 1,
    AdministrativeShutdown = 2,
    PeerDeconfigured = 3,
    AdministrativeReset = 4,
    ConnectionRejected = 5,
    OtherConfigurationChange = 6,
    ConnectionCollision = 7,
    OutOfResources = 8,
    /// RFC 8538 section 5: hard reset of a peer whose graceful-restart
    /// procedures failed.
    HardReset = 9,
    /// RFC 9384 section 3: the BFD session covering this peer went down and
    /// the BGP connection is being torn down as a result.
    BfdDown = 10,
}

impl BgpCeaseSubcode {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::MaximumPrefixes,
            2 => Self::AdministrativeShutdown,
            3 => Self::PeerDeconfigured,
            4 => Self::AdministrativeReset,
            5 => Self::ConnectionRejected,
            6 => Self::OtherConfigurationChange,
            7 => Self::ConnectionCollision,
            8 => Self::OutOfResources,
            9 => Self::HardReset,
            10 => Self::BfdDown,
            _ => return None,
        })
    }
}

/// A parsed NOTIFICATION message (RFC 4271 section 4.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgpNotification {
    pub error_code: u8,
    pub error_subcode: u8,
    /// Optional data (variable-length, often NULL for compactness).
    pub data: Vec<u8>,
}

impl BgpNotification {
    pub fn new(error_code: u8, error_subcode: u8, data: Vec<u8>) -> Self {
        Self {
            error_code,
            error_subcode,
            data,
        }
    }

    pub fn from_code(code: BgpErrorCode, subcode: u8, data: Vec<u8>) -> Self {
        Self::new(code as u8, subcode, data)
    }

    pub fn decode_error(&self) -> Option<(BgpErrorCode, &'static str)> {
        let code = BgpErrorCode::from_u8(self.error_code)?;
        let sub = match code {
            BgpErrorCode::Header => {
                BgpHeaderErrorSubcode::from_u8(self.error_subcode).map(|_| "header subcode")
            }
            BgpErrorCode::Open => {
                BgpOpenErrorSubcode::from_u8(self.error_subcode).map(|_| "open subcode")
            }
            BgpErrorCode::Update => {
                BgpUpdateErrorSubcode::from_u8(self.error_subcode).map(|_| "update subcode")
            }
            BgpErrorCode::Cease => {
                BgpCeaseSubcode::from_u8(self.error_subcode).map(|_| "cease subcode")
            }
            _ => None,
        };
        sub.map(|s| (code, s))
    }
}

/// BGP error kind used by codec/FSM internal results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BgpError {
    /// Wire parse failed; raise the contained NOTIFICATION to the peer.
    Notification(BgpNotification),
    /// Wire parse failed due to truncation; wait for more bytes.
    Truncated,
    /// Wire parse failed for a non-protocol reason (codec bug).
    Codec(String),
    /// The UPDATE's path-attribute list carries a framing error that
    /// RFC 7606 section 4 answers with treat-as-withdraw instead of a session
    /// reset: the last attribute's length exceeds the Total Attribute
    /// Length, or fewer than three (four with the Extended Length bit)
    /// octets remain for an attribute header. The Total Attribute
    /// Length still locates the NLRI field, so the message is
    /// salvaged and every route it advertises is withdrawn
    /// (RFC 7606 section 2) while the session stays up.
    ///
    /// The payload is the salvaged message - the Withdrawn Routes
    /// section, the attributes parsed before the defect, and the NLRI
    /// located through the declared lengths - the log reason
    /// (RFC 7606 section 6 asks for one), and `consumed`: the whole frame's
    /// byte count including the 19-octet header. Streaming decoders
    /// drop that many bytes so the message after the defective one
    /// still parses; an embedder reading from its own buffer does the
    /// same.
    TreatAsWithdraw {
        update: Box<crate::message::update::Update>,
        reason: &'static str,
        consumed: usize,
    },
}
