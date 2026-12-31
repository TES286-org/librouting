//! LDP message-type and TLV-type constants (RFC 5036 section 3).
//! Exposes lr_ldp::pdu::{MessageType, TlvType} as C constants.

#![allow(dead_code)]

// ---- MessageType (RFC 5036 section 3.4 - u16 wire values) ----

pub const LR_LDP_MSG_NOTIFICATION: u16 = 0x0001;
pub const LR_LDP_MSG_HELLO: u16 = 0x0100;
pub const LR_LDP_MSG_INITIALIZATION: u16 = 0x0200;
pub const LR_LDP_MSG_KEEPALIVE: u16 = 0x0201;
pub const LR_LDP_MSG_CAPABILITY: u16 = 0x0202;
pub const LR_LDP_MSG_ADDRESS: u16 = 0x0300;
pub const LR_LDP_MSG_ADDRESS_WITHDRAW: u16 = 0x0301;
pub const LR_LDP_MSG_LABEL_MAPPING: u16 = 0x0400;
pub const LR_LDP_MSG_LABEL_REQUEST: u16 = 0x0401;
pub const LR_LDP_MSG_LABEL_WITHDRAW: u16 = 0x0402;
pub const LR_LDP_MSG_LABEL_RELEASE: u16 = 0x0403;
pub const LR_LDP_MSG_LABEL_ABORT_REQUEST: u16 = 0x0404;

// ---- TlvType (RFC 5036 section 3.4.1 - u16 wire values) ----

pub const LR_LDP_TLV_FEC: u16 = 0x0100;
pub const LR_LDP_TLV_ADDRESS_LIST: u16 = 0x0101;
pub const LR_LDP_TLV_HOP_COUNT: u16 = 0x0103;
pub const LR_LDP_TLV_PATH_VECTOR: u16 = 0x0104;
pub const LR_LDP_TLV_GENERIC_LABEL: u16 = 0x0200;
pub const LR_LDP_TLV_ATM_LABEL: u16 = 0x0201;
pub const LR_LDP_TLV_FRAME_RELAY_LABEL: u16 = 0x0202;
pub const LR_LDP_TLV_STATUS: u16 = 0x0300;
pub const LR_LDP_TLV_EXTENDED_STATUS: u16 = 0x0301;
pub const LR_LDP_TLV_RETURNED_PDU: u16 = 0x0302;
pub const LR_LDP_TLV_RETURNED_MESSAGE: u16 = 0x0303;
pub const LR_LDP_TLV_COMMON_HELLO_PARAMETERS: u16 = 0x0400;
pub const LR_LDP_TLV_CONFIG_SEQUENCE_NUMBER: u16 = 0x0402;
pub const LR_LDP_TLV_COMMON_SESSION_PARAMETERS: u16 = 0x0500;
pub const LR_LDP_TLV_ATM_SESSION_PARAMETERS: u16 = 0x0501;
pub const LR_LDP_TLV_FRAME_RELAY_SESSION_PARAMETERS: u16 = 0x0502;
pub const LR_LDP_TLV_LABEL_REQUEST_MESSAGE_ID: u16 = 0x0600;
pub const LR_LDP_TLV_LDP_CAPABILITY: u16 = 0x0601;

// ---- LDP status codes (RFC 5036 section 3.5.7 - u32 wire values) ----
//
// NOT defined here. The wire-value set lives in
// [`crate::ldp_tlv`] (`LR_LDP_STATUS_SHUTDOWN = 0x8000_000A` etc.) -
// those are the exact codes `lr_ldp::tlv::Status` carries on the wire
// and the engine writes into `lr_ldp_engine_event_t::status_code`.
// This module previously re-declared the same names with small
// sequential values (SHUTDOWN = 11), which cbindgen picked for the
// header, so a consumer matching events against the constants got
// the wrong answer for every code. The single definition is
// re-exported below so historical `crate::ldp_constants::` paths keep
// resolving.
pub use crate::ldp_tlv::{
    LR_LDP_STATUS_BAD_LDP_IDENTIFIER, LR_LDP_STATUS_BAD_MESSAGE_LENGTH,
    LR_LDP_STATUS_BAD_PDU_LENGTH, LR_LDP_STATUS_BAD_PROTOCOL_VERSION, LR_LDP_STATUS_BAD_TLV_LENGTH,
    LR_LDP_STATUS_DUAL_STACK_NONCOMPLIANCE, LR_LDP_STATUS_HOLD_TIMER_EXPIRED,
    LR_LDP_STATUS_INTERNAL_ERROR, LR_LDP_STATUS_KEEPALIVE_TIMER_EXPIRED,
    LR_LDP_STATUS_LABEL_REQUEST_ABORTED, LR_LDP_STATUS_LABEL_RESOURCE_AVAILABLE,
    LR_LDP_STATUS_LOOP_DETECTED, LR_LDP_STATUS_MALFORMED_TLV_VALUE,
    LR_LDP_STATUS_MISSING_MESSAGE_PARAMETERS, LR_LDP_STATUS_NO_LABEL_RESOURCE,
    LR_LDP_STATUS_NO_ROUTE, LR_LDP_STATUS_SESSION_REJECTED_BAD_KEEPALIVE_TIME,
    LR_LDP_STATUS_SESSION_REJECTED_NO_HELLO, LR_LDP_STATUS_SESSION_REJECTED_PARAMETERS_ADV_MODE,
    LR_LDP_STATUS_SESSION_REJECTED_PARAMETERS_LABEL_RANGE,
    LR_LDP_STATUS_SESSION_REJECTED_PARAMETERS_MAX_PDU, LR_LDP_STATUS_SHUTDOWN,
    LR_LDP_STATUS_SUCCESS, LR_LDP_STATUS_TRANSPORT_CONNECTION_MISMATCH, LR_LDP_STATUS_UNKNOWN_FEC,
    LR_LDP_STATUS_UNKNOWN_MESSAGE_TYPE, LR_LDP_STATUS_UNKNOWN_TLV,
    LR_LDP_STATUS_UNSUPPORTED_ADDRESS_FAMILY,
};

#[cfg(test)]
mod tests {
    use super::*;
    use lr_ldp::pdu::{MessageType, TlvType};

    #[test]
    fn msg_type_constants_match_rust_enum() {
        assert_eq!(LR_LDP_MSG_NOTIFICATION, MessageType::Notification as u16);
        assert_eq!(LR_LDP_MSG_HELLO, MessageType::Hello as u16);
        assert_eq!(
            LR_LDP_MSG_INITIALIZATION,
            MessageType::Initialization as u16
        );
        assert_eq!(LR_LDP_MSG_KEEPALIVE, MessageType::KeepAlive as u16);
        assert_eq!(LR_LDP_MSG_CAPABILITY, MessageType::Capability as u16);
        assert_eq!(LR_LDP_MSG_ADDRESS, MessageType::Address as u16);
        assert_eq!(
            LR_LDP_MSG_ADDRESS_WITHDRAW,
            MessageType::AddressWithdraw as u16
        );
        assert_eq!(LR_LDP_MSG_LABEL_MAPPING, MessageType::LabelMapping as u16);
        assert_eq!(LR_LDP_MSG_LABEL_REQUEST, MessageType::LabelRequest as u16);
        assert_eq!(LR_LDP_MSG_LABEL_WITHDRAW, MessageType::LabelWithdraw as u16);
        assert_eq!(LR_LDP_MSG_LABEL_RELEASE, MessageType::LabelRelease as u16);
        assert_eq!(
            LR_LDP_MSG_LABEL_ABORT_REQUEST,
            MessageType::LabelAbortRequest as u16
        );
    }

    #[test]
    fn tlv_type_constants_match_rust_enum() {
        assert_eq!(LR_LDP_TLV_FEC, TlvType::Fec as u16);
        assert_eq!(LR_LDP_TLV_ADDRESS_LIST, TlvType::AddressList as u16);
        assert_eq!(LR_LDP_TLV_HOP_COUNT, TlvType::HopCount as u16);
        assert_eq!(LR_LDP_TLV_PATH_VECTOR, TlvType::PathVector as u16);
        assert_eq!(LR_LDP_TLV_GENERIC_LABEL, TlvType::GenericLabel as u16);
        assert_eq!(LR_LDP_TLV_ATM_LABEL, TlvType::AtmLabel as u16);
        assert_eq!(
            LR_LDP_TLV_FRAME_RELAY_LABEL,
            TlvType::FrameRelayLabel as u16
        );
        assert_eq!(LR_LDP_TLV_STATUS, TlvType::Status as u16);
        assert_eq!(LR_LDP_TLV_EXTENDED_STATUS, TlvType::ExtendedStatus as u16);
        assert_eq!(LR_LDP_TLV_RETURNED_PDU, TlvType::ReturnedPdu as u16);
        assert_eq!(LR_LDP_TLV_RETURNED_MESSAGE, TlvType::ReturnedMessage as u16);
        assert_eq!(
            LR_LDP_TLV_COMMON_HELLO_PARAMETERS,
            TlvType::CommonHelloParameters as u16
        );
        assert_eq!(
            LR_LDP_TLV_CONFIG_SEQUENCE_NUMBER,
            TlvType::ConfigSequenceNumber as u16
        );
        assert_eq!(
            LR_LDP_TLV_COMMON_SESSION_PARAMETERS,
            TlvType::CommonSessionParameters as u16
        );
        assert_eq!(
            LR_LDP_TLV_ATM_SESSION_PARAMETERS,
            TlvType::AtmSessionParameters as u16
        );
        assert_eq!(
            LR_LDP_TLV_FRAME_RELAY_SESSION_PARAMETERS,
            TlvType::FrameRelaySessionParameters as u16
        );
        assert_eq!(
            LR_LDP_TLV_LABEL_REQUEST_MESSAGE_ID,
            TlvType::LabelRequestMessageId as u16
        );
        assert_eq!(LR_LDP_TLV_LDP_CAPABILITY, TlvType::LdpCapability as u16);
    }

    #[test]
    fn status_constants_carry_the_wire_values() {
        // RFC 5036 section 3.5.7/section 3.9 and RFC 7552 section 5: every FFI
        // constant equals the `StatusCode` the engine writes into its events -
        // the E-bit rides exactly the codes the registry marks fatal.
        use lr_ldp::tlv::StatusCode;
        assert_eq!(LR_LDP_STATUS_SUCCESS, StatusCode::SUCCESS.0);
        assert_eq!(
            LR_LDP_STATUS_BAD_LDP_IDENTIFIER,
            StatusCode::BAD_LDP_IDENTIFIER.0
        );
        assert_eq!(
            LR_LDP_STATUS_BAD_PROTOCOL_VERSION,
            StatusCode::BAD_PROTOCOL_VERSION.0
        );
        assert_eq!(LR_LDP_STATUS_BAD_PDU_LENGTH, StatusCode::BAD_PDU_LENGTH.0);
        assert_eq!(
            LR_LDP_STATUS_UNKNOWN_MESSAGE_TYPE,
            StatusCode::UNKNOWN_MESSAGE_TYPE.0
        );
        assert_eq!(
            LR_LDP_STATUS_BAD_MESSAGE_LENGTH,
            StatusCode::BAD_MESSAGE_LENGTH.0
        );
        assert_eq!(LR_LDP_STATUS_UNKNOWN_TLV, StatusCode::UNKNOWN_TLV.0);
        assert_eq!(LR_LDP_STATUS_BAD_TLV_LENGTH, StatusCode::BAD_TLV_LENGTH.0);
        assert_eq!(
            LR_LDP_STATUS_MALFORMED_TLV_VALUE,
            StatusCode::MALFORMED_TLV_VALUE.0
        );
        assert_eq!(
            LR_LDP_STATUS_HOLD_TIMER_EXPIRED,
            StatusCode::HOLD_TIMER_EXPIRED.0
        );
        assert_eq!(LR_LDP_STATUS_SHUTDOWN, StatusCode::SHUTDOWN.0);
        assert_eq!(LR_LDP_STATUS_LOOP_DETECTED, StatusCode::LOOP_DETECTED.0);
        assert_eq!(LR_LDP_STATUS_UNKNOWN_FEC, StatusCode::UNKNOWN_FEC.0);
        assert_eq!(LR_LDP_STATUS_NO_ROUTE, StatusCode::NO_ROUTE.0);
        assert_eq!(
            LR_LDP_STATUS_NO_LABEL_RESOURCE,
            StatusCode::NO_LABEL_RESOURCES.0
        );
        assert_eq!(
            LR_LDP_STATUS_LABEL_RESOURCE_AVAILABLE,
            StatusCode::LABEL_RESOURCES_AVAILABLE.0
        );
        assert_eq!(
            LR_LDP_STATUS_SESSION_REJECTED_NO_HELLO,
            StatusCode::SESSION_REJECTED_NO_HELLO.0
        );
        assert_eq!(
            LR_LDP_STATUS_SESSION_REJECTED_PARAMETERS_ADV_MODE,
            StatusCode::SESSION_REJECTED_PARAMETERS_ADV_MODE.0
        );
        assert_eq!(
            LR_LDP_STATUS_SESSION_REJECTED_PARAMETERS_MAX_PDU,
            StatusCode::SESSION_REJECTED_PARAMETERS_MAX_PDU.0
        );
        assert_eq!(
            LR_LDP_STATUS_SESSION_REJECTED_PARAMETERS_LABEL_RANGE,
            StatusCode::SESSION_REJECTED_PARAMETERS_LABEL_RANGE.0
        );
        assert_eq!(
            LR_LDP_STATUS_KEEPALIVE_TIMER_EXPIRED,
            StatusCode::KEEPALIVE_TIMER_EXPIRED.0
        );
        assert_eq!(
            LR_LDP_STATUS_LABEL_REQUEST_ABORTED,
            StatusCode::LABEL_REQUEST_ABORTED.0
        );
        assert_eq!(
            LR_LDP_STATUS_MISSING_MESSAGE_PARAMETERS,
            StatusCode::MISSING_MESSAGE_PARAMETERS.0
        );
        assert_eq!(
            LR_LDP_STATUS_UNSUPPORTED_ADDRESS_FAMILY,
            StatusCode::UNSUPPORTED_ADDRESS_FAMILY.0
        );
        assert_eq!(
            LR_LDP_STATUS_SESSION_REJECTED_BAD_KEEPALIVE_TIME,
            StatusCode::SESSION_REJECTED_BAD_KEEPALIVE_TIME.0
        );
        assert_eq!(LR_LDP_STATUS_INTERNAL_ERROR, StatusCode::INTERNAL_ERROR.0);
        assert_eq!(
            LR_LDP_STATUS_TRANSPORT_CONNECTION_MISMATCH,
            StatusCode::TRANSPORT_CONNECTION_MISMATCH.0
        );
        assert_eq!(
            LR_LDP_STATUS_DUAL_STACK_NONCOMPLIANCE,
            StatusCode::DUAL_STACK_NONCOMPLIANCE.0
        );
    }

    #[test]
    fn dual_stack_capability_tlv_carries_the_wire_value() {
        // RFC 7552 section 6.1.1 assigns 0x0701 from the 0x0700-0x07ff
        // IETF-consensus range.
        use crate::ldp_tlv::LR_LDP_TLV_DUAL_STACK_CAPABILITY;
        use lr_ldp::pdu::TlvType;
        assert_eq!(
            LR_LDP_TLV_DUAL_STACK_CAPABILITY,
            TlvType::DualStackCapability as u16
        );
    }
}
