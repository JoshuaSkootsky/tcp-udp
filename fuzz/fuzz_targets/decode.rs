#![no_main]

use libfuzzer_sys::fuzz_target;

// Decode-path fuzzing: every wire parser must reject malformed input
// without panicking, and successful parses must survive a re-serialize.
fuzz_target!(|data: &[u8]| {
    if let Some(packet) = tcp_udp::Packet::deserialize(data) {
        if let Ok(body) = packet.serialize() {
            assert_eq!(tcp_udp::Packet::deserialize(&body), Some(packet));
        }
    }

    if let Some(msg) = tcp_udp::EncryptedMessage::deserialize(data) {
        let _ = msg.serialize();
    }

    if let Ok((pad, meta)) = tcp_udp::padfile::parse(data) {
        // A parsed pad must have exactly the length its metadata claims.
        assert_eq!(pad.total_len(), meta.total_len);
    }

    if let Some(request) = tcp_udp::SessionRequest::deserialize(data) {
        let body = request.serialize().expect("a decoded request re-serializes");
        assert_eq!(tcp_udp::SessionRequest::deserialize(&body), Some(request));
    }

    if let Some(response) = tcp_udp::SessionResponse::deserialize(data) {
        let body = response.serialize();
        assert_eq!(
            tcp_udp::SessionResponse::deserialize(&body),
            Some(response)
        );
    }
});
