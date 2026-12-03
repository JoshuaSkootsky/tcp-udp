// src/client.rs
//!
//! UDP initiator for the OTP demo. It verifies the same signed bundle as the
//! server, performs the KEM handshake, and then sends OTP-required frames.

#[path = "bin/demo/mod.rs"]
mod demo;

use std::error::Error;
use std::io::{self, Write};

use tcp_udp::handshake::{initiate, SessionResponse, REQUEST_PACKET_ID, RESPONSE_PACKET_ID};
use tcp_udp::kem::ClassicMcEliece6960119f;
use tcp_udp::{Direction, Ledger, Packet, Session, MAX_DATAGRAM_SIZE};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Duration};

const SERVER_ADDR: &str = "127.0.0.1:8080";
const HANDSHAKE_TIMEOUT_SECONDS: u64 = 10;
const REPLY_TIMEOUT_SECONDS: u64 = 10;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let dir = demo::data_dir();
    let bundle = demo::load_verified_bundle(&dir)?;
    let params = bundle.handshake_params()?;

    // The pads are checked against the signed bundle before the handshake, so
    // a substituted pad file fails closed.
    let (pad_ab, meta_ab) = demo::load_pad(&dir, "pad_ab.otp", Direction::AtoB, &bundle)?;
    let (pad_ba, meta_ba) = demo::load_pad(&dir, "pad_ba.otp", Direction::BtoA, &bundle)?;
    let ledger_ab = Ledger::new_insecure_file_counter(
        meta_ab.id,
        Direction::AtoB,
        demo::ledger_path(&dir, "client", Direction::AtoB),
    )?;
    let ledger_ba = Ledger::new_insecure_file_counter(
        meta_ba.id,
        Direction::BtoA,
        demo::ledger_path(&dir, "client", Direction::BtoA),
    )?;

    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.connect(SERVER_ADDR).await?;
    demo::print_identity(&dir, &bundle, ledger_ab.counter_mode())?;
    if !demo::identity_verified(&dir) {
        eprintln!("WARNING: identity is UNVERIFIED — no human comparison with the peer has been recorded.");
        eprintln!("         Sending anyway is trust-on-first-use. Compare verification codes out of band and");
        eprintln!("         re-run provision on a terminal to record the comparison, then refuse on mismatch.");
    }
    println!("client started; peer {SERVER_ADDR}");

    let kem = ClassicMcEliece6960119f;
    let auth_secret = demo::load_auth_secret(&dir)?;
    let (request, pending) = initiate(
        &kem,
        bundle.kem_public_key(),
        &params,
        &auth_secret,
        demo::now(),
        &mut rand::rngs::OsRng,
    )?;

    let wire = Packet::new(REQUEST_PACKET_ID, request.serialize()?);
    socket.send(&wire.serialize()?).await?;
    println!("handshake request sent; waiting for confirmation...");

    let mut buf = [0u8; MAX_DATAGRAM_SIZE];
    let len = timeout(
        Duration::from_secs(HANDSHAKE_TIMEOUT_SECONDS),
        socket.recv(&mut buf),
    )
    .await??;
    let Some(packet) = Packet::deserialize(&buf[..len]) else {
        return Err("malformed handshake response packet".into());
    };
    if packet.id != RESPONSE_PACKET_ID {
        return Err(format!("unexpected packet id 0x{:04x}", packet.id).into());
    }
    let Some(response) = SessionResponse::deserialize(&packet.payload) else {
        return Err("malformed handshake response".into());
    };
    let keys = pending.finish(&response)?;
    println!("handshake confirmed");

    // From here on, failures are protocol errors, not configuration errors.
    let mut send = Session::otp_with_session(pad_ab, ledger_ab, keys.a_to_b(), keys.session_id())?;
    let mut recv = Session::otp_with_session(pad_ba, ledger_ba, keys.b_to_a(), keys.session_id())?;
    let mut seq = 0u64;

    loop {
        let mut input = String::new();
        print!("\nmessage (or 'quit'): ");
        io::stdout().flush()?;
        if io::stdin().read_line(&mut input)? == 0 {
            break;
        }
        let text = input.trim();
        if text.eq_ignore_ascii_case("quit") {
            break;
        }

        seq += 1;
        let frame = send.seal(seq, text.as_bytes())?;
        let wire = Packet::new(demo::DATA_PACKET_ID, frame);
        socket.send(&wire.serialize()?).await?;

        match timeout(
            Duration::from_secs(REPLY_TIMEOUT_SECONDS),
            socket.recv(&mut buf),
        )
        .await
        {
            Ok(Ok(len)) => match Packet::deserialize(&buf[..len]) {
                Some(packet) if packet.id == demo::DATA_PACKET_ID => {
                    match recv.open(&packet.payload) {
                        Ok(reply) => println!("reply: {}", String::from_utf8_lossy(&reply)),
                        Err(e) => eprintln!("reply rejected: {e}"),
                    }
                }
                _ => eprintln!("unexpected reply packet"),
            },
            Ok(Err(e)) => eprintln!("receive error: {e}"),
            Err(_) => eprintln!("timed out waiting for a reply"),
        }
    }

    println!("client exiting");
    Ok(())
}
