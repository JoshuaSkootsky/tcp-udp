// src/main.rs
//!
//! UDP responder for the OTP demo.
//!
//! At startup it verifies the signed bundle (which pins the KEM key and both
//! pad commitments), loads the pads, and waits for a handshake request. Once
//! the handshake completes it can decrypt OTP-required frames and echo replies
//! on the reverse pad.

#[path = "bin/demo/mod.rs"]
mod demo;

use std::error::Error;
use std::net::SocketAddr;

use chrono::Local;
use tcp_udp::handshake::{
    respond, ReplayCache, SessionRequest, DEFAULT_MAX_CLOCK_SKEW, REQUEST_PACKET_ID,
    RESPONSE_PACKET_ID,
};
use tcp_udp::kem::{ClassicMcEliece6960119f, Kem, SecretKey};
use tcp_udp::{Direction, Ledger, Packet, Session, MAX_DATAGRAM_SIZE};
use tokio::net::UdpSocket;
use tokio::time::{interval, Duration};

const LOCAL_HOST: &str = "127.0.0.1";
const LOCAL_PORT: u16 = 8080;
const HEARTBEAT_SECONDS: u64 = 5;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let dir = demo::data_dir();
    let bundle = demo::load_verified_bundle(&dir)?;
    let params = bundle.handshake_params()?;

    let kem = ClassicMcEliece6960119f;
    let secret_bytes = std::fs::read(dir.join("kem.sk"))?;
    if secret_bytes.len() != <ClassicMcEliece6960119f as Kem>::SECRET_KEY_LEN {
        return Err("kem.sk has the wrong length".into());
    }
    let secret_key = SecretKey::from_bytes(secret_bytes);
    let auth_secret = demo::load_auth_secret(&dir)?;

    // Load both pads and check them against the signed commitments before
    // accepting any traffic.
    let (pad_ab, meta_ab) = demo::load_pad(&dir, "pad_ab.otp", Direction::AtoB, &bundle)?;
    let (pad_ba, meta_ba) = demo::load_pad(&dir, "pad_ba.otp", Direction::BtoA, &bundle)?;
    let ledger_ab = Ledger::new_insecure_file_counter(
        meta_ab.id,
        Direction::AtoB,
        demo::ledger_path(&dir, "server", Direction::AtoB),
    )?;
    let ledger_ba = Ledger::new_insecure_file_counter(
        meta_ba.id,
        Direction::BtoA,
        demo::ledger_path(&dir, "server", Direction::BtoA),
    )?;

    let socket = UdpSocket::bind((LOCAL_HOST, LOCAL_PORT)).await?;
    demo::print_identity(&dir, &bundle, ledger_ab.counter_mode())?;
    println!(
        "UDP server listening on {LOCAL_HOST}:{LOCAL_PORT}; profile {:?}, pad {} / {}",
        bundle.profile(),
        hex::encode(params.pad_a),
        hex::encode(params.pad_b)
    );

    // Pads are consumed by the first successful handshake; a second request
    // is ignored rather than allowing pad reuse.
    let mut pending_pads = Some((pad_ab, ledger_ab, pad_ba, ledger_ba));
    let mut recv_session: Option<Session> = None;
    let mut send_session: Option<Session> = None;
    let mut peer: Option<SocketAddr> = None;
    let mut replay = ReplayCache::default();
    let mut send_seq = 0u64;

    let mut buf = [0u8; MAX_DATAGRAM_SIZE];
    let mut heartbeat = interval(Duration::from_secs(HEARTBEAT_SECONDS));

    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                println!("[{}] heartbeat", Local::now().format("%H:%M:%S"));
            }
            result = socket.recv_from(&mut buf) => {
                let (len, addr) = result?;
                let Some(packet) = Packet::deserialize(&buf[..len]) else {
                    continue;
                };

                match packet.id {
                    REQUEST_PACKET_ID => {
                        if recv_session.is_some() {
                            eprintln!("ignoring handshake on an established session");
                            continue;
                        }
                        let Some(request) = SessionRequest::deserialize(&packet.payload) else {
                            eprintln!("malformed handshake request from {addr}");
                            continue;
                        };
                        match respond(
                            &kem,
                            &secret_key,
                            &params,
                            &auth_secret,
                            &request,
                            demo::now(),
                            DEFAULT_MAX_CLOCK_SKEW,
                            &mut replay,
                            &mut rand::rngs::OsRng,
                        ) {
                            Ok((response, keys)) => {
                                let Some((pad_ab, ledger_ab, pad_ba, ledger_ba)) =
                                    pending_pads.take()
                                else {
                                    eprintln!("no pads left for a second handshake");
                                    continue;
                                };
                                recv_session = Some(Session::otp_with_session(
                                    pad_ab,
                                    ledger_ab,
                                    keys.a_to_b(),
                                    keys.session_id(),
                                )?);
                                send_session = Some(Session::otp_with_session(
                                    pad_ba,
                                    ledger_ba,
                                    keys.b_to_a(),
                                    keys.session_id(),
                                )?);
                                peer = Some(addr);
                                let wire = Packet::new(RESPONSE_PACKET_ID, response.serialize());
                                socket.send_to(&wire.serialize()?, addr).await?;
                                println!("handshake complete with {addr}");
                            }
                            Err(e) => eprintln!("handshake rejected from {addr}: {e}"),
                        }
                    }
                    demo::DATA_PACKET_ID => {
                        if peer != Some(addr) {
                            continue;
                        }
                        let (Some(recv), Some(send)) =
                            (recv_session.as_mut(), send_session.as_mut())
                        else {
                            continue;
                        };
                        match recv.open(&packet.payload) {
                            Ok(plaintext) => {
                                let text = String::from_utf8_lossy(&plaintext);
                                println!("from {addr}: {text}");
                                send_seq += 1;
                                let reply = format!("echo: {text}");
                                let frame = send.seal(send_seq, reply.as_bytes())?;
                                let wire = Packet::new(demo::DATA_PACKET_ID, frame);
                                socket.send_to(&wire.serialize()?, addr).await?;
                            }
                            Err(e) => eprintln!("frame rejected from {addr}: {e}"),
                        }
                    }
                    other => eprintln!("ignoring packet id 0x{other:04x} from {addr}"),
                }
            }
        }
    }
}
