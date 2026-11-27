//! Small message-passing toolkit: length-prefixed packet framing plus
//! AES-256-GCM payload encryption.
//!
//! The canonical datagram wire format (used directly over UDP) is:
//!
//! ```text
//! [id: u16 BE][payload ...]
//! ```
//!
//! Over stream transports (TCP), [`Packet::send`] prefixes the body with a
//! `u16` length that counts the id and payload but not the prefix itself:
//!
//! ```text
//! [len: u16 BE][id: u16 BE][payload ...]
//! ```

pub mod entropy;
pub mod fsutil;
pub mod kdf;
pub mod ledger;
pub mod otp;
pub mod pad;
pub mod padfile;

pub use entropy::EntropySource;
pub use fsutil::{write_atomic_sync, write_sync};
pub use ledger::{FileCounter, Ledger, LedgerError, MonotonicCounter, Range};
pub use otp::{OtpError, Profile, Session};
pub use pad::{Direction, Pad, PadError, PadId};
pub use padfile::{PadFileError, PadMeta};

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Size of each `u16` field (length prefix, packet id) on the wire.
const U16_SIZE: usize = 2;

/// Maximum payload size in bytes.
///
/// The stream framing stores id + payload in a single `u16` length prefix,
/// so payloads beyond this limit cannot be framed.
pub const MAX_PACKET_SIZE: usize = u16::MAX as usize - U16_SIZE;

/// AES-GCM nonce length in bytes.
const NONCE_LEN: usize = 12;

/// AES-GCM authentication tag length in bytes.
const TAG_LEN: usize = 16;

/// Wire-format version for [`EncryptedMessage`].
const VERSION: u8 = 1;

/// Maximum serialized datagram size (id + payload) for the UDP path.
///
/// Conservative IPv6-safe value that avoids IP fragmentation. Stream
/// transports use [`MAX_PACKET_SIZE`] instead; datagrams get their length
/// from the socket boundary and must stay small.
pub const MAX_DATAGRAM_SIZE: usize = 1200;

/// Errors returned when serializing a [`Packet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketError {
    /// The payload exceeds [`MAX_PACKET_SIZE`] and cannot be framed.
    PayloadTooLarge {
        /// The offending payload length.
        len: usize,
        /// The maximum accepted payload length.
        max: usize,
    },
    /// The serialized packet exceeds [`MAX_DATAGRAM_SIZE`].
    DatagramTooLarge {
        /// The offending serialized length.
        len: usize,
        /// The maximum accepted datagram length.
        max: usize,
    },
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PacketError::PayloadTooLarge { len, max } => {
                write!(f, "payload of {len} bytes exceeds the {max}-byte packet limit")
            }
            PacketError::DatagramTooLarge { len, max } => {
                write!(f, "datagram of {len} bytes exceeds the {max}-byte limit")
            }
        }
    }
}

impl std::error::Error for PacketError {}

/// A framed message: a 16-bit id plus an opaque payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub id: u16,
    pub payload: Vec<u8>,
}

impl Packet {
    /// Creates a new packet with an id and payload.
    pub fn new(id: u16, payload: Vec<u8>) -> Self {
        Self { payload, id }
    }

    /// Serializes the packet body: `[id (2 bytes)][payload]`.
    ///
    /// This is the wire format for datagram transports. Stream transports
    /// add the length prefix in [`Packet::send`].
    pub fn serialize(&self) -> Result<Vec<u8>, PacketError> {
        if self.payload.len() > MAX_PACKET_SIZE {
            return Err(PacketError::PayloadTooLarge {
                len: self.payload.len(),
                max: MAX_PACKET_SIZE,
            });
        }
        let mut buf = Vec::with_capacity(U16_SIZE * 2 + self.payload.len());
        buf.extend_from_slice(&self.id.to_be_bytes());
        buf.extend_from_slice(&self.payload);
        Ok(buf)
    }

    /// Serializes for a datagram transport, enforcing the smaller
    /// [`MAX_DATAGRAM_SIZE`] cap so one packet cannot force IP
    /// fragmentation.
    pub fn serialize_datagram(&self) -> Result<Vec<u8>, PacketError> {
        let body = self.serialize()?;
        if body.len() > MAX_DATAGRAM_SIZE {
            return Err(PacketError::DatagramTooLarge {
                len: body.len(),
                max: MAX_DATAGRAM_SIZE,
            });
        }
        Ok(body)
    }

    /// Parses a serialized packet body.
    pub fn deserialize(data: &[u8]) -> Option<Self> {
        if data.len() < U16_SIZE {
            return None;
        }
        let id = u16::from_be_bytes([data[0], data[1]]);
        let payload = data[U16_SIZE..].to_vec();
        Some(Self { id, payload })
    }

    /// Sends the packet over any sink, prefixing a `u16` length that counts
    /// the id and payload but not the prefix itself. Issues a single write.
    pub async fn send<S>(&self, stream: &mut S) -> tokio::io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        let body = self
            .serialize()
            .map_err(|e| tokio::io::Error::new(tokio::io::ErrorKind::InvalidInput, e))?;
        let mut frame = Vec::with_capacity(U16_SIZE + body.len());
        frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
        frame.extend_from_slice(&body);
        stream.write_all(&frame).await
    }

    /// Receives a packet from any source, consuming the length prefix
    /// written by [`Packet::send`].
    pub async fn recv<S>(stream: &mut S) -> tokio::io::Result<Self>
    where
        S: AsyncRead + Unpin,
    {
        let len = stream.read_u16().await? as usize;
        if len < U16_SIZE {
            return Err(tokio::io::Error::new(
                tokio::io::ErrorKind::InvalidData,
                "Packet too short",
            ));
        }

        let id = stream.read_u16().await?;
        let mut payload = vec![0u8; len - U16_SIZE];
        stream.read_exact(&mut payload).await?;
        Ok(Self { payload, id })
    }

    /// Encrypts a payload using AES-256-GCM with a fresh random nonce.
    /// Returns an [`EncryptedMessage`] ready to be sent as a packet payload.
    /// The AES key is derived with Argon2id from the password and the
    /// per-install salt (see [`kdf`]).
    pub fn encrypt_payload(
        password: &str,
        salt: &[u8],
        plaintext: &[u8],
    ) -> Result<EncryptedMessage, String> {
        let key = kdf::derive_key(password, salt)?;
        let cipher =
            Aes256Gcm::new_from_slice(&key).map_err(|e| format!("Invalid key: {e:?}"))?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

        // AES-GCM returns ciphertext || tag; keep them as one buffer so the
        // decryption path never re-slices by hand.
        let ciphertext_with_tag = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|e| format!("Encryption failed: {e:?}"))?;

        Ok(EncryptedMessage {
            nonce: nonce_bytes.to_vec(),
            ciphertext_with_tag,
        })
    }

    /// Decrypts an [`EncryptedMessage`] using AES-256-GCM.
    ///
    /// Returns the original plaintext, or an error if authentication fails
    /// (incorrect password or corrupted data). The key must be derived from
    /// the same password and salt used to encrypt.
    pub fn decrypt_payload(
        password: &str,
        salt: &[u8],
        encrypted_msg: &EncryptedMessage,
    ) -> Result<Vec<u8>, String> {
        if encrypted_msg.nonce.len() != NONCE_LEN {
            return Err(format!(
                "Invalid nonce length {}, expected {NONCE_LEN}",
                encrypted_msg.nonce.len()
            ));
        }
        let key = kdf::derive_key(password, salt)?;
        let cipher =
            Aes256Gcm::new_from_slice(&key).map_err(|e| format!("Invalid key: {e:?}"))?;

        cipher
            .decrypt(
                Nonce::from_slice(&encrypted_msg.nonce),
                encrypted_msg.ciphertext_with_tag.as_ref(),
            )
            .map_err(|_| "Decryption failed (incorrect password or corrupted data)".to_string())
    }
}

/// An encrypted message, designed to be sent as the payload of a [`Packet`].
///
/// Wire format:
///
/// ```text
/// [version: u8][nonce_len: u8][tag_len: u8][nonce][ciphertext_with_tag]
/// ```
///
/// `ciphertext_with_tag` is the AES-GCM ciphertext with its authentication
/// tag as the trailing `tag_len` bytes. The leading version byte keeps the
/// layout extensible without a flag day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedMessage {
    /// The unique nonce (12 bytes for AES-GCM).
    pub nonce: Vec<u8>,
    /// The encrypted data with the 16-byte authentication tag appended.
    pub ciphertext_with_tag: Vec<u8>,
}

impl EncryptedMessage {
    /// Combines the fields into a single byte vector for transmission.
    pub fn serialize(&self) -> Vec<u8> {
        debug_assert_eq!(self.nonce.len(), NONCE_LEN, "AES-GCM nonce length is fixed");
        debug_assert!(
            self.ciphertext_with_tag.len() >= TAG_LEN,
            "ciphertext must carry its authentication tag"
        );
        let mut buf = Vec::with_capacity(3 + self.nonce.len() + self.ciphertext_with_tag.len());
        buf.push(VERSION);
        buf.push(self.nonce.len() as u8);
        buf.push(TAG_LEN as u8);
        buf.extend_from_slice(&self.nonce);
        buf.extend_from_slice(&self.ciphertext_with_tag);
        buf
    }

    /// Deserializes a byte vector back into an [`EncryptedMessage`].
    pub fn deserialize(data: &[u8]) -> Option<Self> {
        if data.len() < 3 {
            // Need version, nonce_len and tag_len.
            return None;
        }
        if data[0] != VERSION {
            return None;
        }

        let nonce_len = data[1] as usize;
        let tag_len = data[2] as usize;

        // AES-GCM fixes both parameters; reject anything else so malformed
        // frames fail here instead of failing decryption with an opaque error.
        if nonce_len != NONCE_LEN || tag_len != TAG_LEN {
            return None;
        }

        let header = 3;
        // The body must hold the nonce and the full tag; the ciphertext
        // itself may be empty (encrypting an empty plaintext).
        if data.len() < header + nonce_len + tag_len {
            return None;
        }

        Some(Self {
            nonce: data[header..header + nonce_len].to_vec(),
            ciphertext_with_tag: data[header + nonce_len..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    const PASSWORD: &str = "correct horse battery staple";
    const PLAINTEXT: &[u8] = b"attack at dawn";
    const SALT: [u8; kdf::SALT_LEN] = *b"0123456789abcdef";
    const OTHER_SALT: [u8; kdf::SALT_LEN] = *b"fedcba9876543210";

    // --- Packet codec -----------------------------------------------------

    #[test]
    fn packet_serializes_id_then_payload() {
        let p = Packet::new(0x0102, b"hi".to_vec());
        assert_eq!(p.serialize().unwrap(), vec![0x01, 0x02, b'h', b'i']);
    }

    #[test]
    fn packet_round_trips_through_deserialize() {
        let p = Packet::new(7, b"payload".to_vec());
        let bytes = p.serialize().unwrap();
        assert_eq!(Packet::deserialize(&bytes), Some(p));
    }

    #[test]
    fn packet_deserialize_rejects_short_input() {
        assert_eq!(Packet::deserialize(&[]), None);
        assert_eq!(Packet::deserialize(&[0x00]), None);
    }

    #[tokio::test]
    async fn packet_round_trips_over_stream() {
        let (mut a, mut b) = duplex(1024);
        let p = Packet::new(9, b"stream".to_vec());
        p.send(&mut a).await.unwrap();
        assert_eq!(Packet::recv(&mut b).await.unwrap(), p);
    }

    #[tokio::test]
    async fn recv_rejects_length_prefix_below_two() {
        let (mut a, mut b) = duplex(64);
        a.write_u16(1).await.unwrap(); // a length of 1 cannot even hold the id
        let err = Packet::recv(&mut b).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn send_rejects_oversized_payload() {
        let (mut a, _b) = duplex(64);
        let p = Packet::new(1, vec![0u8; MAX_PACKET_SIZE + 1]);
        let err = p.send(&mut a).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn serialize_rejects_oversized_payload() {
        let p = Packet::new(1, vec![0u8; MAX_PACKET_SIZE + 1]);
        assert_eq!(
            p.serialize(),
            Err(PacketError::PayloadTooLarge {
                len: MAX_PACKET_SIZE + 1,
                max: MAX_PACKET_SIZE,
            })
        );
    }

    #[test]
    fn serialize_accepts_maximum_payload() {
        let p = Packet::new(1, vec![0u8; MAX_PACKET_SIZE]);
        let bytes = p.serialize().unwrap();
        assert_eq!(bytes.len(), U16_SIZE + MAX_PACKET_SIZE);
        // The body is what the stream framing's u16 prefix counts, so at the
        // maximum payload it must fit u16 exactly.
        assert_eq!(bytes.len(), u16::MAX as usize);
    }

    // --- EncryptedMessage --------------------------------------------------

    #[test]
    fn encrypted_round_trip_recovers_plaintext() {
        let msg = Packet::encrypt_payload(PASSWORD, &SALT, PLAINTEXT).unwrap();
        assert_eq!(
            Packet::decrypt_payload(PASSWORD, &SALT, &msg).unwrap(),
            PLAINTEXT
        );
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let msg = Packet::encrypt_payload(PASSWORD, &SALT, b"").unwrap();
        assert_eq!(Packet::decrypt_payload(PASSWORD, &SALT, &msg).unwrap(), b"");
    }

    #[test]
    fn fresh_nonce_per_message() {
        let a = Packet::encrypt_payload(PASSWORD, &SALT, PLAINTEXT).unwrap();
        let b = Packet::encrypt_payload(PASSWORD, &SALT, PLAINTEXT).unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext_with_tag, b.ciphertext_with_tag);
    }

    #[test]
    fn wrong_password_fails_to_decrypt() {
        let msg = Packet::encrypt_payload(PASSWORD, &SALT, PLAINTEXT).unwrap();
        assert!(Packet::decrypt_payload("wrong password", &SALT, &msg).is_err());
    }

    #[test]
    fn salt_mismatch_fails_to_decrypt() {
        let msg = Packet::encrypt_payload(PASSWORD, &SALT, PLAINTEXT).unwrap();
        assert!(Packet::decrypt_payload(PASSWORD, &OTHER_SALT, &msg).is_err());
    }

    #[test]
    fn flipped_ciphertext_byte_fails_authentication() {
        let mut msg = Packet::encrypt_payload(PASSWORD, &SALT, PLAINTEXT).unwrap();
        msg.ciphertext_with_tag[0] ^= 0x01;
        assert!(Packet::decrypt_payload(PASSWORD, &SALT, &msg).is_err());
    }

    #[test]
    fn flipped_tag_byte_fails_authentication() {
        let mut msg = Packet::encrypt_payload(PASSWORD, &SALT, PLAINTEXT).unwrap();
        let last = msg.ciphertext_with_tag.len() - 1;
        msg.ciphertext_with_tag[last] ^= 0x01;
        assert!(Packet::decrypt_payload(PASSWORD, &SALT, &msg).is_err());
    }

    #[test]
    fn encrypted_message_wire_round_trip() {
        let msg = Packet::encrypt_payload(PASSWORD, &SALT, PLAINTEXT).unwrap();
        let bytes = msg.serialize();
        assert_eq!(EncryptedMessage::deserialize(&bytes), Some(msg));
    }

    #[test]
    fn encrypted_message_deserialize_rejects_bad_parameters() {
        // Header claiming an 11-byte nonce.
        let mut bytes = vec![VERSION, 11u8, TAG_LEN as u8];
        bytes.extend_from_slice(&[0u8; 11 + TAG_LEN]);
        assert_eq!(EncryptedMessage::deserialize(&bytes), None);

        // Header claiming a 15-byte tag.
        let mut bytes = vec![VERSION, NONCE_LEN as u8, 15];
        bytes.extend_from_slice(&[0u8; NONCE_LEN + 15]);
        assert_eq!(EncryptedMessage::deserialize(&bytes), None);

        // Truncated body: claims nonce + tag but carries neither in full.
        let mut bytes = vec![VERSION, NONCE_LEN as u8, TAG_LEN as u8];
        bytes.extend_from_slice(&[0u8; NONCE_LEN + TAG_LEN - 1]);
        assert_eq!(EncryptedMessage::deserialize(&bytes), None);
    }

    #[test]
    fn encrypted_message_rejects_unknown_version() {
        let mut bytes = vec![VERSION + 1, NONCE_LEN as u8, TAG_LEN as u8];
        bytes.extend_from_slice(&[0u8; NONCE_LEN + TAG_LEN]);
        assert_eq!(EncryptedMessage::deserialize(&bytes), None);
    }

    // --- Golden wire vectors ------------------------------------------------
    //
    // These pin the exact byte layout. Any future refactor that silently
    // changes the format fails here instead of only failing interop.

    #[test]
    fn golden_packet_wire_vector() {
        // Datagram body: [id: u16 BE][payload].
        let p = Packet::new(0x0102, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(
            p.serialize().unwrap(),
            vec![0x01, 0x02, 0xDE, 0xAD, 0xBE, 0xEF]
        );
    }

    #[tokio::test]
    async fn golden_stream_frame_vector() {
        // Stream framing: [len: u16 BE][id: u16 BE][payload], where len
        // counts id + payload but not itself.
        let (mut a, mut b) = duplex(64);
        Packet::new(0x0102, vec![0xAA, 0xBB])
            .send(&mut a)
            .await
            .unwrap();
        let mut raw = [0u8; 6];
        b.read_exact(&mut raw).await.unwrap();
        assert_eq!(raw, [0x00, 0x04, 0x01, 0x02, 0xAA, 0xBB]);
    }

    #[test]
    fn golden_encrypted_message_vector() {
        // [version][nonce_len][tag_len][nonce][ciphertext||tag].
        let msg = EncryptedMessage {
            nonce: vec![0x01; NONCE_LEN],
            ciphertext_with_tag: vec![0xAB; 4 + TAG_LEN],
        };
        let mut expected = vec![VERSION, NONCE_LEN as u8, TAG_LEN as u8];
        expected.extend_from_slice(&[0x01; NONCE_LEN]);
        expected.extend_from_slice(&[0xAB; 4 + TAG_LEN]);
        assert_eq!(msg.serialize(), expected);
        assert_eq!(EncryptedMessage::deserialize(&expected), Some(msg));
    }

    #[test]
    fn golden_full_packet_vector() {
        // Nesting: Packet(id=1, EncryptedMessage(...)).
        let msg = EncryptedMessage {
            nonce: vec![0x00; NONCE_LEN],
            ciphertext_with_tag: vec![0x11; 3 + TAG_LEN],
        };
        let packet = Packet::new(1, msg.serialize());
        let bytes = packet.serialize().unwrap();

        let mut expected = vec![0x00, 0x01, VERSION, NONCE_LEN as u8, TAG_LEN as u8];
        expected.extend_from_slice(&[0x00; NONCE_LEN]);
        expected.extend_from_slice(&[0x11; 3 + TAG_LEN]);
        assert_eq!(bytes, expected);
    }

    // --- Datagram cap -------------------------------------------------------

    #[test]
    fn datagram_cap_rejects_oversized() {
        let p = Packet::new(1, vec![0u8; MAX_DATAGRAM_SIZE]);
        assert!(matches!(
            p.serialize_datagram(),
            Err(PacketError::DatagramTooLarge { .. })
        ));
    }

    #[test]
    fn datagram_cap_accepts_exactly_max() {
        let p = Packet::new(1, vec![0u8; MAX_DATAGRAM_SIZE - U16_SIZE]);
        let body = p.serialize_datagram().unwrap();
        assert_eq!(body.len(), MAX_DATAGRAM_SIZE);
    }

    // --- Parser robustness --------------------------------------------------

    #[test]
    fn decoders_never_panic_on_arbitrary_bytes() {
        // Deterministic pseudo-random corpus. The cargo-fuzz target in
        // fuzz/ does the coverage-guided version of this.
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        for len in 0..256 {
            let mut data = vec![0u8; len];
            for b in data.iter_mut() {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                *b = (state >> 33) as u8;
            }
            let _ = Packet::deserialize(&data);
            let _ = EncryptedMessage::deserialize(&data);
            let _ = crate::padfile::parse(&data);
        }
    }

    #[test]
    fn decrypt_rejects_wrong_nonce_length() {
        let msg = Packet::encrypt_payload(PASSWORD, &SALT, PLAINTEXT).unwrap();
        let mut tampered = msg.clone();
        tampered.nonce.push(0u8);
        assert!(Packet::decrypt_payload(PASSWORD, &SALT, &tampered).is_err());
    }

    // --- Full stack ---------------------------------------------------------

    #[test]
    fn full_wire_round_trip() {
        // encrypt -> packet payload -> serialize -> deserialize -> decrypt
        let msg = Packet::encrypt_payload(PASSWORD, &SALT, PLAINTEXT).unwrap();
        let packet = Packet::new(1, msg.serialize());
        let bytes = packet.serialize().unwrap();
        let parsed = Packet::deserialize(&bytes).unwrap();
        let parsed_msg = EncryptedMessage::deserialize(&parsed.payload).unwrap();
        assert_eq!(
            Packet::decrypt_payload(PASSWORD, &SALT, &parsed_msg).unwrap(),
            PLAINTEXT
        );
    }
}
