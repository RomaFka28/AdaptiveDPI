//! Known-answer tests for the dependency-free QUIC crypto module.
//!
//! Vectors come from FIPS 180-4, RFC 5869, FIPS 197, the NIST GCM
//! specification and RFC 9001 Appendix A.

use adpi_packet::quic::parse_quic_initial;
use adpi_packet::quic_crypto::{
    aes128_gcm_open, aes128_gcm_seal, aes128_header_protection_mask, hkdf_expand_label,
    hkdf_sha256_expand, hkdf_sha256_extract, quic_nonce, quic_v1_client_initial_keys,
    quic_v1_initial_keys, sha256, Aes128, QUIC_V1_INITIAL_SALT,
};
use adpi_packet::tls::{extract_sni_from_handshake, extract_sni_from_partial_handshake};

/// Decodes a hex string, ignoring whitespace.
fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert_eq!(
        digits.len() % 2,
        0,
        "hex string must have an even number of digits"
    );
    digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = core::str::from_utf8(pair).expect("hex digits are ASCII");
            u8::from_str_radix(pair, 16).expect("hex digit pair")
        })
        .collect()
}

/// Converts a hex string of exactly `N` bytes into an array.
fn fixed<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().expect("unexpected vector length")
}

#[test]
fn sha256_fips_vectors() {
    assert_eq!(
        sha256(b"").to_vec(),
        hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        sha256(b"abc").to_vec(),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_vec(),
        hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    );
}

#[test]
fn hkdf_rfc5869_test_case_1() {
    let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = hex("000102030405060708090a0b0c");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let expected_prk = hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    let expected_okm = hex(concat!(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
        "34007208d5b887185865"
    ));

    let prk = hkdf_sha256_extract(&salt, &ikm);
    assert_eq!(prk.to_vec(), expected_prk);
    assert_eq!(hkdf_sha256_expand(&prk, &info, 42), expected_okm);
}

#[test]
fn hkdf_rfc5869_empty_salt_case() {
    let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let expected_prk = hex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04");
    let expected_okm = hex(concat!(
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d",
        "9d201395faa4b61a96c8"
    ));

    let prk = hkdf_sha256_extract(b"", &ikm);
    assert_eq!(prk.to_vec(), expected_prk);
    assert_eq!(hkdf_sha256_expand(&prk, b"", 42), expected_okm);
    // An absent salt is defined as HashLen zero bytes.
    assert_eq!(prk, hkdf_sha256_extract(&[0u8; 32], &ikm));
}

#[test]
fn hkdf_expand_rejects_impossible_lengths() {
    let prk = [0u8; 32];
    assert!(hkdf_sha256_expand(&prk, b"", 0).is_empty());
    assert!(hkdf_sha256_expand(&prk, b"", 255 * 32 + 1).is_empty());
    assert_eq!(hkdf_sha256_expand(&prk, b"", 255 * 32).len(), 255 * 32);
}

#[test]
fn aes128_fips197_block() {
    let cipher = Aes128::new(fixed::<16>("000102030405060708090a0b0c0d0e0f"));
    let ciphertext = cipher.encrypt_block(fixed::<16>("00112233445566778899aabbccddeeff"));
    assert_eq!(ciphertext.to_vec(), hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
}

#[test]
fn aes128_gcm_nist_empty_plaintext() {
    let key = [0u8; 16];
    let nonce = [0u8; 12];
    let sealed = aes128_gcm_seal(&key, &nonce, b"", b"");
    assert_eq!(sealed, hex("58e2fccefa7e3061367f1d57a4e7455a"));
    assert_eq!(
        aes128_gcm_open(&key, &nonce, b"", &sealed),
        Some(Vec::new())
    );
}

#[test]
fn aes128_gcm_nist_multiblock() {
    // NIST GCM test case 3: four blocks, no AAD.
    let key = fixed::<16>("feffe9928665731c6d6a8f9467308308");
    let nonce = fixed::<12>("cafebabefacedbaddecaf888");
    let plaintext = hex(concat!(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
    ));
    let expected = hex(concat!(
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e",
        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
        "4d5c2af327cd64a62cf35abd2ba6fab4"
    ));
    let sealed = aes128_gcm_seal(&key, &nonce, b"", &plaintext);
    assert_eq!(sealed, expected);
    assert_eq!(aes128_gcm_open(&key, &nonce, b"", &sealed), Some(plaintext));

    // NIST GCM test case 4: the same key with 20 bytes of AAD.
    let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let plaintext = hex(concat!(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    ));
    let expected = hex(concat!(
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e",
        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        "5bc94fbc3221a5db94fae95ae7121a47"
    ));
    let sealed = aes128_gcm_seal(&key, &nonce, &aad, &plaintext);
    assert_eq!(sealed, expected);
    assert_eq!(
        aes128_gcm_open(&key, &nonce, &aad, &sealed),
        Some(plaintext)
    );
    assert_eq!(aes128_gcm_open(&key, &nonce, b"", &sealed), None);
}

#[test]
fn aes128_gcm_rejects_bad_tags_and_short_input() {
    let key = fixed::<16>("feffe9928665731c6d6a8f9467308308");
    let nonce = fixed::<12>("cafebabefacedbaddecaf888");
    let sealed = aes128_gcm_seal(&key, &nonce, b"header", b"payload");

    let mut tampered = sealed.clone();
    *tampered.last_mut().expect("sealed output has a tag") ^= 0x01;
    assert_eq!(aes128_gcm_open(&key, &nonce, b"header", &tampered), None);

    let mut tampered_ciphertext = sealed.clone();
    tampered_ciphertext[0] ^= 0x80;
    assert_eq!(
        aes128_gcm_open(&key, &nonce, b"header", &tampered_ciphertext),
        None
    );

    assert_eq!(
        aes128_gcm_open(&key, &nonce, b"header", &sealed[..15]),
        None
    );
}

#[test]
fn rfc9001_appendix_a1_initial_keys() {
    let dcid = hex("8394c8f03e515708");

    let initial_secret = hkdf_sha256_extract(&QUIC_V1_INITIAL_SALT, &dcid);
    assert_eq!(
        initial_secret.to_vec(),
        hex("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")
    );

    let client_secret = hkdf_expand_label(&initial_secret, b"client in", b"", 32);
    assert_eq!(
        client_secret,
        hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
    );
    let server_secret = hkdf_expand_label(&initial_secret, b"server in", b"", 32);
    assert_eq!(
        server_secret,
        hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")
    );

    let (client, server) = quic_v1_initial_keys(&dcid);
    assert_eq!(quic_v1_client_initial_keys(&dcid), client);
    assert_eq!(client.key, fixed::<16>("1f369613dd76d5467730efcbe3b1a22d"));
    assert_eq!(client.iv, fixed::<12>("fa044b2f42a3fd3b46fb255c"));
    assert_eq!(client.hp, fixed::<16>("9f50449e04a0e810283a1e9933adedd2"));
    assert_eq!(server.key, fixed::<16>("cf3a5331653c364c88f0f379b6067e37"));
    assert_eq!(server.iv, fixed::<12>("0ac1493ca1905853b0bba03e"));
    assert_eq!(server.hp, fixed::<16>("c206b8d9b9f0f37644430b490eeaa314"));
}

/// The protected client Initial packet from RFC 9001 Appendix A.2.
const RFC9001_CLIENT_INITIAL: &str = concat!(
    "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11",
    "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399",
    "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c",
    "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212",
    "30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5",
    "457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208",
    "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec",
    "4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3",
    "485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db",
    "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c",
    "7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8",
    "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556",
    "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74",
    "68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a",
    "c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00",
    "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632",
    "291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964",
    "25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd",
    "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff",
    "ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198",
    "e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd",
    "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73",
    "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f",
    "cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e",
    "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade",
    "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047",
    "90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2",
    "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4",
    "40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0",
    "6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e",
    "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0",
    "be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400",
    "54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab",
    "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9",
    "f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4",
    "056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064",
    "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241",
    "e221af44860018ab0856972e194cd934"
);

#[test]
fn rfc9001_appendix_a2_client_initial_decrypts() {
    let packet = hex(RFC9001_CLIENT_INITIAL);
    assert_eq!(packet.len(), 1200, "RFC 9001 A.2 packet length");

    let (client, _server) = quic_v1_initial_keys(&hex("8394c8f03e515708"));

    let header_len = 22;
    let sample: [u8; 16] = packet[22..38].try_into().expect("16-byte sample");
    assert_eq!(sample, fixed::<16>("d1b1c98dd7689fb8ec11d242b123dc9b"));

    let mask = aes128_header_protection_mask(&client.hp, &sample);
    let mut header = packet[..header_len].to_vec();
    header[0] ^= mask[0] & 0x0f;
    for (byte, mask_byte) in header[18..].iter_mut().zip(&mask[1..]) {
        *byte ^= mask_byte;
    }
    assert_eq!(header, hex("c300000001088394c8f03e5157080000449e00000002"));

    let nonce = quic_nonce(&client.iv, 2);
    let payload = &packet[header_len..];
    let plaintext = aes128_gcm_open(&client.key, &nonce, &header, payload)
        .expect("RFC 9001 A.2 client Initial decrypts");

    assert_eq!(plaintext.len(), 1162, "framed payload length");
    assert_eq!(
        &plaintext[..64],
        hex(concat!(
            "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868",
            "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578"
        ))
        .as_slice()
    );
    // CRYPTO frame type, offset 0 and a 0x40f1-encoded length of 241.
    assert_eq!(&plaintext[..4], &[0x06, 0x00, 0x40, 0xf1]);
    // ClientHello header (type, 24-bit length) then legacy_version 0x0303.
    assert_eq!(&plaintext[4..8], &[0x01, 0x00, 0x00, 0xed]);
    assert_eq!(&plaintext[8..10], &[0x03, 0x03]);

    // Re-sealing must reproduce the RFC ciphertext byte for byte.
    assert_eq!(
        aes128_gcm_seal(&client.key, &nonce, &header, &plaintext),
        payload
    );
}

#[test]
fn rfc9001_appendix_a2_client_initial_parses_and_yields_the_sni() {
    let packet = hex(RFC9001_CLIENT_INITIAL);
    let initial = parse_quic_initial(&packet).expect("RFC 9001 A.2 Initial parses");

    assert_eq!(initial.version, 1);
    assert_eq!(initial.dcid, hex("8394c8f03e515708"));
    assert!(initial.scid.is_empty());
    assert_eq!(initial.packet_number, 2);
    assert_eq!(
        initial.crypto_len,
        Some(241),
        "the CRYPTO frame carries the 241-byte ClientHello"
    );
    assert_eq!(
        initial.sni.as_deref(),
        Some("example.com"),
        "the RFC example ClientHello carries server_name example.com"
    );
}

/// Builds a ClientHello handshake whose declared lengths exceed the bytes
/// actually present, the way QUIC CRYPTO splits look in the first Initial.
fn truncated_client_hello(host: &str) -> Vec<u8> {
    let mut server_name_list = vec![0u8];
    server_name_list.extend_from_slice(&(host.len() as u16).to_be_bytes());
    server_name_list.extend_from_slice(host.as_bytes());
    let mut server_name = Vec::new();
    server_name.extend_from_slice(&(server_name_list.len() as u16).to_be_bytes());
    server_name.extend_from_slice(&server_name_list);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&[0x00, 0x00]);
    extensions.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&server_name);
    // A complete second extension so the prefix ends on a boundary, while the
    // declared handshake length still claims more bytes.
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut message = vec![0x01];
    let declared = (body.len() + 512) as u32;
    message.extend_from_slice(&declared.to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    message
}

/// Writes a two-byte QUIC variable-length integer (values below 16384).
fn write_short_varint(buffer: &mut Vec<u8>, value: usize) {
    assert!(value < 16_384);
    buffer.push(0x40 | ((value >> 8) as u8 & 0x3f));
    buffer.push(value as u8);
}

/// Builds a client Initial datagram carrying one CRYPTO frame with the payload.
fn client_initial(connection_id: &[u8], payload: &[u8], datagram_len: usize) -> Vec<u8> {
    let (keys, _) = quic_v1_initial_keys(connection_id);
    let packet_number = 2u64;
    let packet_number_len = 4usize;

    let mut header = vec![0xc3, 0x00, 0x00, 0x00, 0x01];
    header.push(connection_id.len() as u8);
    header.extend_from_slice(connection_id);
    header.push(0); // source connection id length
    header.push(0); // token length

    // The length field is two bytes for values in 64..16384.
    let plaintext_len = datagram_len - header.len() - 2 - packet_number_len - 16;
    let ciphertext_len = plaintext_len + 16;
    write_short_varint(&mut header, packet_number_len + ciphertext_len);
    let packet_number_offset = header.len();
    header.extend_from_slice(&packet_number.to_be_bytes()[4..]);

    let mut plaintext = vec![0x06, 0x00];
    write_short_varint(&mut plaintext, payload.len());
    plaintext.extend_from_slice(payload);
    plaintext.resize(plaintext_len, 0x00);

    let nonce = quic_nonce(&keys.iv, packet_number);
    let ciphertext = aes128_gcm_seal(&keys.key, &nonce, &header, &plaintext);
    let mut datagram = header;
    datagram.extend_from_slice(&ciphertext);

    let sample: [u8; 16] = datagram[packet_number_offset + 4..packet_number_offset + 20]
        .try_into()
        .expect("sample is present");
    let mask = aes128_header_protection_mask(&keys.hp, &sample);
    datagram[0] ^= mask[0] & 0x0f;
    for index in 0..packet_number_len {
        datagram[packet_number_offset + index] ^= mask[1 + index];
    }
    datagram
}

#[test]
fn an_encrypted_initial_with_a_partial_client_hello_yields_the_sni() {
    let connection_id = hex("8394c8f03e515708");
    let client_hello = truncated_client_hello("rr1---sn-example.googlevideo.com");
    let datagram = client_initial(&connection_id, &client_hello, 1200);

    let initial = parse_quic_initial(&datagram).expect("the Initial parses");
    assert_eq!(
        initial.sni.as_deref(),
        Some("rr1---sn-example.googlevideo.com"),
        "the first Initial carries only a prefix, but the SNI is inside it"
    );
}

fn server_name_extension(host: &[u8]) -> Vec<u8> {
    let mut list = vec![0u8];
    list.extend_from_slice(&(host.len() as u16).to_be_bytes());
    list.extend_from_slice(host);
    let mut data = Vec::new();
    data.extend_from_slice(&(list.len() as u16).to_be_bytes());
    data.extend_from_slice(&list);
    let mut extension = Vec::new();
    extension.extend_from_slice(&[0x00, 0x00]);
    extension.extend_from_slice(&(data.len() as u16).to_be_bytes());
    extension.extend_from_slice(&data);
    extension
}

fn handshake_with_extensions(extensions: &[u8]) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(extensions);
    let mut message = vec![0x01];
    let declared = (body.len() + 512) as u32;
    message.extend_from_slice(&declared.to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    message
}

#[test]
fn the_sni_is_found_after_another_complete_extension() {
    let mut extensions = vec![0x00, 0x15, 0x00, 0x02, 0x00, 0x00];
    extensions.extend_from_slice(&server_name_extension(b"example.org"));
    let message = handshake_with_extensions(&extensions);
    assert_eq!(
        extract_sni_from_partial_handshake(&message),
        Some("example.org")
    );
}

#[test]
fn a_truncated_host_name_is_not_reported() {
    let message = handshake_with_extensions(&server_name_extension(b"example.org"));
    let cut = message.len() - 4;
    assert_eq!(extract_sni_from_partial_handshake(&message[..cut]), None);
}

#[test]
fn a_non_utf8_host_name_is_not_reported() {
    let message = handshake_with_extensions(&server_name_extension(&[0xff, 0xfe, 0x00]));
    assert_eq!(extract_sni_from_partial_handshake(&message), None);
}

#[test]
fn a_partial_client_hello_prefix_still_yields_the_sni() {
    let message = truncated_client_hello("rr1---sn-example.googlevideo.com");

    assert!(
        extract_sni_from_handshake(&message).is_err(),
        "the strict parser must reject a prefix that is shorter than declared"
    );
    assert_eq!(
        extract_sni_from_partial_handshake(&message),
        Some("rr1---sn-example.googlevideo.com")
    );
}

#[test]
fn a_partial_prefix_without_the_sni_extension_yields_none() {
    let mut message = truncated_client_hello("example.org");
    // Cut before the ServerNameList host bytes, leaving only its extension
    // header and part of the list length.
    message.truncate(10 + 32 + 1 + 4 + 2 + 2 + 2 + 2);
    assert_eq!(extract_sni_from_partial_handshake(&message), None);
}

#[test]
fn every_prefix_of_a_client_hello_is_parsed_without_panicking() {
    let message = truncated_client_hello("example.org");
    for end in 0..=message.len() {
        let prefix = &message[..end];
        // Only the complete prefix carries the SNI; shorter ones return None
        // or a host name, but never panic and never read past the buffer.
        if let Some(host) = extract_sni_from_partial_handshake(prefix) {
            assert_eq!(host, "example.org");
        }
    }
}

#[test]
fn rfc9001_header_protection_mask() {
    let hp = fixed::<16>("9f50449e04a0e810283a1e9933adedd2");
    let sample = fixed::<16>("d1b1c98dd7689fb8ec11d242b123dc9b");
    assert_eq!(
        aes128_header_protection_mask(&hp, &sample).to_vec(),
        hex("437b9aec36")
    );

    // The same mask, straight from the AES-128 block cipher.
    let block = Aes128::new(hp).encrypt_block(sample);
    assert_eq!(&block[..5], &hex("437b9aec36")[..]);
}
