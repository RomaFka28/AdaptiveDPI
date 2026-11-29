//! Тесты изолированного in-memory IPC транспорта.

use adpi_ipc::transport::MemoryTransport;

#[test]
fn paired_transports_exchange_frames_in_order() {
    let (mut client, mut server) = MemoryTransport::pair();
    client.send(b"one").unwrap();
    client.send(b"two").unwrap();
    assert_eq!(server.recv().unwrap().unwrap(), b"one");
    assert_eq!(server.recv().unwrap().unwrap(), b"two");
    server.send(b"reply").unwrap();
    assert_eq!(client.recv().unwrap().unwrap(), b"reply");
}

#[test]
fn separate_pairs_are_isolated() {
    let (mut client_a, mut server_a) = MemoryTransport::pair();
    let (_client_b, mut server_b) = MemoryTransport::pair();
    client_a.send(b"private").unwrap();
    assert!(server_b.recv().unwrap().is_none());
    assert_eq!(server_a.recv().unwrap().unwrap(), b"private");
}

#[test]
fn closed_transport_rejects_send() {
    let (mut client, _server) = MemoryTransport::pair();
    client.close();
    assert!(client.send(b"no").is_err());
}
