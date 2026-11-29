//! Тесты изолированного in-memory IPC транспорта.

use adpi_ipc::framing::{decode_frame, encode_frame};
use adpi_ipc::proto::{Request, PROTOCOL_VERSION};
use adpi_ipc::transport::{MemoryTransport, RecvFrame};

#[test]
fn paired_transports_exchange_frames_in_order() {
    let (mut client, mut server) = MemoryTransport::pair();
    client.send(encode_frame(b"one").unwrap()).unwrap();
    client.send(encode_frame(b"two").unwrap()).unwrap();
    assert_eq!(
        decode_frame(server.recv().unwrap().frame().unwrap()).unwrap(),
        b"one"
    );
    assert_eq!(
        decode_frame(server.recv().unwrap().frame().unwrap()).unwrap(),
        b"two"
    );
    server.send(encode_frame(b"reply").unwrap()).unwrap();
    assert_eq!(
        decode_frame(client.recv().unwrap().frame().unwrap()).unwrap(),
        b"reply"
    );
}

#[test]
fn separate_pairs_are_isolated() {
    let (mut client_a, mut server_a) = MemoryTransport::pair();
    let (_client_b, mut server_b) = MemoryTransport::pair();
    client_a.send(encode_frame(b"private").unwrap()).unwrap();
    assert!(matches!(server_b.recv().unwrap(), RecvFrame::WouldBlock));
    assert!(server_a.recv().unwrap().frame().is_some());
}

#[test]
fn closed_transport_rejects_send_and_notifies_peer() {
    let (mut client, mut server) = MemoryTransport::pair();
    client.close();
    assert!(client.send(encode_frame(b"no").unwrap()).is_err());
    assert!(matches!(server.recv(), Ok(RecvFrame::Closed)));
    assert!(server.send(encode_frame(b"no").unwrap()).is_err());
}

#[test]
fn closing_one_client_does_not_affect_another() {
    let (mut client_a, mut server_a) = MemoryTransport::pair();
    let (mut client_b, mut server_b) = MemoryTransport::pair();
    client_a.close();
    assert!(matches!(server_a.recv(), Ok(RecvFrame::Closed)));
    client_b
        .send(encode_frame(b"still-alive").unwrap())
        .unwrap();
    assert_eq!(
        decode_frame(server_b.recv().unwrap().frame().unwrap()).unwrap(),
        b"still-alive"
    );
}

#[test]
fn framed_request_round_trips_end_to_end() {
    let request = Request {
        version: PROTOCOL_VERSION,
        request_id: 7,
        command: adpi_ipc::Command::Status,
    };
    let frame = encode_frame(request.to_json().unwrap().as_bytes()).unwrap();
    let (mut client, mut server) = MemoryTransport::pair();
    client.send(&frame).unwrap();
    let incoming = server.recv().unwrap();
    let received = incoming.frame().unwrap();
    let decoded =
        Request::from_json(std::str::from_utf8(decode_frame(received).unwrap()).unwrap()).unwrap();
    assert_eq!(decoded, request);
}

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use adpi_ipc::IpcTransport;

struct ScriptedTransport {
    replies: VecDeque<RecvFrame>,
    polls: usize,
}

impl IpcTransport for ScriptedTransport {
    fn send_frame(&mut self, _frame: &[u8]) -> Result<(), adpi_ipc::ProtocolError> {
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<RecvFrame, adpi_ipc::ProtocolError> {
        self.polls += 1;
        Ok(self.replies.pop_front().unwrap_or(RecvFrame::WouldBlock))
    }

    fn close(&mut self) {}
}

#[test]
fn recv_frame_until_polls_through_would_block() {
    let mut transport = ScriptedTransport {
        replies: VecDeque::from([
            RecvFrame::WouldBlock,
            RecvFrame::WouldBlock,
            RecvFrame::Frame(encode_frame(b"ready").unwrap()),
        ]),
        polls: 0,
    };

    let frame = transport
        .recv_frame_until(Instant::now() + Duration::from_secs(2))
        .expect("no transport error");

    assert_eq!(frame.frame().unwrap(), &encode_frame(b"ready").unwrap()[..]);
    assert_eq!(transport.polls, 3);
}

#[test]
fn recv_frame_until_returns_would_block_at_the_deadline() {
    let mut transport = ScriptedTransport {
        replies: VecDeque::new(),
        polls: 0,
    };

    let started = Instant::now();
    let frame = transport
        .recv_frame_until(started + Duration::from_millis(50))
        .expect("a deadline is not a transport error");

    assert_eq!(frame, RecvFrame::WouldBlock);
    assert!(started.elapsed() >= Duration::from_millis(50));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(transport.polls > 1, "the default implementation must poll");
}

#[test]
fn recv_frame_until_reports_closed_without_waiting() {
    let mut transport = ScriptedTransport {
        replies: VecDeque::from([RecvFrame::Closed]),
        polls: 0,
    };

    let started = Instant::now();
    let frame = transport
        .recv_frame_until(started + Duration::from_secs(5))
        .expect("closed is a state, not an error");

    assert_eq!(frame, RecvFrame::Closed);
    assert!(started.elapsed() < Duration::from_millis(500));
}
