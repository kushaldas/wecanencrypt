//! Exercise multi-record OPENPGPKEY answers over loopback UDP and TCP.
#![cfg(feature = "dane")]

use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::{rdata::OPENPGPKEY, RData, Record};
use hickory_proto::serialize::binary::BinDecodable;
use pgp::composed::{Deserializable, SignedPublicKey};
use pgp::ser::Serialize;
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::time::{Duration, Instant};
use wecanencrypt::{
    create_key_simple, fetch_key_by_email_from_dane, get_pub_key, revoke_key, revoke_uid, Error,
    Result,
};

const EMAIL: &str = "alice@example.org";
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
enum Reply {
    Udp,
    Tcp,
    TruncatedTcp,
}

fn lookup(records: &[&[u8]], reply: Reply) -> Result<Vec<u8>> {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(TIMEOUT)).unwrap();
    let addr = udp.local_addr().unwrap();
    let listener = (!matches!(reply, Reply::Udp)).then(|| TcpListener::bind(addr).unwrap());
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let mut buf = [0; 4096];
            let (len, peer) = udp.recv_from(&mut buf).unwrap();
            let mut response = Message::from_bytes(&buf[..len]).unwrap();
            response.metadata.message_type = MessageType::Response;
            let name = response.queries[0].name().clone();
            for record in records {
                response.add_answer(Record::from_rdata(
                    name.clone(),
                    60,
                    RData::OPENPGPKEY(OPENPGPKEY::new(record.to_vec())),
                ));
            }
            response.metadata.truncation = matches!(reply, Reply::TruncatedTcp);
            let answer = response.to_vec().unwrap();
            let Some(listener) = &listener else {
                udp.send_to(&answer, peer).unwrap();
                return;
            };

            response.metadata.truncation = true;
            response.answers.truncate(1);
            udp.send_to(&response.to_vec().unwrap(), peer).unwrap();
            listener.set_nonblocking(true).unwrap();
            let start = Instant::now();
            let mut stream = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(start.elapsed() < TIMEOUT, "no TCP retry");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("DNS test server: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            let mut size = [0; 2];
            stream.read_exact(&mut size).unwrap();
            let mut query = vec![0; u16::from_be_bytes(size) as usize];
            stream.read_exact(&mut query).unwrap();
            assert_eq!(query, &buf[..len]);
            stream
                .write_all(&(answer.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&answer).unwrap();
        });
        let result = fetch_key_by_email_from_dane(EMAIL, Some(&addr.to_string()));
        server.join().unwrap();
        result
    })
}

fn binary(armor: &str) -> Vec<u8> {
    SignedPublicKey::from_reader_single(armor.as_bytes())
        .unwrap()
        .0
        .to_bytes()
        .unwrap()
}

#[test]
fn all_records_contribute_to_revocation_and_selection() {
    let alice = create_key_simple("", &[EMAIL]).unwrap();
    let original = binary(&alice.public_key);
    let revoked = binary(&get_pub_key(&revoke_key(&alice.secret_key, "").unwrap()).unwrap());
    let uid_revoked =
        binary(&get_pub_key(&revoke_uid(&alice.secret_key, EMAIL, "").unwrap()).unwrap());
    let replacement = binary(&create_key_simple("", &[EMAIL]).unwrap().public_key);
    for reply in [Reply::Udp, Reply::Tcp] {
        for update in [&revoked, &uid_revoked] {
            for (first, second) in [(&original, update), (update, &original)] {
                assert!(
                    matches!(lookup(&[first, second], reply), Err(Error::KeyNotFound(_))),
                    "{reply:?}"
                );
            }
        }
        assert_eq!(
            lookup(&[&revoked, &replacement], reply).unwrap(),
            replacement
        );
    }
}

#[test]
fn truncated_tcp_answer_cannot_establish_a_match() {
    let alice = binary(&create_key_simple("", &[EMAIL]).unwrap().public_key);
    assert!(matches!(
        lookup(&[&alice], Reply::TruncatedTcp),
        Err(Error::Network(message)) if message.contains("Truncated DNS response over TCP")
    ));
}

#[derive(Clone, Copy, Debug)]
enum Tamper {
    WrongTxId,
    NotResponse,
    WrongQuestionName,
    WrongQuestionType,
}

fn lookup_tampered(record: &[u8], over_tcp: bool, tamper: Tamper) -> Result<Vec<u8>> {
    use hickory_proto::rr::{Name, RecordType};
    use std::str::FromStr;

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(TIMEOUT)).unwrap();
    let addr = udp.local_addr().unwrap();
    let listener = over_tcp.then(|| TcpListener::bind(addr).unwrap());

    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let mut buf = [0; 4096];
            let (len, peer) = udp.recv_from(&mut buf).unwrap();
            let req = Message::from_bytes(&buf[..len]).unwrap();

            // Verify client sets DNSSEC DO and AD request flags
            assert!(
                req.metadata.authentic_data,
                "DANE query must request AD bit"
            );
            assert!(
                req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
                "DANE query must set EDNS DO bit"
            );

            let build_response = |apply_tamper: bool| {
                let mut response = req.clone();
                response.metadata.message_type = MessageType::Response;
                let name = response.queries[0].name().clone();
                response.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::OPENPGPKEY(OPENPGPKEY::new(record.to_vec())),
                ));
                if apply_tamper {
                    match tamper {
                        Tamper::WrongTxId => {
                            response.metadata.id = response.metadata.id.wrapping_add(1)
                        }
                        Tamper::NotResponse => response.metadata.message_type = MessageType::Query,
                        Tamper::WrongQuestionName => {
                            let mut other =
                                Name::from_str("other._openpgpkey.example.org.").unwrap();
                            other.set_fqdn(true);
                            response.queries[0].set_name(other);
                        }
                        Tamper::WrongQuestionType => {
                            response.queries[0].set_query_type(RecordType::TXT);
                        }
                    }
                }
                response
            };

            let Some(listener) = &listener else {
                let resp = build_response(true);
                udp.send_to(&resp.to_vec().unwrap(), peer).unwrap();
                return;
            };

            // Send valid truncated UDP response so the client retries over TCP,
            // then send the tampered response over TCP.
            let mut trunc = build_response(false);
            trunc.metadata.truncation = true;
            udp.send_to(&trunc.to_vec().unwrap(), peer).unwrap();

            listener.set_nonblocking(true).unwrap();
            let start = Instant::now();
            let mut stream = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(start.elapsed() < TIMEOUT, "no TCP retry");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("DNS test server: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            let mut size = [0; 2];
            stream.read_exact(&mut size).unwrap();
            let mut query = vec![0; u16::from_be_bytes(size) as usize];
            stream.read_exact(&mut query).unwrap();
            let answer = build_response(true).to_vec().unwrap();
            stream
                .write_all(&(answer.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&answer).unwrap();
        });
        let result = fetch_key_by_email_from_dane(EMAIL, Some(&addr.to_string()));
        server.join().unwrap();
        result
    })
}

#[test]
fn spoofed_txid_message_type_and_question_are_rejected_over_udp_and_tcp() {
    let alice = binary(&create_key_simple("", &[EMAIL]).unwrap().public_key);
    for over_tcp in [false, true] {
        for tamper in [
            Tamper::WrongTxId,
            Tamper::NotResponse,
            Tamper::WrongQuestionName,
            Tamper::WrongQuestionType,
        ] {
            let err = lookup_tampered(&alice, over_tcp, tamper).unwrap_err();
            assert!(
                matches!(err, Error::Network(_)),
                "expected Error::Network for over_tcp={over_tcp} tamper={tamper:?}, got {err:?}"
            );
        }
    }
}

#[test]
fn ipv6_loopback_resolver_works_over_udp_and_tcp() {
    let Ok(udp) = UdpSocket::bind("[::1]:0") else {
        // Skip gracefully only if host disables IPv6 loopback entirely.
        return;
    };
    let alice = binary(&create_key_simple("", &[EMAIL]).unwrap().public_key);
    udp.set_read_timeout(Some(TIMEOUT)).unwrap();
    let addr = udp.local_addr().unwrap();
    let listener = TcpListener::bind(addr).unwrap();

    // Exercise IPv6 UDP -> truncated -> IPv6 TCP fallback in one round trip
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let mut buf = [0; 4096];
            let (len, peer) = udp.recv_from(&mut buf).unwrap();
            let mut response = Message::from_bytes(&buf[..len]).unwrap();
            response.metadata.message_type = MessageType::Response;
            let name = response.queries[0].name().clone();
            response.add_answer(Record::from_rdata(
                name,
                60,
                RData::OPENPGPKEY(OPENPGPKEY::new(alice.clone())),
            ));
            let full_answer = response.to_vec().unwrap();
            response.metadata.truncation = true;
            udp.send_to(&response.to_vec().unwrap(), peer).unwrap();

            listener.set_nonblocking(true).unwrap();
            let start = Instant::now();
            let mut stream = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(start.elapsed() < TIMEOUT, "no IPv6 TCP retry");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("IPv6 DNS server: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            let mut size = [0; 2];
            stream.read_exact(&mut size).unwrap();
            let mut query = vec![0; u16::from_be_bytes(size) as usize];
            stream.read_exact(&mut query).unwrap();
            stream
                .write_all(&(full_answer.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&full_answer).unwrap();
        });
        let fetched = fetch_key_by_email_from_dane(EMAIL, Some(&addr.to_string())).unwrap();
        server.join().unwrap();
        assert_eq!(fetched, alice);
    });
}
