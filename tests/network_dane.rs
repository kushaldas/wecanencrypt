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
