//! Check 11 of spec 08: the vectors an independent Python program made
//! (`tests/vectors/gen_messages_vector.py`), written and read.

use mdp_messages::wire::{self, Datagram, MessageId, Status};
use serde_json::Value;

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(text(value)).unwrap()
}

fn list(value: &Value) -> &Vec<Value> {
    value.as_array().unwrap()
}

#[test]
fn check_11_vectors() {
    let vector: Value = serde_json::from_str(include_str!("../../../tests/vectors/messages_vector.json")).unwrap();
    assert_eq!(list(&vector["messages"]).len(), 5);
    for message in list(&vector["messages"]) {
        let (name, data) = (text(&message["name"]), bytes(&message["data"]));
        let id = MessageId::from_hex(text(&message["id"])).unwrap();
        let body = wire::body(name, &data).unwrap();
        let expected = list(&message["parts"]);
        assert_eq!(wire::parts_of(body.len()), expected.len());
        let mut read = Vec::new();
        for (i, part) in expected.iter().map(bytes).enumerate() {
            assert_eq!(wire::part(&id, &body, i).unwrap(), part);
            let Some(Datagram::Part { id: of, part, parts, bytes }) = wire::read(&part) else { panic!("not a part") };
            assert_eq!((of, part, parts), (id, i, expected.len()));
            read.extend_from_slice(bytes);
        }
        assert_eq!(wire::read_body(&read), Some((name, &data[..])));
    }
    assert_eq!(list(&vector["incomplete"]).len(), 5);
    for receipt in list(&vector["incomplete"]) {
        let id = MessageId::from_hex(text(&receipt["id"])).unwrap();
        let parts = receipt["parts"].as_u64().unwrap() as usize;
        let mut bitmap = vec![0; parts.div_ceil(8)];
        for i in list(&receipt["arrived"]) {
            let i = i.as_u64().unwrap() as usize;
            bitmap[i / 8] |= 1 << (i % 8);
        }
        assert!(wire::is_bitmap(&bitmap, parts));
        let status = Status::Incomplete(&bitmap);
        let content = bytes(&receipt["receipt"]);
        assert_eq!(wire::receipt(&id, status), content);
        assert_eq!(wire::read(&content), Some(Datagram::Receipt { id, status }));
    }
    assert_eq!(list(&vector["final"]).len(), 3);
    for receipt in list(&vector["final"]) {
        let id = MessageId::from_hex(text(&receipt["id"])).unwrap();
        let status = match receipt["reason"].as_u64() {
            None => Status::Accepted,
            Some(reason) => Status::Refused(reason as u8),
        };
        let content = bytes(&receipt["receipt"]);
        assert_eq!(wire::receipt(&id, status), content);
        assert_eq!(wire::read(&content), Some(Datagram::Receipt { id, status }));
    }
}
