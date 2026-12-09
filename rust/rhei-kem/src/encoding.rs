use sha3::digest::{ExtendableOutput, FixedOutput, Update, XofReader};
use sha3::{Sha3_256, Shake256, Shake256Reader};

#[derive(Clone, Debug)]
pub enum Item<'a> {
    Bytes(&'a [u8]),
    Int(u64),
    Str(&'a str),
    List(Vec<Item<'a>>),
}

impl Item<'_> {
    fn tag(&self) -> u8 {
        match self {
            Item::Bytes(_) => b'b',
            Item::Int(_) => b'i',
            Item::Str(_) => b's',
            Item::List(_) => b'l',
        }
    }

    fn body_len(&self) -> usize {
        match self {
            Item::Bytes(bytes) => bytes.len(),
            Item::Int(value) => value.to_string().len(),
            Item::Str(text) => text.len(),
            Item::List(items) => items.iter().map(|item| 9 + item.body_len()).sum(),
        }
    }

    fn feed(&self, sink: &mut dyn FnMut(&[u8])) {
        sink(&[self.tag()]);
        sink(&(self.body_len() as u64).to_be_bytes());
        match self {
            Item::Bytes(bytes) => sink(bytes),
            Item::Int(value) => sink(value.to_string().as_bytes()),
            Item::Str(text) => sink(text.as_bytes()),
            Item::List(items) => feed_all(items, sink),
        }
    }
}

fn feed_all(items: &[Item], sink: &mut dyn FnMut(&[u8])) {
    for item in items {
        item.feed(sink);
    }
}

pub fn encode(items: &[Item]) -> Vec<u8> {
    let mut out = Vec::new();
    feed_all(items, &mut |bytes: &[u8]| out.extend_from_slice(bytes));
    out
}

pub fn shake(items: &[Item], out: &mut [u8]) {
    ShakeStream::new(items).read(out);
}

pub fn sha3(items: &[Item]) -> [u8; 32] {
    let mut hasher = Sha3_256::default();
    feed_all(items, &mut |bytes: &[u8]| hasher.update(bytes));
    hasher.finalize_fixed().into()
}

pub struct ShakeStream(Shake256Reader);

impl ShakeStream {
    pub fn new(seed: &[Item]) -> Self {
        let mut hasher = Shake256::default();
        feed_all(seed, &mut |bytes: &[u8]| hasher.update(bytes));
        ShakeStream(hasher.finalize_xof())
    }

    pub fn read(&mut self, out: &mut [u8]) {
        self.0.read(out);
    }
}

#[cfg(test)]
mod tests {
    use super::Item::{Bytes, Int, List, Str};
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn layout_is_tag_then_big_endian_length_then_body() {
        let encoded = encode(&[Bytes(b"ab"), Int(70), Str("s"), List(vec![Int(1)])]);
        let mut expected = Vec::new();
        expected.extend_from_slice(b"b\0\0\0\0\0\0\0\x02ab");
        expected.extend_from_slice(b"i\0\0\0\0\0\0\0\x0270");
        expected.extend_from_slice(b"s\0\0\0\0\0\0\0\x01s");
        expected.extend_from_slice(b"l\0\0\0\0\0\0\0\x0ai\0\0\0\0\0\0\0\x011");
        assert_eq!(encoded, expected);
    }

    #[test]
    fn encoding_is_injective_on_the_python_test_pool() {
        let pool = [
            Int(0),
            Int(1),
            Int(11),
            Int(111),
            Bytes(b""),
            Bytes(b"1"),
            Bytes(b"11"),
            Str("1"),
            Str("11"),
            List(vec![Int(1), Int(1)]),
            List(vec![Int(11)]),
        ];
        let mut seen = HashMap::new();
        for length in 1..=3u32 {
            for index in 0..pool.len().pow(length) {
                let choice: Vec<usize> = (0..length)
                    .map(|digit| index / pool.len().pow(digit) % pool.len())
                    .collect();
                let items: Vec<Item> = choice.iter().map(|&c| pool[c].clone()).collect();
                assert_eq!(
                    *seen.entry(encode(&items)).or_insert(choice.clone()),
                    choice
                );
            }
        }
        assert_eq!(seen.len(), 11 + 121 + 1331);
        let swapped = |a, b| {
            let mut out = [0u8; 32];
            shake(
                &[
                    Bytes(b"rhei-share"),
                    Int(a),
                    Int(b),
                    Int(4),
                    Int(6),
                    Bytes(&[0; 32]),
                ],
                &mut out,
            );
            out
        };
        assert_ne!(swapped(1, 11), swapped(11, 1));
    }

    #[test]
    fn stream_reads_continue_where_the_last_read_stopped() {
        let seed = [Bytes(b"seed"), Int(3)];
        let mut whole = [0u8; 105];
        shake(&seed, &mut whole);
        let mut stream = ShakeStream::new(&seed);
        let mut pieces = Vec::new();
        for length in [5, 0, 100] {
            let mut piece = vec![0u8; length];
            stream.read(&mut piece);
            pieces.extend_from_slice(&piece);
        }
        assert_eq!(pieces, whole);
    }
}
