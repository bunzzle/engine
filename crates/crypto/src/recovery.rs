use aws_lc_rs::aead::AES_256_GCM;
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;

use crate::kdf::extract_into;
use crate::wrap::{open, seal};
use crate::{Error, Plain, Prk, Secret, TAG, day_public, sha256};

pub const CODE_TEXT: usize = GROUPS * GROUP + GROUPS - 1;
pub const LOCKED: usize = ENC + TAG;

const RAW: usize = 16;
const CHECK: usize = 4;
const GROUPS: usize = 8;
const GROUP: usize = 4;
const ENC: usize = 32;
const AES_256: u16 = 2;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub struct Code(Secret<RAW>);

impl Code {
    pub fn random() -> Result<Self, Error> {
        Secret::random().map(Self)
    }

    pub fn parse(text: &str) -> Option<Self> {
        let mut raw = Plain::with_capacity(RAW + CHECK);
        let (mut bits, mut held) = (0_u16, 0);
        for c in text.trim().bytes().filter(|c| !b"- ".contains(c)) {
            let c = match c.to_ascii_uppercase() {
                b'O' => b'0',
                b'I' | b'L' => b'1',
                c => c,
            };
            let value = ALPHABET.iter().position(|&known| known == c)?;
            bits = bits << 5 | u16::try_from(value).ok()?;
            held += 5;
            if held >= 8 {
                held -= 8;
                if raw.len() == RAW + CHECK {
                    return None;
                }
                raw.push(u8::try_from(bits >> held & 0xff).ok()?);
            }
        }
        if raw.len() != RAW + CHECK || held != 0 {
            return None;
        }
        let code = Self(Secret::from_slice(&raw[..RAW]).ok()?);
        (raw[RAW..] == code.check()).then_some(code)
    }

    pub fn text(&self) -> Plain {
        let mut raw = Plain::with_capacity(RAW + CHECK);
        raw.extend_from_slice(self.0.expose());
        raw.extend_from_slice(&self.check());
        let mut out = Plain::with_capacity(CODE_TEXT);
        let (mut bits, mut held, mut count) = (0_u16, 0, 0);
        for &byte in raw.iter() {
            bits = bits << 8 | u16::from(byte);
            held += 8;
            while held >= 5 {
                held -= 5;
                if count > 0 && count % GROUP == 0 {
                    out.push(b'-');
                }
                out.push(ALPHABET[usize::from(bits >> held & 31)]);
                count += 1;
            }
        }
        out
    }

    pub fn lock(&self) -> Result<Lock, Error> {
        Ok(Lock {
            public: day_public(&self.secret())?,
            mac: self.root().expand(&[b"mac"]),
        })
    }

    pub fn open(&self, kind: &[u8], sealed: &[u8]) -> Result<Plain, Error> {
        let (enc, body) = sealed
            .split_first_chunk::<ENC>()
            .filter(|(_, body)| body.len() >= TAG)
            .ok_or(Error::Format("recovery box"))?;
        let info = info(kind);
        open::<32>(&AES_256_GCM, AES_256, &self.secret(), enc, &info, &[], body)
    }

    fn secret(&self) -> Secret<32> {
        self.root().expand(&[b"box"])
    }

    fn root(&self) -> Prk {
        let mut out = Secret::new([0; 32]);
        extract_into(b"bunzzle recovery v1", &[self.0.expose()], &mut out);
        Prk::from_secret(&out)
    }

    fn check(&self) -> [u8; CHECK] {
        let mut data = Plain::with_capacity(RAW + 21);
        data.extend_from_slice(b"bunzzle recovery code");
        data.extend_from_slice(self.0.expose());
        *sha256(&data).first_chunk().expect("32 bytes")
    }
}

pub struct Lock {
    public: [u8; 32],
    mac: Secret<32>,
}

impl Lock {
    pub fn new(public: [u8; 32], mac: Secret<32>) -> Self {
        Self { public, mac }
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }

    pub fn mac_key(&self) -> &Secret<32> {
        &self.mac
    }

    pub fn id(&self) -> [u8; 8] {
        *sha256(&self.public).first_chunk().expect("32 bytes")
    }

    pub fn seal(&self, kind: &[u8], clear: &[u8]) -> Result<Vec<u8>, Error> {
        let (enc, body) = seal::<32>(
            &AES_256_GCM,
            AES_256,
            &Secret::random()?,
            &self.public,
            &info(kind),
            &[],
            clear,
        )?;
        let mut out = Vec::with_capacity(ENC + body.len());
        out.extend_from_slice(&enc);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn mac(&self) -> Mac {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.mac.expose());
        Mac(hmac::Context::with_key(&key))
    }
}

fn info(kind: &[u8]) -> Vec<u8> {
    [b"bunzzle recovery v1 ", kind].concat()
}

pub struct Mac(hmac::Context);

impl Mac {
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finish(self) -> [u8; 32] {
        self.0.sign().as_ref().try_into().expect("32 bytes")
    }

    pub fn matches(self, expected: &[u8]) -> bool {
        verify_slices_are_equal(&self.finish(), expected).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::{ALPHABET, CODE_TEXT, Code, LOCKED, Lock};
    use crate::seal::tests::hex;
    use crate::{Error, Secret};

    fn code(byte: u8) -> Code {
        Code(Secret::new([byte; 16]))
    }

    fn text(code: &Code) -> String {
        String::from_utf8(code.text().to_vec()).expect("text")
    }

    #[test]
    fn a_code_reads_back_as_people_type_it() {
        for byte in [0, 1, 0x5a, 0xff] {
            let code = code(byte);
            let shown = text(&code);
            assert_eq!(shown.len(), CODE_TEXT);
            assert!(shown.split('-').all(|group| group.len() == 4), "{shown}");
            for typed in [
                shown.clone(),
                shown.to_lowercase(),
                shown.replace('-', ""),
                format!("  {}\n", shown.replace('-', " ")),
                shown.replace('0', "O").replace('1', "l"),
            ] {
                let back = Code::parse(&typed).unwrap_or_else(|| panic!("{typed}"));
                assert!(back.0 == code.0);
            }
        }
        assert!(code(1).0 != Code::random().expect("random").0);
    }

    #[test]
    fn every_wrong_character_is_noticed() {
        let shown = text(&code(0x5a));
        for at in (0..shown.len()).filter(|&at| shown.as_bytes()[at] != b'-') {
            for &other in ALPHABET {
                let mut typed = shown.clone().into_bytes();
                if typed[at] == other {
                    continue;
                }
                typed[at] = other;
                let typed = String::from_utf8(typed).expect("text");
                assert!(Code::parse(&typed).is_none(), "{typed}");
            }
        }
        for typed in ["", "0", &shown[1..], &format!("{shown}0"), "é"] {
            assert!(Code::parse(typed).is_none(), "{typed}");
        }
        assert!(Code::parse(&shown.replacen('B', "U", 1)).is_none());
    }

    #[test]
    fn known_answer() {
        let code = code(7);
        assert_eq!(text(&code), "0W3G-E1R7-0W3G-E1R7-0W3G-E1R7-0X36-S3AB");
        let lock = code.lock().expect("lock");
        assert_eq!(
            hex(lock.public()),
            "ccf75046fa26cb24e4d9dc00dca9608ccb9286d1f0a392def463a7e9bb85d952"
        );
        assert_eq!(
            hex(lock.mac_key().expose()),
            "11496740095707ad10f95aefd8e855da8207a4eea2ea2146d1bdea3eb817e6fb"
        );
        assert_eq!(hex(&lock.id()), "792c45d1f5ecd23e");
    }

    #[test]
    fn only_the_same_code_and_kind_open_a_box() {
        let code = code(1);
        let lock = code.lock().expect("lock");
        let sealed = lock.seal(b"keys", b"secret").expect("seals");
        assert_eq!(sealed.len(), LOCKED + 6);
        assert_ne!(sealed, lock.seal(b"keys", b"secret").expect("seals"));
        assert_eq!(&code.open(b"keys", &sealed).expect("opens")[..], b"secret");
        assert_eq!(code.open(b"else", &sealed).err(), Some(Error::Open));
        let other = Code(Secret::new([2; 16]));
        assert_eq!(other.open(b"keys", &sealed).err(), Some(Error::Open));
        for at in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[at] ^= 1;
            assert!(code.open(b"keys", &bad).is_err(), "byte {at}");
        }
        assert_eq!(
            code.open(b"keys", &sealed[..LOCKED - 1]).err(),
            Some(Error::Format("recovery box"))
        );
    }

    #[test]
    fn the_lock_writes_but_does_not_open() {
        let code = code(1);
        let lock = code.lock().expect("lock");
        assert_ne!(*lock.public(), *code.secret().expose());
        assert_ne!(lock.mac_key().expose(), code.secret().expose());
        assert_ne!(lock.mac_key().expose()[..16], code.0.expose()[..]);
        let again = Lock::new(*lock.public(), lock.mac_key().copy());
        assert_eq!(again.id(), lock.id());
        assert_ne!(again.id(), super::tests::code(2).lock().expect("lock").id());
        let mut mac = lock.mac();
        mac.update(b"ab");
        mac.update(b"c");
        let tag = mac.finish();
        let mac = |data: &[u8]| {
            let mut mac = again.mac();
            mac.update(data);
            mac
        };
        assert!(mac(b"abc").matches(&tag));
        assert!(!mac(b"abd").matches(&tag));
        assert!(!mac(b"abc").matches(&tag[..31]));
    }
}
