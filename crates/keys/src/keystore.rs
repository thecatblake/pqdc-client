//! ERC-8519: a JSON keystore that encrypts the account seed of ERC-8517
//! under a password. It is the format of ERC-2335 with AES-256, a 64-octet
//! decryption key and the version 5.

use aes::cipher::{KeyIvInit, StreamCipher};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

pub const VERSION: u64 = 5;
pub const SCHEME: &str = "leanxmss";

type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a keystore of this standard: the reason.
    Format(String),
    WrongPassword,
    /// The public key generated from the decrypted seed is not the `pubkey`
    /// of the keystore.
    PublicKeyMismatch,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Format(reason) => write!(f, "not an ERC-8519 keystore: {reason}"),
            Error::WrongPassword => f.write_str("wrong password, or the keystore was modified"),
            Error::PublicKeyMismatch => f.write_str("the keystore's seed does not give its public key"),
        }
    }
}

impl std::error::Error for Error {}

fn format(reason: impl Into<String>) -> Error {
    Error::Format(reason.into())
}

/// The key derivation function of a keystore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kdf {
    Scrypt { n: u64, r: u32, p: u32 },
    /// PBKDF2 with HMAC-SHA256 and `c` iterations.
    Pbkdf2 { c: u32 },
}

impl Kdf {
    /// The parameters of the test vectors of ERC-2335 and ERC-8519.
    pub const SCRYPT: Kdf = Kdf::Scrypt { n: 262144, r: 8, p: 1 };
}

/// What a keystore says in clear.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keystore {
    pub kdf: Kdf,
    pub salt: Vec<u8>,
    pub iv: [u8; 16],
    pub cipher_message: [u8; 32],
    pub checksum: [u8; 32],
    pub description: Option<String>,
    /// The leanXMSS public key.
    pub pubkey: [u8; 32],
    /// The ERC-8517 path of the account seed, or the empty string.
    pub path: String,
    pub uuid: String,
}

/// NFKD, then without the C0, Delete and C1 control codes.
pub fn encode_password(password: &str) -> Vec<u8> {
    let stripped: String =
        password.nfkd().filter(|c| !matches!(*c as u32, 0..=0x1f | 0x7f..=0x9f)).collect();
    stripped.into_bytes()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, Error> {
    if text.len() % 2 != 0 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format("not hexadecimal"));
    }
    Ok((0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("checked")).collect())
}

impl Kdf {
    fn decryption_key(&self, password: &[u8], salt: &[u8]) -> Result<[u8; 64], Error> {
        let mut key = [0u8; 64];
        match *self {
            Kdf::Scrypt { n, r, p } => {
                if !n.is_power_of_two() || n < 2 {
                    return Err(format("scrypt: n is not a power of two"));
                }
                let params = scrypt::Params::new(n.trailing_zeros() as u8, r, p, 64)
                    .map_err(|_| format("scrypt: parameters out of range"))?;
                scrypt::scrypt(password, salt, &params, &mut key).map_err(|_| format("scrypt: output length"))?;
            }
            Kdf::Pbkdf2 { c } => pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, c, &mut key),
        }
        Ok(key)
    }
}

fn checksum(decryption_key: &[u8; 64], cipher_message: &[u8; 32]) -> [u8; 32] {
    Sha256::new().chain_update(&decryption_key[32..]).chain_update(cipher_message).finalize().into()
}

fn apply_cipher(decryption_key: &[u8; 64], iv: &[u8; 16], data: &mut [u8; 32]) {
    let key: &[u8; 32] = decryption_key[..32].try_into().expect("32 octets");
    Aes256Ctr::new(key.into(), iv.into()).apply_keystream(data);
}

impl Keystore {
    /// Encrypt `account_seed` under `password`. `salt`, `iv` and `uuid` are
    /// fresh randomness: see [`Keystore::encrypt_random`].
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt(
        account_seed: &[u8; 32],
        password: &str,
        kdf: Kdf,
        salt: &[u8],
        iv: [u8; 16],
        uuid: String,
        pubkey: [u8; 32],
        path: String,
    ) -> Result<Self, Error> {
        let decryption_key = kdf.decryption_key(&encode_password(password), salt)?;
        let mut cipher_message = *account_seed;
        apply_cipher(&decryption_key, &iv, &mut cipher_message);
        Ok(Self {
            checksum: checksum(&decryption_key, &cipher_message),
            kdf,
            salt: salt.to_vec(),
            iv,
            cipher_message,
            description: None,
            pubkey,
            path,
            uuid,
        })
    }

    /// [`Keystore::encrypt`] with salt, IV and UUID from the operating system.
    pub fn encrypt_random(
        account_seed: &[u8; 32],
        password: &str,
        kdf: Kdf,
        pubkey: [u8; 32],
        path: String,
    ) -> Result<Self, Error> {
        let mut random = [0u8; 64];
        getrandom::getrandom(&mut random).map_err(|error| format(format!("no randomness: {error}")))?;
        let (salt, rest) = random.split_at(32);
        let iv: [u8; 16] = rest[..16].try_into().expect("16 octets");
        // A version 4 UUID
        let mut id: [u8; 16] = rest[16..].try_into().expect("16 octets");
        id[6] = id[6] & 0x0f | 0x40;
        id[8] = id[8] & 0x3f | 0x80;
        let id = hex(&id);
        let uuid = format!("{}-{}-{}-{}-{}", &id[..8], &id[8..12], &id[12..16], &id[16..20], &id[20..]);
        Self::encrypt(account_seed, password, kdf, salt, iv, uuid, pubkey, path)
    }

    /// The account seed. The caller MUST still check that the leanXMSS key it
    /// gives has the public key [`Keystore::pubkey`].
    pub fn decrypt(&self, password: &str) -> Result<[u8; 32], Error> {
        let decryption_key = self.kdf.decryption_key(&encode_password(password), &self.salt)?;
        if checksum(&decryption_key, &self.cipher_message) != self.checksum {
            return Err(Error::WrongPassword);
        }
        let mut secret = self.cipher_message;
        apply_cipher(&decryption_key, &self.iv, &mut secret);
        Ok(secret)
    }

    pub fn to_json(&self) -> String {
        let kdf = match self.kdf {
            Kdf::Scrypt { n, r, p } => json!({
                "function": "scrypt",
                "params": { "dklen": 64, "n": n, "p": p, "r": r, "salt": hex(&self.salt) },
                "message": "",
            }),
            Kdf::Pbkdf2 { c } => json!({
                "function": "pbkdf2",
                "params": { "dklen": 64, "c": c, "prf": "hmac-sha256", "salt": hex(&self.salt) },
                "message": "",
            }),
        };
        let mut keystore = json!({
            "crypto": {
                "kdf": kdf,
                "checksum": { "function": "sha256", "params": {}, "message": hex(&self.checksum) },
                "cipher": {
                    "function": "aes-256-ctr",
                    "params": { "iv": hex(&self.iv) },
                    "message": hex(&self.cipher_message),
                },
            },
            "scheme": SCHEME,
            "pubkey": hex(&self.pubkey),
            "path": self.path,
            "uuid": self.uuid,
            "version": VERSION,
        });
        if let Some(description) = &self.description {
            keystore["description"] = json!(description);
        }
        serde_json::to_string_pretty(&keystore).expect("a JSON value")
    }

    pub fn from_json(text: &str) -> Result<Self, Error> {
        let keystore: Value = serde_json::from_str(text).map_err(|error| format(error.to_string()))?;
        let string = |value: &Value, name: &str| {
            value[name].as_str().map(str::to_owned).ok_or_else(|| format(format!("no string \"{name}\"")))
        };
        let number = |value: &Value, name: &str| {
            value[name].as_u64().ok_or_else(|| format(format!("no number \"{name}\"")))
        };
        let fixed = |text: String, name: &str| -> Result<[u8; 32], Error> {
            unhex(&text)?.try_into().map_err(|_| format(format!("\"{name}\" is not 32 octets")))
        };
        if keystore["version"].as_u64() != Some(VERSION) {
            return Err(format("the version is not 5"));
        }
        // A tool refuses a scheme it does not know.
        if string(&keystore, "scheme")? != SCHEME {
            return Err(format("unknown scheme"));
        }
        let crypto = &keystore["crypto"];
        let (kdf, checksum, cipher) = (&crypto["kdf"], &crypto["checksum"], &crypto["cipher"]);
        let params = &kdf["params"];
        if number(params, "dklen")? != 64 {
            return Err(format("dklen is not 64"));
        }
        let small = |name: &str| {
            u32::try_from(number(params, name)?).map_err(|_| format(format!("\"{name}\" is too large")))
        };
        let kdf_function = match string(kdf, "function")?.as_str() {
            "scrypt" => Kdf::Scrypt { n: number(params, "n")?, r: small("r")?, p: small("p")? },
            "pbkdf2" => {
                if string(params, "prf")? != "hmac-sha256" {
                    return Err(format("unknown prf"));
                }
                Kdf::Pbkdf2 { c: small("c")? }
            }
            _ => return Err(format("unknown kdf")),
        };
        if string(checksum, "function")? != "sha256" {
            return Err(format("unknown checksum"));
        }
        if string(cipher, "function")? != "aes-256-ctr" {
            return Err(format("unknown cipher"));
        }
        let iv = unhex(&string(&cipher["params"], "iv")?)?;
        Ok(Self {
            kdf: kdf_function,
            salt: unhex(&string(params, "salt")?)?,
            iv: iv.try_into().map_err(|_| format("the iv is not 16 octets"))?,
            cipher_message: fixed(string(cipher, "message")?, "cipher message")?,
            checksum: fixed(string(checksum, "message")?, "checksum")?,
            description: keystore["description"].as_str().map(str::to_owned),
            pubkey: fixed(string(&keystore, "pubkey")?, "pubkey")?,
            path: string(&keystore, "path")?,
            uuid: string(&keystore, "uuid")?,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const PASSWORD: &str = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑";
    pub const SECRET: &str = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1";

    pub const SCRYPT_VECTOR: &str = r#"{
        "crypto": {
            "kdf": {"function": "scrypt", "params": {"dklen": 64, "n": 262144, "p": 1, "r": 8,
                "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"}, "message": ""},
            "checksum": {"function": "sha256", "params": {},
                "message": "beacf7fc11c7cc9d51031d749e111ba5fcbd0d7afc7e4bac9d071b4deb3a1003"},
            "cipher": {"function": "aes-256-ctr", "params": {"iv": "264daa3f303d7259501c93d997d84fe6"},
                "message": "418939abcc4966a0a8e8a9963704429ba647c66579fe594b08964fa5dbce5fb2"}
        },
        "description": "This is a test keystore that uses scrypt to secure the secret.",
        "scheme": "leanxmss",
        "pubkey": "9023e9124c4c6a0af5f47af8c4d042dcb93c2341654d727c3d8ec48199d05b04",
        "path": "m/5326/3600/1/0/0",
        "uuid": "8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60",
        "version": 5
    }"#;

    const PBKDF2_VECTOR: &str = r#"{
        "crypto": {
            "kdf": {"function": "pbkdf2", "params": {"dklen": 64, "c": 262144, "prf": "hmac-sha256",
                "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"}, "message": ""},
            "checksum": {"function": "sha256", "params": {},
                "message": "a205b2c54f55e442302f1b9757abdb17e218c19ec0c507c15bcaea08022c0168"},
            "cipher": {"function": "aes-256-ctr", "params": {"iv": "264daa3f303d7259501c93d997d84fe6"},
                "message": "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8"}
        },
        "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
        "scheme": "leanxmss",
        "pubkey": "9023e9124c4c6a0af5f47af8c4d042dcb93c2341654d727c3d8ec48199d05b04",
        "path": "m/5326/3600/1/0/0",
        "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
        "version": 5
    }"#;

    /// The test vectors of ERC-8519, decrypted and produced again.
    #[test]
    fn erc_8519_test_vectors() {
        assert_eq!(hex(&encode_password(PASSWORD)), "7465737470617373776f7264f09f9491");
        for vector in [SCRYPT_VECTOR, PBKDF2_VECTOR] {
            let keystore = Keystore::from_json(vector).unwrap();
            let secret = keystore.decrypt(PASSWORD).unwrap();
            assert_eq!(hex(&secret), SECRET);
            assert_eq!(keystore.path, "m/5326/3600/1/0/0");

            let mut again = Keystore::encrypt(
                &secret,
                PASSWORD,
                keystore.kdf.clone(),
                &keystore.salt,
                keystore.iv,
                keystore.uuid.clone(),
                keystore.pubkey,
                keystore.path.clone(),
            )
            .unwrap();
            again.description = keystore.description.clone();
            assert_eq!(again, keystore);
            let expected: Value = serde_json::from_str(vector).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&again.to_json()).unwrap(), expected);
        }
    }

    #[test]
    fn refuses_a_wrong_password_a_modified_keystore_and_other_formats() {
        let kdf = Kdf::Pbkdf2 { c: 2 };
        let keystore = Keystore::encrypt_random(&[9; 32], "password", kdf, [1; 32], String::new()).unwrap();
        assert_eq!(keystore.decrypt("password"), Ok([9; 32]));
        assert_eq!(keystore.decrypt("Password"), Err(Error::WrongPassword));
        // Control codes are stripped from passwords.
        assert_eq!(keystore.decrypt("pass\u{7f}word\n"), Ok([9; 32]));
        let mut modified = keystore.clone();
        modified.cipher_message[0] ^= 1;
        assert_eq!(modified.decrypt("password"), Err(Error::WrongPassword));
        assert_eq!(Keystore::from_json(&keystore.to_json()), Ok(keystore.clone()));
        let other = Keystore::encrypt_random(&[9; 32], "password", Kdf::Pbkdf2 { c: 2 }, [1; 32], String::new());
        assert_ne!((other.as_ref().unwrap().salt.clone(), other.unwrap().uuid), (keystore.salt.clone(), keystore.uuid.clone()));

        let json = keystore.to_json();
        for (from, to) in [
            ("\"version\": 5", "\"version\": 4"),
            ("\"leanxmss\"", "\"other\""),
            ("\"dklen\": 64", "\"dklen\": 32"),
            ("aes-256-ctr", "aes-128-ctr"),
            ("hmac-sha256", "hmac-sha512"),
        ] {
            assert!(json.contains(from), "{from}");
            assert!(matches!(Keystore::from_json(&json.replace(from, to)), Err(Error::Format(_))), "{to}");
        }
    }
}
