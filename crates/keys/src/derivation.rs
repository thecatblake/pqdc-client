//! ERC-8517: the post-quantum seeds of a validator or builder, derived from
//! a seed, usually a BIP-39 mnemonic.

use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use unicode_normalization::UnicodeNormalization;

pub const MASTER_KEY_DOMAIN: &[u8] = b"Ethereum PQ seed";
pub const PQ_PURPOSE: u32 = 5326;
pub const COIN_TYPE: u32 = 3600;
pub const HARDENED_OFFSET: u32 = 1 << 31;
pub const XMSS_SEED_INFO: &[u8] = b"leanXMSS key";
pub const VRF_SEED_INFO: &[u8] = b"VRF key";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Validator = 0,
    Builder = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The seed is not 16 to 64 octets long.
    SeedLength,
    /// The chain ID is not in `[1, 2**31)`.
    ChainId,
    /// The account is not in `[0, 2**31)`.
    Account,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::SeedLength => "the seed must have 16 to 64 octets",
            Error::ChainId => "the chain ID must be at least 1 and below 2^31",
            Error::Account => "the account must be below 2^31",
        })
    }
}

impl std::error::Error for Error {}

/// A node of the tree: its key and its chain code.
type Node = ([u8; 32], [u8; 32]);

fn hmac_sha512(key: &[u8], data: &[&[u8]]) -> Node {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC takes a key of any length");
    for part in data {
        mac.update(part);
    }
    let output = mac.finalize().into_bytes();
    (output[..32].try_into().expect("32 octets"), output[32..].try_into().expect("32 octets"))
}

/// The BIP-39 seed of a mnemonic and its passphrase.
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> [u8; 64] {
    let mnemonic: String = mnemonic.nfkd().collect();
    let salt: String = "mnemonic".chars().chain(passphrase.nfkd()).collect();
    let mut seed = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<Sha512>(mnemonic.as_bytes(), salt.as_bytes(), 2048, &mut seed);
    seed
}

pub fn derive_master_node(seed: &[u8]) -> Result<Node, Error> {
    if !(16..=64).contains(&seed.len()) {
        return Err(Error::SeedLength);
    }
    Ok(hmac_sha512(MASTER_KEY_DOMAIN, &[seed]))
}

/// The hardened child `index` of `node`. `index` must be below [`HARDENED_OFFSET`].
fn derive_child_node((key, chain_code): Node, index: u32) -> Node {
    debug_assert!(index < HARDENED_OFFSET);
    hmac_sha512(&chain_code, &[&[0], &key, &(index + HARDENED_OFFSET).to_be_bytes()])
}

/// The path of an account seed, as keystores record it.
pub fn path(chain_id: u32, role: Role, account: u32) -> String {
    format!("m/{PQ_PURPOSE}/{COIN_TYPE}/{chain_id}/{}/{account}", role as u32)
}

/// The account seed at `m / PQ_PURPOSE / COIN_TYPE / chain_id / role / account`.
pub fn derive_account_seed(seed: &[u8], chain_id: u32, role: Role, account: u32) -> Result<[u8; 32], Error> {
    if !(1..HARDENED_OFFSET).contains(&chain_id) {
        return Err(Error::ChainId);
    }
    if account >= HARDENED_OFFSET {
        return Err(Error::Account);
    }
    let mut node = derive_master_node(seed)?;
    for index in [PQ_PURPOSE, COIN_TYPE, chain_id, role as u32, account] {
        node = derive_child_node(node, index);
    }
    Ok(node.0)
}

/// `HKDF-Expand` with SHA-256 to 32 octets: one block.
fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(prk).expect("HMAC takes a key of any length");
    mac.update(info);
    mac.update(&[1]);
    mac.finalize().into_bytes().into()
}

pub fn derive_xmss_seed(account_seed: &[u8; 32]) -> [u8; 32] {
    hkdf_expand_32(account_seed, XMSS_SEED_INFO)
}

pub fn derive_vrf_seed(account_seed: &[u8; 32]) -> [u8; 32] {
    hkdf_expand_32(account_seed, VRF_SEED_INFO)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    const MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// The test cases of ERC-8517.
    #[test]
    fn erc_8517_test_cases() {
        let seed = mnemonic_to_seed(MNEMONIC, "TREZOR");
        assert_eq!(seed.to_vec(), hex("c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"));
        let (key, chain_code) = derive_master_node(&seed).unwrap();
        assert_eq!(key.to_vec(), hex("677bd6e9a2326115c3ab6bba3b781135e055220703b4049b3a68f3b44e3bc6ce"));
        assert_eq!(chain_code.to_vec(), hex("608452b43eb5cffb4c40cad053235bd7daae1dcab03c53ccdfea69a7e92982ce"));

        // (chain ID, role, account, account seed, leanXMSS seed, VRF seed)
        let cases = [
            (1, Role::Validator, 0, "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1", "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e", "e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42"),
            (1, Role::Validator, 1, "6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1", "635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb", "8d3511f06d95a8e1a6ec04693bb5ad23c6315981472872529f70ef95795f528b"),
            (1, Role::Builder, 0, "c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6", "00d635c0a0c0ff0790158dde24c629ccfdf0e91ee5d3d871fc902a470b68c203", ""),
            (560048, Role::Validator, 0, "0c605f1757ec93579bd21b36fc405485831805b12c83f7192a6d8e2e2288f029", "0e3230b57757ab5f11b934431ddf1e487ef36d66bbd334b00aec0e70f95345ea", "170aed89e7a5927d5d51f4879f26c35f20fc09fdc4d921bae4e9decd336b8e53"),
        ];
        for (chain_id, role, account, account_seed, xmss_seed, vrf_seed) in cases {
            let derived = derive_account_seed(&seed, chain_id, role, account).unwrap();
            assert_eq!(derived.to_vec(), hex(account_seed), "{}", path(chain_id, role, account));
            assert_eq!(derive_xmss_seed(&derived).to_vec(), hex(xmss_seed));
            if !vrf_seed.is_empty() {
                assert_eq!(derive_vrf_seed(&derived).to_vec(), hex(vrf_seed));
            }
        }
        assert_eq!(path(560048, Role::Validator, 0), "m/5326/3600/560048/0/0");

        // Test case 4: a seed that is not from a mnemonic, the largest chain ID and account.
        let seed = hex("3141592653589793238462643383279502884197169399375105820974944592");
        let (key, chain_code) = derive_master_node(&seed).unwrap();
        assert_eq!(key.to_vec(), hex("4c6871abf495324e1cc4cf7822d24dcfca7e268cd86fb81c79447a3bfe33d433"));
        assert_eq!(chain_code.to_vec(), hex("3f1a9d39e9ecb890cc8f41786055e60eef457d02d00c3f330379057556eb5965"));
        let derived = derive_account_seed(&seed, 2147483647, Role::Validator, 2147483647).unwrap();
        assert_eq!(derived.to_vec(), hex("467efb6bfc0ee03abf8895395464b3b44600de04dd19d1454ca105ddccc3d0c6"));
        assert_eq!(derive_xmss_seed(&derived).to_vec(), hex("3379ba16de185155bdb07f291453a6bd7892c2ec2bd18ee4133d849a38b29ca6"));
        assert_eq!(derive_vrf_seed(&derived).to_vec(), hex("44c79c2244df1d8e6b4b30393e223681ed1e6f60c8d74640a63dcd7841b49ca6"));
    }

    #[test]
    fn refuses_what_the_standard_refuses() {
        assert_eq!(derive_master_node(&[0; 15]), Err(Error::SeedLength));
        assert_eq!(derive_master_node(&[0; 65]), Err(Error::SeedLength));
        assert!(derive_master_node(&[0; 16]).is_ok() && derive_master_node(&[0; 64]).is_ok());
        let seed = [1u8; 32];
        assert_eq!(derive_account_seed(&seed, 0, Role::Validator, 0), Err(Error::ChainId));
        assert_eq!(derive_account_seed(&seed, 1 << 31, Role::Validator, 0), Err(Error::ChainId));
        assert_eq!(derive_account_seed(&seed, 1, Role::Validator, 1 << 31), Err(Error::Account));
    }
}
