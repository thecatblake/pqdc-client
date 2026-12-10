//! Loading the pq-dc test vectors.
//!
//! The vectors are produced by `vectors/generate.py`, which drives the
//! executable Python spec, and are laid out like the official reference
//! tests: `<preset>/<fork>/<runner>/<handler>/<case>/`.

use std::fs;
use std::path::{Path, PathBuf};

use pqdc_types::{BeaconState, Config, Ssz};

/// The directory of the generated vectors: `$PQDC_VECTORS`, or
/// `vectors/out` in the repository.
pub fn vectors_root() -> PathBuf {
    match std::env::var_os("PQDC_VECTORS") {
        Some(path) => PathBuf::from(path),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/out"),
    }
}

/// The preset the crate was built for.
pub fn preset_name() -> &'static str {
    if cfg!(feature = "minimal") {
        "minimal"
    } else {
        "mainnet"
    }
}

fn sorted_dirs(path: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(path)
        .map(|entries| entries.flatten().map(|entry| entry.path()).filter(|p| p.is_dir()).collect())
        .unwrap_or_default();
    dirs.sort();
    dirs
}

pub fn name_of(path: &Path) -> String {
    path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
}

/// The cases of `runner`, as `(handler, case directory)`.
pub fn cases(runner: &str) -> Vec<(String, PathBuf)> {
    let runner_dir = vectors_root().join(preset_name()).join("pq").join(runner);
    let mut cases = Vec::new();
    for handler_dir in sorted_dirs(&runner_dir) {
        for case_dir in sorted_dirs(&handler_dir) {
            cases.push((name_of(&handler_dir), case_dir));
        }
    }
    cases
}

/// The bytes of `<name>.ssz_snappy` in `dir`, if the part exists.
pub fn load_bytes(dir: &Path, name: &str) -> Option<Vec<u8>> {
    let compressed = fs::read(dir.join(format!("{name}.ssz_snappy"))).ok()?;
    Some(snap::raw::Decoder::new().decompress_vec(&compressed).expect("valid snappy"))
}

/// The SSZ part `name` of the case in `dir`, if it exists.
pub fn load_ssz<T: Ssz>(dir: &Path, name: &str) -> Option<T> {
    let bytes = load_bytes(dir, name)?;
    Some(T::from_ssz_bytes(&bytes).unwrap_or_else(|error| {
        panic!("{}/{name}.ssz_snappy does not decode: {error:?}", dir.display())
    }))
}

/// The YAML part `name` of the case in `dir`, if it exists.
pub fn load_yaml(dir: &Path, name: &str) -> Option<serde_yaml::Value> {
    let text = fs::read_to_string(dir.join(format!("{name}.yaml"))).ok()?;
    Some(serde_yaml::from_str(&text).expect("valid yaml"))
}

/// The config of the case in `dir`: the preset's, with the overrides of the
/// case's `config.yaml`.
pub fn load_config(dir: &Path) -> Config {
    let mut config = Config::for_preset();
    let Some(serde_yaml::Value::Mapping(overrides)) = load_yaml(dir, "config") else {
        return config;
    };
    for (key, value) in overrides {
        let key = key.as_str().expect("config key");
        let value = value.as_u64().expect("config value");
        match key {
            "PQ_FORK_EPOCH" => config.pq_fork_epoch = value,
            "GLOAS_FORK_EPOCH" => config.gloas_fork_epoch = value,
            "SHARD_COMMITTEE_PERIOD" => config.shard_committee_period = value,
            "MIN_VALIDATOR_WITHDRAWABILITY_DELAY" => {
                config.min_validator_withdrawability_delay = value
            }
            other => panic!("config override {other} is not supported by the runner"),
        }
    }
    config
}

pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::from("0x");
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// The names of the fields in which two states differ.
pub fn diff_states(a: &BeaconState, b: &BeaconState) -> Vec<&'static str> {
    let mut fields = Vec::new();
    macro_rules! compare {
        ($($field:ident)*) => {
            $(if a.$field != b.$field { fields.push(stringify!($field)); })*
        };
    }
    compare!(
        genesis_time genesis_validators_root slot fork latest_block_header block_roots state_roots
        historical_roots eth1_data eth1_data_votes eth1_deposit_index validators balances
        randao_mixes slashings inactivity_scores latest_block_hash next_withdrawal_index
        next_withdrawal_validator_index historical_summaries deposit_requests_start_index
        deposit_balance_to_consume exit_balance_to_consume earliest_exit_epoch
        consolidation_balance_to_consume earliest_consolidation_epoch pending_deposits
        pending_partial_withdrawals pending_consolidations proposer_lookahead builders
        next_withdrawal_builder_index execution_payload_availability builder_pending_payments
        builder_pending_withdrawals latest_execution_payload_bid payload_expected_withdrawals
        ptc_window validator_preregistrations builder_preregistrations target_checkpoint
        justified_checkpoint finalized_checkpoint target_slot finalized_slot target_participation
        progress_participation round_participation pending_finality head_vote_participation
        head_vote_committee_window
    );
    fields
}
