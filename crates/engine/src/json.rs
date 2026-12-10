//! The JSON encoding of the Engine API: hex quantities and hex data.

use pqdc_ssz::{ByteList, FixedBytes, ProgressiveList, U256};
use pqdc_types::*;
use serde_json::{json, Map, Value};

use crate::{Error, PayloadAttributes, Result};

fn malformed(what: &str) -> Error {
    Error::Malformed(what.to_string())
}

pub fn data(bytes: &[u8]) -> Value {
    let mut text = String::with_capacity(2 + 2 * bytes.len());
    text.push_str("0x");
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    Value::String(text)
}

pub fn quantity(value: u64) -> Value {
    Value::String(format!("{value:#x}"))
}

/// A little-endian 256-bit value as a quantity.
fn quantity_256(value: &U256) -> Value {
    let digits: String = value.0.iter().rev().map(|byte| format!("{byte:02x}")).collect();
    let digits = digits.trim_start_matches('0');
    Value::String(format!("0x{}", if digits.is_empty() { "0" } else { digits }))
}

fn text<'a>(value: &'a Value, what: &str) -> Result<&'a str> {
    value.as_str().and_then(|text| text.strip_prefix("0x")).ok_or_else(|| malformed(what))
}

pub fn parse_data(value: &Value, what: &str) -> Result<Vec<u8>> {
    let digits = text(value, what)?;
    if digits.len() % 2 != 0 || !digits.is_ascii() {
        return Err(malformed(what));
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).map_err(|_| malformed(what)))
        .collect()
}

pub fn parse_fixed<const N: usize>(value: &Value, what: &str) -> Result<FixedBytes<N>> {
    let bytes = parse_data(value, what)?;
    Ok(FixedBytes(bytes.try_into().map_err(|_| malformed(what))?))
}

pub fn parse_quantity(value: &Value, what: &str) -> Result<u64> {
    u64::from_str_radix(text(value, what)?, 16).map_err(|_| malformed(what))
}

fn parse_quantity_256(value: &Value, what: &str) -> Result<U256> {
    let digits = text(value, what)?;
    if digits.is_empty() || digits.len() > 64 || !digits.is_ascii() {
        return Err(malformed(what));
    }
    let padded = format!("{digits:0>64}");
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        // The most significant byte comes first in the text and last in the value.
        let at = 62 - 2 * i;
        *byte = u8::from_str_radix(&padded[at..at + 2], 16).map_err(|_| malformed(what))?;
    }
    Ok(U256(out))
}

fn field<'a>(object: &'a Value, name: &str) -> Result<&'a Value> {
    object.get(name).filter(|value| !value.is_null()).ok_or_else(|| malformed(name))
}

fn withdrawal(withdrawal: &Withdrawal) -> Value {
    json!({
        "index": quantity(withdrawal.index),
        "validatorIndex": quantity(withdrawal.validator_index),
        "address": data(&withdrawal.address.0),
        "amount": quantity(withdrawal.amount),
    })
}

fn parse_withdrawal(value: &Value) -> Result<Withdrawal> {
    Ok(Withdrawal {
        index: parse_quantity(field(value, "index")?, "index")?,
        validator_index: parse_quantity(field(value, "validatorIndex")?, "validatorIndex")?,
        address: parse_fixed(field(value, "address")?, "address")?,
        amount: parse_quantity(field(value, "amount")?, "amount")?,
    })
}

pub fn payload_attributes(attributes: &PayloadAttributes) -> Value {
    json!({
        "timestamp": quantity(attributes.timestamp),
        "prevRandao": data(&attributes.prev_randao.0),
        "suggestedFeeRecipient": data(&attributes.suggested_fee_recipient.0),
        "withdrawals": attributes.withdrawals.iter().map(withdrawal).collect::<Vec<_>>(),
        "parentBeaconBlockRoot": data(&attributes.parent_beacon_block_root.0),
        "slotNumber": quantity(attributes.slot_number),
        "targetGasLimit": quantity(attributes.target_gas_limit),
    })
}

pub fn execution_payload(payload: &ExecutionPayload) -> Value {
    let mut object = Map::new();
    let mut put = |name: &str, value: Value| object.insert(name.to_string(), value);
    put("parentHash", data(&payload.parent_hash.0));
    put("feeRecipient", data(&payload.fee_recipient.0));
    put("stateRoot", data(&payload.state_root.0));
    put("receiptsRoot", data(&payload.receipts_root.0));
    put("logsBloom", data(&payload.logs_bloom.0));
    put("prevRandao", data(&payload.prev_randao.0));
    put("blockNumber", quantity(payload.block_number));
    put("gasLimit", quantity(payload.gas_limit));
    put("gasUsed", quantity(payload.gas_used));
    put("timestamp", quantity(payload.timestamp));
    put("extraData", data(&payload.extra_data));
    put("baseFeePerGas", quantity_256(&payload.base_fee_per_gas));
    put("blockHash", data(&payload.block_hash.0));
    put("transactions", payload.transactions.iter().map(|tx| data(tx)).collect());
    put("withdrawals", payload.withdrawals.iter().map(withdrawal).collect());
    put("blobGasUsed", quantity(payload.blob_gas_used));
    put("excessBlobGas", quantity(payload.excess_blob_gas));
    put("blockAccessList", data(&payload.block_access_list));
    put("slotNumber", quantity(payload.slot_number));
    Value::Object(object)
}

pub fn parse_execution_payload(value: &Value) -> Result<ExecutionPayload> {
    let bytes = |name: &str| parse_data(field(value, name)?, name);
    let number = |name: &str| parse_quantity(field(value, name)?, name);
    let list = |name: &str| field(value, name)?.as_array().ok_or_else(|| malformed(name));
    Ok(ExecutionPayload {
        parent_hash: parse_fixed(field(value, "parentHash")?, "parentHash")?,
        fee_recipient: parse_fixed(field(value, "feeRecipient")?, "feeRecipient")?,
        state_root: parse_fixed(field(value, "stateRoot")?, "stateRoot")?,
        receipts_root: parse_fixed(field(value, "receiptsRoot")?, "receiptsRoot")?,
        logs_bloom: parse_fixed(field(value, "logsBloom")?, "logsBloom")?,
        prev_randao: parse_fixed(field(value, "prevRandao")?, "prevRandao")?,
        block_number: number("blockNumber")?,
        gas_limit: number("gasLimit")?,
        gas_used: number("gasUsed")?,
        timestamp: number("timestamp")?,
        extra_data: ByteList::new(bytes("extraData")?).map_err(|_| malformed("extraData"))?,
        base_fee_per_gas: parse_quantity_256(field(value, "baseFeePerGas")?, "baseFeePerGas")?,
        block_hash: parse_fixed(field(value, "blockHash")?, "blockHash")?,
        transactions: ProgressiveList::new(
            list("transactions")?
                .iter()
                .map(|tx| parse_data(tx, "transaction").map(ProgressiveList::new))
                .collect::<Result<_>>()?,
        ),
        withdrawals: ProgressiveList::new(
            list("withdrawals")?.iter().map(parse_withdrawal).collect::<Result<_>>()?,
        ),
        blob_gas_used: number("blobGasUsed")?,
        excess_blob_gas: number("excessBlobGas")?,
        block_access_list: ProgressiveList::new(bytes("blockAccessList")?),
        slot_number: number("slotNumber")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantities_round_trip() {
        for value in [0u64, 1, 255, 256, u64::MAX] {
            assert_eq!(parse_quantity(&quantity(value), "q").unwrap(), value);
        }
        assert_eq!(quantity(0), "0x0");
        assert_eq!(quantity(0x1f), "0x1f");
        let big = parse_quantity_256(&json!("0x342770c0"), "q").unwrap();
        assert_eq!(big, U256::from_u64(0x342770c0));
        assert_eq!(quantity_256(&big), "0x342770c0");
        assert_eq!(quantity_256(&U256([0; 32])), "0x0");
        let mut top = [0u8; 32];
        top[31] = 0x80;
        assert_eq!(parse_quantity_256(&quantity_256(&U256(top)), "q").unwrap(), U256(top));
    }

    #[test]
    fn malformed_values_are_errors() {
        assert!(parse_quantity(&json!("12"), "q").is_err());
        assert!(parse_quantity(&json!(12), "q").is_err());
        assert!(parse_data(&json!("0x123"), "d").is_err());
        assert!(parse_fixed::<4>(&json!("0x1234"), "d").is_err());
    }

    #[test]
    fn payload_round_trips() {
        let payload = ExecutionPayload {
            parent_hash: FixedBytes([1; 32]),
            block_number: 7,
            base_fee_per_gas: U256::from_u64(1_000_000_000),
            extra_data: ByteList::new(vec![1, 2, 3]).unwrap(),
            transactions: ProgressiveList::new(vec![ProgressiveList::new(vec![9, 9])]),
            withdrawals: ProgressiveList::new(vec![Withdrawal {
                index: 1,
                validator_index: 2,
                address: FixedBytes([3; 20]),
                amount: 4,
            }]),
            block_access_list: ProgressiveList::new(vec![0xc0]),
            slot_number: 5,
            ..Default::default()
        };
        assert_eq!(parse_execution_payload(&execution_payload(&payload)).unwrap(), payload);
    }
}
