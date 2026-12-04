//! Reads what the bindings hand over: bytes into fixed-size arrays, checking
//! their length, and indices that came from JavaScript.

use sapling_crypto::PaymentAddress;
use secrecy::{ExposeSecret, Secret, SecretVec};

use crate::error::{index_out_of_range, invalid_input, too_long, wrong_length, VerusZSupportError};
use crate::limits::{
    MAX_PAYLOAD_BYTES, PAYMENT_ADDRESS_BYTES, SPENDING_KEY_BYTES, TAG_BYTES,
    ZIP32_HARDENED_KEY_LIMIT,
};

/// Copies public bytes (epk, hash160 IDs, address bytes) into a fixed-size array.
pub(crate) fn public_array<const N: usize>(
    bytes: &[u8],
    field: &str,
) -> Result<[u8; N], VerusZSupportError> {
    bytes.try_into().map_err(|_| wrong_length(field, N))
}

/// Copies key material (ivk, ssk, spending key) into a fixed-size Secret,
/// which is wiped when dropped.
pub(crate) fn secret_array<const N: usize>(
    bytes: &SecretVec<u8>,
    field: &str,
) -> Result<Secret<[u8; N]>, VerusZSupportError> {
    public_array(bytes.expose_secret(), field).map(Secret::new)
}

/// Where a ZIP 32 extended spending key keeps ask: after the depth (1 byte),
/// the parent's tag (4), the child index (4) and the chain code (32).
const ASK_OFFSET: usize = 41;

/// Whether the spending key's ask (32 bytes) is a canonical Jubjub scalar.
///
/// sapling-crypto panics on one that isn't instead of failing: its parser
/// builds the signing key from the bytes before it looks at the check that
/// ruled them out. So the core checks first.
pub(crate) fn has_canonical_ask(spending_key: &Secret<[u8; SPENDING_KEY_BYTES]>) -> bool {
    spending_key.expose_secret()[ASK_OFFSET..]
        .first_chunk::<32>()
        .is_some_and(|ask| jubjub::Fr::from_bytes(ask).is_some().into())
}

/// Reads a Sapling payment address: 43 bytes that must decode to one.
pub(crate) fn payment_address(bytes: &[u8]) -> Result<PaymentAddress, VerusZSupportError> {
    let bytes: [u8; PAYMENT_ADDRESS_BYTES] = public_array(bytes, "address")?;
    PaymentAddress::from_bytes(&bytes)
        .ok_or_else(|| invalid_input("address is not a valid Sapling payment address"))
}

/// Checks a ciphertext's length: at least its tag, at most the largest
/// payload with its tag.
pub(crate) fn check_encrypted_data(
    encrypted_data: &SecretVec<u8>,
) -> Result<(), VerusZSupportError> {
    // A ciphertext is at least its tag; anything shorter was never one.
    let length = encrypted_data.expose_secret().len();
    if length < TAG_BYTES {
        return Err(invalid_input(format!(
            "encryptedData must be at least {TAG_BYTES} bytes"
        )));
    }
    if length > MAX_PAYLOAD_BYTES + TAG_BYTES {
        return Err(too_long("encryptedData", MAX_PAYLOAD_BYTES + TAG_BYTES));
    }
    Ok(())
}

/// verus_zfunc's hardened derivation asserts index < 2^31, so reject larger
/// ones before it can panic.
pub(crate) fn check_index(index: Option<u32>, field: &str) -> Result<(), VerusZSupportError> {
    if index.is_some_and(|index| index >= ZIP32_HARDENED_KEY_LIMIT) {
        return Err(index_out_of_range(field));
    }
    Ok(())
}

/// Reads an index that came from JavaScript, where every number is a double.
///
/// Both bindings would turn a bad number into a valid u32 without a word
/// (2^32 becomes 0, 1.5 becomes 1), so the web and mobile crates take the
/// index as f64 and check it here, the same way for both.
pub fn index_from_js(value: Option<f64>, field: &str) -> Result<Option<u32>, VerusZSupportError> {
    value
        .map(|number| {
            let is_index = number.fract() == 0.0
                && number >= 0.0
                && number < f64::from(ZIP32_HARDENED_KEY_LIMIT);
            if is_index {
                // Exact: a whole number below 2^31.
                Ok(number as u32)
            } else {
                Err(index_out_of_range(field))
            }
        })
        .transpose()
}
