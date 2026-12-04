//! A message's ssk: the key it was encrypted with, which opens that message
//! and no other. The sender gets it from encrypt_data; the receiver makes it
//! again from the ivk and the message's epk, so a channel can share one
//! message without its ivk.

use sapling_crypto::note_encryption::{PreparedIncomingViewingKey, SaplingDomain};
use sapling_crypto::SaplingIvk;
use secrecy::{ExposeSecret, Secret};
use zcash_note_encryption::{Domain, EphemeralKeyBytes};

use crate::error::{crypto_error, VerusZSupportError};
use crate::limits::{EPK_BYTES, IVK_BYTES, SSK_BYTES};

/// Makes the ssk of a message sent to the ivk's address, the way verus_zfunc
/// makes the key when it decrypts with an ivk: key agreement between the ivk
/// and the message's epk, then the Sapling KDF. verus_zfunc keeps that step
/// private, so it is repeated here with the same sapling-crypto calls.
pub(crate) fn receiver_ssk(
    ivk: &Secret<[u8; IVK_BYTES]>,
    epk: &[u8; EPK_BYTES],
) -> Result<Secret<[u8; SSK_BYTES]>, VerusZSupportError> {
    let ivk = Option::<jubjub::Fr>::from(jubjub::Fr::from_bytes(ivk.expose_secret()))
        .map(SaplingIvk)
        .ok_or_else(|| crypto_error("ivk is not valid"))?;
    let epk_bytes = EphemeralKeyBytes(*epk);
    let epk = SaplingDomain::epk(&epk_bytes).ok_or_else(|| crypto_error("epk is not valid"))?;

    let shared_secret = SaplingDomain::ka_agree_dec(
        &PreparedIncomingViewingKey::new(&ivk),
        &SaplingDomain::prepare_epk(epk),
    );
    let key = SaplingDomain::kdf(shared_secret, &epk_bytes);
    let ssk: [u8; SSK_BYTES] = key
        .as_bytes()
        .try_into()
        .map_err(|_| crypto_error("ssk is the wrong length"))?;
    Ok(Secret::new(ssk))
}
