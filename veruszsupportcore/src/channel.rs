//! A channel whose keys stay in Rust. Apps hold a handle to it and get back
//! only the address to share and the data they decrypt, never the ivk.

use sapling_crypto::PaymentAddress;
use secrecy::{ExposeSecret, Secret, SecretVec};

use crate::error::{crypto_error, invalid_input, VerusZSupportError};
use crate::input::{check_encrypted_data, payment_address, public_array, secret_array};
use crate::limits::{EPK_BYTES, IVK_BYTES, PAYMENT_ADDRESS_BYTES, SEED_LENGTHS, SSK_BYTES};
use crate::ssk::receiver_ssk;

/// A Sapling channel: an address, and the ivk that opens what is sent to it.
///
/// The ivk is used in place and wiped by [`Channel::close`], or when the
/// channel is dropped. No Debug, like the other types that hold keys.
pub struct Channel {
    /// None once the channel is closed.
    keys: Option<Keys>,
    /// Whether [`Channel::export_ivk`] may give the ivk out. Fixed when the
    /// channel opens, so code that gets the channel later can't change it.
    extractable: bool,
}

struct Keys {
    address: PaymentAddress,
    ivk: Secret<[u8; IVK_BYTES]>,
}

impl Channel {
    /// Derives the channel as z_get_encryption_address does, from a seed or a
    /// spending key, and keeps its address and ivk. No spending key is asked
    /// for, so none comes back from verus_zfunc.
    pub fn derive(
        seed: Option<SecretVec<u8>>,
        spending_key: Option<SecretVec<u8>>,
        hd_index: Option<u32>,
        encryption_index: Option<u32>,
        from_id: Option<&[u8]>,
        to_id: Option<&[u8]>,
    ) -> Result<Self, VerusZSupportError> {
        let keys = crate::z_get_encryption_address(
            seed,
            spending_key,
            hd_index,
            encryption_index,
            from_id,
            to_id,
            false,
        )?;
        Ok(Self::open(keys.address, keys.ivk_bytes, false))
    }

    /// A one-time channel, from a random seed that is made, used and wiped in
    /// Rust.
    pub fn random() -> Result<Self, VerusZSupportError> {
        let mut seed = vec![0u8; SEED_LENGTHS[0]];
        let filled = getrandom::getrandom(&mut seed);
        // Wiped when dropped from here on, whether or not the fill worked.
        let seed = SecretVec::new(seed);
        filled.map_err(crypto_error)?;
        Self::derive(Some(seed), None, None, None, None, None)
    }

    /// A channel from an ivk and address the app already holds. `extractable`
    /// lets [`Channel::export_ivk`] give the ivk back later.
    ///
    /// The two must belong together: a probe is encrypted to the address and
    /// must open with the ivk, as every message sent to the channel will.
    pub fn from_keys(
        ivk: SecretVec<u8>,
        address: &[u8],
        extractable: bool,
    ) -> Result<Self, VerusZSupportError> {
        let ivk: Secret<[u8; IVK_BYTES]> = secret_array(&ivk, "ivk")?;
        let address = payment_address(address)?;

        let probe = verus_zfunc::encrypt_data(&address, &SecretVec::new(Vec::new()), false)
            .map_err(crypto_error)?;
        verus_zfunc::decrypt_data(
            Some(&ivk),
            Some(&probe.ephemeral_public_key),
            &SecretVec::new(probe.encrypted_data),
            None,
        )
        .map_err(|_| crypto_error("ivk and address do not belong together"))?;

        Ok(Self::open(address, ivk, extractable))
    }

    /// The address to encrypt to. It is public, so it is safe to share.
    pub fn address(&self) -> Result<[u8; PAYMENT_ADDRESS_BYTES], VerusZSupportError> {
        Ok(self.keys()?.address.to_bytes())
    }

    /// Decrypts data sent to the channel's address, with the `epk` it came
    /// with.
    pub fn decrypt_data(
        &self,
        epk: &[u8],
        encrypted_data: SecretVec<u8>,
    ) -> Result<SecretVec<u8>, VerusZSupportError> {
        let keys = self.keys()?;
        check_encrypted_data(&encrypted_data)?;
        let epk: [u8; EPK_BYTES] = public_array(epk, "epk")?;

        verus_zfunc::decrypt_data(Some(&keys.ivk), Some(&epk), &encrypted_data, None)
            .map_err(crypto_error)
    }

    /// A copy of the ivk, for an app that must store it. Only a channel opened
    /// as extractable gives it out.
    pub fn export_ivk(&self) -> Result<Secret<[u8; IVK_BYTES]>, VerusZSupportError> {
        let keys = self.keys()?;
        if !self.extractable {
            return Err(invalid_input("channel is not extractable"));
        }
        Ok(Secret::new(*keys.ivk.expose_secret()))
    }

    /// The ssk of one message sent to the channel: the key that opens that
    /// message and no other, so it can be shared without the ivk. A key is
    /// only made for a message the channel opens itself.
    pub fn export_ssk(
        &self,
        epk: &[u8],
        encrypted_data: SecretVec<u8>,
    ) -> Result<Secret<[u8; SSK_BYTES]>, VerusZSupportError> {
        // A message the channel can't open fails here exactly as decrypt_data
        // fails, and gets no key.
        self.decrypt_data(epk, SecretVec::new(encrypted_data.expose_secret().clone()))?;
        let epk: [u8; EPK_BYTES] = public_array(epk, "epk")?;
        let ssk = receiver_ssk(&self.keys()?.ivk, &epk)?;

        // The key must open the message on its own, as it will for whoever
        // gets it.
        verus_zfunc::decrypt_data(None, None, &encrypted_data, Some(&ssk))
            .map_err(|_| crypto_error("ssk does not open the message"))?;
        Ok(ssk)
    }

    /// Wipes the ivk. Every later call fails with InvalidInput.
    pub fn close(&mut self) {
        self.keys = None;
    }

    fn open(address: PaymentAddress, ivk: Secret<[u8; IVK_BYTES]>, extractable: bool) -> Self {
        Self {
            keys: Some(Keys { address, ivk }),
            extractable,
        }
    }

    fn keys(&self) -> Result<&Keys, VerusZSupportError> {
        self.keys
            .as_ref()
            .ok_or_else(|| invalid_input("channel is closed"))
    }
}
