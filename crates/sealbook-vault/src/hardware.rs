//! A device's security chip, as the store uses it: a key that cannot leave the
//! chip, without which a copied account folder is no use for guessing passwords.

use std::sync::Arc;

use sealbook_crypto::{
    local_storage_key, needs_hardware, HardwareStretch, LOCAL_STORAGE_HARDWARE_KDF,
    LOCAL_STORAGE_KDF, LOCAL_STORAGE_KEY_LEN,
};
pub use sealbook_crypto::{HARDWARE_POINT_LEN, HARDWARE_SECRET_LEN};
use zeroize::Zeroizing;

use crate::store::{random_salt, StoreError, SALT_LEN};

/// Implemented by a host whose device has such a chip. Errors say why in words.
pub trait HardwareKey: Send + Sync {
    /// Makes a P-256 key in the chip and returns what loads it again: opaque,
    /// kept in the open, and of use only on this device.
    fn create(&self) -> Result<Vec<u8>, String>;

    /// The shared secret between `key`, from [`Self::create`], and `point`, an
    /// uncompressed SEC1 point.
    fn agree(
        &self,
        key: &[u8],
        point: &[u8; HARDWARE_POINT_LEN],
    ) -> Result<Zeroizing<[u8; HARDWARE_SECRET_LEN]>, String>;
}

pub type Hardware = Option<Arc<dyn HardwareKey>>;

pub(crate) type Key = Zeroizing<[u8; LOCAL_STORAGE_KEY_LEN]>;

/// A storage key made for new records, and what goes with them so that it can be
/// made again.
pub(crate) struct NewKey {
    pub key: Key,
    pub salt: [u8; SALT_LEN],
    pub suite: &'static str,
    /// From [`HardwareKey::create`], when the suite needs it.
    pub hardware_key: Option<Vec<u8>>,
}

impl NewKey {
    /// Under the password alone when `hardware` is `None`.
    pub fn new(password: &str, hardware: &Hardware) -> Result<Self, StoreError> {
        let salt = random_salt();
        let (suite, hardware_key) = match hardware {
            Some(chip) => (
                LOCAL_STORAGE_HARDWARE_KDF,
                Some(chip.create().map_err(StoreError::Hardware)?),
            ),
            None => (LOCAL_STORAGE_KDF, None),
        };
        Ok(Self {
            key: storage_key(password, &salt, suite, hardware, hardware_key.as_deref())?,
            salt,
            suite,
            hardware_key,
        })
    }

    /// As [`Self::new`], settling for the password alone when the chip fails.
    pub fn new_or_password_only(password: &str, hardware: &Hardware) -> Result<Self, StoreError> {
        match Self::new(password, hardware) {
            Err(StoreError::Hardware(_)) => Self::new(password, &None),
            made => made,
        }
    }
}

/// The key that records written under `suite` are sealed with.
pub(crate) fn storage_key(
    password: &str,
    salt: &[u8],
    suite: &str,
    hardware: &Hardware,
    hardware_key: Option<&[u8]>,
) -> Result<Key, StoreError> {
    if !needs_hardware(suite) {
        return Ok(Zeroizing::new(local_storage_key(
            password.as_bytes(),
            salt,
            suite,
        )?));
    }
    let (Some(chip), Some(hardware_key)) = (hardware, hardware_key) else {
        return Err(StoreError::OtherDevice);
    };
    let stretch = HardwareStretch::new(password.as_bytes(), salt, suite)?;
    let point = stretch.point()?;
    let secret = chip
        .agree(hardware_key, &point)
        .map_err(|error| why_it_failed(chip.as_ref(), &point, error))?;
    Ok(Zeroizing::new(stretch.finish(&secret)?))
}

/// A chip does not say whether a key is another device's or whether it cannot
/// answer now, as while the screen is locked. A key made here and now tells them
/// apart, which matters because only the first is for good.
fn why_it_failed(
    chip: &dyn HardwareKey,
    point: &[u8; HARDWARE_POINT_LEN],
    error: String,
) -> StoreError {
    match chip.create().and_then(|key| chip.agree(&key, point)) {
        Ok(_) => StoreError::OtherDevice,
        Err(_) => StoreError::Hardware(error),
    }
}

/// A chip made of software, for tests: keys are the scalar, tagged with the chip.
#[cfg(test)]
pub(crate) mod fake {
    use std::sync::atomic::{AtomicBool, Ordering};

    use p256::elliptic_curve::ops::Reduce;
    use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
    use p256::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint, Scalar, U256};
    use uuid::Uuid;

    use super::*;

    pub struct FakeChip {
        id: u8,
        pub broken: AtomicBool,
    }

    impl FakeChip {
        pub fn new(id: u8) -> Arc<Self> {
            Arc::new(Self {
                id,
                broken: AtomicBool::new(false),
            })
        }

        fn check(&self) -> Result<(), String> {
            if self.broken.load(Ordering::Relaxed) {
                return Err("the chip is asleep".into());
            }
            Ok(())
        }
    }

    impl HardwareKey for FakeChip {
        fn create(&self) -> Result<Vec<u8>, String> {
            self.check()?;
            let mut key = vec![self.id];
            key.extend_from_slice(Uuid::new_v4().as_bytes());
            key.extend_from_slice(Uuid::new_v4().as_bytes());
            Ok(key)
        }

        fn agree(
            &self,
            key: &[u8],
            point: &[u8; HARDWARE_POINT_LEN],
        ) -> Result<Zeroizing<[u8; HARDWARE_SECRET_LEN]>, String> {
            self.check()?;
            if key.len() != 33 || key[0] != self.id {
                return Err("not a key of this chip".into());
            }
            let scalar = <Scalar as Reduce<U256>>::reduce_bytes(FieldBytes::from_slice(&key[1..]));
            let encoded = EncodedPoint::from_bytes(point).map_err(|e| e.to_string())?;
            let point = Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&encoded))
                .ok_or("not on the curve")?;
            let shared = (ProjectivePoint::from(point) * scalar)
                .to_affine()
                .to_encoded_point(false);
            let x = shared.x().ok_or("the identity")?;
            Ok(Zeroizing::new((*x).into()))
        }
    }
}
