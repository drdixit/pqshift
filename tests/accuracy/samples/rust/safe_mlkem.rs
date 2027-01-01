use ml_kem::{MlKem768, KemCore};

pub fn safe_kem() {
    let (_dk, _ek) = MlKem768::generate(&mut rand_core::OsRng);
}
