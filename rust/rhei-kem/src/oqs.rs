use std::cell::Cell;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, Once};

use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::Error;

pub const COMPONENTS: [&str; 5] = [
    "ML-KEM-768",
    "FrodoKEM-976-SHAKE",
    "sntrup761",
    "HQC-3",
    "Classic-McEliece-460896",
];

pub type SecretKey = Zeroizing<Vec<u8>>;
pub type SharedSecret = Zeroizing<Vec<u8>>;

#[repr(C)]
struct OqsKem {
    method_name: *const c_char,
    alg_version: *const c_char,
    claimed_nist_level: u8,
    ind_cca: bool,
    length_public_key: usize,
    length_secret_key: usize,
    length_ciphertext: usize,
    length_shared_secret: usize,
    length_keypair_seed: usize,
    length_encaps_seed: usize,
    reserved: [*const c_void; 5],
}

const OQS_SUCCESS: c_int = 0;
const SUPPORTED_VERSION: &[u8] = b"0.16.0";
const SYSTEM_RANDOM: &CStr = c"system";

#[link(name = "oqs")]
unsafe extern "C" {
    fn OQS_init();
    fn OQS_version() -> *const c_char;
    fn OQS_KEM_new(method_name: *const c_char) -> *mut OqsKem;
    fn OQS_KEM_free(kem: *mut OqsKem);
    fn OQS_KEM_keypair(kem: *const OqsKem, public_key: *mut u8, secret_key: *mut u8) -> c_int;
    fn OQS_KEM_encaps(
        kem: *const OqsKem,
        ciphertext: *mut u8,
        shared_secret: *mut u8,
        public_key: *const u8,
    ) -> c_int;
    fn OQS_KEM_decaps(
        kem: *const OqsKem,
        shared_secret: *mut u8,
        ciphertext: *const u8,
        secret_key: *const u8,
    ) -> c_int;
    fn OQS_randombytes(random_array: *mut u8, bytes_to_read: usize);
    fn OQS_randombytes_custom_algorithm(algorithm: extern "C" fn(*mut u8, usize));
    fn OQS_randombytes_switch_algorithm(algorithm: *const c_char) -> c_int;
}

static LIBOQS: Mutex<()> = Mutex::new(());
static INIT: Once = Once::new();
static SUPPORTED: AtomicBool = AtomicBool::new(false);

type Reader<'a> = &'a mut dyn FnMut(&mut [u8]);

thread_local! {
    static READER: Cell<*mut c_void> = const { Cell::new(ptr::null_mut()) };
}

fn liboqs() -> MutexGuard<'static, ()> {
    assert!(
        READER.with(Cell::get).is_null(),
        "liboqs entered from an encaps_derand reader"
    );
    let guard = LIBOQS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    INIT.call_once(|| unsafe {
        OQS_init();
        SUPPORTED.store(
            CStr::from_ptr(OQS_version()).to_bytes() == SUPPORTED_VERSION,
            Ordering::Relaxed,
        );
    });
    guard
}

extern "C" fn read_from_installed_reader(buffer: *mut u8, length: usize) {
    if length == 0 {
        return;
    }
    let reader = READER.with(Cell::get).cast::<Reader<'_>>();
    if reader.is_null() || buffer.is_null() {
        std::process::abort();
    }
    unsafe { (*reader)(std::slice::from_raw_parts_mut(buffer, length)) }
}

fn remove_installed_reader() -> c_int {
    READER.with(|slot| slot.set(ptr::null_mut()));
    unsafe { OQS_randombytes_switch_algorithm(SYSTEM_RANDOM.as_ptr()) }
}

struct InstalledReader;

impl Drop for InstalledReader {
    fn drop(&mut self) {
        remove_installed_reader();
    }
}

pub fn liboqs_version() -> String {
    let _guard = liboqs();
    unsafe { CStr::from_ptr(OQS_version()) }
        .to_string_lossy()
        .into_owned()
}

pub(crate) fn random_bytes(out: &mut [u8]) {
    let _guard = liboqs();
    unsafe { OQS_randombytes(out.as_mut_ptr(), out.len()) }
}

fn succeeded(status: c_int) -> Result<(), Error> {
    if status == OQS_SUCCESS {
        Ok(())
    } else {
        Err(Error::Liboqs)
    }
}

pub struct Component {
    kem: NonNull<OqsKem>,
    name: String,
}

unsafe impl Send for Component {}
unsafe impl Sync for Component {}

impl Component {
    pub fn new(name: &str) -> Result<Self, Error> {
        let c_name = CString::new(name).map_err(|_| Error::UnknownComponent)?;
        let kem = {
            let _guard = liboqs();
            if !SUPPORTED.load(Ordering::Relaxed) {
                return Err(Error::UnsupportedLiboqs);
            }
            unsafe { OQS_KEM_new(c_name.as_ptr()) }
        };
        let kem = NonNull::new(kem).ok_or(Error::UnknownComponent)?;
        let name = unsafe { CStr::from_ptr(kem.as_ref().method_name) }
            .to_string_lossy()
            .into_owned();
        Ok(Component { kem, name })
    }

    fn raw(&self) -> &OqsKem {
        unsafe { self.kem.as_ref() }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn public_key_len(&self) -> usize {
        self.raw().length_public_key
    }

    pub fn secret_key_len(&self) -> usize {
        self.raw().length_secret_key
    }

    pub fn ciphertext_len(&self) -> usize {
        self.raw().length_ciphertext
    }

    pub fn shared_secret_len(&self) -> usize {
        self.raw().length_shared_secret
    }

    pub fn keypair(&self) -> Result<(Vec<u8>, SecretKey), Error> {
        let mut public_key = vec![0u8; self.public_key_len()];
        let mut secret_key = Zeroizing::new(vec![0u8; self.secret_key_len()]);
        let status = {
            let _guard = liboqs();
            unsafe {
                OQS_KEM_keypair(
                    self.kem.as_ptr(),
                    public_key.as_mut_ptr(),
                    secret_key.as_mut_ptr(),
                )
            }
        };
        succeeded(status)?;
        Ok((public_key, secret_key))
    }

    pub fn encaps(&self, public_key: &[u8]) -> Result<(SharedSecret, Vec<u8>), Error> {
        self.check_public_key(public_key)?;
        let _guard = liboqs();
        self.encaps_locked(public_key)
    }

    pub fn encaps_derand(
        &self,
        public_key: &[u8],
        read: &mut dyn FnMut(&mut [u8]),
    ) -> Result<(SharedSecret, Vec<u8>), Error> {
        self.check_public_key(public_key)?;
        let mut reader: Reader<'_> = read;
        let _guard = liboqs();
        READER.with(|slot| slot.set((&raw mut reader).cast()));
        unsafe { OQS_randombytes_custom_algorithm(read_from_installed_reader) };
        let installed = InstalledReader;
        let result = self.encaps_locked(public_key);
        std::mem::forget(installed);
        if remove_installed_reader() != OQS_SUCCESS {
            return Err(Error::RandomSource);
        }
        result
    }

    pub fn decaps(&self, secret_key: &[u8], ciphertext: &[u8]) -> Result<SharedSecret, Error> {
        let (shared, ok) = self.decaps_with_status(secret_key, ciphertext)?;
        if bool::from(ok) {
            Ok(shared)
        } else {
            Err(Error::Liboqs)
        }
    }

    pub(crate) fn decaps_with_status(
        &self,
        secret_key: &[u8],
        ciphertext: &[u8],
    ) -> Result<(SharedSecret, Choice), Error> {
        if secret_key.len() != self.secret_key_len() || ciphertext.len() != self.ciphertext_len() {
            return Err(Error::InvalidLength);
        }
        let mut shared = Zeroizing::new(vec![0u8; self.shared_secret_len()]);
        let status = {
            let _guard = liboqs();
            unsafe {
                OQS_KEM_decaps(
                    self.kem.as_ptr(),
                    shared.as_mut_ptr(),
                    ciphertext.as_ptr(),
                    secret_key.as_ptr(),
                )
            }
        };
        Ok((shared, status.ct_eq(&OQS_SUCCESS)))
    }

    fn check_public_key(&self, public_key: &[u8]) -> Result<(), Error> {
        if public_key.len() == self.public_key_len() {
            Ok(())
        } else {
            Err(Error::InvalidLength)
        }
    }

    fn encaps_locked(&self, public_key: &[u8]) -> Result<(SharedSecret, Vec<u8>), Error> {
        let mut shared = Zeroizing::new(vec![0u8; self.shared_secret_len()]);
        let mut ciphertext = vec![0u8; self.ciphertext_len()];
        let status = unsafe {
            OQS_KEM_encaps(
                self.kem.as_ptr(),
                ciphertext.as_mut_ptr(),
                shared.as_mut_ptr(),
                public_key.as_ptr(),
            )
        };
        succeeded(status)?;
        Ok((shared, ciphertext))
    }
}

impl Drop for Component {
    fn drop(&mut self) {
        let _guard = liboqs();
        unsafe { OQS_KEM_free(self.kem.as_ptr()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{Item, ShakeStream};
    use std::sync::OnceLock;

    const SIZES: [(&str, usize, usize, usize, usize); 5] = [
        ("ML-KEM-768", 1184, 2400, 1088, 32),
        ("FrodoKEM-976-SHAKE", 15632, 31296, 15792, 24),
        ("sntrup761", 1158, 1763, 1039, 32),
        ("HQC-3", 4514, 4602, 8978, 32),
        ("Classic-McEliece-460896", 524160, 13608, 156, 32),
    ];

    fn keys() -> &'static [(Component, Vec<u8>, SecretKey)] {
        static KEYS: OnceLock<Vec<(Component, Vec<u8>, SecretKey)>> = OnceLock::new();
        KEYS.get_or_init(|| {
            COMPONENTS
                .iter()
                .map(|name| {
                    let comp = Component::new(name).unwrap();
                    let (pk, sk) = comp.keypair().unwrap();
                    (comp, pk, sk)
                })
                .collect()
        })
    }

    fn stream(label: &[u8]) -> impl FnMut(&mut [u8]) {
        let mut shake = ShakeStream::new(&[Item::Bytes(label)]);
        move |out: &mut [u8]| shake.read(out)
    }

    #[test]
    fn the_linked_liboqs_is_the_supported_version() {
        assert_eq!(liboqs_version().as_bytes(), SUPPORTED_VERSION);
        assert!(SUPPORTED.load(Ordering::Relaxed));
    }

    #[test]
    fn entering_liboqs_with_a_reader_installed_panics_instead_of_deadlocking() {
        let entered = std::thread::spawn(|| {
            READER.with(|slot| slot.set(NonNull::<c_void>::dangling().as_ptr()));
            let _guard = liboqs();
        })
        .join();
        let message = entered.expect_err("liboqs was entered while a reader was installed");
        assert_eq!(
            message.downcast_ref::<&str>(),
            Some(&"liboqs entered from an encaps_derand reader")
        );
    }

    #[test]
    fn struct_layout_reads_the_known_sizes() {
        assert_eq!(liboqs_version(), "0.16.0");
        assert_eq!(std::mem::size_of::<OqsKem>(), 112);
        for (name, pk, sk, ct, ss) in SIZES {
            let comp = Component::new(name).unwrap();
            let raw = comp.raw();
            assert_eq!(
                unsafe { CStr::from_ptr(raw.method_name) }.to_str(),
                Ok(name)
            );
            let lengths = (
                raw.length_public_key,
                raw.length_secret_key,
                raw.length_ciphertext,
                raw.length_shared_secret,
            );
            assert_eq!(lengths, (pk, sk, ct, ss), "{name}");
            let seeds = if name == "ML-KEM-768" {
                (64, 32)
            } else {
                (0, 0)
            };
            assert_eq!(
                (raw.length_keypair_seed, raw.length_encaps_seed),
                seeds,
                "{name}"
            );
            assert_eq!(
                raw.claimed_nist_level,
                if name == "sntrup761" { 2 } else { 3 },
                "{name}"
            );
            assert!(raw.ind_cca && !raw.alg_version.is_null(), "{name}");
        }
        assert_eq!(
            Component::new("isogeny").err(),
            Some(Error::UnknownComponent)
        );
    }

    #[test]
    fn every_component_round_trips_and_rejects_wrong_lengths() {
        for (comp, pk, sk) in keys() {
            let name = comp.name();
            let (shared, c) = comp.encaps(pk).unwrap();
            assert_eq!(*comp.decaps(sk, &c).unwrap(), *shared, "{name}");
            let mut tampered = c.clone();
            tampered[0] ^= 1;
            assert_ne!(*comp.decaps(sk, &tampered).unwrap(), *shared, "{name}");
            assert_eq!(
                comp.encaps(&pk[1..]).err(),
                Some(Error::InvalidLength),
                "{name}"
            );
            assert_eq!(
                comp.decaps(sk, &c[1..]).err(),
                Some(Error::InvalidLength),
                "{name}"
            );
            assert_eq!(
                comp.decaps(&sk[1..], &c).err(),
                Some(Error::InvalidLength),
                "{name}"
            );
        }
    }

    #[test]
    fn derandomised_encapsulation_is_deterministic_and_restores_the_system_source() {
        for (comp, pk, sk) in keys() {
            let name = comp.name();
            let (k1, c1) = comp.encaps_derand(pk, &mut stream(b"a")).unwrap();
            let (k2, c2) = comp.encaps_derand(pk, &mut stream(b"a")).unwrap();
            let (_, c3) = comp.encaps_derand(pk, &mut stream(b"b")).unwrap();
            assert_eq!((&*k1, &c1), (&*k2, &c2), "{name}");
            assert_ne!(c1, c3, "{name}");
            assert_eq!(*comp.decaps(sk, &c1).unwrap(), *k1, "{name}");
            let (_, fresh) = comp.encaps(pk).unwrap();
            let (_, again) = comp.encaps(pk).unwrap();
            assert!(fresh != again && fresh != c1, "{name}");
        }
    }

    #[test]
    fn ml_kem_checks_its_inputs_like_mlkem_py() {
        let (comp, pk, sk) = &keys()[0];
        let mut bad_pk = pk.clone();
        bad_pk[0] = 0xff;
        bad_pk[1] |= 0x0f;
        assert_eq!(comp.encaps(&bad_pk).err(), Some(Error::Liboqs));
        assert_eq!(
            comp.encaps_derand(&bad_pk, &mut stream(b"a")).err(),
            Some(Error::Liboqs)
        );
        let (_, c) = comp.encaps(pk).unwrap();
        let mut bad_sk = sk.clone();
        bad_sk[3 * 384 + 1184] ^= 1;
        assert_eq!(comp.decaps(&bad_sk, &c).err(), Some(Error::Liboqs));
    }

    #[test]
    fn concurrent_callers_never_share_the_installed_reader() {
        let (comp, pk, _) = &keys()[0];
        let expected: Vec<Vec<u8>> = (0..64u8)
            .map(|i| comp.encaps_derand(pk, &mut stream(&[i])).unwrap().1)
            .collect();
        std::thread::scope(|scope| {
            for thread in 0..8u8 {
                let expected = &expected;
                scope.spawn(move || {
                    for i in (thread..64).step_by(8) {
                        let (_, c) = comp.encaps_derand(pk, &mut stream(&[i])).unwrap();
                        assert_eq!(&c, &expected[usize::from(i)]);
                        comp.encaps(pk).unwrap();
                        random_bytes(&mut [0u8; 32]);
                    }
                });
            }
        });
    }
}
