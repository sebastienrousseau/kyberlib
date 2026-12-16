//! Constant-time check under Valgrind memcheck (GHSA-h7mh-pvcw-w44r).
//!
//! Every byte the RNG hands to `kyberlib` is marked *undefined*, so
//! memcheck reports any branch or memory address that depends on it. The
//! public outputs (encapsulation key, ciphertext, shared secrets) are
//! copied out and marked defined again before they are used or compared;
//! the encapsulation key is rebuilt from its public bytes. Run each
//! ML-KEM parameter set through keygen, encapsulation, decapsulation and
//! the implicit-rejection path of a tampered ciphertext.
//!
//! Driven by `scripts/ct-valgrind.sh`, which builds this example at
//! every optimisation level and runs it under Valgrind. Run alone,
//! outside Valgrind, the client requests are no-ops and it is a plain
//! round-trip. The requests are only issued on `x86_64`.
//!
//! Run with: `bash scripts/ct-valgrind.sh`.

use kyberlib::{
    KemCore, MlKem1024, MlKem1024Ciphertext, MlKem512,
    MlKem512Ciphertext, MlKem768, MlKem768Ciphertext,
};
use rand_core::{CryptoRng, Error, RngCore};

/// `VG_USERREQ_TOOL_BASE('M', 'C')`, from `valgrind/memcheck.h`.
const MEMCHECK_BASE: usize = 0x4D43_0000;
/// `VG_USERREQ__MAKE_MEM_UNDEFINED`.
const MAKE_MEM_UNDEFINED: usize = MEMCHECK_BASE + 1;
/// `VG_USERREQ__MAKE_MEM_DEFINED`.
const MAKE_MEM_DEFINED: usize = MEMCHECK_BASE + 2;

/// Issues a Valgrind client request: the amd64 sequence of
/// `VALGRIND_DO_CLIENT_REQUEST_EXPR` in `valgrind/valgrind.h`. Outside
/// Valgrind the four rotations sum to 128 bits and `xchg rbx, rbx`
/// swaps a register with itself, so the sequence changes nothing.
///
/// `bytes` is `&mut` although the request leaves the bytes as they
/// are: through a shared reference the compiler may assume they do not
/// change, and read them afterwards from a copy taken before the
/// request, whose definedness Valgrind did not change.
#[cfg(target_arch = "x86_64")]
fn client_request(request: usize, bytes: &mut [u8]) {
    let args: [usize; 6] =
        [request, bytes.as_mut_ptr() as usize, bytes.len(), 0, 0, 0];
    // SAFETY: the sequence reads `args` through `rax` and writes only
    // `rdx` (declared) and the flags; `rdi` and `rbx` end unchanged.
    unsafe {
        core::arch::asm!(
            "rol rdi, 3",
            "rol rdi, 13",
            "rol rdi, 61",
            "rol rdi, 51",
            "xchg rbx, rbx",
            in("rax") args.as_ptr(),
            inout("rdx") 0_usize => _,
            inout("rdi") 0_usize => _,
        );
    }
}

#[cfg(not(target_arch = "x86_64"))]
const fn client_request(_request: usize, _bytes: &mut [u8]) {}

fn secret(bytes: &mut [u8]) {
    client_request(MAKE_MEM_UNDEFINED, bytes);
}

fn public(bytes: &mut [u8]) {
    client_request(MAKE_MEM_DEFINED, bytes);
}

/// Deterministic generator whose every output byte is marked secret.
/// Not a CSPRNG: it only feeds this check.
struct SecretRng(u64);

impl RngCore for SecretRng {
    fn next_u32(&mut self) -> u32 {
        let b = self.next_u64().to_le_bytes();
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        secret(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SecretRng {}

/// A public output, copied out and marked defined, as a receiver would
/// get it off the wire.
macro_rules! declassify {
    ($value:expr) => {{
        let mut bytes = *$value.as_bytes();
        public(&mut bytes);
        bytes
    }};
}

macro_rules! check {
    ($kem:ty, $ct:ty) => {{
        type Ek = <$kem as KemCore>::EncapsulationKey;
        let mut rng = SecretRng(42);
        let (dk, ek) = <$kem>::generate(&mut rng).expect("keygen");
        let ek = Ek::from_bytes(declassify!(ek));
        let (ct, ss_sender) =
            ek.encapsulate(&mut rng).expect("encapsulate");
        let ct = <$ct>::from_bytes(declassify!(ct));
        let ss_sender = declassify!(ss_sender);
        let ss_receiver = declassify!(dk.decapsulate(&ct));
        assert_eq!(ss_sender, ss_receiver);
        let mut tampered = *ct.as_bytes();
        tampered[0] ^= 1;
        let ss_rejected =
            declassify!(dk.decapsulate(&<$ct>::from_bytes(tampered)));
        assert_ne!(ss_sender, ss_rejected);
        println!("{} ok", <$kem>::ALGORITHM_ID);
    }};
}

fn main() {
    check!(MlKem512, MlKem512Ciphertext);
    check!(MlKem768, MlKem768Ciphertext);
    check!(MlKem1024, MlKem1024Ciphertext);
}
