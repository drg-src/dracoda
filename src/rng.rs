//! The only module that reads randomness: the operating system's CSPRNG through `getrandom`
//! (no test hook, no seed, no environment switch). A failure is an error, never a
//! fallback.

/// The operating system could not supply random bytes.
#[derive(Debug, PartialEq, Eq)]
pub struct RngError;

impl std::fmt::Display for RngError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the operating system could not supply random bytes")
    }
}

impl std::error::Error for RngError {}

/// Fill `buf` from the operating system's CSPRNG.
pub fn fill(buf: &mut [u8]) -> Result<(), RngError> {
    getrandom::fill(buf).map_err(|_| RngError)
}
