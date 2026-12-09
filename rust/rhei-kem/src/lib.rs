use std::fmt;

pub mod encoding;
pub mod oqs;
pub mod shamir;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnknownComponent,
    InvalidLength,
    Liboqs,
    RandomSource,
    InvalidArguments,
    Malformed,
    PolicyMismatch,
    NotEnoughComponents,
    Rejected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::UnknownComponent => "liboqs does not provide this component",
            Error::InvalidLength => "key or ciphertext has the wrong length",
            Error::Liboqs => "liboqs reported an error",
            Error::RandomSource => "could not switch liboqs back to the system random source",
            Error::InvalidArguments => "invalid arguments",
            Error::Malformed => "rejected: malformed ciphertext",
            Error::PolicyMismatch => "rejected: ciphertext does not match the epoch policy",
            Error::NotEnoughComponents => "not enough healthy components",
            Error::Rejected => "rejected: no candidate verified",
        })
    }
}

impl std::error::Error for Error {}
