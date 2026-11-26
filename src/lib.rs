//! d3rmis: paranoid cascade file encryption.
//!
//! All `unsafe` lives in [`sys`]; every other module is checked by the
//! compiler to contain none.
#![deny(unsafe_code)]

pub mod format;
pub mod output;
pub mod secret;
pub mod sys;
pub mod tty;

pub use format::{
    Control, DEFAULT_LANES, DEFAULT_MEMORY_MIB, DEFAULT_PASSES, Error, KdfParams, Progress, Result, decrypt_file,
    decrypt_file_ctl, encrypt_file, encrypt_file_ctl, keyfile_digest, padded_size, padme, random_bytes,
};
pub use secret::SecretBuf;
