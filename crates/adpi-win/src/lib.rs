//! Windows adapter crate for AdaptiveDPI.
//!
//! This crate is the only place where Windows-specific ABI types are allowed.
//! It currently exposes compile-time ABI declarations for WinDivert 2.2.2 and
//! contains no runtime driver access: no library is linked and no handle is
//! opened. See `docs/adr/0001-windivert-binding.md`.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod binding;
