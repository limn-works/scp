//! What the runtime and a transport agree on (ADR-070, amendment "transport
//! interfaces").
//!
//! An item belongs here when `scp-transport` implements or serves it and a
//! runtime crate calls or reads it: the traits a context and the push registrar
//! send through, and the `.well-known/scp` document. Code that opens a
//! connection, moves bytes or decides what to send does not belong here.
//!
//! The crate depends on no runtime crate and not on MLS, so a transport or a
//! relay compiles without either.

pub mod context;
pub mod push;
pub mod well_known;
