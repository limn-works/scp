//! scp-kel integration tests: the key-event codec, the check order, replay
//! and the decoder's rejection rules (`09-security-model.md` §9.7.4.2). One
//! test binary, so the shared fixtures compile once.

mod chain_entry;
mod chain_inception;
mod chain_rows;
mod chain_support;
mod chain_valid;
mod construction;
mod decode;
mod event_codec;
mod fixtures;
mod host;
mod key_event_signer;
mod relation;
mod replay;
mod round_trip;
mod signature;
mod vectors;
