//! Threshold key-share repair.
//!
//! Restores one lost Shamir share of an existing threshold key. A helper calls
//! [`repair_as_helper`]. The party that lost the share calls [`repair_as_party`].

mod errors;
mod msg;
mod repair;

pub use errors::{IoError, KeyRepairError};
pub use key_share::{CoreKeyShare, KeyInfo};
pub use msg::{Msg, MsgRound1, MsgRound2, ShareMetadata};
pub use repair::{repair_as_helper, repair_as_party};
