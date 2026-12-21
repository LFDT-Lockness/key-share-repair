use generic_ec::{Curve, NonZero, Point, Scalar};
use round_based::ProtocolMessage;
use serde::{Deserialize, Serialize};

/// Messages for one repair run.
///
/// Round 1 is a pad from an earlier helper to a later helper. Round 2 is a
/// sigma and the share metadata from a helper to the repairing party. A seat
/// sends a message only on those edges.
#[derive(ProtocolMessage, Clone, Serialize, Deserialize)]
#[serde(bound = "")]
pub enum Msg<E: Curve> {
    /// A pad from an earlier helper to a later helper.
    Round1(MsgRound1<E>),
    /// Sigma and share metadata from a helper to the repairing party.
    Round2(MsgRound2<E>),
}

/// Round 1 payload.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct MsgRound1<E: Curve> {
    /// Pad from this helper to a later helper.
    pub pad: Scalar<E>,
}

/// Round 2 payload.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct MsgRound2<E: Curve> {
    /// Sigma owed to the repairing party.
    pub sigma: Scalar<E>,
    /// Share metadata accompanying the sigma.
    pub metadata: ShareMetadata<E>,
}

/// Public description of this repair.
///
/// Sent in the clear with each helper's sigma. The repairing party accepts the
/// share only when every helper's copy equals its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct ShareMetadata<E: Curve> {
    /// Domain-separation string for this key and this repair.
    pub sid: Vec<u8>,
    /// Key-share index being restored.
    pub repairing: u16,
    /// Helper key-share indexes, in the sequence agreed for this run.
    pub helpers: Vec<u16>,
    /// Joint public key.
    pub shared_public_key: NonZero<Point<E>>,
    /// Public share of every signer.
    pub public_shares: Vec<NonZero<Point<E>>>,
    /// Shamir evaluation point of every signer.
    pub evaluation_points: Vec<NonZero<Scalar<E>>>,
    /// Reconstruction threshold.
    pub threshold: u16,
    /// Chain code(or the key), present when the `hd-wallet` feature is enabled.
    #[cfg(feature = "hd-wallet")]
    pub chain_code: Option<[u8; 32]>,
}
