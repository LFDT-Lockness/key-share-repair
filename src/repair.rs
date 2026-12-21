//! Two-round triangular repair.
//!
//! Seats `0..t-1` are the helpers in the agreed sequence.
//! Seat `t` is the repairing party. A helper sends a pad only to each later
//! helper, then sends its sigma and the share metadata only to seat `t`.
//! After round 2, the repairing party checks the metadata locally. That
//! check is round 3.

use core::convert::Infallible;
use core::marker::PhantomData;

use generic_ec::{Curve, NonZero, Point, Scalar, SecretScalar};
use generic_ec_zkp::polynomial::lagrange_coefficient;
use key_share::{CoreKeyShare, DirtyCoreKeyShare, DirtyKeyInfo, KeyInfo, Validate};
use rand_core::{CryptoRng, RngCore};
use round_based::rounds_router::simple_store::{RoundInput, RoundMsgs};
use round_based::rounds_router::{MessagesStore, RoundsRouter};
use round_based::{Delivery, Incoming, Mpc, MpcParty, Outgoing};

use crate::errors::KeyRepairError;
use crate::msg::{Msg, MsgRound1, MsgRound2, ShareMetadata};

/// Round store that finishes immediately and ignores any message of this round.
///
/// Used when this party is not a recipient in the round. Registering the round
/// still lets the router drop a misdelivered message instead of treating it as
/// an unknown round.
struct DiscardRound<M> {
    _msg: PhantomData<fn() -> M>,
}

impl<M> DiscardRound<M> {
    fn new() -> Self {
        Self { _msg: PhantomData }
    }
}

impl<M: 'static> MessagesStore for DiscardRound<M> {
    type Msg = M;
    type Output = ();
    type Error = Infallible;

    fn add_message(&mut self, _msg: Incoming<Self::Msg>) -> Result<(), Self::Error> {
        Ok(())
    }

    fn wants_more(&self) -> bool {
        false
    }

    fn output(self) -> Result<Self::Output, Self> {
        Ok(())
    }
}

/// One local party's inputs for a repair run.
pub(crate) struct Job<'a, E: Curve> {
    /// Domain-separation string for this key and this repair.
    pub sid: &'a [u8],
    /// `round-based` index of this party. Not a key-share index.
    pub seat: u16,
    /// Key-share index being restored.
    pub repairing: u16,
    /// Helper key-share indexes, in the sequence agreed for this run.
    pub helpers: &'a [u16],
    /// Secret share for a helper, or public key info for the repairing party.
    pub role: Role<'a, E>,
}

/// Which side of the protocol this seat runs.
pub(crate) enum Role<'a, E: Curve> {
    /// Holds `x_h` and the public key record.
    Helper(&'a CoreKeyShare<E>),
    /// Holds the coordinator's copy of the public key record. No secret share.
    Repairing(&'a DirtyKeyInfo<E>),
}

struct Inputs<'a, E: Curve> {
    t: u16,
    shared_public_key: &'a NonZero<Point<E>>,
    public_shares: &'a [NonZero<Point<E>>],
    evaluation_points: &'a [NonZero<Scalar<E>>],
    #[cfg(feature = "hd-wallet")]
    chain_code: Option<[u8; 32]>,
    secret: Option<&'a NonZero<SecretScalar<E>>>,
}

/// Runs repair as a helper.
///
/// `share` is this party's current key share. `repairing` is the key-share
/// index being restored. `helpers` is the helper sequence agreed for this
/// run, and it must contain `share.i`. Every party must pass the same list.
///
/// The seat on the transport is this helper's position in `helpers`. That
/// seat is not the key-share index. The call returns once this helper has
/// sent its sigma. The repairing party is the only party that checks the
/// restored share.
pub async fn repair_as_helper<E, R, M>(
    rng: &mut R,
    party: M,
    sid: &[u8],
    share: &CoreKeyShare<E>,
    repairing: u16,
    helpers: &[u16],
) -> Result<(), KeyRepairError>
where
    E: Curve,
    R: RngCore + CryptoRng,
    M: Mpc<ProtocolMessage = Msg<E>>,
{
    let seat = helper_seat(share.i, helpers)?;
    run_helper(
        rng,
        party,
        Job {
            sid,
            seat,
            repairing,
            helpers,
            role: Role::Helper(share),
        },
    )
    .await
}

/// Runs repair as the party that lost its share.
///
/// `key_info` is the public record of the key. The repairing party has no
/// secret share. `repairing` is this party's key-share index. `helpers` is
/// the helper sequence agreed for this run. Every party must pass the same list.
///
/// The seat on the transport is `helpers.len()`. On success, the returned
/// share has index `repairing` and the same public record as `key_info`.
pub async fn repair_as_party<E, R, M>(
    _rng: &mut R,
    party: M,
    sid: &[u8],
    key_info: &KeyInfo<E>,
    repairing: u16,
    helpers: &[u16],
) -> Result<CoreKeyShare<E>, KeyRepairError>
where
    E: Curve,
    R: RngCore + CryptoRng,
    M: Mpc<ProtocolMessage = Msg<E>>,
{
    let seat = u16::try_from(helpers.len()).map_err(|_| KeyRepairError::InvalidArgs)?;
    run_repairing(
        party,
        Job {
            sid,
            seat,
            repairing,
            helpers,
            role: Role::Repairing(key_info),
        },
    )
    .await
}

fn helper_seat(share_index: u16, helpers: &[u16]) -> Result<u16, KeyRepairError> {
    let seat = helpers
        .iter()
        .position(|&helper| helper == share_index)
        .ok_or(KeyRepairError::InvalidArgs)?;
    u16::try_from(seat).map_err(|_| KeyRepairError::InvalidArgs)
}

/// Helper protocol: send pads to later helpers, wait for pads from earlier
/// helpers, then send sigma to the repairing party.
async fn run_helper<E, R, M>(rng: &mut R, party: M, job: Job<'_, E>) -> Result<(), KeyRepairError>
where
    E: Curve,
    R: RngCore + CryptoRng,
    M: Mpc<ProtocolMessage = Msg<E>>,
{
    let inputs = validate(&job)?;
    let outgoing_pads = sample_pads(rng, job.seat, inputs.t);
    let MpcParty { delivery, .. } = party.into_party();
    let (incomings, mut outgoings) = delivery.split();

    // Round 1: wait for a pad from each earlier helper (seats `0..seat`).
    // Seat 0 has no earlier helper, so `p2p(0, 0)` completes empty.
    // Round 2 is send-only. `DiscardRound` finishes without waiting.
    let mut rounds = RoundsRouter::<Msg<E>>::builder();
    let round1 = rounds.add_round(RoundInput::<MsgRound1<E>>::p2p(job.seat, job.seat));
    let round2 = rounds.add_round(DiscardRound::<MsgRound2<E>>::new());
    let mut rounds = rounds.listen(incomings);

    let pads = outgoing_pads
        .iter()
        .zip(job.seat + 1..inputs.t)
        .map(|(&pad, recipient)| Outgoing::p2p(recipient, Msg::Round1(MsgRound1 { pad })));
    send_msgs(&mut outgoings, pads).await?;

    let round1_msgs = rounds
        .complete(round1)
        .await
        .map_err(KeyRepairError::receive)?;

    let sigma = helper_sigma(&job, &inputs, &outgoing_pads, &round1_msgs)?;
    let metadata = share_metadata(&job, &inputs);
    send_msgs(
        &mut outgoings,
        [Outgoing::p2p(
            inputs.t,
            Msg::Round2(MsgRound2 { sigma, metadata }),
        )],
    )
    .await?;

    rounds
        .complete(round2)
        .await
        .map_err(KeyRepairError::receive)?;
    Ok(())
}

/// Repairing-party protocol: wait for every helper's sigma, then reconstruct.
async fn run_repairing<E, M>(party: M, job: Job<'_, E>) -> Result<CoreKeyShare<E>, KeyRepairError>
where
    E: Curve,
    M: Mpc<ProtocolMessage = Msg<E>>,
{
    let inputs = validate(&job)?;
    let MpcParty { delivery, .. } = party.into_party();
    let (incomings, _outgoings) = delivery.split();

    // Round 1 is helper-to-helper pads. This party is not a recipient.
    // `DiscardRound` finishes without waiting.
    // Round 2: wait for a sigma from every helper (seats `0..t`).
    let mut rounds = RoundsRouter::<Msg<E>>::builder();
    let round1 = rounds.add_round(DiscardRound::<MsgRound1<E>>::new());
    let round2 = rounds.add_round(RoundInput::<MsgRound2<E>>::p2p(job.seat, inputs.t));
    let mut rounds = rounds.listen(incomings);

    rounds
        .complete(round1)
        .await
        .map_err(KeyRepairError::receive)?;
    let round2_msgs = rounds
        .complete(round2)
        .await
        .map_err(KeyRepairError::receive)?;

    metadata_matches(&job, &inputs, &round2_msgs)?;
    let restored = accept_share(&inputs, job.repairing, &round2_msgs)?;
    let key_info = match job.role {
        Role::Repairing(info) => info.clone(),
        Role::Helper(_) => return Err(KeyRepairError::InvalidArgs),
    };
    DirtyCoreKeyShare {
        i: job.repairing,
        x: restored,
        key_info,
    }
    .validate()
    .map_err(|_| KeyRepairError::BadReconstruction)
}

fn validate<'a, E: Curve>(job: &Job<'a, E>) -> Result<Inputs<'a, E>, KeyRepairError> {
    let info = match job.role {
        Role::Helper(share) => &share.key_info,
        Role::Repairing(info) => info,
    };
    let vss = info.vss_setup.as_ref().ok_or(KeyRepairError::InvalidArgs)?;
    if info.public_shares.len() != vss.I.len() {
        return Err(KeyRepairError::InvalidArgs);
    }
    let n = u16::try_from(info.public_shares.len()).map_err(|_| KeyRepairError::InvalidArgs)?;
    let t = vss.min_signers;
    // `t <= n - 1` is the specification's `n >= t + 1`.
    if t < 2 || t >= n {
        return Err(KeyRepairError::InvalidArgs);
    }
    if job.helpers.len() != usize::from(t) {
        return Err(KeyRepairError::InvalidArgs);
    }
    if (0..job.helpers.len()).any(|i| job.helpers[..i].contains(&job.helpers[i])) {
        return Err(KeyRepairError::InvalidArgs);
    }
    if job.repairing >= n || job.helpers.contains(&job.repairing) {
        return Err(KeyRepairError::InvalidArgs);
    }
    if job.helpers.iter().any(|helper| *helper >= n) {
        return Err(KeyRepairError::InvalidArgs);
    }

    let secret = match job.role {
        Role::Helper(share) if job.seat < t && job.helpers[usize::from(job.seat)] == share.i => {
            Some(&share.x)
        }
        Role::Repairing(_) if job.seat == t => None,
        Role::Helper(_) | Role::Repairing(_) => return Err(KeyRepairError::InvalidArgs),
    };

    Ok(Inputs {
        t,
        shared_public_key: &info.shared_public_key,
        public_shares: &info.public_shares,
        evaluation_points: &vss.I,
        #[cfg(feature = "hd-wallet")]
        chain_code: info.chain_code,
        secret,
    })
}

fn share_metadata<E: Curve>(job: &Job<'_, E>, inputs: &Inputs<'_, E>) -> ShareMetadata<E> {
    ShareMetadata {
        sid: job.sid.to_vec(),
        repairing: job.repairing,
        helpers: job.helpers.to_vec(),
        shared_public_key: *inputs.shared_public_key,
        public_shares: inputs.public_shares.to_vec(),
        evaluation_points: inputs.evaluation_points.to_vec(),
        threshold: inputs.t,
        #[cfg(feature = "hd-wallet")]
        chain_code: inputs.chain_code,
    }
}

fn metadata_matches<E: Curve>(
    job: &Job<'_, E>,
    inputs: &Inputs<'_, E>,
    round2: &RoundMsgs<MsgRound2<E>>,
) -> Result<(), KeyRepairError> {
    let local = share_metadata(job, inputs);
    for (_sender, _msg_id, msg) in round2.iter_indexed() {
        if msg.metadata != local {
            return Err(KeyRepairError::MetadataMismatch);
        }
    }
    Ok(())
}

fn sample_pads<E, R>(rng: &mut R, seat: u16, t: u16) -> Vec<Scalar<E>>
where
    E: Curve,
    R: RngCore,
{
    if seat >= t {
        return Vec::new();
    }
    let count = usize::from(t - 1 - seat);
    (0..count).map(|_| Scalar::random(rng)).collect()
}

fn helper_sigma<E: Curve>(
    job: &Job<'_, E>,
    inputs: &Inputs<'_, E>,
    outgoing_pads: &[Scalar<E>],
    round1: &RoundMsgs<MsgRound1<E>>,
) -> Result<Scalar<E>, KeyRepairError> {
    let secret = inputs.secret.ok_or(KeyRepairError::InvalidArgs)?;
    let helper_points = job
        .helpers
        .iter()
        .map(|helper| inputs.evaluation_points[usize::from(*helper)])
        .collect::<Vec<_>>();
    let at = *inputs.evaluation_points[usize::from(job.repairing)].as_ref();
    let zeta = lagrange_coefficient(at, usize::from(job.seat), &helper_points)
        .ok_or(KeyRepairError::InvalidArgs)?;
    let x: &Scalar<E> = AsRef::<Scalar<E>>::as_ref(secret);
    let lambda = *zeta.as_ref() * *x;
    let diagonal = lambda - outgoing_pads.iter().copied().sum::<Scalar<E>>();

    let mut sigma = diagonal;
    for (_sender, _msg_id, msg) in round1.iter_indexed() {
        sigma += msg.pad;
    }

    Ok(sigma)
}

fn accept_share<E: Curve>(
    inputs: &Inputs<'_, E>,
    repairing: u16,
    round2: &RoundMsgs<MsgRound2<E>>,
) -> Result<NonZero<SecretScalar<E>>, KeyRepairError> {
    let mut sum = Scalar::<E>::zero();
    for (_sender, _msg_id, msg) in round2.iter_indexed() {
        sum += msg.sigma;
    }

    let mut wide = sum;
    let secret = SecretScalar::new(&mut wide);
    let restored = NonZero::from_secret_scalar(secret).ok_or(KeyRepairError::BadReconstruction)?;
    let public = &inputs.public_shares[usize::from(repairing)];
    if *public != Point::generator() * &restored {
        return Err(KeyRepairError::BadReconstruction);
    }
    Ok(restored)
}

async fn send_msgs<E, S>(
    outgoings: &mut S,
    messages: impl IntoIterator<Item = Outgoing<Msg<E>>>,
) -> Result<(), KeyRepairError>
where
    E: Curve,
    S: futures_util::Sink<Outgoing<Msg<E>>> + Unpin,
    S::Error: std::error::Error + Send + Sync + 'static,
{
    use futures_util::SinkExt;

    let messages = messages.into_iter().map(Ok);
    outgoings
        .send_all(&mut futures_util::stream::iter(messages))
        .await
        .map_err(KeyRepairError::send)
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use futures_util::Sink;
    use generic_ec::curves::Secp256k1;
    use generic_ec::{Curve, Scalar};
    #[cfg(feature = "hd-wallet")]
    use key_share::Validate;
    use key_share::{CoreKeyShare, KeyInfo};
    use round_based::{Delivery, Mpc, Outgoing};

    use super::{Job, KeyRepairError, Role};
    use crate::msg::Msg;

    fn dealer(threshold: Option<u16>, n: u16, hd: bool) -> Vec<CoreKeyShare<Secp256k1>> {
        let mut rng = rand::thread_rng();
        let builder = key_share::trusted_dealer::builder::<Secp256k1>(n).set_threshold(threshold);
        #[cfg(feature = "hd-wallet")]
        let builder = builder.hd_wallet(hd);
        #[cfg(not(feature = "hd-wallet"))]
        let _ = hd;
        builder.generate_shares(&mut rng).unwrap()
    }

    fn run_repair(
        shares: &[CoreKeyShare<Secp256k1>],
        repairing: u16,
        helpers: &[u16],
        repairing_info: Option<KeyInfo<Secp256k1>>,
    ) -> Vec<Result<Option<CoreKeyShare<Secp256k1>>, KeyRepairError>> {
        let n_parties = u16::try_from(helpers.len()).unwrap() + 1;
        round_based::sim::run(n_parties, |seat, party| {
            let shares = shares.to_vec();
            let helpers = helpers.to_vec();
            let repairing_info = repairing_info.clone();
            async move {
                let mut rng = rand::thread_rng();
                if usize::from(seat) == helpers.len() {
                    let key_info: &KeyInfo<Secp256k1> = match repairing_info.as_ref() {
                        Some(info) => info,
                        None => shares[usize::from(repairing)].as_ref(),
                    };
                    super::repair_as_party(
                        &mut rng,
                        party,
                        b"repair-test",
                        key_info,
                        repairing,
                        &helpers,
                    )
                    .await
                    .map(Some)
                } else {
                    let share = &shares[usize::from(helpers[usize::from(seat)])];
                    super::repair_as_helper(
                        &mut rng,
                        party,
                        b"repair-test",
                        share,
                        repairing,
                        &helpers,
                    )
                    .await
                    .map(|()| None)
                }
            }
        })
        .unwrap()
        .into_vec()
    }

    /// Honest protocol for every party. One helper's round-2 sigma is changed
    /// on the wire after the honest send.
    fn run_repair_with_corrupt_sigma(
        shares: &[CoreKeyShare<Secp256k1>],
        repairing: u16,
        helpers: &[u16],
        corrupt_seat: u16,
    ) -> Vec<Result<Option<CoreKeyShare<Secp256k1>>, KeyRepairError>> {
        let n_parties = u16::try_from(helpers.len()).unwrap() + 1;
        round_based::sim::run(n_parties, |seat, party| {
            let shares = shares.to_vec();
            let helpers = helpers.to_vec();
            async move {
                let mut rng = rand::thread_rng();
                if usize::from(seat) == helpers.len() {
                    super::repair_as_party(
                        &mut rng,
                        party,
                        b"repair-test",
                        shares[usize::from(repairing)].as_ref(),
                        repairing,
                        &helpers,
                    )
                    .await
                    .map(Some)
                } else {
                    let share = &shares[usize::from(helpers[usize::from(seat)])];
                    if seat == corrupt_seat {
                        super::repair_as_helper(
                            &mut rng,
                            add_one_to_round2_sigma(party),
                            b"repair-test",
                            share,
                            repairing,
                            &helpers,
                        )
                        .await
                        .map(|()| None)
                    } else {
                        super::repair_as_helper(
                            &mut rng,
                            party,
                            b"repair-test",
                            share,
                            repairing,
                            &helpers,
                        )
                        .await
                        .map(|()| None)
                    }
                }
            }
        })
        .unwrap()
        .into_vec()
    }

    /// Wraps a party's outgoing channel so every round-2 sigma is increased by one.
    fn add_one_to_round2_sigma<M>(party: M) -> impl Mpc<ProtocolMessage = Msg<Secp256k1>>
    where
        M: Mpc<ProtocolMessage = Msg<Secp256k1>>,
    {
        party.into_party().map_delivery(|delivery| {
            let (incoming, outgoing) = delivery.split();
            (incoming, AddOneToSigma { inner: outgoing })
        })
    }

    struct AddOneToSigma<S> {
        inner: S,
    }

    impl<S, E> Sink<Outgoing<Msg<E>>> for AddOneToSigma<S>
    where
        E: Curve,
        S: Sink<Outgoing<Msg<E>>> + Unpin,
    {
        type Error = S::Error;

        fn poll_ready(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Pin::new(&mut self.inner).poll_ready(cx)
        }

        fn start_send(
            mut self: Pin<&mut Self>,
            mut item: Outgoing<Msg<E>>,
        ) -> Result<(), Self::Error> {
            if let Msg::Round2(msg) = &mut item.msg {
                msg.sigma += Scalar::one();
            }
            Pin::new(&mut self.inner).start_send(item)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_close(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Pin::new(&mut self.inner).poll_close(cx)
        }
    }

    #[test]
    fn restores_the_lost_share() {
        // Helper lists are not `0..t-1`, so a seat is not the key-share index.
        // The sequence need not be sorted.
        check_restores(2, 3, 0, &[1, 2]);
        check_restores(2, 3, 0, &[2, 1]);
        check_restores(3, 5, 1, &[0, 2, 4]);
        check_restores(3, 5, 1, &[4, 0, 2]);
    }

    fn check_restores(t: u16, n: u16, repairing: u16, helpers: &[u16]) {
        let shares = dealer(Some(t), n, false);
        let before: Vec<_> = shares
            .iter()
            .map(|share| {
                (
                    *AsRef::<Scalar<Secp256k1>>::as_ref(&share.x),
                    share.shared_public_key,
                    share.public_shares.clone(),
                    share.vss_setup.as_ref().unwrap().I.clone(),
                )
            })
            .collect();

        let output = run_repair(&shares, repairing, helpers, None);
        let pr = usize::from(t);
        let restored = match &output[pr] {
            Ok(Some(share)) => share,
            Err(err) => panic!("repairing party failed: {err}"),
            Ok(None) => panic!("repairing party returned no share"),
        };
        assert_eq!(restored.i, repairing);
        assert_eq!(
            AsRef::<Scalar<Secp256k1>>::as_ref(&restored.x),
            &before[usize::from(repairing)].0
        );
        assert_eq!(restored.shared_public_key, before[usize::from(repairing)].1);
        assert!(output[..pr].iter().all(|result| matches!(result, Ok(None))));

        for (share, (secret, public_key, public_shares, points)) in shares.iter().zip(&before) {
            assert_eq!(AsRef::<Scalar<Secp256k1>>::as_ref(&share.x), secret);
            assert_eq!(share.shared_public_key, *public_key);
            assert_eq!(&share.public_shares, public_shares);
            assert_eq!(&share.vss_setup.as_ref().unwrap().I, points);
        }
    }

    #[test]
    fn metadata_mismatch_rejects_the_repairing_party() {
        let shares = dealer(Some(3), 5, false);
        let other = dealer(Some(3), 5, false);
        let helpers = [0u16, 2, 4];
        let other_info: &KeyInfo<Secp256k1> = other[1].as_ref();
        let output = run_repair(&shares, 1, &helpers, Some(other_info.clone()));
        assert!(output[..3].iter().all(|result| matches!(result, Ok(None))));
        assert!(matches!(output[3], Err(KeyRepairError::MetadataMismatch)));
    }

    #[test]
    fn corrupt_sigma_fails_the_public_share_check() {
        let shares = dealer(Some(2), 3, false);
        let helpers = [1u16, 2];
        let output = run_repair_with_corrupt_sigma(&shares, 0, &helpers, 0);
        assert!(matches!(output[0], Ok(None)));
        assert!(matches!(output[1], Ok(None)));
        assert!(matches!(output[2], Err(KeyRepairError::BadReconstruction)));
    }

    #[test]
    fn rejects_inputs_the_protocol_cannot_run() {
        let additive = dealer(None, 3, false);
        assert!(matches!(
            validate_one(&additive, 0, 0, &[1, 2]),
            Err(KeyRepairError::InvalidArgs)
        ));

        let shares = dealer(Some(3), 5, false);
        assert!(matches!(
            validate_one(&shares, 1, 1, &[0, 1, 2]),
            Err(KeyRepairError::InvalidArgs)
        ));
        assert!(matches!(
            validate_one(&shares, 0, 1, &[0, 2]),
            Err(KeyRepairError::InvalidArgs)
        ));
        assert!(matches!(
            super::helper_seat(shares[1].i, &[0, 2, 4]),
            Err(KeyRepairError::InvalidArgs)
        ));
        assert!(matches!(
            validate_one(&shares, 0, 1, &[0, 2, 0]),
            Err(KeyRepairError::InvalidArgs)
        ));

        let full = dealer(Some(3), 3, false);
        assert!(matches!(
            validate_one(&full, 0, 0, &[1, 2, 0]),
            Err(KeyRepairError::InvalidArgs)
        ));
    }

    #[cfg(feature = "hd-wallet")]
    #[test]
    fn chain_code_is_part_of_the_share_metadata() {
        let shares = dealer(Some(2), 3, true);
        assert!(shares[0].chain_code.is_some());
        let helpers = [1u16, 2];
        let output = run_repair(&shares, 0, &helpers, None);
        assert!(matches!(output[2], Ok(Some(_))));

        let mut info = shares[0].key_info.clone();
        info.chain_code = Some([0x11; 32]);
        let info = info.validate().unwrap();
        let output = run_repair(&shares, 0, &helpers, Some(info));
        assert!(matches!(output[0], Ok(None)));
        assert!(matches!(output[1], Ok(None)));
        assert!(matches!(output[2], Err(KeyRepairError::MetadataMismatch)));
    }

    fn validate_one<'a>(
        shares: &'a [CoreKeyShare<Secp256k1>],
        seat: u16,
        repairing: u16,
        helpers: &'a [u16],
    ) -> Result<super::Inputs<'a, Secp256k1>, KeyRepairError> {
        super::validate(&Job {
            sid: b"repair-test",
            seat,
            repairing,
            helpers,
            role: if usize::from(seat) == helpers.len() {
                Role::Repairing(&shares[usize::from(repairing)].key_info)
            } else {
                Role::Helper(&shares[usize::from(helpers[usize::from(seat)])])
            },
        })
    }
}
