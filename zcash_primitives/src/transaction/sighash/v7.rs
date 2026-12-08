//! Owned ZIP 248 signature-hash precomputation.

use alloc::{collections::BTreeMap, vec::Vec};

use transparent::{bundle::OutPoint, sighash::SighashType};
use zcash_protocol::value::Zatoshis;

use super::{
    SighashError, SignatureHash, TransparentAuthorizingContext, V7SignatureContext,
    checked_v7_index,
};
use crate::transaction::{
    Authorization, TransactionData, TxId,
    bytes::{V7AuthBundleBytes, V7EffectBundleBytes, V7TransactionBodyBytes},
    sighash_v5::TransparentInputsDigests,
    sighash_v7::v7_signature_hash_core,
    zip248::{BundleId, BundleType, V7DigestError},
};

/// A variant-0 signature position in a version 7 transaction.
///
/// Selecting a legacy transparent input requests `SIGHASH_ALL`; script verifiers must
/// separately enforce that hash-type byte on every nonempty signature.
#[derive(Clone, Copy, Debug)]
pub enum V7SignatureSelector {
    /// The transparent input at `index`.
    Transparent { index: usize },
    /// The PQ input at `index` in the independent PQ input list.
    ///
    /// Its spent coin comes from the validated signing context. The digest is
    /// embedded in the PQ protocol's network-separated signing message.
    Pq { index: usize },
    /// The Sapling Spend at `index`.
    SaplingSpend { index: usize },
    /// The Sapling binding signature.
    SaplingBinding,
    /// The Orchard action at `index`.
    OrchardAction { index: usize },
    /// The Orchard binding signature.
    OrchardBinding,
    /// The Ironwood action at `index`.
    IronwoodAction { index: usize },
    /// The Ironwood binding signature.
    IronwoodBinding,
}

impl V7SignatureSelector {
    fn bundle_type(self) -> BundleType {
        match self {
            Self::Transparent { .. } | Self::Pq { .. } => BundleType::TRANSPARENT,
            Self::SaplingSpend { .. } | Self::SaplingBinding => BundleType::SAPLING,
            Self::OrchardAction { .. } | Self::OrchardBinding => BundleType::ORCHARD,
            Self::IronwoodAction { .. } | Self::IronwoodBinding => BundleType::IRONWOOD,
        }
    }

    fn index(self) -> Option<usize> {
        match self {
            Self::Transparent { index }
            | Self::Pq { index }
            | Self::SaplingSpend { index }
            | Self::OrchardAction { index }
            | Self::IronwoodAction { index } => Some(index),
            _ => None,
        }
    }
}

impl From<&V7SignatureContext<'_>> for V7SignatureSelector {
    fn from(context: &V7SignatureContext<'_>) -> Self {
        match context {
            V7SignatureContext::Transparent(input) => Self::Transparent {
                index: *input.index(),
            },
            V7SignatureContext::Pq { index } => Self::Pq { index: *index },
            V7SignatureContext::SaplingSpend { index } => Self::SaplingSpend { index: *index },
            V7SignatureContext::SaplingBinding => Self::SaplingBinding,
            V7SignatureContext::OrchardAction { index } => Self::OrchardAction { index: *index },
            V7SignatureContext::OrchardBinding => Self::OrchardBinding,
            V7SignatureContext::IronwoodAction { index } => Self::IronwoodAction { index: *index },
            V7SignatureContext::IronwoodBinding => Self::IronwoodBinding,
        }
    }
}

#[derive(Debug)]
struct SigningBundle {
    id: BundleId,
    count: usize,
    /// Absent authorization explicitly permits variant 0 signing.
    indexed_v0: Option<Vec<bool>>,
    binding_v0: bool,
}

/// Owned effect and previous-output digests for ZIP 248 variant-0 signatures.
///
/// Retains only digests, signature positions and sighash-info support, transparent
/// input outpoints and sequences, and their previous outputs. No shielded fields
/// are decoded, and no transaction, ciphertext, proof or signature bytes are retained.
#[derive(Debug)]
pub struct V7SighashData {
    txid: TxId,
    pub(super) inputs: TransparentInputsDigests,
    transparent: Vec<(OutPoint, u32)>,
    pq: Vec<(OutPoint, u32)>,
    pq_indexed_v0: Option<Vec<bool>>,
    opaque_transparent: bool,
    bundles: BTreeMap<BundleType, SigningBundle>,
}

impl V7SighashData {
    pub(crate) fn from_bytes(
        body: &V7TransactionBodyBytes,
        txid: TxId,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Self, V7DigestError> {
        let transparent: Vec<(OutPoint, u32)> = body
            .transparent()
            .map(|effects| {
                effects
                    .inputs()
                    .iter()
                    .map(|input| (OutPoint::from(*input.prevout()), input.sequence()))
                    .collect()
            })
            .unwrap_or_default();
        let pq: Vec<(OutPoint, u32)> = body
            .transparent()
            .map(|effects| {
                effects
                    .pq_inputs()
                    .iter()
                    .map(|input| (OutPoint::from(*input.prevout()), input.sequence()))
                    .collect()
            })
            .unwrap_or_default();
        let opaque_transparent = body
            .effect_bundle(BundleType::TRANSPARENT)
            .is_some_and(|bundle| matches!(bundle, V7EffectBundleBytes::Opaque(_)));
        let inputs = if opaque_transparent {
            TransparentInputsDigests::empty()
        } else {
            TransparentInputsDigests::for_outpoints(
                transparent.iter().map(|(outpoint, _)| outpoint),
                pq.iter().map(|(outpoint, _)| outpoint),
                context,
            )?
        };
        let mut data = Self {
            txid,
            inputs,
            transparent,
            pq,
            pq_indexed_v0: None,
            opaque_transparent,
            bundles: BTreeMap::new(),
        };
        for effects in body.effect_bundles() {
            data.add_effects(effects, body.auth_bundle(effects.bundle_type()));
        }
        Ok(data)
    }

    pub(crate) fn from_typed<A: Authorization>(
        tx: &TransactionData<A>,
        txid: TxId,
        inputs: TransparentInputsDigests,
    ) -> Self {
        let mut data = Self {
            txid,
            inputs,
            transparent: tx
                .transparent_bundle()
                .map(|bundle| {
                    bundle
                        .vin()
                        .iter()
                        .map(|input| (input.prevout().clone(), input.sequence()))
                        .collect()
                })
                .unwrap_or_default(),
            pq: tx
                .transparent_bundle()
                .map(|bundle| {
                    bundle
                        .pq_inputs()
                        .iter()
                        .map(|input| (input.prevout().clone(), input.sequence()))
                        .collect()
                })
                .unwrap_or_default(),
            pq_indexed_v0: None,
            opaque_transparent: false,
            bundles: BTreeMap::new(),
        };
        if let Some(bundle) = tx.transparent_bundle() {
            data.add_typed(V7EffectBundleBytes::TRANSPARENT_ID, bundle.vin().len());
        }
        if let Some(bundle) = tx.sapling_bundle() {
            data.add_typed(
                V7EffectBundleBytes::SAPLING_ID,
                bundle.shielded_spends().len(),
            );
        }
        if let Some(bundle) = tx.orchard_bundle() {
            data.add_typed(V7EffectBundleBytes::ORCHARD_ID, bundle.actions().len());
        }
        if let Some(bundle) = tx.ironwood_bundle() {
            data.add_typed(V7EffectBundleBytes::IRONWOOD_ID, bundle.actions().len());
        }
        for bundle in tx.uninterpreted_bundles().values() {
            if bundle.effects().bundle_type() == BundleType::TRANSPARENT {
                match bundle.effects() {
                    V7EffectBundleBytes::Transparent(effects) => {
                        data.transparent = effects
                            .inputs()
                            .iter()
                            .map(|input| (OutPoint::from(*input.prevout()), input.sequence()))
                            .collect();
                        data.pq = effects
                            .pq_inputs()
                            .iter()
                            .map(|input| (OutPoint::from(*input.prevout()), input.sequence()))
                            .collect();
                    }
                    _ => data.opaque_transparent = true,
                }
            }
            data.add_effects(bundle.effects(), bundle.auth());
        }
        if data
            .transparent
            .iter()
            .enumerate()
            .any(|(index, _)| data.inputs.prevout(index).is_none())
            || data
                .pq
                .iter()
                .enumerate()
                .any(|(index, _)| data.inputs.pq_coin(index).is_none())
        {
            data.opaque_transparent = true;
        }
        data
    }

    fn add_typed(&mut self, id: BundleId, count: usize) {
        self.bundles.insert(
            id.bundle_type(),
            SigningBundle {
                id,
                count,
                indexed_v0: None,
                binding_v0: true,
            },
        );
    }

    fn add_effects(&mut self, effects: &V7EffectBundleBytes, auth: Option<&V7AuthBundleBytes>) {
        let count = match effects {
            V7EffectBundleBytes::Transparent(bundle) => bundle.inputs().len(),
            V7EffectBundleBytes::Sapling(bundle) => bundle.spends().len(),
            V7EffectBundleBytes::Orchard(bundle) | V7EffectBundleBytes::Ironwood(bundle) => {
                bundle.actions().len()
            }
            _ => return,
        };
        if matches!(effects, V7EffectBundleBytes::Transparent(_)) {
            self.pq_indexed_v0 = match auth {
                None => None,
                Some(V7AuthBundleBytes::Transparent(bundle)) => Some(
                    bundle
                        .pq_inputs()
                        .iter()
                        .map(|input| input.sighash_info().is_v0())
                        .collect(),
                ),
                _ => Some(Vec::new()),
            };
        }
        let (indexed_v0, binding_v0) = match auth {
            None => (None, true),
            Some(V7AuthBundleBytes::Transparent(bundle)) => (
                Some(
                    bundle
                        .inputs()
                        .iter()
                        .map(|input| input.sighash_info().is_v0())
                        .collect(),
                ),
                false,
            ),
            Some(V7AuthBundleBytes::Sapling(bundle)) => (
                Some(
                    bundle
                        .spend_auth_sigs()
                        .iter()
                        .map(|sig| sig.sighash_info().is_v0())
                        .collect(),
                ),
                bundle
                    .binding_sig()
                    .is_some_and(|sig| sig.sighash_info().is_v0()),
            ),
            Some(V7AuthBundleBytes::Orchard(bundle))
            | Some(V7AuthBundleBytes::Ironwood(bundle)) => (
                Some(
                    bundle
                        .spend_auth_sigs()
                        .iter()
                        .map(|sig| sig.sighash_info().is_v0())
                        .collect(),
                ),
                bundle
                    .binding_sig()
                    .is_some_and(|sig| sig.sighash_info().is_v0()),
            ),
            _ => (Some(Vec::new()), false),
        };
        self.bundles.insert(
            effects.bundle_type(),
            SigningBundle {
                id: effects.digest_key(),
                count,
                indexed_v0,
                binding_v0,
            },
        );
    }

    /// Returns the cached transaction identifier.
    pub fn txid(&self) -> &TxId {
        &self.txid
    }

    /// Computes the selected variant-0 digest without decoding shielded fields.
    ///
    /// Returns an error for an absent or opaque target bundle, an out-of-range or
    /// unencodable index, unsupported selected `sighashInfo`, or opaque transparent
    /// effects. Only the selected signature's `sighashInfo` is checked; unrelated
    /// unsupported authorization does not prevent signing. Absent authorizing
    /// data permits explicit variant-0 signing.
    pub fn signature_hash(
        &self,
        selector: &V7SignatureSelector,
    ) -> Result<SignatureHash, SighashError> {
        if self.opaque_transparent {
            return Err(SighashError::RetainedTransparentInputs);
        }
        let bundle_type = selector.bundle_type();
        let bundle = self
            .bundles
            .get(&bundle_type)
            .ok_or(SighashError::MissingBundle(bundle_type))?;
        let (count, indexed_v0) = if matches!(selector, V7SignatureSelector::Pq { .. }) {
            (self.pq.len(), &self.pq_indexed_v0)
        } else {
            (bundle.count, &bundle.indexed_v0)
        };
        let index = selector
            .index()
            .map(|index| checked_v7_index(bundle_type, index, count))
            .transpose()?;
        let supported = match selector.index() {
            Some(index) => indexed_v0
                .as_ref()
                .is_none_or(|flags| flags.get(index).copied().unwrap_or(false)),
            None => bundle.binding_v0,
        };
        if !supported {
            return Err(SighashError::UnsupportedV7SighashInfo(bundle.id));
        }
        let transparent = if let V7SignatureSelector::Transparent { index } = selector {
            let (outpoint, sequence) = &self.transparent[*index];
            let prevout = self
                .inputs
                .prevout(*index)
                .ok_or(SighashError::MissingTransparentInputContext)?;
            Some((outpoint, *sequence, prevout))
        } else {
            None
        };
        let pq = if let V7SignatureSelector::Pq { index } = selector {
            let (outpoint, sequence) = &self.pq[*index];
            let coin = self
                .inputs
                .pq_coin(*index)
                .ok_or(SighashError::MissingTransparentInputContext)?;
            Some((outpoint, *sequence, coin))
        } else {
            None
        };
        Ok(SignatureHash(v7_signature_hash_core(
            bundle.id,
            transparent,
            pq,
            index,
            &self.txid,
            &self.inputs,
        )))
    }

    pub(crate) fn signature_hash_context(
        &self,
        context: &V7SignatureContext<'_>,
    ) -> Result<SignatureHash, SighashError> {
        if self.opaque_transparent {
            return Err(SighashError::RetainedTransparentInputs);
        }
        if let V7SignatureContext::Transparent(input) = context {
            if *input.hash_type() != SighashType::ALL {
                return Err(SighashError::UnsupportedV7SighashType(*input.hash_type()));
            }
            if !self.bundles.contains_key(&BundleType::TRANSPARENT) {
                return Err(SighashError::MissingBundle(BundleType::TRANSPARENT));
            }
            let index = *input.index();
            let (outpoint, sequence) =
                self.transparent
                    .get(index)
                    .ok_or(SighashError::IndexOutOfRange {
                        bundle_type: BundleType::TRANSPARENT,
                        index,
                        count: self.transparent.len(),
                    })?;
            let prevout = self
                .inputs
                .prevout(index)
                .ok_or(SighashError::MissingTransparentInputContext)?;
            if input.prevout() != outpoint
                || input.sequence() != sequence
                || *input.value() != prevout.value()
                || *input.script_pubkey() != prevout.script_pubkey()
            {
                return Err(SighashError::TransparentInputMismatch { index });
            }
        }
        self.signature_hash(&V7SignatureSelector::from(context))
    }
}
