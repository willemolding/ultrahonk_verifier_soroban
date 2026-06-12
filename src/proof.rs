// Copyright 2022 Aztec
// Copyright 2025 Horizen Labs, Inc.
// SPDX-License-Identifier: Apache-2.0 or MIT

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// 	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

extern crate alloc;

use crate::{
    constants::{
        BATCHED_RELATION_PARTIAL_LENGTH, CONST_PROOF_SIZE_LOG_N, EVM_WORD_SIZE, FIELD_ELEMENT_SIZE,
        NUMBER_OF_ENTITIES, NUMBER_OF_ENTITIES_ZK, NUMBER_OF_WITNESS_ENTITIES,
        NUMBER_OF_WITNESS_ENTITIES_ZK, NUMBER_UNSHIFTED, NUMBER_UNSHIFTED_ZK, NUM_ELEMENTS_COMM,
        NUM_ELEMENTS_FR, NUM_LIBRA_COMMITMENTS, NUM_LIBRA_EVALUATIONS,
        PAIRING_POINT_LIMB_HI_BITS, PAIRING_POINT_LIMB_LO_BITS, PAIRING_POINTS_SIZE,
        ZK_BATCHED_RELATION_PARTIAL_LENGTH,
    },
    errors::{ConversionError, GroupError},
    utils::{read_g1_by_splitting, split_off, IntoBEBytes32, IntoU256},
    EVMWord, Fq, Fr, Keccak256, G1,
};
use alloc::{boxed::Box, vec::Vec};
use ark_ff::{AdditiveGroup, MontFp, PrimeField};
use core::{array::from_fn, fmt};
use soroban_sdk::{Bytes, Env};

/// Unified enum for handling errors of all flavors.
#[derive(Debug, PartialEq)]
pub enum ProofError {
    // #[snafu(display("Incorrect buffer size. Expected: {expected_size}; Got: {actual_size}",))]
    IncorrectBufferSize {
        expected_size: usize,
        actual_size: usize,
    },
    // #[snafu(display("Group element conversion error: {conv_error}"))]
    GroupConversionError {
        conv_error: ConversionError,
    },
    // #[snafu(display("Shplemini pairing check failed"))]
    ShpleminiPairingCheckFailed,
    // #[snafu(display("Consistency check failed. Cause: {message}"))]
    ConsistencyCheckFailed {
        message: &'static str,
    },
    // #[snafu(display("Other error: {message}"))]
    OtherError {
        message: &'static str,
    },
}

impl core::fmt::Display for ProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProofError::IncorrectBufferSize {
                expected_size,
                actual_size,
            } => write!(
                f,
                "Incorrect buffer size. Expected: {expected_size}; Got: {actual_size}"
            ),
            ProofError::GroupConversionError { conv_error } => {
                write!(f, "Group element conversion error: {conv_error}")
            }
            ProofError::ShpleminiPairingCheckFailed => {
                write!(f, "Shplemini pairing check failed")
            }
            ProofError::ConsistencyCheckFailed { message } => {
                write!(f, "Consistency check failed. Cause: {message}")
            }
            ProofError::OtherError { message } => {
                write!(f, "Other error: {message}")
            }
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ProofType {
    Plain(Bytes),
    ZK(Bytes),
}

// Trait defining shared constants with differing values per type.
pub(crate) trait ProofSpec {
    const SHIFTED_COMMITMENTS_START: usize;
    const BATCHED_RELATION_PARTIAL_LENGTH: usize;
    const NUMBER_UNSHIFTED: usize;
    const NUMBER_OF_ENTITIES: usize;
    const NUMBER_OF_WITNESS_ENTITIES: usize;
    const LAGRANGE_DENOMINATORS: &'static [Fr];
}

impl ProofSpec for ZKProof {
    const SHIFTED_COMMITMENTS_START: usize = 30;
    const BATCHED_RELATION_PARTIAL_LENGTH: usize = ZK_BATCHED_RELATION_PARTIAL_LENGTH;
    const NUMBER_UNSHIFTED: usize = NUMBER_UNSHIFTED_ZK;
    const NUMBER_OF_ENTITIES: usize = NUMBER_OF_ENTITIES_ZK;
    const NUMBER_OF_WITNESS_ENTITIES: usize = NUMBER_OF_WITNESS_ENTITIES_ZK;
    const LAGRANGE_DENOMINATORS: &'static [Fr] = &[
        MontFp!("0x0000000000000000000000000000000000000000000000000000000000009d80"),
        MontFp!("0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffec51"),
        MontFp!("0x00000000000000000000000000000000000000000000000000000000000005a0"),
        MontFp!("0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593effffd31"),
        MontFp!("0x0000000000000000000000000000000000000000000000000000000000000240"),
        MontFp!("0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593effffd31"),
        MontFp!("0x00000000000000000000000000000000000000000000000000000000000005a0"),
        MontFp!("0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffec51"),
        MontFp!("0x0000000000000000000000000000000000000000000000000000000000009d80"),
    ];
}

impl ProofSpec for PlainProof {
    const SHIFTED_COMMITMENTS_START: usize = 29;
    const BATCHED_RELATION_PARTIAL_LENGTH: usize = BATCHED_RELATION_PARTIAL_LENGTH;
    const NUMBER_UNSHIFTED: usize = NUMBER_UNSHIFTED;
    const NUMBER_OF_ENTITIES: usize = NUMBER_OF_ENTITIES;
    const NUMBER_OF_WITNESS_ENTITIES: usize = NUMBER_OF_WITNESS_ENTITIES;
    const LAGRANGE_DENOMINATORS: &'static [Fr] = &[
        MontFp!("0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffec51"),
        MontFp!("0x00000000000000000000000000000000000000000000000000000000000002d0"),
        MontFp!("0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffff11"),
        MontFp!("0x0000000000000000000000000000000000000000000000000000000000000090"),
        MontFp!("0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffff71"),
        MontFp!("0x00000000000000000000000000000000000000000000000000000000000000f0"),
        MontFp!("0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593effffd31"),
        MontFp!("0x00000000000000000000000000000000000000000000000000000000000013b0"),
    ];
}

// Utility function for parsing `Fr` from raw bytes.
fn read_fr(data: &mut Bytes) -> Result<Fr, ProofError> {
    let chunk = split_off::<FIELD_ELEMENT_SIZE>(data);
    Ok(Fr::from_be_bytes_mod_order(&chunk))
}

// Utility function for parsing an EVMWord (raw bytes).
fn read_evm_word(data: &mut Bytes) -> Result<EVMWord, ProofError> {
    let chunk = split_off::<EVM_WORD_SIZE>(data);
    Ok(chunk)
}

// Validate the limb ranges of the pairing point object (since bb 4.x):
// even-indexed limbs hold the low 136 bits of a coordinate, odd-indexed limbs
// the high 120 bits, so the leading bytes of each EVM word must be zero.
fn validate_pairing_point_limbs(
    pairing_points: &[EVMWord; PAIRING_POINTS_SIZE],
) -> Result<(), ProofError> {
    for (i, word) in pairing_points.iter().enumerate() {
        let limb_bits = if i % 2 == 0 {
            PAIRING_POINT_LIMB_LO_BITS
        } else {
            PAIRING_POINT_LIMB_HI_BITS
        };
        let zero_prefix_len = EVM_WORD_SIZE - (limb_bits as usize / 8);
        if word[..zero_prefix_len].iter().any(|byte| *byte != 0) {
            return Err(ProofError::OtherError {
                message: "Pairing point limb exceeds maximum size",
            });
        }
    }
    Ok(())
}

#[derive(Debug, Hash, Eq, PartialEq, Clone)]
pub enum ProofCommitmentField {
    SHPLONK_Q,
    GEMINI_MASKING_POLY,
    W_1,
    W_2,
    W_3,
    W_4,
    Z_PERM,
    LOOKUP_INVERSES,
    LOOKUP_READ_COUNTS,
    LOOKUP_READ_TAGS,
    LIBRA_COMMITMENTS(usize),
    GEMINI_FOLD_COMMS(usize),
    KZG_QUOTIENT,
}

impl fmt::Display for ProofCommitmentField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProofCommitmentField::SHPLONK_Q => write!(f, "SHPLONK_Q"),
            ProofCommitmentField::GEMINI_MASKING_POLY => write!(f, "GEMINI_MASKING_POLY"),
            ProofCommitmentField::W_1 => write!(f, "W_1"),
            ProofCommitmentField::W_2 => write!(f, "W_2"),
            ProofCommitmentField::W_3 => write!(f, "W_3"),
            ProofCommitmentField::W_4 => write!(f, "W_4"),
            ProofCommitmentField::Z_PERM => write!(f, "Z_PERM"),
            ProofCommitmentField::LOOKUP_INVERSES => write!(f, "LOOKUP_INVERSES"),
            ProofCommitmentField::LOOKUP_READ_COUNTS => write!(f, "LOOKUP_READ_COUNTS"),
            ProofCommitmentField::LOOKUP_READ_TAGS => write!(f, "LOOKUP_READ_TAGS"),
            ProofCommitmentField::LIBRA_COMMITMENTS(i) => write!(f, "LIBRA_COMMITMENTS_{i}"),
            ProofCommitmentField::GEMINI_FOLD_COMMS(i) => write!(f, "GEMINI_FOLD_COMMS_{i}"),
            ProofCommitmentField::KZG_QUOTIENT => write!(f, "KZG_QUOTIENT"),
        }
    }
}

pub(crate) trait CommonProofData {
    // getters
    fn pairing_point_object(&self) -> &[EVMWord; PAIRING_POINTS_SIZE];
    fn w1(&self) -> &G1;
    fn w2(&self) -> &G1;
    fn w3(&self) -> &G1;
    fn w4(&self) -> &G1;
    fn lookup_read_counts(&self) -> &G1;
    fn lookup_read_tags(&self) -> &G1;
    fn lookup_inverses(&self) -> &G1;
    fn z_perm(&self) -> &G1;
    fn sumcheck_univariates<'a>(&'a self) -> Box<dyn Iterator<Item = &'a [Fr]> + 'a>;
    fn sumcheck_evaluations(&self) -> &[Fr];
    fn gemini_fold_comms(&self) -> &Vec<G1>;
    fn gemini_a_evaluations(&self) -> &[Fr; CONST_PROOF_SIZE_LOG_N];
    fn shplonk_q(&self) -> &G1;
    fn kzg_quotient(&self) -> &G1;
}

#[derive(Debug, Eq, PartialEq)]
pub struct ZKProof {
    // Pairing point object
    pub pairing_point_object: [EVMWord; PAIRING_POINTS_SIZE],
    // Commitments to wire polynomials
    pub w1: G1,
    pub w2: G1,
    pub w3: G1,
    pub w4: G1,
    // Commitments to logup witness polynomials
    pub lookup_read_counts: G1,
    pub lookup_read_tags: G1,
    pub lookup_inverses: G1,
    // Commitment to grand permutation polynomial
    pub z_perm: G1,
    pub libra_commitments: [G1; NUM_LIBRA_COMMITMENTS],
    // Sumcheck
    pub libra_sum: Fr,
    pub sumcheck_univariates: Vec<Vec<Fr>>,
    pub sumcheck_evaluations: [Fr; NUMBER_OF_ENTITIES_ZK], // sumcheck_evaluations[0] == gemini_masking_eval
    pub libra_evaluation: Fr,
    // ZK
    pub gemini_masking_poly: G1,
    // Shplemini
    pub gemini_fold_comms: Vec<G1>,
    pub gemini_a_evaluations: [Fr; CONST_PROOF_SIZE_LOG_N],
    pub libra_poly_evals: [Fr; NUM_LIBRA_EVALUATIONS],
    pub shplonk_q: G1,
    pub kzg_quotient: G1,
}

impl CommonProofData for ZKProof {
    fn pairing_point_object(&self) -> &[EVMWord; PAIRING_POINTS_SIZE] {
        &self.pairing_point_object
    }

    fn w1(&self) -> &G1 {
        &self.w1
    }

    fn w2(&self) -> &G1 {
        &self.w2
    }

    fn w3(&self) -> &G1 {
        &self.w3
    }

    fn w4(&self) -> &G1 {
        &self.w4
    }

    fn lookup_read_counts(&self) -> &G1 {
        &self.lookup_read_counts
    }

    fn lookup_read_tags(&self) -> &G1 {
        &self.lookup_read_tags
    }

    fn lookup_inverses(&self) -> &G1 {
        &self.lookup_inverses
    }

    fn z_perm(&self) -> &G1 {
        &self.z_perm
    }

    fn shplonk_q(&self) -> &G1 {
        &self.shplonk_q
    }

    fn kzg_quotient(&self) -> &G1 {
        &self.kzg_quotient
    }

    fn sumcheck_univariates<'a>(&'a self) -> Box<dyn Iterator<Item = &'a [Fr]> + 'a> {
        Box::new(self.sumcheck_univariates.iter().map(|row| &row[..]))
    }

    fn sumcheck_evaluations(&self) -> &[Fr] {
        &self.sumcheck_evaluations
    }

    fn gemini_fold_comms(&self) -> &Vec<G1> {
        &self.gemini_fold_comms
    }

    fn gemini_a_evaluations(&self) -> &[Fr; CONST_PROOF_SIZE_LOG_N] {
        &self.gemini_a_evaluations
    }
}

impl ZKProof {
    // Calculate proof length in EVM words based on log_n (matching UltraKeccakZKFlavor formula)
    pub(crate) fn calculate_proof_word_len(log_n: u64) -> usize {
        // Witness and Libra commitments
        let mut proof_length = <Self as ProofSpec>::NUMBER_OF_WITNESS_ENTITIES * NUM_ELEMENTS_COMM;

        proof_length += NUM_ELEMENTS_COMM * 3; // Libra concat, grand sum, quotient comms + Gemini masking

        // Sumcheck
        proof_length += (log_n as usize)
            * <Self as ProofSpec>::BATCHED_RELATION_PARTIAL_LENGTH
            * NUM_ELEMENTS_FR; // sumcheck univariates

        proof_length += <Self as ProofSpec>::NUMBER_OF_ENTITIES * NUM_ELEMENTS_FR; // sumcheck evaluations

        // Libra and Gemini
        proof_length += NUM_ELEMENTS_FR * 2; // Libra sum, claimed eval

        proof_length += (log_n as usize) * NUM_ELEMENTS_FR; // Gemini a evaluations

        proof_length += NUM_LIBRA_EVALUATIONS * NUM_ELEMENTS_FR; // libra evaluations

        // PCS commitments
        proof_length += (log_n as usize - 1) * NUM_ELEMENTS_COMM; // Gemini Fold commitments

        proof_length += NUM_ELEMENTS_COMM * 2; // Shplonk Q and KZG W commitments

        // Pairing points
        proof_length += PAIRING_POINTS_SIZE; // pairing inputs carried on public inputs

        proof_length
    }

    // Calculate proof length in bytes based on log_n.
    pub(crate) fn calculate_proof_byte_len(log_n: u64) -> usize {
        Self::calculate_proof_word_len(log_n) * EVM_WORD_SIZE
    }

    // Constructs a `ZKProof` from a byte slice and a required log_n parameter.
    pub fn from_bytes(env: &Env, mut proof_bytes: Bytes, log_n: u64) -> Result<Self, ProofError> {
        let expected_byte_len = Self::calculate_proof_byte_len(log_n);
        if proof_bytes.len() != expected_byte_len as u32 {
            return Err(ProofError::IncorrectBufferSize {
                expected_size: expected_byte_len,
                actual_size: proof_bytes.len() as usize,
            });
        }

        // Pairing Point Object
        let pairing_point_object = from_fn(|_| {
            read_evm_word(&mut proof_bytes).expect("Should always be able to read an EVM word here")
        });
        validate_pairing_point_limbs(&pairing_point_object)?;

        // Gemini masking polynomial commitment (sent first in ZK flavors, right after pairing points)
        let gemini_masking_poly = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::GEMINI_MASKING_POLY.into()),
                },
            }
        })?;

        // Commitments
        let w1 = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::W_1.into()),
                },
            }
        })?;
        let w2 = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::W_2.into()),
                },
            }
        })?;
        let w3 = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::W_3.into()),
                },
            }
        })?;
        // Lookup / Permutation Helper Commitments
        let lookup_read_counts = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::LOOKUP_READ_COUNTS.into()),
                },
            }
        })?;
        let lookup_read_tags = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::LOOKUP_READ_TAGS.into()),
                },
            }
        })?;
        let w4 = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::W_4.into()),
                },
            }
        })?;
        let lookup_inverses = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::LOOKUP_INVERSES.into()),
                },
            }
        })?;
        let z_perm = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::Z_PERM.into()),
                },
            }
        })?;

        let mut libra_commitments: [G1; NUM_LIBRA_COMMITMENTS] =
            core::array::from_fn(|_| G1::default(env));

        libra_commitments[0] = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::LIBRA_COMMITMENTS(0).into()),
                },
            }
        })?;

        let libra_sum = read_fr(&mut proof_bytes)?;

        // Sumcheck univariates
        let mut sumcheck_univariates: Vec<Vec<Fr>> = Vec::with_capacity(log_n as usize);

        for _ in 0..log_n {
            let mut sumcheck_univariate: Vec<Fr> =
                Vec::with_capacity(ZK_BATCHED_RELATION_PARTIAL_LENGTH);
            for _ in 0..ZK_BATCHED_RELATION_PARTIAL_LENGTH {
                let su = read_fr(&mut proof_bytes)?;
                sumcheck_univariate.push(su);
            }
            sumcheck_univariates.push(sumcheck_univariate);
        }

        // Sumcheck evaluations (includes gemini_masking_poly eval at index 0 for ZK flavors)
        let sumcheck_evaluations = from_fn(|_| {
            read_fr(&mut proof_bytes).expect("Should always be able to read a field element here")
        });

        let libra_evaluation = read_fr(&mut proof_bytes)?;

        libra_commitments[1] = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::LIBRA_COMMITMENTS(1).into()),
                },
            }
        })?;
        libra_commitments[2] = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::LIBRA_COMMITMENTS(2).into()),
                },
            }
        })?;

        // Gemini
        // Read gemini fold univariates
        let mut gemini_fold_comms = Vec::with_capacity(log_n as usize - 1);

        for i in 0..(log_n as usize - 1) {
            gemini_fold_comms.push(read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
                ProofError::GroupConversionError {
                    conv_error: ConversionError {
                        group: e,
                        field: Some(ProofCommitmentField::GEMINI_FOLD_COMMS(i).into()),
                    },
                }
            })?);
        }

        // Read gemini a evaluations
        let gemini_a_evaluations = from_fn(|i| {
            if i < log_n as usize {
                read_fr(&mut proof_bytes)
                    .expect("Should always be able to read a field element here")
            } else {
                Fr::ZERO
            }
        });

        let libra_poly_evals = from_fn(|_| {
            read_fr(&mut proof_bytes).expect("Should always be able to read a field element here")
        });

        // Shplonk
        let shplonk_q = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::SHPLONK_Q.into()),
                },
            }
        })?;

        // KZG
        let kzg_quotient = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::KZG_QUOTIENT.into()),
                },
            }
        })?;

        Ok(Self {
            pairing_point_object,
            w1,
            w2,
            w3,
            w4,
            lookup_read_counts,
            lookup_read_tags,
            lookup_inverses,
            z_perm,
            libra_commitments,
            libra_sum,
            sumcheck_univariates,
            sumcheck_evaluations,
            libra_evaluation,
            gemini_masking_poly,
            gemini_fold_comms,
            gemini_a_evaluations,
            libra_poly_evals,
            shplonk_q,
            kzg_quotient,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct PlainProof {
    // Pairing point object
    pub pairing_point_object: [EVMWord; PAIRING_POINTS_SIZE],
    // Commitments to wire polynomials
    pub w1: G1,
    pub w2: G1,
    pub w3: G1,
    pub w4: G1,
    // Commitments to logup witness polynomials
    pub lookup_read_counts: G1,
    pub lookup_read_tags: G1,
    pub lookup_inverses: G1,
    // Lookup helpers - Permutations
    pub z_perm: G1,
    // Sumcheck
    pub sumcheck_univariates: Vec<Vec<Fr>>,
    pub sumcheck_evaluations: [Fr; NUMBER_OF_ENTITIES],
    // Shplemini
    pub gemini_fold_comms: Vec<G1>,
    pub gemini_a_evaluations: [Fr; CONST_PROOF_SIZE_LOG_N],
    pub shplonk_q: G1,
    pub kzg_quotient: G1,
}

impl CommonProofData for PlainProof {
    // getters
    fn pairing_point_object(&self) -> &[EVMWord; PAIRING_POINTS_SIZE] {
        &self.pairing_point_object
    }

    fn w1(&self) -> &G1 {
        &self.w1
    }

    fn w2(&self) -> &G1 {
        &self.w2
    }

    fn w3(&self) -> &G1 {
        &self.w3
    }

    fn w4(&self) -> &G1 {
        &self.w4
    }

    fn lookup_read_counts(&self) -> &G1 {
        &self.lookup_read_counts
    }

    fn lookup_read_tags(&self) -> &G1 {
        &self.lookup_read_tags
    }

    fn lookup_inverses(&self) -> &G1 {
        &self.lookup_inverses
    }

    fn z_perm(&self) -> &G1 {
        &self.z_perm
    }

    fn shplonk_q(&self) -> &G1 {
        &self.shplonk_q
    }

    fn kzg_quotient(&self) -> &G1 {
        &self.kzg_quotient
    }

    fn sumcheck_univariates<'a>(&'a self) -> Box<dyn Iterator<Item = &'a [Fr]> + 'a> {
        Box::new(self.sumcheck_univariates.iter().map(|row| &row[..]))
    }

    fn sumcheck_evaluations(&self) -> &[Fr] {
        &self.sumcheck_evaluations
    }

    fn gemini_fold_comms(&self) -> &Vec<G1> {
        &self.gemini_fold_comms
    }

    fn gemini_a_evaluations(&self) -> &[Fr; CONST_PROOF_SIZE_LOG_N] {
        &self.gemini_a_evaluations
    }
}

impl PlainProof {
    // Calculate proof length in EVM words based on log_n (matching UltraKeccakFlavor formula)
    pub(crate) fn calculate_proof_word_len(log_n: u64) -> usize {
        // Witness commitments
        let mut proof_length = <Self as ProofSpec>::NUMBER_OF_WITNESS_ENTITIES * NUM_ELEMENTS_COMM;

        // Sumcheck
        proof_length += (log_n as usize)
            * <Self as ProofSpec>::BATCHED_RELATION_PARTIAL_LENGTH
            * NUM_ELEMENTS_FR; // sumcheck univariates
        proof_length += <Self as ProofSpec>::NUMBER_OF_ENTITIES * NUM_ELEMENTS_FR; // sumcheck evaluations

        // Gemini
        proof_length += (log_n as usize - 1) * NUM_ELEMENTS_COMM; // Gemini Fold commitments
        proof_length += (log_n as usize) * NUM_ELEMENTS_FR; // Gemini evaluations

        // Shplonk and KZG commitments
        proof_length += NUM_ELEMENTS_COMM * 2; // Shplonk Q and KZG W commitments

        // Pairing points
        proof_length += PAIRING_POINTS_SIZE; // pairing inputs carried on public inputs

        proof_length
    }

    // Calculate proof length in bytes based on log_n.
    pub(crate) fn calculate_proof_byte_len(log_n: u64) -> usize {
        Self::calculate_proof_word_len(log_n) * EVM_WORD_SIZE
    }

    // Constructs a `PlainProof` from a byte slice and a required log_n parameter.
    pub fn from_bytes(mut proof_bytes: Bytes, log_n: u64) -> Result<Self, ProofError> {
        let expected_byte_len = Self::calculate_proof_byte_len(log_n);
        if proof_bytes.len() != expected_byte_len as u32 {
            return Err(ProofError::IncorrectBufferSize {
                expected_size: expected_byte_len,
                actual_size: proof_bytes.len() as usize,
            });
        }

        // Pairing Point Object
        let pairing_point_object = from_fn(|_| {
            read_evm_word(&mut proof_bytes).expect("Should always be able to read an EVM word here")
        });
        validate_pairing_point_limbs(&pairing_point_object)?;

        // Commitments
        let w1 = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::W_1.into()),
                },
            }
        })?;
        let w2 = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::W_2.into()),
                },
            }
        })?;
        let w3 = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::W_3.into()),
                },
            }
        })?;

        // Lookup / Permutation Helper Commitments
        let lookup_read_counts = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::LOOKUP_READ_COUNTS.into()),
                },
            }
        })?;
        let lookup_read_tags = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::LOOKUP_READ_TAGS.into()),
                },
            }
        })?;
        let w4 = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::W_4.into()),
                },
            }
        })?;
        let lookup_inverses = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::LOOKUP_INVERSES.into()),
                },
            }
        })?;
        let z_perm = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::Z_PERM.into()),
                },
            }
        })?;

        // Sumcheck univariates
        let mut sumcheck_univariates: Vec<Vec<Fr>> = Vec::with_capacity(log_n as usize);

        for _ in 0..log_n {
            let mut sumcheck_univariate: Vec<Fr> =
                Vec::with_capacity(BATCHED_RELATION_PARTIAL_LENGTH);
            for _ in 0..BATCHED_RELATION_PARTIAL_LENGTH {
                let su = read_fr(&mut proof_bytes)?;
                sumcheck_univariate.push(su);
            }
            sumcheck_univariates.push(sumcheck_univariate);
        }

        // Sumcheck evaluations
        let sumcheck_evaluations = from_fn(|_| {
            read_fr(&mut proof_bytes).expect("Should always be able to read a field element here")
        });

        // Gemini
        // Read gemini fold univariates
        let mut gemini_fold_comms = Vec::with_capacity(log_n as usize - 1);

        for i in 0..(log_n as usize - 1) {
            gemini_fold_comms.push(read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
                ProofError::GroupConversionError {
                    conv_error: ConversionError {
                        group: e,
                        field: Some(ProofCommitmentField::GEMINI_FOLD_COMMS(i).into()),
                    },
                }
            })?);
        }

        // Read gemini a evaluations
        let gemini_a_evaluations = from_fn(|i| {
            if i < log_n as usize {
                read_fr(&mut proof_bytes)
                    .expect("Should always be able to read a field element here")
            } else {
                Fr::ZERO
            }
        });

        // Shplonk
        let shplonk_q = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::SHPLONK_Q.into()),
                },
            }
        })?;

        // KZG
        let kzg_quotient = read_g1_by_splitting(&mut proof_bytes).map_err(|e| {
            ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(ProofCommitmentField::KZG_QUOTIENT.into()),
                },
            }
        })?;

        Ok(Self {
            pairing_point_object,
            w1,
            w2,
            w3,
            w4,
            lookup_read_counts,
            lookup_read_tags,
            lookup_inverses,
            z_perm,
            sumcheck_univariates,
            sumcheck_evaluations,
            gemini_fold_comms,
            gemini_a_evaluations,
            shplonk_q,
            kzg_quotient,
        })
    }
}

#[derive(Debug)]
pub(crate) enum ParsedProof {
    Plain(Box<PlainProof>),
    ZK(Box<ZKProof>),
}

impl ParsedProof {
    // Get the baricentric lagrange denominators for the proof structure.
    pub(crate) fn get_baricentric_lagrange_denominators(&self) -> &'static [Fr] {
        match self {
            ParsedProof::ZK(_) => ZKProof::LAGRANGE_DENOMINATORS,
            ParsedProof::Plain(_) => PlainProof::LAGRANGE_DENOMINATORS,
        }
    }

    // Get the length of batched relation partials in the proof structure.
    pub(crate) fn get_batched_relation_partial_length(&self) -> usize {
        match self {
            ParsedProof::ZK(_) => ZKProof::BATCHED_RELATION_PARTIAL_LENGTH,
            ParsedProof::Plain(_) => PlainProof::BATCHED_RELATION_PARTIAL_LENGTH,
        }
    }

    // Get the starting index of shifted commitments in the proof structure.
    pub(crate) fn get_shifted_commitments_start(&self) -> usize {
        match self {
            ParsedProof::ZK(_) => ZKProof::SHIFTED_COMMITMENTS_START,
            ParsedProof::Plain(_) => PlainProof::SHIFTED_COMMITMENTS_START,
        }
    }

    // Get the number of unshifted elements.
    pub(crate) fn get_number_of_unshifted(&self) -> usize {
        match self {
            ParsedProof::ZK(_) => ZKProof::NUMBER_UNSHIFTED,
            ParsedProof::Plain(_) => PlainProof::NUMBER_UNSHIFTED,
        }
    }

    // Get the number of entities.
    pub(crate) fn get_number_of_entities(&self) -> usize {
        match self {
            ParsedProof::ZK(_) => ZKProof::NUMBER_OF_ENTITIES,
            ParsedProof::Plain(_) => PlainProof::NUMBER_OF_ENTITIES,
        }
    }
}

impl CommonProofData for ParsedProof {
    // getters
    fn pairing_point_object(&self) -> &[EVMWord; PAIRING_POINTS_SIZE] {
        match self {
            Self::ZK(p) => p.pairing_point_object(),
            Self::Plain(p) => p.pairing_point_object(),
        }
    }

    fn w1(&self) -> &G1 {
        match self {
            Self::ZK(p) => p.w1(),
            Self::Plain(p) => p.w1(),
        }
    }

    fn w2(&self) -> &G1 {
        match self {
            Self::ZK(p) => p.w2(),
            Self::Plain(p) => p.w2(),
        }
    }

    fn w3(&self) -> &G1 {
        match self {
            Self::ZK(p) => p.w3(),
            Self::Plain(p) => p.w3(),
        }
    }

    fn w4(&self) -> &G1 {
        match self {
            Self::ZK(p) => p.w4(),
            Self::Plain(p) => p.w4(),
        }
    }

    fn lookup_read_counts(&self) -> &G1 {
        match self {
            Self::ZK(p) => p.lookup_read_counts(),
            Self::Plain(p) => p.lookup_read_counts(),
        }
    }

    fn lookup_read_tags(&self) -> &G1 {
        match self {
            Self::ZK(p) => p.lookup_read_tags(),
            Self::Plain(p) => p.lookup_read_tags(),
        }
    }

    fn lookup_inverses(&self) -> &G1 {
        match self {
            Self::ZK(p) => p.lookup_inverses(),
            Self::Plain(p) => p.lookup_inverses(),
        }
    }

    fn z_perm(&self) -> &G1 {
        match self {
            Self::ZK(p) => p.z_perm(),
            Self::Plain(p) => p.z_perm(),
        }
    }

    fn shplonk_q(&self) -> &G1 {
        match self {
            Self::ZK(p) => p.shplonk_q(),
            Self::Plain(p) => p.shplonk_q(),
        }
    }

    fn kzg_quotient(&self) -> &G1 {
        match self {
            Self::ZK(p) => p.kzg_quotient(),
            Self::Plain(p) => p.kzg_quotient(),
        }
    }

    fn sumcheck_univariates<'a>(&'a self) -> Box<dyn Iterator<Item = &'a [Fr]> + 'a> {
        match self {
            Self::ZK(p) => p.sumcheck_univariates(),
            Self::Plain(p) => p.sumcheck_univariates(),
        }
    }

    fn sumcheck_evaluations(&self) -> &[Fr] {
        match self {
            Self::ZK(p) => p.sumcheck_evaluations(),
            Self::Plain(p) => p.sumcheck_evaluations(),
        }
    }

    fn gemini_fold_comms(&self) -> &Vec<G1> {
        match self {
            Self::ZK(p) => p.gemini_fold_comms(),
            Self::Plain(p) => p.gemini_fold_comms(),
        }
    }

    fn gemini_a_evaluations(&self) -> &[Fr; CONST_PROOF_SIZE_LOG_N] {
        match self {
            Self::ZK(p) => p.gemini_a_evaluations(),
            Self::Plain(p) => p.gemini_a_evaluations(),
        }
    }
}

// Convert a single G1 point from 4 EVM words (2 limbs per coordinate).
// Since bb 4.x each coordinate is encoded as [lo (136 bits), hi (120 bits)].
fn convert_g1_point_from_words(
    env: &Env,
    words: &[EVMWord], // words must be a 4-element slice
) -> Result<G1, ProofError> {
    // Combine 2 limbs for the x-coordinate
    let mut x_coord = words[0].into_u256();
    x_coord |= words[1].into_u256() << 136;

    // Combine 2 limbs for the y-coordinate
    let mut y_coord = words[2].into_u256();
    y_coord |= words[3].into_u256() << 136;

    // Convert x to Fq (check modulus)
    let x_coord =
        Fq::from_bigint(x_coord)
            .ok_or(())
            .map_err(|_| ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: GroupError::CoordinateExceedsModulus {
                        coordinate_value: x_coord,
                        modulus: Fq::MODULUS,
                    },
                    field: None,
                },
            })?;

    // Convert y to Fq (check modulus)
    let y_coord =
        Fq::from_bigint(y_coord)
            .ok_or(())
            .map_err(|_| ProofError::GroupConversionError {
                conv_error: ConversionError {
                    group: GroupError::CoordinateExceedsModulus {
                        coordinate_value: y_coord,
                        modulus: Fq::MODULUS,
                    },
                    field: None,
                },
            })?;

    // Construct and validate the G1 point
    let p;
    if x_coord == Fq::ZERO && y_coord == Fq::ZERO {
        // (0, 0) is the point at infinity
        p = G1::zero(env);
    } else {
        p = G1::new_unchecked(env, x_coord, y_coord);
    }

    Ok(p)
}

// Convert pairing points from EVM words to G1 points.
// The first 4 EVM words correspond to the x and y coordinates of the first G1 point,
// and the next 4 EVM words correspond to the x and y coordinates of the second G1 point.
// Layout: [P0.x_lo, P0.x_hi, P0.y_lo, P0.y_hi, P1.x_lo, P1.x_hi, P1.y_lo, P1.y_hi]
pub(crate) fn convert_pairing_points_to_g1(
    env: &Env,
    pairing_points: &[EVMWord; PAIRING_POINTS_SIZE],
) -> Result<(G1, G1), ProofError> {
    let p0 = convert_g1_point_from_words(env, &pairing_points[0..4])?;
    let p1 = convert_g1_point_from_words(env, &pairing_points[4..8])?;
    Ok((p0, p1))
}

// Check whether the pairing point object is the all-zero default, which since
// bb 4.x indicates that no recursive verification occurred in the circuit.
pub(crate) fn pairing_points_are_default(
    pairing_points: &[EVMWord; PAIRING_POINTS_SIZE],
) -> bool {
    pairing_points
        .iter()
        .all(|word| word.iter().all(|byte| *byte == 0))
}

/// Generate the recursion separator by hashing the proof and accumulator points.
/// # Arguments
/// * `acc_lhs` - The left accumulator point.
/// * `acc_rhs` - The right accumulator point.
/// * `proof_lhs` - The left proof point.
/// * `proof_rhs` - The right proof point.
/// # Returns
/// * `Fr` - The generated recursion separator as a field element.
pub(crate) fn generate_recursion_separator(
    env: &Env,
    acc_lhs: &G1,
    acc_rhs: &G1,
    proof_lhs: &G1,
    proof_rhs: &G1,
) -> Fr {
    // hash the proof aggregated X
    // hash the proof aggregated Y
    // hash the accum X
    // hash the accum Y
    let hash: EVMWord = Keccak256::new(env)
        // Proof points
        .chain_update(proof_lhs.x().into_be_bytes32())
        .chain_update(proof_lhs.y().into_be_bytes32())
        .chain_update(proof_rhs.x().into_be_bytes32())
        .chain_update(proof_rhs.y().into_be_bytes32())
        // Accumulator points
        .chain_update(acc_lhs.x().into_be_bytes32())
        .chain_update(acc_lhs.y().into_be_bytes32())
        .chain_update(acc_rhs.x().into_be_bytes32())
        .chain_update(acc_rhs.y().into_be_bytes32())
        .finalize()
        .into();

    Fr::from_be_bytes_mod_order(&hash)
}

#[cfg(test)]
mod should {
    use super::*;
    use rstest::{fixture, rstest};

    #[fixture]
    fn env() -> Env {
        Env::default()
    }

    #[fixture]
    fn valid_zk_proof() -> Box<[u8]> {
        Box::new(*include_bytes!("../tests/data/zk/proof"))
    }

    #[fixture]
    fn valid_plain_proof() -> Box<[u8]> {
        Box::new(*include_bytes!("../tests/data/plain/proof"))
    }

    // This is normally extracted from the vk and is needed for parsing the proof.
    #[fixture]
    fn logn() -> u64 {
        0x06
    }

    #[rstest]
    fn parse_valid_zk_proof(env: Env, valid_zk_proof: Box<[u8]>, logn: u64) {
        assert!(
            ZKProof::from_bytes(&env, Bytes::from_slice(&env, &valid_zk_proof[..]), logn).is_ok()
        );
    }

    #[rstest]
    fn parse_valid_plain_proof(env: Env, valid_plain_proof: Box<[u8]>, logn: u64) {
        assert!(
            PlainProof::from_bytes(Bytes::from_slice(&env, &valid_plain_proof[..]), logn).is_ok()
        );
    }

    mod reject {
        use crate::constants::GROUP_ELEMENT_SIZE;

        use super::*;

        #[rstest]
        fn a_zk_proof_from_a_short_buffer(env: Env, valid_zk_proof: Box<[u8]>, logn: u64) {
            let invalid_zk_proof = &valid_zk_proof[..valid_zk_proof.len() - 1];
            assert_eq!(
                ZKProof::from_bytes(&env, Bytes::from_slice(&env, invalid_zk_proof), logn),
                Err(ProofError::IncorrectBufferSize {
                    expected_size: ZKProof::calculate_proof_byte_len(logn),
                    actual_size: invalid_zk_proof.len()
                })
            );
        }

        #[rstest]
        fn a_plain_proof_from_a_short_buffer(env: Env, valid_plain_proof: Box<[u8]>, logn: u64) {
            let invalid_proof = &valid_plain_proof[..valid_plain_proof.len() - 1];
            assert_eq!(
                PlainProof::from_bytes(Bytes::from_slice(&env, invalid_proof), logn),
                Err(ProofError::IncorrectBufferSize {
                    expected_size: PlainProof::calculate_proof_byte_len(logn),
                    actual_size: invalid_proof.len()
                })
            );
        }

        #[rstest]
        fn a_zk_proof_containing_points_with_coordinates_outside_fq(
            env: Env,
            valid_zk_proof: Box<[u8]>,
        ) {
            let log_n = logn() as usize;
            let gemini_masking_poly_offset = PAIRING_POINTS_SIZE * EVM_WORD_SIZE;
            let libra_commitments_1_offset: usize = gemini_masking_poly_offset
                + NUMBER_OF_WITNESS_ENTITIES_ZK * GROUP_ELEMENT_SIZE
                + 2 * EVM_WORD_SIZE // libra_sum & libra_evaluation
                + log_n * ZK_BATCHED_RELATION_PARTIAL_LENGTH * EVM_WORD_SIZE
                + NUMBER_OF_ENTITIES_ZK * EVM_WORD_SIZE
                + GROUP_ELEMENT_SIZE; // libra_commitments[0]
            let gemini_fold_comms_0_offset: usize =
                libra_commitments_1_offset + (NUM_LIBRA_COMMITMENTS - 1) * GROUP_ELEMENT_SIZE;
            let shplonk_q_offset: usize = gemini_fold_comms_0_offset
                + (log_n - 1) * GROUP_ELEMENT_SIZE
                + (log_n + NUM_LIBRA_EVALUATIONS) * EVM_WORD_SIZE;

            let fixed_fields: [(ProofCommitmentField, usize); NUMBER_OF_WITNESS_ENTITIES_ZK] = [
                (
                    ProofCommitmentField::GEMINI_MASKING_POLY,
                    gemini_masking_poly_offset,
                ),
                (
                    ProofCommitmentField::W_1,
                    gemini_masking_poly_offset + GROUP_ELEMENT_SIZE,
                ),
                (
                    ProofCommitmentField::W_2,
                    gemini_masking_poly_offset + 2 * GROUP_ELEMENT_SIZE,
                ),
                (
                    ProofCommitmentField::W_3,
                    gemini_masking_poly_offset + 3 * GROUP_ELEMENT_SIZE,
                ),
                (
                    ProofCommitmentField::LOOKUP_READ_COUNTS,
                    gemini_masking_poly_offset + 4 * GROUP_ELEMENT_SIZE,
                ),
                (
                    ProofCommitmentField::LOOKUP_READ_TAGS,
                    gemini_masking_poly_offset + 5 * GROUP_ELEMENT_SIZE,
                ),
                (
                    ProofCommitmentField::W_4,
                    gemini_masking_poly_offset + 6 * GROUP_ELEMENT_SIZE,
                ),
                (
                    ProofCommitmentField::LOOKUP_INVERSES,
                    gemini_masking_poly_offset + 7 * GROUP_ELEMENT_SIZE,
                ),
                (
                    ProofCommitmentField::Z_PERM,
                    gemini_masking_poly_offset + 8 * GROUP_ELEMENT_SIZE,
                ),
            ];

            let libra_fields: Vec<(ProofCommitmentField, usize)> = (0..NUM_LIBRA_COMMITMENTS)
                .map(|i| match i {
                    0 => (
                        ProofCommitmentField::LIBRA_COMMITMENTS(0),
                        gemini_masking_poly_offset + fixed_fields.len() * GROUP_ELEMENT_SIZE,
                    ),
                    _ => (
                        ProofCommitmentField::LIBRA_COMMITMENTS(i),
                        libra_commitments_1_offset + (i - 1) * GROUP_ELEMENT_SIZE,
                    ),
                })
                .collect();

            let gemini_fields: Vec<(ProofCommitmentField, usize)> = (0..log_n - 1)
                .map(|i| {
                    (
                        ProofCommitmentField::GEMINI_FOLD_COMMS(i),
                        gemini_fold_comms_0_offset + i * GROUP_ELEMENT_SIZE,
                    )
                })
                .collect();

            let final_fields: [(ProofCommitmentField, usize); 2] = [
                (ProofCommitmentField::SHPLONK_Q, shplonk_q_offset),
                (
                    ProofCommitmentField::KZG_QUOTIENT,
                    shplonk_q_offset + GROUP_ELEMENT_SIZE,
                ),
            ];

            let mut field_offset_vec: Vec<(ProofCommitmentField, usize)> = fixed_fields.to_vec();
            field_offset_vec.extend(gemini_fields);
            field_offset_vec.extend(libra_fields);
            field_offset_vec.extend(final_fields.to_vec());

            let field_offset = field_offset_vec.to_owned();

            let invalid_bytes = Fq::MODULUS.into_be_bytes32();
            for (field, offset) in field_offset {
                let mut invalid_zk_proof = valid_zk_proof.to_vec();
                // Copy the base field modulus bytes into the coordinate position to
                // simulate an out-of-bounds coordinate.
                invalid_zk_proof[offset..offset + EVM_WORD_SIZE].copy_from_slice(&invalid_bytes);

                assert_eq!(
                    ZKProof::from_bytes(&env, Bytes::from_slice(&env, &invalid_zk_proof), logn()),
                    Err(ProofError::GroupConversionError {
                        conv_error: ConversionError {
                            group: GroupError::CoordinateExceedsModulus {
                                coordinate_value: Fq::MODULUS,
                                modulus: Fq::MODULUS,
                            },
                            field: Some(field.into())
                        }
                    })
                );
            }
        }

        #[rstest]
        fn a_plain_proof_containing_points_with_coordinates_outside_fq(
            env: Env,
            valid_plain_proof: Box<[u8]>,
        ) {
            let log_n = logn() as usize;
            let w_1_offset = PAIRING_POINTS_SIZE * EVM_WORD_SIZE;
            let gemini_fold_comms_0_offset: usize = w_1_offset
                + NUMBER_OF_WITNESS_ENTITIES * GROUP_ELEMENT_SIZE
                + log_n * BATCHED_RELATION_PARTIAL_LENGTH * EVM_WORD_SIZE
                + NUMBER_OF_ENTITIES * EVM_WORD_SIZE;
            let shplonk_q_offset: usize = gemini_fold_comms_0_offset
                + (log_n - 1) * GROUP_ELEMENT_SIZE
                + (log_n) * EVM_WORD_SIZE;

            let fixed_fields: [(ProofCommitmentField, usize); NUMBER_OF_WITNESS_ENTITIES] = [
                (ProofCommitmentField::W_1, w_1_offset),
                (ProofCommitmentField::W_2, w_1_offset + GROUP_ELEMENT_SIZE),
                (
                    ProofCommitmentField::W_3,
                    w_1_offset + 2 * GROUP_ELEMENT_SIZE,
                ),
                (
                    ProofCommitmentField::LOOKUP_READ_COUNTS,
                    w_1_offset + 3 * GROUP_ELEMENT_SIZE,
                ),
                (
                    ProofCommitmentField::LOOKUP_READ_TAGS,
                    w_1_offset + 4 * GROUP_ELEMENT_SIZE,
                ),
                (
                    ProofCommitmentField::W_4,
                    w_1_offset + 5 * GROUP_ELEMENT_SIZE,
                ),
                (
                    ProofCommitmentField::LOOKUP_INVERSES,
                    w_1_offset + 6 * GROUP_ELEMENT_SIZE,
                ),
                (
                    ProofCommitmentField::Z_PERM,
                    w_1_offset + 7 * GROUP_ELEMENT_SIZE,
                ),
            ];

            let gemini_fields: Vec<(ProofCommitmentField, usize)> = (0..log_n - 1)
                .map(|i| {
                    (
                        ProofCommitmentField::GEMINI_FOLD_COMMS(i),
                        gemini_fold_comms_0_offset + i * GROUP_ELEMENT_SIZE,
                    )
                })
                .collect();

            let final_fields: [(ProofCommitmentField, usize); 2] = [
                (ProofCommitmentField::SHPLONK_Q, shplonk_q_offset),
                (
                    ProofCommitmentField::KZG_QUOTIENT,
                    shplonk_q_offset + GROUP_ELEMENT_SIZE,
                ),
            ];

            let mut field_offset_vec: Vec<(ProofCommitmentField, usize)> = fixed_fields.to_vec();
            field_offset_vec.extend(gemini_fields);
            field_offset_vec.extend(final_fields.to_vec());

            let field_offset = field_offset_vec.to_owned();

            let invalid_bytes = Fq::MODULUS.into_be_bytes32();
            for (field, offset) in field_offset {
                let mut invalid_plain_proof = valid_plain_proof.to_vec();
                // Copy the base field modulus bytes into the coordinate position to
                // simulate an out-of-bounds coordinate.
                invalid_plain_proof[offset..offset + EVM_WORD_SIZE].copy_from_slice(&invalid_bytes);

                assert_eq!(
                    PlainProof::from_bytes(Bytes::from_slice(&env, &invalid_plain_proof), logn()),
                    Err(ProofError::GroupConversionError {
                        conv_error: ConversionError {
                            group: GroupError::CoordinateExceedsModulus {
                                coordinate_value: Fq::MODULUS,
                                modulus: Fq::MODULUS,
                            },
                            field: Some(field.into())
                        }
                    })
                );
            }
        }
    }
}
