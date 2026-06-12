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

#![cfg_attr(not(feature = "std"), no_std)]
#![doc = include_str!("../README.md")]
#![allow(non_camel_case_types)]

mod commitment;
mod constants;
pub mod errors;
pub mod key;
pub mod proof;
mod relations;
mod srs;
mod transcript;
mod types;
mod utils;

extern crate alloc;
extern crate core;

use crate::{
    commitment::{compute_fold_pos_evaluations, compute_squares},
    constants::{
        CONST_PROOF_SIZE_LOG_N, LIBRA_UNIVARIATES_LENGTH, NUMBER_OF_ENTITIES, NUMBER_TO_BE_SHIFTED,
        NUM_LIBRA_COMMITMENTS, NUM_LIBRA_EVALUATIONS, NUM_MASKING_POLYNOMIALS, PAIRING_POINTS_SIZE,
        SUBGROUP_SIZE,
    },
    key::VerificationKey,
    proof::{
        convert_pairing_points_to_g1, generate_recursion_separator, pairing_points_are_default,
        CommonProofData, ParsedProof, PlainProof, ProofError, ZKProof,
    },
    relations::accumulate_relation_evaluations,
    srs::{SRS_G2, SRS_G2_VK},
    transcript::{generate_transcript, CommonTranscriptData, Transcript},
    utils::{soroban_msm, to_soroban_fr, IntoBEBytes32},
};
use alloc::{boxed::Box, vec::Vec};
use ark_ff::{batch_inversion, AdditiveGroup, Field, PrimeField};
use constants::{SUBGROUP_GENERATOR, SUBGROUP_GENERATOR_INVERSE};
use errors::VerifyError;

pub use constants::{PUB_SIZE, VK_SIZE};
pub use proof::ProofType;
use soroban_sdk::{crypto::bn254::Bn254G2Affine, Bytes, Env};
pub use types::*;

/// A single public input.
pub type PublicInput = [u8; PUB_SIZE];
pub type Pubs = [PublicInput];

/// Verifies a proof against a verification key and public inputs.
pub fn verify(
    env: &Env,
    vk_bytes: Bytes,
    proof: ProofType,
    pubs: &Pubs,
) -> Result<(), VerifyError> {
    // Parse VK
    let vk = VerificationKey::try_from(vk_bytes).map_err(|_| VerifyError::KeyError)?;

    // Perform preliminary checks on inputs
    check_proof_byte_len(&proof, vk.log_circuit_size)?;
    check_public_input_number(&vk, pubs)?;

    // Parse proof
    let proof = match proof {
        ProofType::ZK(proof_bytes) => ParsedProof::ZK(Box::new(
            ZKProof::from_bytes(env, proof_bytes, vk.log_circuit_size).map_err(|_| {
                VerifyError::InvalidProofError {
                    message: "Failed parsing ZK proof",
                }
            })?,
        )),
        ProofType::Plain(proof_bytes) => ParsedProof::Plain(Box::new(
            PlainProof::from_bytes(proof_bytes, vk.log_circuit_size).map_err(|_| {
                VerifyError::InvalidProofError {
                    message: "Failed parsing Plain proof",
                }
            })?,
        )),
    };

    verify_internal(env, vk, proof, pubs)
}

// Core verification logic.
fn verify_internal(
    env: &Env,
    vk: VerificationKey,
    parsed_proof: ParsedProof,
    public_inputs: &Pubs,
) -> Result<(), VerifyError> {
    // Compute the verification key hash
    let vk_hash = Fr::from_be_bytes_mod_order(&vk.compute_vk_hash(env)).into_be_bytes32();

    // Generate the Fiat-Shamir challenges for the whole protocol
    let t: Transcript = generate_transcript(
        env,
        &parsed_proof,
        public_inputs,
        &vk_hash,
        vk.log_circuit_size,
    );

    // Derive public inputs delta
    let public_inputs_delta = t
        .relation_parameters_challenges()
        .compute_public_input_delta(
            public_inputs,
            parsed_proof.pairing_point_object(),
            vk.pub_inputs_offset,
        );

    // Sumcheck
    verify_sumcheck(&parsed_proof, &t, vk.log_circuit_size, public_inputs_delta).map_err(|_| {
        VerifyError::VerificationError {
            message: "Sumcheck Failed.",
        }
    })?;

    // Shplemini
    verify_shplemini(env, parsed_proof, vk, &t).map_err(|_| VerifyError::VerificationError {
        message: "Shplemini Failed.",
    })?;

    Ok(())
}

// Checks that number of public inputs in the vk, matches the actual length of the PI list.
fn check_public_input_number(vk: &VerificationKey, pubs: &Pubs) -> Result<(), VerifyError> {
    // In bb 0.86.0, public inputs and the pairing point object are combined under the hood
    // see: https://github.com/AztecProtocol/barretenberg/issues/1331
    if vk.combined_input_size - PAIRING_POINTS_SIZE as u64 != pubs.len() as u64 {
        return Err(VerifyError::PublicInputError {
            message: "Provided public inputs length does not match value in vk",
        });
    }

    // Since bb 4.x, the verifier rejects public inputs that are not canonical
    // scalar field elements (>= r), instead of implicitly reducing them.
    for word in pubs {
        let value = utils::read_u256(word).expect("Public inputs are 32-byte words");
        if value >= Fr::MODULUS {
            return Err(VerifyError::PublicInputError {
                message: "Public input value exceeds scalar field modulus",
            });
        }
    }

    Ok(())
}

// Verify the sumcheck part of the proof.
fn verify_sumcheck(
    parsed_proof: &ParsedProof,
    tp: &Transcript,
    log_circuit_size: u64,
    public_inputs_delta: Fr,
) -> Result<(), &'static str> {
    let log_circuit_size: usize = log_circuit_size
        .try_into()
        .map_err(|_| "Given log_circuit_size does not fit in a u64.")?;
    let mut round_target_sum = match (tp, parsed_proof) {
        (Transcript::ZK(zktp), ParsedProof::ZK(zk_proof)) => {
            zktp.libra_challenge * zk_proof.libra_sum
        }
        (Transcript::Plain(_), ParsedProof::Plain(_)) => Fr::ZERO,
        _ => unreachable!("parsed_proof and transcript will always have the same type"),
    };

    let mut pow_partial_evaluation: ark_ff::Fp<ark_ff::MontBackend<FrConfig, 4>, 4> = Fr::ONE;

    let sumcheck_u_challenges = tp.sumcheck_u_challenges();
    let gate_challenges = tp.gate_challenges();

    // We perform sumcheck reductions over log n rounds (i.e., the multivariate degree)
    for (round, round_univariate) in parsed_proof
        .sumcheck_univariates()
        .enumerate()
        .take(log_circuit_size)
    {
        let total_sum = round_univariate[0] + round_univariate[1];
        if total_sum != round_target_sum {
            return Err("Total Sum differs from Round Target Sum.");
        }

        let round_challenge = sumcheck_u_challenges[round];

        // Update round target for the next round
        round_target_sum = compute_next_target_sum(round_univariate, round_challenge, parsed_proof)
            .expect("compute_next_target_sum should always return an Ok variant");
        pow_partial_evaluation *= Fr::ONE + round_challenge * (gate_challenges[round] - Fr::ONE);
    }

    // Final round

    // For ZK flavors: sumcheck_evaluations has 42 elements
    // Index 0 is gemini_masking_poly, indices 1-41 are the regular entities used in relations
    let relations_evaluations: &[Fr; NUMBER_OF_ENTITIES] = match parsed_proof {
        ParsedProof::ZK(_) => parsed_proof.sumcheck_evaluations()
            [NUM_MASKING_POLYNOMIALS..parsed_proof.get_number_of_entities()] // Skip gemini_masking_poly
            .try_into()
            .expect("sumcheck_evaluations length mismatch"),
        ParsedProof::Plain(_) => parsed_proof
            .sumcheck_evaluations()
            .try_into()
            .expect("sumcheck_evaluations length mismatch"),
    };

    let mut grand_honk_relation_sum = accumulate_relation_evaluations(
        relations_evaluations,
        tp.relation_parameters_challenges(),
        tp.alphas(),
        public_inputs_delta,
        pow_partial_evaluation,
    );

    if let ParsedProof::ZK(zk_proof) = parsed_proof {
        let mut evaluation = Fr::ONE;
        let challenges = tp.sumcheck_u_challenges();

        for &c in &challenges[2..log_circuit_size] {
            evaluation *= c;
        }

        // This will always be the case
        if let Transcript::ZK(zktp) = tp {
            grand_honk_relation_sum = grand_honk_relation_sum * (Fr::ONE - evaluation)
                + zk_proof.libra_evaluation * zktp.libra_challenge;
        }
    }

    if grand_honk_relation_sum == round_target_sum {
        Ok(())
    } else {
        Err("Grand Honk Relation Sum does not match Round Target Sum.")
    }
}

// Return the new target sum for the next sumcheck round.
fn compute_next_target_sum(
    round_univariates: &[Fr],
    round_challenge: Fr,
    parsed_proof: &ParsedProof,
) -> Result<Fr, &'static str> {
    let baricentric_lagrange_denominators = parsed_proof.get_baricentric_lagrange_denominators();

    let mut target_sum = Fr::ZERO;

    // To compute the next target sum, we evaluate the given univariate at a point u (challenge).

    // Performing Barycentric evaluations
    // Compute B(x)
    let mut numerator_value = Fr::ONE;
    let batched_relation_partial_length = parsed_proof.get_batched_relation_partial_length();
    for i in 0..batched_relation_partial_length {
        numerator_value *= round_challenge - Fr::from(i as u64);
    }

    // Calculate domain size N of inverses using Montgomery's trick for simultaneous inversion.
    // This reduces computation of `ZK_BATCHED_RELATION_PARTIAL_LENGTH`-many expensive inverses to
    // computing just 1 inverse + `O(ZK_BATCHED_RELATION_PARTIAL_LENGTH)` modular multiplications.
    // Notice that inversion will w.h.p. succeed because the `BARYCENTRIC_LAGRANGE_DENOMINATORS`
    // are all fixed (and non-zero), and w.h.p. `round_challenge - i` is also non-zero.
    let mut denominator_inverses: Vec<Fr> = (0..batched_relation_partial_length)
        .map(|i| baricentric_lagrange_denominators[i] * (round_challenge - Fr::from(i as u64)))
        .collect();

    batch_inversion(&mut denominator_inverses);

    for i in 0..batched_relation_partial_length {
        target_sum += round_univariates[i] * denominator_inverses[i];
    }

    // Scale the sum by the value of B(x)
    target_sum *= numerator_value;

    Ok(target_sum)
}

// Verify the shplemini part of the proof.
fn verify_shplemini(
    env: &Env,
    parsed_proof: ParsedProof,
    vk: VerificationKey,
    tp: &Transcript,
) -> Result<(), ProofError> {
    // Compute vector (r, r², ..., r²⁽ⁿ⁻¹⁾), where n := log_circuit_size
    let powers_of_evaluation_challenge = compute_squares(tp.gemini_r(), vk.log_circuit_size);
    // Vectors hold values that will be linearly combined for the gemini and shplonk batch openings
    let msm_size = if matches!(parsed_proof, ParsedProof::ZK(_)) {
        parsed_proof.get_number_of_unshifted()
            + vk.log_circuit_size as usize
            + NUM_LIBRA_COMMITMENTS
            + 2
    } else {
        parsed_proof.get_number_of_unshifted() + vk.log_circuit_size as usize + 2
    };

    let mut scalars = Vec::with_capacity(msm_size);
    scalars.resize(msm_size, Fr::ZERO);
    let mut commitments = Vec::<G1>::with_capacity(msm_size);
    commitments.resize_with(msm_size, || G1::default(env));

    // NOTE: Can use batching here to go from 2 inversions to 1 inversion + 3 multiplications
    // but the benefit is probably not worth it.
    let pos_inverted_denominator = (tp.shplonk_z() - powers_of_evaluation_challenge[0])
        .inverse()
        .expect("Inversion should work w.h.p.");
    let neg_inverted_denominator = (tp.shplonk_z() + powers_of_evaluation_challenge[0])
        .inverse()
        .expect("Inversion should work w.h.p.");

    let unshifted_scalar = pos_inverted_denominator + tp.shplonk_nu() * neg_inverted_denominator;
    let shifted_scalar = tp
        .gemini_r()
        .inverse()
        .expect("Inversion should work w.h.p.")
        * (pos_inverted_denominator - tp.shplonk_nu() * neg_inverted_denominator);

    scalars[0] = Fr::ONE;
    commitments[0] = parsed_proof.shplonk_q().clone();

    let unshifted_scalar_neg = -unshifted_scalar;
    let shifted_scalar_neg = -shifted_scalar;

    let mut batching_challenge = Fr::ONE;
    let mut batched_evaluation = Fr::ZERO;

    let offset = match parsed_proof {
        ParsedProof::ZK(_) => NUM_MASKING_POLYNOMIALS,
        ParsedProof::Plain(_) => 1,
    };

    let number_unshifted = parsed_proof.get_number_of_unshifted();
    let sumcheck_slice = &parsed_proof.sumcheck_evaluations()[(1 - offset)..number_unshifted];
    let rho = tp.rho();

    for (scalar, eval) in scalars[1..=number_unshifted]
        .iter_mut()
        .zip(sumcheck_slice.iter())
    {
        *scalar = unshifted_scalar_neg * batching_challenge;
        batched_evaluation += *eval * batching_challenge;
        batching_challenge *= rho;
    }

    // g commitments are accumulated at r
    // For each of the to be shifted commitments perform the shift in place by
    // adding to the unshifted value.
    // We do so, as the values are to be used in batchMul later, and as
    // `a * c + b * c = (a + b) * c` this will allow us to reduce memory and compute.
    // Applied to w1, w2, w3, w4 and zPerm
    let shifted_commitments_start = parsed_proof.get_shifted_commitments_start();
    let sumcheck_evaluations = parsed_proof.sumcheck_evaluations();
    let rho = tp.rho();

    for i in 0..NUMBER_TO_BE_SHIFTED {
        let scalar_off = i + shifted_commitments_start;
        let evaluation_off = i + number_unshifted;

        scalars[scalar_off] += shifted_scalar_neg * batching_challenge;
        batched_evaluation += sumcheck_evaluations[evaluation_off] * batching_challenge;
        batching_challenge *= rho;
    }

    let mut offset = 0;
    if let ParsedProof::ZK(ref zkp) = parsed_proof {
        commitments[1] = zkp.gemini_masking_poly.clone();
        offset = 1;
    }

    commitments[1 + offset] = vk.q_m;
    commitments[2 + offset] = vk.q_c;
    commitments[3 + offset] = vk.q_l;
    commitments[4 + offset] = vk.q_r;
    commitments[5 + offset] = vk.q_o;
    commitments[6 + offset] = vk.q_4;
    commitments[7 + offset] = vk.q_lookup;
    commitments[8 + offset] = vk.q_arith;
    commitments[9 + offset] = vk.q_deltarange;
    commitments[10 + offset] = vk.q_elliptic;
    commitments[11 + offset] = vk.q_memory;
    commitments[12 + offset] = vk.q_nnf;
    commitments[13 + offset] = vk.q_poseidon2external;
    commitments[14 + offset] = vk.q_poseidon2internal;
    commitments[15 + offset] = vk.s_1;
    commitments[16 + offset] = vk.s_2;
    commitments[17 + offset] = vk.s_3;
    commitments[18 + offset] = vk.s_4;
    commitments[19 + offset] = vk.id_1;
    commitments[20 + offset] = vk.id_2;
    commitments[21 + offset] = vk.id_3;
    commitments[22 + offset] = vk.id_4;
    commitments[23 + offset] = vk.t_1;
    commitments[24 + offset] = vk.t_2;
    commitments[25 + offset] = vk.t_3;
    commitments[26 + offset] = vk.t_4;
    commitments[27 + offset] = vk.lagrange_first;
    commitments[28 + offset] = vk.lagrange_last;

    // Accumulate proof points
    commitments[29 + offset] = parsed_proof.w1().clone();
    commitments[30 + offset] = parsed_proof.w2().clone();
    commitments[31 + offset] = parsed_proof.w3().clone();
    commitments[32 + offset] = parsed_proof.w4().clone();

    commitments[33 + offset] = parsed_proof.z_perm().clone();
    commitments[34 + offset] = parsed_proof.lookup_inverses().clone();
    commitments[35 + offset] = parsed_proof.lookup_read_counts().clone();
    commitments[36 + offset] = parsed_proof.lookup_read_tags().clone();

    // Add contributions from A₀(r) and A₀(-r) to constant_term_accumulator:
    // Compute the evaluations Aₗ(r^{2ˡ}) for l = 0, ..., logN - 1.
    let fold_pos_evaluations: Vec<Fr> = compute_fold_pos_evaluations(
        tp.sumcheck_u_challenges(),
        &mut batched_evaluation,
        parsed_proof.gemini_a_evaluations(),
        &powers_of_evaluation_challenge,
        vk.log_circuit_size,
    );

    let mut constant_term_accumulator = fold_pos_evaluations[0] * pos_inverted_denominator;
    constant_term_accumulator +=
        parsed_proof.gemini_a_evaluations()[0] * tp.shplonk_nu() * neg_inverted_denominator;

    batching_challenge = tp.shplonk_nu().square();

    // Compute Shplonk constant term contributions from Aₗ(± r^{2ˡ}) for l = 1, ..., m-1;
    // Compute scalar multipliers for each fold commitment.
    let mut scaling_factor_pos: Fr;
    let mut scaling_factor_neg: Fr;
    let mut boundary = parsed_proof.get_number_of_unshifted() + 1;

    let num_non_dummy_rounds = vk.log_circuit_size as usize - 1;
    let mut inverted_denominators: Vec<_> = (0..num_non_dummy_rounds)
        .flat_map(|i| {
            // Both invertible w.h.p.
            [
                tp.shplonk_z() - powers_of_evaluation_challenge[i + 1],
                tp.shplonk_z() + powers_of_evaluation_challenge[i + 1],
            ]
        })
        .collect();

    batch_inversion(&mut inverted_denominators);

    for i in 0..(vk.log_circuit_size as usize - 1) {
        let dummy_round = i as u64 >= (vk.log_circuit_size - 1);

        if !dummy_round {
            let pos_inverted_denominator = inverted_denominators[2 * i];
            let neg_inverted_denominator = inverted_denominators[2 * i + 1];

            // Compute the scalar multipliers for Aₗ(± r^{2ˡ}) and [Aₗ]
            scaling_factor_pos = batching_challenge * pos_inverted_denominator;
            scaling_factor_neg = batching_challenge * tp.shplonk_nu() * neg_inverted_denominator;
            scalars[boundary + i] = -(scaling_factor_neg + scaling_factor_pos);

            // Accumulate the const term contribution given by
            // v^{2l} * Aₗ(r^{2ˡ}) /(z-r^{2^l}) + v^{2l+1} * Aₗ(-r^{2ˡ}) /(z+ r^{2^l})
            let mut accum_contribution =
                scaling_factor_neg * parsed_proof.gemini_a_evaluations()[i + 1];
            accum_contribution += scaling_factor_pos * fold_pos_evaluations[i + 1];
            constant_term_accumulator += accum_contribution;
        }
        // Update the running power of v
        batching_challenge *= tp.shplonk_nu().square();

        commitments[boundary + i] = parsed_proof.gemini_fold_comms()[i].clone();
    }

    boundary += vk.log_circuit_size as usize - 1;

    // Finalize the batch opening claim
    match (tp, &parsed_proof) {
        (Transcript::ZK(zktp), ParsedProof::ZK(zk_proof)) => {
            let mut denominators = [Fr::ZERO; NUM_LIBRA_EVALUATIONS];

            denominators[0] = (zktp.shplonk_z - zktp.gemini_r)
                .inverse()
                .expect("shplonk_z - gemini_r should be invertible w.h.p.");
            denominators[1] = (zktp.shplonk_z - SUBGROUP_GENERATOR * zktp.gemini_r)
                .inverse()
                .expect(
                    "tp.shplonk_z - SUBGROUP_GENERATOR * tp.gemini_r should be invertible w.h.p.",
                );
            denominators[2] = denominators[0];
            denominators[3] = denominators[0];

            let mut batching_scalars = [Fr::ZERO; NUM_LIBRA_EVALUATIONS];

            // Artifact of interleaving, see TODO(https://github.com/AztecProtocol/barretenberg/issues/1293): Decouple Gemini from Interleaving
            batching_challenge *= zktp.shplonk_nu.square();

            for i in 0..NUM_LIBRA_EVALUATIONS {
                let scaling_factor = denominators[i] * batching_challenge;
                batching_scalars[i] = -scaling_factor;
                batching_challenge *= zktp.shplonk_nu;
                constant_term_accumulator += scaling_factor * zk_proof.libra_poly_evals[i];
            }

            scalars[boundary] = batching_scalars[0];
            scalars[boundary + 1] = batching_scalars[1] + batching_scalars[2];
            scalars[boundary + 2] = batching_scalars[3];

            for i in 0..NUM_LIBRA_COMMITMENTS {
                commitments[boundary] = zk_proof.libra_commitments[i].clone();
                boundary += 1;
            }
        }
        (Transcript::Plain(_), ParsedProof::Plain(_)) => {}
        _ => {
            unreachable!("parsed_proof and transcript must always be of the same type");
        }
    }

    commitments[boundary] = G1::generator(env); // (1, 2)
    scalars[boundary] = constant_term_accumulator;
    boundary += 1;

    // ZKProofs only
    if let ParsedProof::ZK(zk_proof) = &parsed_proof {
        if let Err(msg) = check_evals_consistency(
            &zk_proof.libra_poly_evals.clone(),
            tp.gemini_r(),
            tp.sumcheck_u_challenges(),
            zk_proof.libra_evaluation,
            vk.log_circuit_size,
        ) {
            return Err(ProofError::ConsistencyCheckFailed { message: msg });
        }
    }

    let quotient_commitment = parsed_proof.kzg_quotient().clone();

    commitments[boundary] = quotient_commitment.clone();
    scalars[boundary] = tp.shplonk_z(); // evaluation challenge

    // Pairing Check

    let p_0 = soroban_msm(env, commitments.as_slice(), &scalars);
    // let p_0 = G1Projective::msm(&commitments, &scalars)
    //     .map_err(|_| ProofError::OtherError {
    //         message: "Shplemini MSM computation failed.",
    //     })?
    //     .into_affine();
    let p_1 = -quotient_commitment;

    // Aggregate pairing points carried in the proof. Since bb 4.x, non-recursive
    // proofs carry an all-zero (default) pairing point object, in which case
    // aggregation is skipped entirely and the Shplemini points are used directly.
    let pairing_point_object = parsed_proof.pairing_point_object();
    let (lhs, rhs) = if pairing_points_are_default(pairing_point_object) {
        (p_0.0, p_1.0)
    } else {
        let (p_0_other, p_1_other) = convert_pairing_points_to_g1(env, pairing_point_object)?;
        let recursion_separator =
            generate_recursion_separator(env, &p_0, &p_1, &p_0_other, &p_1_other);

        // accumulate with aggregate points in proof
        let a = env
            .crypto()
            .bn254()
            .g1_mul(&p_0.0, &to_soroban_fr(env, &recursion_separator));

        let b = env
            .crypto()
            .bn254()
            .g1_mul(&p_1.0, &to_soroban_fr(env, &recursion_separator));

        (
            env.crypto().bn254().g1_add(&a, &p_0_other.0),
            env.crypto().bn254().g1_add(&b, &p_1_other.0),
        )
    };

    let g1_points = soroban_sdk::vec![env, lhs, rhs];

    let g2_points = soroban_sdk::vec![
        env,
        Bn254G2Affine::from_array(env, &SRS_G2),
        Bn254G2Affine::from_array(env, &SRS_G2_VK),
    ];

    // let product = Bn254::multi_pairing(g1_points, g2_points);
    let check_is_1 = env.crypto().bn254().pairing_check(g1_points, g2_points);

    if check_is_1 {
        Ok(())
    } else {
        Err(ProofError::ShpleminiPairingCheckFailed)
    }
}

// Check the consistency conditions for the Libra evaluations.
fn check_evals_consistency(
    libra_poly_evals: &[Fr; NUM_LIBRA_EVALUATIONS],
    gemini_r: Fr,
    u_challenges: &[Fr; CONST_PROOF_SIZE_LOG_N],
    libra_eval: Fr,
    log_n: u64,
) -> Result<(), &'static str> {
    let vanishing_poly_eval = gemini_r.pow([SUBGROUP_SIZE as u64]) - Fr::ONE;
    if vanishing_poly_eval == Fr::ZERO {
        return Err("Gemini Challenge In Subgroup");
    }

    let mut challenge_poly_lagrange = [Fr::ZERO; SUBGROUP_SIZE as usize];

    challenge_poly_lagrange[0] = Fr::ONE;
    for (round, u_ch) in u_challenges.iter().enumerate().take(log_n as usize) {
        let curr_idx = 1 + LIBRA_UNIVARIATES_LENGTH * round;
        challenge_poly_lagrange[curr_idx] = Fr::ONE;
        for idx in (curr_idx + 1)..(curr_idx + LIBRA_UNIVARIATES_LENGTH) {
            challenge_poly_lagrange[idx] = challenge_poly_lagrange[idx - 1] * u_ch;
        }
    }

    let mut root_power = Fr::ONE;

    // Notice that no array copies are needed.
    let mut extended_denominators: [Fr; SUBGROUP_SIZE as usize + 1] = core::array::from_fn(|i| {
        if i == 0 {
            Fr::from(SUBGROUP_SIZE as u64) // invertible mod r
        } else {
            // For each i < SUBGROUP_SIZE, we have:
            // Pr[SUBGROUP_GENERATOR_INVERSE^i * gemini_r - 1 is invertible]
            //   = Pr[SUBGROUP_GENERATOR_INVERSE^i * gemini_r - 1 != 0]
            //   = 1 - Pr[SUBGROUP_GENERATOR_INVERSE^i * gemini_r - 1 = 0]
            //   = 1 - Pr[gemini_r = (SUBGROUP_GENERATOR_INVERSE^i)^{-1}]
            //   >= 1 - 1/2^128 because gemini_r is the 128 lower-significance bits output by Keccak256
            let result = root_power * gemini_r - Fr::ONE;
            root_power *= SUBGROUP_GENERATOR_INVERSE;
            result
        }
    });

    batch_inversion(&mut extended_denominators);

    // O(1) since we are simply manipulating pointers
    let (subgroup_size_inverse, inverted_denominators_slice) = extended_denominators
        .as_mut_slice()
        .split_first_mut()
        .expect("Array is always non-empty");
    let inverted_denominators: &mut [Fr; SUBGROUP_SIZE as usize] = inverted_denominators_slice
        .try_into()
        .expect("Slice length should always match");

    let mut challenge_poly_eval: Fr = inverted_denominators
        .iter()
        .zip(challenge_poly_lagrange)
        .map(|(ai, bi)| *ai * bi)
        .sum();

    let numerator = vanishing_poly_eval * subgroup_size_inverse;
    challenge_poly_eval *= numerator;
    let lagrange_first = inverted_denominators[0] * numerator;
    let lagrange_last = *inverted_denominators
        .last()
        .expect("Last element should always exist")
        * numerator;

    let mut diff = lagrange_first * libra_poly_evals[2];

    diff += (gemini_r - SUBGROUP_GENERATOR_INVERSE)
        * (libra_poly_evals[1] - libra_poly_evals[2] - libra_poly_evals[0] * challenge_poly_eval);
    diff += lagrange_last * (libra_poly_evals[2] - libra_eval)
        - vanishing_poly_eval * libra_poly_evals[3];

    if diff != Fr::ZERO {
        return Err("Consistency Condition Not Satisfied");
    }

    Ok(())
}

// Check that the proof byte length matches the expected size for the given log_n.
fn check_proof_byte_len(proof: &ProofType, log_n: u64) -> Result<(), VerifyError> {
    // Calculate expected proof byte length based on log_n.
    let (expected_word_len, actual_byte_len) = match proof {
        ProofType::ZK(zkp) => (ZKProof::calculate_proof_word_len(log_n), zkp.len()),
        ProofType::Plain(p) => (PlainProof::calculate_proof_word_len(log_n), p.len()),
    };
    let expected_byte_len = 32 * expected_word_len;

    // Check the received proof is the expected byte length where each field element is 32 bytes
    if actual_byte_len != expected_byte_len as u32 {
        Err(VerifyError::InvalidProofError {
            message: "Provided proof byte length does not match expected byte length",
        })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod should;
