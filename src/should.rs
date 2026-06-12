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

use crate::*;
use alloc::boxed::Box;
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

#[fixture]
fn valid_vk() -> [u8; VK_SIZE] {
    *include_bytes!("../tests/data/zk/vk")
}

#[fixture]
fn valid_pubs() -> [PublicInput; 1] {
    [hex_literal::hex!(
        "0000000000000000000000000000000000000000000000000000000000000002"
    )]
}

// Fixtures from a circuit exercising lookup tables (u32 XOR) and RAM/ROM memory
// gates (dynamic array access), with 3 public inputs and log_n = 13.
#[fixture]
fn lookup_pubs() -> [PublicInput; 3] {
    let raw: &[u8] = include_bytes!("../tests/data/lookup/zk/pubs");
    core::array::from_fn(|i| raw[i * PUB_SIZE..(i + 1) * PUB_SIZE].try_into().unwrap())
}

#[rstest]
fn verify_valid_zk_proof(
    env: Env,
    valid_vk: [u8; VK_SIZE],
    valid_zk_proof: Box<[u8]>,
    valid_pubs: [PublicInput; 1],
) {
    let valid_vk = Bytes::from_array(&env, &valid_vk);
    let valid_zk_proof = Bytes::from_slice(&env, &valid_zk_proof);
    assert!(verify(&env, valid_vk, ProofType::ZK(valid_zk_proof), &valid_pubs).is_ok());
}

#[rstest]
fn verify_valid_zk_proof_with_lookups_and_memory(env: Env, lookup_pubs: [PublicInput; 3]) {
    let vk = Bytes::from_array(&env, include_bytes!("../tests/data/lookup/zk/vk"));
    let proof = Bytes::from_slice(&env, include_bytes!("../tests/data/lookup/zk/proof"));
    assert!(verify(&env, vk, ProofType::ZK(proof), &lookup_pubs).is_ok());
}

#[rstest]
fn verify_valid_plain_proof_with_lookups_and_memory(env: Env, lookup_pubs: [PublicInput; 3]) {
    let vk = Bytes::from_array(&env, include_bytes!("../tests/data/lookup/plain/vk"));
    let proof = Bytes::from_slice(&env, include_bytes!("../tests/data/lookup/plain/proof"));
    assert!(verify(&env, vk, ProofType::Plain(proof), &lookup_pubs).is_ok());
}

#[rstest]
fn verify_valid_plain_proof(
    env: Env,
    valid_vk: [u8; VK_SIZE],
    valid_plain_proof: Box<[u8]>,
    valid_pubs: [PublicInput; 1],
) {
    let valid_vk = Bytes::from_array(&env, &valid_vk);
    let valid_plain_proof = Bytes::from_slice(&env, &valid_plain_proof);
    assert!(verify(
        &env,
        valid_vk,
        ProofType::Plain(valid_plain_proof),
        &valid_pubs
    )
    .is_ok());
}

mod reject {
    use super::*;
    use crate::constants::{EVM_WORD_SIZE, FIELD_ELEMENT_SIZE, GROUP_ELEMENT_SIZE};

    #[rstest]
    fn a_zk_proof_with_non_matching_number_of_pis(
        env: Env,
        valid_vk: [u8; VK_SIZE],
        valid_zk_proof: Box<[u8]>,
        _valid_pubs: [PublicInput; 1],
    ) {
        let invalid_pubs: [PublicInput; 0] = [];
        let valid_vk = Bytes::from_array(&env, &valid_vk);
        let valid_zk_proof = Bytes::from_slice(&env, &valid_zk_proof);

        assert_eq!(
            verify(&env, valid_vk, ProofType::ZK(valid_zk_proof), &invalid_pubs).unwrap_err(),
            VerifyError::PublicInputError {
                message: "Provided public inputs length does not match value in vk"
            }
        );
    }

    #[rstest]
    fn a_plain_proof_with_non_matching_number_of_pis(
        env: Env,
        valid_vk: [u8; VK_SIZE],
        valid_plain_proof: Box<[u8]>,
        _valid_pubs: [PublicInput; 1],
    ) {
        let invalid_pubs: [PublicInput; 0] = [];
        let valid_vk = Bytes::from_array(&env, &valid_vk);
        let valid_plain_proof = Bytes::from_slice(&env, &valid_plain_proof);

        assert_eq!(
            verify(
                &env,
                valid_vk,
                ProofType::Plain(valid_plain_proof),
                &invalid_pubs
            )
            .unwrap_err(),
            VerifyError::PublicInputError {
                message: "Provided public inputs length does not match value in vk"
            }
        );
    }

    #[rstest]
    fn a_zk_proof_failing_sumcheck(
        env: Env,
        valid_vk: [u8; VK_SIZE],
        valid_zk_proof: Box<[u8]>,
        valid_pubs: [PublicInput; 1],
    ) {
        let valid_vk = Bytes::from_array(&env, &valid_vk);
        let mut invalid_zk_proof = valid_zk_proof.into_vec();
        // Offset of sumcheck_univariates: pairing point object, witness commitments
        // (incl. gemini masking poly), libra_commitments[0], libra_sum
        let offset = PAIRING_POINTS_SIZE * EVM_WORD_SIZE
            + crate::constants::NUMBER_OF_WITNESS_ENTITIES_ZK * GROUP_ELEMENT_SIZE
            + GROUP_ELEMENT_SIZE
            + EVM_WORD_SIZE;
        invalid_zk_proof[offset..offset + EVM_WORD_SIZE].fill(0); // Alter sumcheck_univariates[0]
        let invalid_zk_proof = Bytes::from_slice(&env, &invalid_zk_proof);

        assert_eq!(
            verify(&env, valid_vk, ProofType::ZK(invalid_zk_proof), &valid_pubs).unwrap_err(),
            VerifyError::VerificationError {
                message: "Sumcheck Failed."
            }
        );
    }

    #[rstest]
    fn a_plain_proof_failing_sumcheck(
        env: Env,
        valid_vk: [u8; VK_SIZE],
        valid_plain_proof: Box<[u8]>,
        valid_pubs: [PublicInput; 1],
    ) {
        let valid_vk = Bytes::from_array(&env, &valid_vk);
        let mut invalid_plain_proof = valid_plain_proof.into_vec();
        // Offset of sumcheck_univariates: pairing point object + witness commitments
        let offset = PAIRING_POINTS_SIZE * EVM_WORD_SIZE
            + crate::constants::NUMBER_OF_WITNESS_ENTITIES * GROUP_ELEMENT_SIZE;
        invalid_plain_proof[offset..offset + EVM_WORD_SIZE].fill(0); // Alter sumcheck_univariates[0]
        let invalid_plain_proof = Bytes::from_slice(&env, &invalid_plain_proof);

        assert_eq!(
            verify(
                &env,
                valid_vk,
                ProofType::Plain(invalid_plain_proof),
                &valid_pubs
            )
            .unwrap_err(),
            VerifyError::VerificationError {
                message: "Sumcheck Failed."
            }
        );
    }

    #[rstest]
    fn a_zk_proof_failing_sumcheck_v2(
        env: Env,
        valid_vk: [u8; VK_SIZE],
        valid_zk_proof: Box<[u8]>,
        valid_pubs: [PublicInput; 1],
    ) {
        let valid_vk = Bytes::from_array(&env, &valid_vk);
        let log_circuit_size = VerificationKey::try_from(valid_vk.clone())
            .expect("vk is valid")
            .log_circuit_size as usize;
        let mut invalid_zk_proof = valid_zk_proof.into_vec();
        // Offset of sumcheck_evaluations: pairing point object, witness commitments
        // (incl. gemini masking poly), libra_commitments[0], libra_sum, univariates.
        // Skip one extra word so a relation entity (not the gemini masking
        // evaluation at index 0) is altered, which makes the sumcheck fail.
        let sumcheck_evaluations_offset = PAIRING_POINTS_SIZE * EVM_WORD_SIZE
            + crate::constants::NUMBER_OF_WITNESS_ENTITIES_ZK * GROUP_ELEMENT_SIZE
            + GROUP_ELEMENT_SIZE
            + EVM_WORD_SIZE
            + log_circuit_size * crate::constants::ZK_BATCHED_RELATION_PARTIAL_LENGTH
                * EVM_WORD_SIZE
            + EVM_WORD_SIZE;
        invalid_zk_proof[sumcheck_evaluations_offset..sumcheck_evaluations_offset + EVM_WORD_SIZE]
            .fill(0); // Alter sumcheck_evaluations
        let invalid_zk_proof = Bytes::from_slice(&env, &invalid_zk_proof);

        assert_eq!(
            verify(&env, valid_vk, ProofType::ZK(invalid_zk_proof), &valid_pubs).unwrap_err(),
            VerifyError::VerificationError {
                message: "Sumcheck Failed."
            }
        );
    }

    #[rstest]
    fn a_plain_proof_failing_sumcheck_v2(
        env: Env,
        valid_vk: [u8; VK_SIZE],
        valid_plain_proof: Box<[u8]>,
        valid_pubs: [PublicInput; 1],
    ) {
        let valid_vk = Bytes::from_array(&env, &valid_vk);
        let log_circuit_size = VerificationKey::try_from(valid_vk.clone())
            .expect("vk is valid")
            .log_circuit_size as usize;
        let mut invalid_plain_proof = valid_plain_proof.into_vec();
        // Offset of sumcheck_evaluations: pairing point object, witness commitments,
        // sumcheck univariates
        let sumcheck_evaluations_offset = PAIRING_POINTS_SIZE * EVM_WORD_SIZE
            + crate::constants::NUMBER_OF_WITNESS_ENTITIES * GROUP_ELEMENT_SIZE
            + log_circuit_size * crate::constants::BATCHED_RELATION_PARTIAL_LENGTH
                * EVM_WORD_SIZE;
        invalid_plain_proof
            [sumcheck_evaluations_offset..sumcheck_evaluations_offset + EVM_WORD_SIZE]
            .fill(0); // Alter sumcheck_evaluations
        let invalid_plain_proof = Bytes::from_slice(&env, &invalid_plain_proof);

        assert_eq!(
            verify(
                &env,
                valid_vk,
                ProofType::Plain(invalid_plain_proof),
                &valid_pubs
            )
            .unwrap_err(),
            VerifyError::VerificationError {
                message: "Sumcheck Failed."
            }
        );
    }

    #[rstest]
    fn a_zk_proof_failing_shplemini_pairing_check(
        env: Env,
        valid_vk: [u8; VK_SIZE],
        valid_zk_proof: Box<[u8]>,
        valid_pubs: [PublicInput; 1],
    ) {
        let valid_vk = Bytes::from_array(&env, &valid_vk);

        let log_circuit_size = VerificationKey::try_from(valid_vk.clone())
            .expect("vk is valid")
            .log_circuit_size;
        let zk_proof_size = ZKProof::calculate_proof_byte_len(log_circuit_size);
        let offset = zk_proof_size
            - 2 * GROUP_ELEMENT_SIZE
            - FIELD_ELEMENT_SIZE * NUM_LIBRA_EVALUATIONS
            - FIELD_ELEMENT_SIZE * log_circuit_size as usize;
        let mut invalid_zk_proof = valid_zk_proof.into_vec();
        // Alter field; notice that (1, 3) ∉ G1
        invalid_zk_proof[offset..offset + GROUP_ELEMENT_SIZE].fill(0);
        invalid_zk_proof[offset + EVM_WORD_SIZE - 1] = 1;
        invalid_zk_proof[offset + 2 * EVM_WORD_SIZE - 1] = 3;
        let invalid_zk_proof = Bytes::from_slice(&env, &invalid_zk_proof);

        assert_eq!(
            verify(&env, valid_vk, ProofType::ZK(invalid_zk_proof), &valid_pubs).unwrap_err(),
            VerifyError::VerificationError {
                message: "Shplemini Failed."
            }
        );
    }

    #[rstest]
    fn a_plain_proof_failing_shplemini_pairing_check(
        env: Env,
        valid_vk: [u8; VK_SIZE],
        valid_plain_proof: Box<[u8]>,
        valid_pubs: [PublicInput; 1],
    ) {
        let valid_vk = Bytes::from_array(&env, &valid_vk);

        let log_circuit_size = VerificationKey::try_from(valid_vk.clone())
            .expect("vk is valid")
            .log_circuit_size;
        let plain_proof_size = PlainProof::calculate_proof_byte_len(log_circuit_size);
        let offset = plain_proof_size
            - 2 * GROUP_ELEMENT_SIZE
            - FIELD_ELEMENT_SIZE * log_circuit_size as usize;

        let mut invalid_plain_proof = valid_plain_proof.into_vec();
        // Alter field; notice that (1, 3) ∉ G1
        invalid_plain_proof[offset..offset + GROUP_ELEMENT_SIZE].fill(0);
        invalid_plain_proof[offset + EVM_WORD_SIZE - 1] = 1;
        invalid_plain_proof[offset + 2 * EVM_WORD_SIZE - 1] = 3;
        let invalid_plain_proof = Bytes::from_slice(&env, &invalid_plain_proof);

        assert_eq!(
            verify(
                &env,
                valid_vk,
                ProofType::Plain(invalid_plain_proof),
                &valid_pubs
            )
            .unwrap_err(),
            VerifyError::VerificationError {
                message: "Shplemini Failed."
            }
        );
    }
}
