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

#![allow(non_camel_case_types)]

use crate::{
    constants::CONST_PROOF_SIZE_LOG_N,
    errors::ConversionError,
    utils::{
        read_g1_by_splitting, read_u64_from_evm_word, read_u64_from_evm_word_by_splitting,
        IntoBEBytes32,
    },
    EVMWord, Keccak256, G1, U256, VK_SIZE,
};
use core::fmt;
use soroban_sdk::{Bytes, Env};

#[derive(Debug, PartialEq)]
pub enum VerificationKeyError {
    // #[snafu(display("Buffer too short"))]
    BufferTooShort,
    // #[snafu(display("Invalid log circuit size. Must be a positive integer."))]
    InvalidLogCircuitSize,
    // #[snafu(display("Invalid log circuit size. Must not exceed {CONST_PROOF_SIZE_LOG_N}."))]
    LogCircuitSizeTooBig,
    // #[snafu(display("Group element conversion error: {conv_error}"))]
    GroupConversionError { conv_error: ConversionError },
    // #[snafu(display("Parsing error"))]
    ParsingError,
}

#[derive(Debug, Hash, Eq, PartialEq, Clone)]
pub enum VkCommitmentField {
    Q_M,
    Q_C,
    Q_L,
    Q_R,
    Q_O,
    Q_4,
    Q_LOOKUP,
    Q_ARITH,
    Q_DELTARANGE,
    Q_ELLIPTIC,
    Q_MEMORY,
    Q_NNF,
    Q_POSEIDON2EXTERNAL,
    Q_POSEIDON2INTERNAL,
    S_1,
    S_2,
    S_3,
    S_4,
    ID_1,
    ID_2,
    ID_3,
    ID_4,
    T_1,
    T_2,
    T_3,
    T_4,
    Lagrange_First,
    Lagrange_Last,
}

impl fmt::Display for VkCommitmentField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VkCommitmentField::Q_M => write!(f, "Q_M"),
            VkCommitmentField::Q_C => write!(f, "Q_C"),
            VkCommitmentField::Q_L => write!(f, "Q_L"),
            VkCommitmentField::Q_R => write!(f, "Q_R"),
            VkCommitmentField::Q_O => write!(f, "Q_O"),
            VkCommitmentField::Q_4 => write!(f, "Q_4"),
            VkCommitmentField::Q_LOOKUP => write!(f, "Q_LOOKUP"),
            VkCommitmentField::Q_ARITH => write!(f, "Q_ARITH"),
            VkCommitmentField::Q_DELTARANGE => write!(f, "Q_DELTARANGE"),
            VkCommitmentField::Q_ELLIPTIC => write!(f, "Q_ELLIPTIC"),
            VkCommitmentField::Q_MEMORY => write!(f, "Q_MEMORY"),
            VkCommitmentField::Q_NNF => write!(f, "Q_NNF"),
            VkCommitmentField::Q_POSEIDON2EXTERNAL => write!(f, "Q_POSEIDON2EXTERNAL"),
            VkCommitmentField::Q_POSEIDON2INTERNAL => write!(f, "Q_POSEIDON2INTERNAL"),
            VkCommitmentField::S_1 => write!(f, "S_1"),
            VkCommitmentField::S_2 => write!(f, "S_2"),
            VkCommitmentField::S_3 => write!(f, "S_3"),
            VkCommitmentField::S_4 => write!(f, "S_4"),
            VkCommitmentField::ID_1 => write!(f, "ID_1"),
            VkCommitmentField::ID_2 => write!(f, "ID_2"),
            VkCommitmentField::ID_3 => write!(f, "ID_3"),
            VkCommitmentField::ID_4 => write!(f, "ID_4"),
            VkCommitmentField::T_1 => write!(f, "T_1"),
            VkCommitmentField::T_2 => write!(f, "T_2"),
            VkCommitmentField::T_3 => write!(f, "T_3"),
            VkCommitmentField::T_4 => write!(f, "T_4"),
            VkCommitmentField::Lagrange_First => write!(f, "Lagrange_First"),
            VkCommitmentField::Lagrange_Last => write!(f, "Lagrange_Last"),
        }
    }
}

impl VkCommitmentField {
    pub fn str(&self) -> &'static str {
        match self {
            VkCommitmentField::Q_M => "Q_M",
            VkCommitmentField::Q_C => "Q_C",
            VkCommitmentField::Q_L => "Q_L",
            VkCommitmentField::Q_R => "Q_R",
            VkCommitmentField::Q_O => "Q_O",
            VkCommitmentField::Q_4 => "Q_4",
            VkCommitmentField::Q_LOOKUP => "Q_LOOKUP",
            VkCommitmentField::Q_ARITH => "Q_ARITH",
            VkCommitmentField::Q_DELTARANGE => "Q_DELTARANGE",
            VkCommitmentField::Q_ELLIPTIC => "Q_ELLIPTIC",
            VkCommitmentField::Q_MEMORY => "Q_MEMORY",
            VkCommitmentField::Q_NNF => "Q_NNF",
            VkCommitmentField::Q_POSEIDON2EXTERNAL => "Q_POSEIDON2EXTERNAL",
            VkCommitmentField::Q_POSEIDON2INTERNAL => "Q_POSEIDON2INTERNAL",
            VkCommitmentField::S_1 => "S_1",
            VkCommitmentField::S_2 => "S_2",
            VkCommitmentField::S_3 => "S_3",
            VkCommitmentField::S_4 => "S_4",
            VkCommitmentField::ID_1 => "ID_1",
            VkCommitmentField::ID_2 => "ID_2",
            VkCommitmentField::ID_3 => "ID_3",
            VkCommitmentField::ID_4 => "ID_4",
            VkCommitmentField::T_1 => "T_1",
            VkCommitmentField::T_2 => "T_2",
            VkCommitmentField::T_3 => "T_3",
            VkCommitmentField::T_4 => "T_4",
            VkCommitmentField::Lagrange_First => "Lagrange_First",
            VkCommitmentField::Lagrange_Last => "Lagrange_Last",
        }
    }
}

#[derive(PartialEq, Eq, Debug)]
pub struct VerificationKey {
    // Misc Params
    pub log_circuit_size: u64,
    pub combined_input_size: u64, // Since bb 0.86.0, this is num_public_inputs + PAIRING_OBJECT_SIZE
    pub pub_inputs_offset: u64,
    // Selectors
    pub q_m: G1,
    pub q_c: G1,
    pub q_l: G1,
    pub q_r: G1,
    pub q_o: G1,
    pub q_4: G1,
    pub q_lookup: G1,     // Lookup
    pub q_arith: G1,      // Arithmetic widget
    pub q_deltarange: G1, // Delta Range sort
    pub q_elliptic: G1,
    pub q_memory: G1, // Memory
    pub q_nnf: G1,    // Non-Native Field
    pub q_poseidon2external: G1,
    pub q_poseidon2internal: G1,
    // Copy Constraints
    pub s_1: G1,
    pub s_2: G1,
    pub s_3: G1,
    pub s_4: G1,
    // Copy Identity
    pub id_1: G1,
    pub id_2: G1,
    pub id_3: G1,
    pub id_4: G1,
    // Precomputed Lookup Table
    pub t_1: G1,
    pub t_2: G1,
    pub t_3: G1,
    pub t_4: G1,
    // Fixed first and last
    pub lagrange_first: G1,
    pub lagrange_last: G1,
}

impl VerificationKey {
    // Only parses the log_circuit_size from the provided raw verification key without
    // doing any validation whatsoever on the rest of the verification key's fields.
    #[allow(unused)]
    pub fn extract_log_circuit_size(raw_vk: &[u8]) -> Result<u64, VerificationKeyError> {
        match read_u64_from_evm_word(raw_vk) {
            Ok(0) => Err(VerificationKeyError::InvalidLogCircuitSize)?,
            Ok(log_n) => Ok(log_n),
            _ => Err(VerificationKeyError::ParsingError)?,
        }
    }
}

impl TryFrom<Bytes> for VerificationKey {
    type Error = VerificationKeyError;

    fn try_from(mut raw_vk: Bytes) -> Result<Self, Self::Error> {
        if raw_vk.len() < VK_SIZE as u32 {
            return Err(VerificationKeyError::BufferTooShort);
        }

        let log_circuit_size = match read_u64_from_evm_word_by_splitting(&mut raw_vk) {
            Ok(0) => Err(VerificationKeyError::InvalidLogCircuitSize)?,
            Ok(log_n) => log_n,
            _ => Err(VerificationKeyError::ParsingError)?,
        };

        if log_circuit_size > CONST_PROOF_SIZE_LOG_N as u64 {
            return Err(VerificationKeyError::LogCircuitSizeTooBig);
        }

        let combined_input_size = match read_u64_from_evm_word_by_splitting(&mut raw_vk) {
            Ok(num_pubs) => num_pubs,
            _ => Err(VerificationKeyError::ParsingError)?,
        };

        let pub_inputs_offset = match read_u64_from_evm_word_by_splitting(&mut raw_vk) {
            Ok(pi_offset) => pi_offset,
            _ => Err(VerificationKeyError::ParsingError)?,
        };

        let q_m = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_M.into()),
                },
            }
        })?;
        let q_c = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_C.into()),
                },
            }
        })?;
        let q_l = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_L.into()),
                },
            }
        })?;
        let q_r = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_R.into()),
                },
            }
        })?;
        let q_o = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_O.into()),
                },
            }
        })?;
        let q_4 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_4.into()),
                },
            }
        })?;
        let q_lookup = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_LOOKUP.into()),
                },
            }
        })?;
        let q_arith = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_ARITH.into()),
                },
            }
        })?;
        let q_deltarange = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_DELTARANGE.into()),
                },
            }
        })?;
        let q_elliptic = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_ELLIPTIC.into()),
                },
            }
        })?;
        let q_memory = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_MEMORY.into()),
                },
            }
        })?;
        let q_nnf = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_NNF.into()),
                },
            }
        })?;
        let q_poseidon2external = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_POSEIDON2EXTERNAL.into()),
                },
            }
        })?;
        let q_poseidon2internal = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Q_POSEIDON2INTERNAL.into()),
                },
            }
        })?;
        let s_1 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::S_1.into()),
                },
            }
        })?;
        let s_2 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::S_2.into()),
                },
            }
        })?;
        let s_3 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::S_3.into()),
                },
            }
        })?;
        let s_4 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::S_4.into()),
                },
            }
        })?;
        let id_1 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::ID_1.into()),
                },
            }
        })?;
        let id_2 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::ID_2.into()),
                },
            }
        })?;
        let id_3 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::ID_3.into()),
                },
            }
        })?;
        let id_4 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::ID_4.into()),
                },
            }
        })?;
        let t_1 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::T_1.into()),
                },
            }
        })?;
        let t_2 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::T_2.into()),
                },
            }
        })?;
        let t_3 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::T_3.into()),
                },
            }
        })?;
        let t_4 = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::T_4.into()),
                },
            }
        })?;
        let lagrange_first = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Lagrange_First.into()),
                },
            }
        })?;
        let lagrange_last = read_g1_by_splitting(&mut raw_vk).map_err(|e| {
            VerificationKeyError::GroupConversionError {
                conv_error: ConversionError {
                    group: e,
                    field: Some(VkCommitmentField::Lagrange_Last.into()),
                },
            }
        })?;

        Ok(Self {
            log_circuit_size,
            combined_input_size,
            pub_inputs_offset,
            q_m,
            q_c,
            q_l,
            q_r,
            q_o,
            q_4,
            q_lookup,
            q_arith,
            q_deltarange,
            q_elliptic,
            q_memory,
            q_nnf,
            q_poseidon2external,
            q_poseidon2internal,
            s_1,
            s_2,
            s_3,
            s_4,
            id_1,
            id_2,
            id_3,
            id_4,
            t_1,
            t_2,
            t_3,
            t_4,
            lagrange_first,
            lagrange_last,
        })
    }
}

impl VerificationKey {
    /// Computes the hash of the verification key using Keccak256.
    pub fn compute_vk_hash(&self, env: &Env) -> EVMWord {
        Keccak256::new(env)
            .chain(U256::from(self.log_circuit_size).into_be_bytes32())
            .chain(U256::from(self.combined_input_size).into_be_bytes32())
            .chain(U256::from(self.pub_inputs_offset).into_be_bytes32())
            .chain(self.q_m.x().into_be_bytes32())
            .chain(self.q_m.y().into_be_bytes32())
            .chain(self.q_c.x().into_be_bytes32())
            .chain(self.q_c.y().into_be_bytes32())
            .chain(self.q_l.x().into_be_bytes32())
            .chain(self.q_l.y().into_be_bytes32())
            .chain(self.q_r.x().into_be_bytes32())
            .chain(self.q_r.y().into_be_bytes32())
            .chain(self.q_o.x().into_be_bytes32())
            .chain(self.q_o.y().into_be_bytes32())
            .chain(self.q_4.x().into_be_bytes32())
            .chain(self.q_4.y().into_be_bytes32())
            .chain(self.q_lookup.x().into_be_bytes32())
            .chain(self.q_lookup.y().into_be_bytes32())
            .chain(self.q_arith.x().into_be_bytes32())
            .chain(self.q_arith.y().into_be_bytes32())
            .chain(self.q_deltarange.x().into_be_bytes32())
            .chain(self.q_deltarange.y().into_be_bytes32())
            .chain(self.q_elliptic.x().into_be_bytes32())
            .chain(self.q_elliptic.y().into_be_bytes32())
            .chain(self.q_memory.x().into_be_bytes32())
            .chain(self.q_memory.y().into_be_bytes32())
            .chain(self.q_nnf.x().into_be_bytes32())
            .chain(self.q_nnf.y().into_be_bytes32())
            .chain(self.q_poseidon2external.x().into_be_bytes32())
            .chain(self.q_poseidon2external.y().into_be_bytes32())
            .chain(self.q_poseidon2internal.x().into_be_bytes32())
            .chain(self.q_poseidon2internal.y().into_be_bytes32())
            .chain(self.s_1.x().into_be_bytes32())
            .chain(self.s_1.y().into_be_bytes32())
            .chain(self.s_2.x().into_be_bytes32())
            .chain(self.s_2.y().into_be_bytes32())
            .chain(self.s_3.x().into_be_bytes32())
            .chain(self.s_3.y().into_be_bytes32())
            .chain(self.s_4.x().into_be_bytes32())
            .chain(self.s_4.y().into_be_bytes32())
            .chain(self.id_1.x().into_be_bytes32())
            .chain(self.id_1.y().into_be_bytes32())
            .chain(self.id_2.x().into_be_bytes32())
            .chain(self.id_2.y().into_be_bytes32())
            .chain(self.id_3.x().into_be_bytes32())
            .chain(self.id_3.y().into_be_bytes32())
            .chain(self.id_4.x().into_be_bytes32())
            .chain(self.id_4.y().into_be_bytes32())
            .chain(self.t_1.x().into_be_bytes32())
            .chain(self.t_1.y().into_be_bytes32())
            .chain(self.t_2.x().into_be_bytes32())
            .chain(self.t_2.y().into_be_bytes32())
            .chain(self.t_3.x().into_be_bytes32())
            .chain(self.t_3.y().into_be_bytes32())
            .chain(self.t_4.x().into_be_bytes32())
            .chain(self.t_4.y().into_be_bytes32())
            .chain(self.lagrange_first.x().into_be_bytes32())
            .chain(self.lagrange_first.y().into_be_bytes32())
            .chain(self.lagrange_last.x().into_be_bytes32())
            .chain(self.lagrange_last.y().into_be_bytes32())
            .finalize()
            .into()
    }
}

#[cfg(test)]
mod should {
    use super::*;
    use crate::errors::GroupError;
    use rstest::{fixture, rstest};

    #[fixture]
    fn env() -> Env {
        Env::default()
    }

    #[fixture]
    fn valid_vk() -> [u8; VK_SIZE] {
        *include_bytes!("../tests/data/zk/vk")
    }

    #[rstest]
    fn parse_valid_vk(env: Env, valid_vk: [u8; VK_SIZE]) {
        assert!(VerificationKey::try_from(Bytes::from_array(&env, &valid_vk)).is_ok());
    }

    #[rstest]
    fn extract_log_circuit_size_from_valid_vk(valid_vk: [u8; VK_SIZE]) {
        assert_eq!(
            VerificationKey::extract_log_circuit_size(&valid_vk[..]),
            Ok(0x06)
        );
    }

    mod reject {
        use crate::Fr;
        use ark_ff::{Field, PrimeField};

        use crate::{
            constants::{EVM_WORD_SIZE, GROUP_ELEMENT_SIZE},
            errors::CommitmentField,
        };

        use super::*;

        #[rstest]
        fn a_vk_from_a_short_buffer(env: Env, valid_vk: [u8; VK_SIZE]) {
            let invalid_vk = &valid_vk[..VK_SIZE - 1];
            assert_eq!(
                VerificationKey::try_from(Bytes::from_slice(&env, invalid_vk)),
                Err(VerificationKeyError::BufferTooShort)
            );
        }

        #[rstest]
        fn a_vk_with_log_circuit_size_zero(env: Env, valid_vk: [u8; VK_SIZE]) {
            let mut invalid_vk = [0u8; VK_SIZE];
            invalid_vk.copy_from_slice(&valid_vk);
            invalid_vk[..EVM_WORD_SIZE].fill(0);
            assert_eq!(
                VerificationKey::try_from(Bytes::from_array(&env, &invalid_vk)),
                Err(VerificationKeyError::InvalidLogCircuitSize)
            );
        }

        #[rstest]
        fn a_vk_with_log_circuit_size_too_big(env: Env, valid_vk: [u8; VK_SIZE]) {
            let mut invalid_vk = [0u8; VK_SIZE];
            invalid_vk.copy_from_slice(&valid_vk);
            let invalid_bytes = U256::from(CONST_PROOF_SIZE_LOG_N as u64 + 1).into_be_bytes32();
            invalid_vk[0..EVM_WORD_SIZE].copy_from_slice(&invalid_bytes);
            assert_eq!(
                VerificationKey::try_from(Bytes::from_array(&env, &invalid_vk)),
                Err(VerificationKeyError::LogCircuitSizeTooBig)
            );
        }

        #[rstest]
        fn a_vk_with_insufficient_bytes_for_log_circuit_size(valid_vk: [u8; VK_SIZE]) {
            let invalid_vk = &valid_vk[..EVM_WORD_SIZE - 1];
            assert!(VerificationKey::extract_log_circuit_size(invalid_vk).is_err());
        }

        #[rstest]
        fn a_vk_where_extracted_log_circuit_size_is_zero(valid_vk: [u8; VK_SIZE]) {
            let mut invalid_vk = [0u8; VK_SIZE];
            invalid_vk.copy_from_slice(&valid_vk);
            invalid_vk[..EVM_WORD_SIZE].fill(0);
            assert!(VerificationKey::extract_log_circuit_size(&invalid_vk[..]).is_err());
        }

        #[rstest]
        fn a_vk_where_extracted_log_circuit_size_does_not_fit_in_an_u64(valid_vk: [u8; VK_SIZE]) {
            let mut invalid_vk = [0u8; VK_SIZE];
            invalid_vk.copy_from_slice(&valid_vk);
            let invalid_bytes = (Fr::from_be_bytes_mod_order(&u64::MAX.into_be_bytes32())
                + Fr::ONE)
                .into_be_bytes32();
            invalid_vk[..EVM_WORD_SIZE].copy_from_slice(&invalid_bytes);
            assert!(VerificationKey::extract_log_circuit_size(&invalid_vk[..]).is_err());
        }
    }
}
