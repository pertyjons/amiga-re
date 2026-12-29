//! `hardware.register.list` — the custom-chip register map this build carries.
//!
//! This operation reads no source: it returns hardware knowledge, including register
//! names and offsets from the custom base. Keeping that mapping in the operation API
//! avoids duplicating register tables in callers.
//!
//! Both frames travel: the offset a listing shows and the absolute address a
//! real machine uses. Deriving one from the other separately in every consumer
//! is exactly the arithmetic this layer exists to do once.

use super::Answer;
use crate::diagnostics::Diagnostic;
use crate::protocol::Status;
use crate::response::{HardwareRegister, HardwareRegisterListResult, OperationResult};

pub(crate) fn run(_diagnostics: &mut Vec<Diagnostic>) -> Answer {
    let result = HardwareRegisterListResult {
        custom_base: amiga_hw::CUSTOM_BASE,
        registers: amiga_hw::known_registers()
            .into_iter()
            .map(|(offset, name)| HardwareRegister {
                offset,
                address: amiga_hw::CUSTOM_BASE.saturating_add(u32::from(offset)),
                name,
            })
            .collect(),
    };
    Ok((
        Status::Success,
        Some(OperationResult::HardwareRegisterList(result)),
    ))
}
