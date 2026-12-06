//! Reads everything the checks need from one binary.

use crate::{
    check::{self, Check},
    elf::{Elf, ElfError},
    landing::{self, Function},
};

/// A binary's recorded mitigations and its functions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audit {
    /// What the ELF file records.
    pub elf: Elf,
    /// The functions it defines.
    pub functions: Vec<Function>,
}

impl Audit {
    /// Reads `binary`, taking symbols from `debug` when it's given.
    ///
    /// # Errors
    ///
    /// When either file can't be read as described in [`Elf::read`].
    pub fn read(binary: &[u8], debug: Option<&[u8]>) -> Result<Self, ElfError> {
        let elf = Elf::read(binary, debug)?;
        let functions = landing::functions(binary, debug, elf.machine)?;
        Ok(Self { elf, functions })
    }

    /// One check per mitigation.
    #[must_use]
    pub fn checks(&self) -> Vec<Check> {
        check::checks(&self.elf, &self.functions)
    }

    /// Branch protection is off on a machine that has it, and some function lacks a landing pad,
    /// so ranking compile units would show which ones to rebuild.
    #[must_use]
    pub fn needs_units(&self) -> bool {
        self.elf.machine.landing_pad().is_some()
            && self.elf.control_flow.is_some_and(|c| !c.branch)
            && self.functions.iter().any(|f| !f.landing_pad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::{ControlFlow, Machine};

    fn audit(machine: Machine, branch: bool, landing_pad: bool) -> Audit {
        let mut elf = Elf::read(
            &crate::fixture::Image::new(true, false, object::elf::EM_X86_64).build(),
            None,
        )
        .unwrap();
        elf.machine = machine;
        elf.control_flow = Some(ControlFlow { branch, ret: false });
        Audit {
            elf,
            functions: vec![Function {
                name: "f".to_owned(),
                size: 1,
                landing_pad,
            }],
        }
    }

    #[test]
    fn units_are_needed_only_when_branch_protection_is_off_and_pads_are_missing() {
        assert!(audit(Machine::X86_64, false, false).needs_units());
        assert!(audit(Machine::Aarch64, false, false).needs_units());
        assert!(!audit(Machine::X86_64, true, false).needs_units());
        assert!(!audit(Machine::X86_64, false, true).needs_units());
        assert!(!audit(Machine::Other, false, false).needs_units());
    }

    #[test]
    fn reads_headers_and_functions_together() {
        let binary = crate::fixture::Image::new(true, false, object::elf::EM_X86_64).build();
        let audit = Audit::read(&binary, None).unwrap();
        assert!(audit.functions.is_empty());
        assert_eq!(audit.checks().len(), 10);
        assert!(Audit::read(b"nope", None).is_err());
    }
}
