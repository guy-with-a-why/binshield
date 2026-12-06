//! Finds which functions start with a landing pad, the instruction an indirect branch has to hit
//! once control-flow protection is on.

use std::collections::HashSet;

use object::{Object, ObjectSegment, ObjectSymbol, SymbolKind};

use crate::elf::{ElfError, Machine};

const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];
const BTI_C: u32 = 0xd503_245f;
const BTI_JC: u32 = 0xd503_24df;
const PACIASP: u32 = 0xd503_233f;
const PACIBSP: u32 = 0xd503_237f;

impl Machine {
    /// The landing pad's name in prose, or `None` when binshield doesn't check for one.
    #[must_use]
    pub fn landing_pad(self) -> Option<&'static str> {
        match self {
            Self::X86_64 => Some("`endbr64`"),
            Self::Aarch64 => Some("a landing pad"),
            Self::Other => None,
        }
    }
}

/// A function defined in the binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    /// Its raw symbol name.
    pub name: String,
    /// Its size in bytes.
    pub size: u64,
    /// It starts with a landing pad.
    pub landing_pad: bool,
}

/// The functions defined in `binary`, named from `symbols` when it's given.
///
/// Symbols at an address already seen are aliases and count once.
///
/// # Errors
///
/// When `binary` or `symbols` can't be parsed.
pub fn functions(
    binary: &[u8],
    symbols: Option<&[u8]>,
    machine: Machine,
) -> Result<Vec<Function>, ElfError> {
    let code = object::File::parse(binary).map_err(ElfError::Malformed)?;
    let named = match symbols {
        Some(data) => Some(object::File::parse(data).map_err(ElfError::Symbols)?),
        None => None,
    };
    let mut seen = HashSet::new();
    Ok(named
        .as_ref()
        .unwrap_or(&code)
        .symbols()
        .filter(|s| s.kind() == SymbolKind::Text && s.size() > 0 && s.is_definition())
        .filter(|s| seen.insert(s.address()))
        .filter_map(|s| {
            Some(Function {
                name: s.name().ok()?.to_owned(),
                size: s.size(),
                landing_pad: first_word(&code, s.address())
                    .is_some_and(|head| is_landing_pad(machine, head)),
            })
        })
        .collect())
}

/// The four bytes loaded at `address`.
fn first_word<'d>(code: &object::File<'d>, address: u64) -> Option<&'d [u8]> {
    code.segments()
        .find_map(|segment| segment.data_range(address, 4).ok().flatten())
}

fn is_landing_pad(machine: Machine, head: &[u8]) -> bool {
    match machine {
        Machine::X86_64 => head == ENDBR64,
        Machine::Aarch64 => <[u8; 4]>::try_from(head)
            .map(u32::from_le_bytes)
            .is_ok_and(|word| matches!(word, BTI_C | BTI_JC | PACIASP | PACIBSP)),
        Machine::Other => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landing_pads_match_each_machine() {
        assert!(is_landing_pad(Machine::X86_64, &ENDBR64));
        assert!(!is_landing_pad(Machine::X86_64, &[0x55, 0x48, 0x89, 0xe5]));
        for word in [BTI_C, BTI_JC, PACIASP, PACIBSP] {
            assert!(is_landing_pad(Machine::Aarch64, &word.to_le_bytes()));
            assert!(!is_landing_pad(Machine::Aarch64, &word.to_be_bytes()));
        }
        assert!(!is_landing_pad(Machine::Aarch64, &[0x1f, 0x20]));
        assert!(!is_landing_pad(Machine::Other, &ENDBR64));
    }

    #[test]
    fn unparsable_input_is_an_error() {
        assert!(matches!(
            functions(b"nope", None, Machine::X86_64),
            Err(ElfError::Malformed(_))
        ));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    mod cet {
        use super::*;
        use crate::{elf::Elf, fixture::Dir};

        const ON: &str = "int on(int x) { return x + 1; }\nint main(void) { return 0; }\n";
        const OFF: &str = "int off(int x) { return x * 2; }\n";

        fn mixed(dir: &Dir) -> Option<Vec<u8>> {
            dir.write("on.c", ON);
            dir.write("off.c", OFF);
            dir.cc(&["-O2", "-fcf-protection=full", "-c", "on.c"], "on.o")?;
            dir.cc(&["-O2", "-fcf-protection=none", "-c", "off.c"], "off.o")?;
            dir.cc(
                &["-g", "-fcf-protection=full", "on.o", "off.o", "-o", "mixed"],
                "mixed",
            )
        }

        fn pad(functions: &[Function], name: &str) -> bool {
            functions
                .iter()
                .find(|f| f.name == name)
                .unwrap()
                .landing_pad
        }

        #[test]
        fn one_object_without_ibt_turns_it_off() {
            let dir = Dir::new("mixed");
            let Some(binary) = mixed(&dir) else {
                return;
            };
            let elf = Elf::read(&binary, None).unwrap();
            assert!(!elf.control_flow.unwrap().branch);
            let found = functions(&binary, None, elf.machine).unwrap();
            assert!(pad(&found, "on"));
            assert!(!pad(&found, "off"));

            let clean = dir
                .cc(
                    &["-O2", "-fcf-protection=full", "on.c", "-o", "clean"],
                    "clean",
                )
                .unwrap();
            let control_flow = Elf::read(&clean, None).unwrap().control_flow.unwrap();
            assert!(control_flow.branch && control_flow.ret);
        }

        #[test]
        fn names_functions_from_a_debug_file() {
            let dir = Dir::new("stripped-cet");
            let Some(full) = mixed(&dir) else {
                return;
            };
            let stripped = dir
                .cc(
                    &["-s", "-fcf-protection=full", "on.o", "off.o", "-o", "s"],
                    "s",
                )
                .unwrap();
            assert!(
                functions(&stripped, None, Machine::X86_64)
                    .unwrap()
                    .is_empty()
            );
            let found = functions(&stripped, Some(&full), Machine::X86_64).unwrap();
            assert!(pad(&found, "on"));
            assert!(!pad(&found, "off"));
        }
    }
}
