//! Reads the exploit mitigations that an ELF binary's headers, dynamic section, notes and symbols
//! record.

use std::collections::HashSet;

use object::{
    Endianness, FileKind, Object, ObjectSymbol,
    elf::{self, DynamicFlags, DynamicFlags1, FileHeader32, FileHeader64},
    read::elf::{Dyn, ElfFile, FileHeader, ProgramHeader},
};
use thiserror::Error;

/// libc functions that `_FORTIFY_SOURCE` can swap for a checked `__*_chk` variant.
const FORTIFIABLE: &[&str] = &[
    "fgets",
    "fprintf",
    "getcwd",
    "gets",
    "mbstowcs",
    "memcpy",
    "memmove",
    "memset",
    "poll",
    "printf",
    "read",
    "readlink",
    "realpath",
    "recv",
    "recvfrom",
    "snprintf",
    "sprintf",
    "stpcpy",
    "strcat",
    "strcpy",
    "strncat",
    "strncpy",
    "vsnprintf",
    "vsprintf",
    "wcscpy",
];

/// The processor a binary targets, as far as the checks tell them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Machine {
    /// x86-64, with CET.
    X86_64,
    /// AArch64, with BTI and PAC.
    Aarch64,
    /// Any other processor.
    Other,
}

impl Machine {
    /// The GNU property that records control-flow protection, and its bits for branch and return
    /// protection.
    fn feature_property(self) -> Option<(elf::GnuPropertyType, u32, u32)> {
        match self {
            Self::X86_64 => Some((
                elf::GNU_PROPERTY_X86_FEATURE_1_AND,
                elf::GNU_PROPERTY_X86_FEATURE_1_IBT,
                elf::GNU_PROPERTY_X86_FEATURE_1_SHSTK,
            )),
            Self::Aarch64 => Some((
                elf::GNU_PROPERTY_AARCH64_FEATURE_1_AND,
                elf::GNU_PROPERTY_AARCH64_FEATURE_1_BTI,
                elf::GNU_PROPERTY_AARCH64_FEATURE_1_PAC,
            )),
            Self::Other => None,
        }
    }
}

/// How much of the relocation data turns read-only once the binary has loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relro {
    /// None of it.
    None,
    /// All but the GOT entries that bind lazily.
    Partial,
    /// All of it, because every symbol binds at load.
    Full,
}

/// What the dynamic section records.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dynamic {
    /// Symbols bind at load rather than on first call.
    pub bind_now: bool,
    /// The loader has to patch code.
    pub text_relocations: bool,
    /// `DT_RPATH` or `DT_RUNPATH` is set.
    pub search_path: bool,
}

/// The control-flow protection that the GNU property note turns on for the whole binary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControlFlow {
    /// Indirect branches must land on a landing pad: IBT on x86-64, BTI on AArch64.
    pub branch: bool,
    /// Return addresses are protected: the shadow stack on x86-64, PAC on AArch64.
    pub ret: bool,
}

/// The mitigations that one ELF binary records.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Elf {
    /// The processor it targets.
    pub machine: Machine,
    /// It loads at a random address.
    pub position_independent: bool,
    /// It has a `PT_GNU_RELRO` segment.
    pub relro_segment: bool,
    /// `None` when the dynamic section couldn't be read. A binary without one records nothing.
    pub dynamic: Option<Dynamic>,
    /// `PT_GNU_STACK` asks for a stack that isn't executable.
    pub nx_stack: bool,
    /// Loadable segments that are both writable and executable.
    pub wx_segments: usize,
    /// `None` when the notes couldn't be read, or the machine has no control-flow property.
    pub control_flow: Option<ControlFlow>,
    /// It calls `__stack_chk_fail`.
    pub stack_protector: bool,
    /// Its checked `__*_chk` imports, sorted.
    pub fortified: Vec<String>,
    /// Its imports that `_FORTIFY_SOURCE` could have checked but didn't.
    pub unfortified: Vec<&'static str>,
    /// It links Rust's runtime.
    pub rust: bool,
}

impl Elf {
    /// Reads `binary`, taking symbol names from `symbols` when it's given, such as a debug file
    /// for a stripped binary.
    ///
    /// # Errors
    ///
    /// When `binary` isn't ELF, its header or program headers are malformed, or `symbols` can't
    /// be read.
    pub fn read(binary: &[u8], symbols: Option<&[u8]>) -> Result<Self, ElfError> {
        match FileKind::parse(binary) {
            Ok(FileKind::Elf32) => Self::read_as::<FileHeader32<Endianness>>(binary, symbols),
            Ok(FileKind::Elf64) => Self::read_as::<FileHeader64<Endianness>>(binary, symbols),
            _ => Err(ElfError::NotElf),
        }
    }

    /// The RELRO state, or `None` when the dynamic section that decides it couldn't be read.
    #[must_use]
    pub fn relro(&self) -> Option<Relro> {
        if !self.relro_segment {
            return Some(Relro::None);
        }
        Some(if self.dynamic?.bind_now {
            Relro::Full
        } else {
            Relro::Partial
        })
    }

    fn read_as<H: FileHeader<Endian = Endianness>>(
        binary: &[u8],
        symbols: Option<&[u8]>,
    ) -> Result<Self, ElfError> {
        let file = ElfFile::<H>::parse(binary).map_err(ElfError::Malformed)?;
        let endian = file.endian();
        let header = file.elf_header();
        let machine = match header.e_machine(endian) {
            elf::EM_X86_64 => Machine::X86_64,
            elf::EM_AARCH64 => Machine::Aarch64,
            _ => Machine::Other,
        };
        let segments = Segments::scan(&file, binary, machine);
        let imports = Imports::read(&file);
        let names = match symbols {
            Some(data) => symbol_names(&object::File::parse(data).map_err(ElfError::Symbols)?),
            None => symbol_names(&file),
        };

        Ok(Self {
            machine,
            position_independent: header.e_type(endian) == elf::ET_DYN,
            relro_segment: segments.relro,
            dynamic: segments.dynamic,
            nx_stack: segments.nx_stack,
            wx_segments: segments.wx,
            control_flow: segments.control_flow,
            stack_protector: imports.names.contains("__stack_chk_fail")
                || names.contains(&"__stack_chk_fail"),
            rust: names
                .iter()
                .any(|n| n.contains("rust_begin_unwind") || n.contains("__rust_")),
            fortified: imports.fortified,
            unfortified: imports.unfortified,
        })
    }
}

/// The binary couldn't be read.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ElfError {
    /// The file isn't ELF.
    #[error("the binary isn't an ELF file")]
    NotElf,
    /// The ELF header or program headers are malformed.
    #[error("the binary's ELF headers are malformed")]
    Malformed(#[source] object::read::Error),
    /// The file given for symbols couldn't be read.
    #[error("couldn't read symbols from the debug file")]
    Symbols(#[source] object::read::Error),
}

/// What the program headers record.
struct Segments {
    relro: bool,
    dynamic: Option<Dynamic>,
    nx_stack: bool,
    wx: usize,
    control_flow: Option<ControlFlow>,
}

impl Segments {
    fn scan<H: FileHeader<Endian = Endianness>>(
        file: &ElfFile<'_, H>,
        data: &[u8],
        machine: Machine,
    ) -> Self {
        let endian = file.endian();
        let property = machine.feature_property();
        let mut features = property.map(|_| Ok(0));
        let mut out = Self {
            relro: false,
            dynamic: Some(Dynamic::default()),
            nx_stack: false,
            wx: 0,
            control_flow: None,
        };
        for segment in file.elf_program_headers() {
            let kind = segment.p_type(endian);
            let flags = segment.p_flags(endian);
            if kind == elf::PT_GNU_RELRO {
                out.relro = true;
            } else if kind == elf::PT_GNU_STACK {
                out.nx_stack = !flags.contains(elf::PF_X);
            } else if kind == elf::PT_LOAD && flags.contains(elf::PF_W | elf::PF_X) {
                out.wx += 1;
            } else if kind == elf::PT_DYNAMIC {
                out.dynamic = segment
                    .dynamic(endian, data)
                    .ok()
                    .flatten()
                    .map(|entries| read_dynamic(entries, endian));
            }
            if let (Some((property, ..)), Some(Ok(bits))) = (property, &mut features) {
                match feature_bits::<H>(segment, endian, data, property) {
                    Ok(Some(found)) => *bits = found,
                    Ok(None) => {}
                    Err(e) => features = Some(Err(e)),
                }
            }
        }
        out.control_flow =
            property
                .zip(features.and_then(Result::ok))
                .map(|((_, branch, ret), bits)| ControlFlow {
                    branch: bits & branch != 0,
                    ret: bits & ret != 0,
                });
        out
    }
}

/// The value of the GNU property `kind` in `segment`'s notes, if it has one.
fn feature_bits<H: FileHeader<Endian = Endianness>>(
    segment: &H::ProgramHeader,
    endian: Endianness,
    data: &[u8],
    kind: elf::GnuPropertyType,
) -> object::read::Result<Option<u32>> {
    let Some(notes) = segment.notes(endian, data)? else {
        return Ok(None);
    };
    let mut found = None;
    for note in notes {
        let Some(properties) = note?.gnu_properties(endian) else {
            continue;
        };
        for property in properties {
            let property = property?;
            if property.pr_type() == kind {
                found = Some(property.data_u32(endian)?);
            }
        }
    }
    Ok(found)
}

fn read_dynamic<D: Dyn>(entries: &[D], endian: D::Endian) -> Dynamic {
    let mut dynamic = Dynamic::default();
    for entry in entries {
        let value = entry.d_val(endian).into();
        match entry.d_tag(endian) {
            elf::DT_BIND_NOW => dynamic.bind_now = true,
            elf::DT_FLAGS => {
                dynamic.bind_now |= DynamicFlags(value).contains(elf::DF_BIND_NOW);
                dynamic.text_relocations |= DynamicFlags(value).contains(elf::DF_TEXTREL);
            }
            elf::DT_FLAGS_1 => dynamic.bind_now |= DynamicFlags1(value).contains(elf::DF_1_NOW),
            elf::DT_TEXTREL => dynamic.text_relocations = true,
            elf::DT_RPATH | elf::DT_RUNPATH => dynamic.search_path = true,
            _ => {}
        }
    }
    dynamic
}

/// The functions a binary imports from shared libraries.
struct Imports<'d> {
    names: HashSet<&'d str>,
    fortified: Vec<String>,
    unfortified: Vec<&'static str>,
}

impl<'d> Imports<'d> {
    fn read(file: &impl Object<'d>) -> Self {
        let names = file
            .dynamic_symbols()
            .filter(ObjectSymbol::is_undefined)
            .filter_map(|s| s.name().ok())
            .collect::<HashSet<_>>();
        let mut fortified = names
            .iter()
            .filter(|n| n.starts_with("__") && n.ends_with("_chk"))
            .map(|n| (*n).to_owned())
            .collect::<Vec<_>>();
        fortified.sort();
        let unfortified = FORTIFIABLE
            .iter()
            .copied()
            .filter(|n| names.contains(n))
            .collect();
        Self {
            names,
            fortified,
            unfortified,
        }
    }
}

fn symbol_names<'d>(file: &impl Object<'d>) -> Vec<&'d str> {
    file.symbols().filter_map(|s| s.name().ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{Contents, Dir, Image};

    const PROGRAM: &str = "#include <stdlib.h>\n#include <string.h>\n\
        int main(int argc, char **argv) {\n\
            char buf[8];\n\
            strcpy(buf, argv[0]);\n\
            char *heap = malloc(argc * 16);\n\
            memcpy(heap, argv[0], (size_t)argc * 4);\n\
            return buf[0] + heap[1];\n\
        }\n";

    fn empty() -> Contents {
        Contents::Bytes(Vec::new())
    }

    #[test]
    fn non_elf_input_is_an_error() {
        assert!(matches!(
            Elf::read(b"not an ELF file", None),
            Err(ElfError::NotElf)
        ));
    }

    #[test]
    fn truncated_headers_are_malformed() {
        let mut binary = Image::new(false, true, elf::EM_PPC)
            .segment(elf::PT_GNU_STACK, elf::PF_R | elf::PF_W, empty())
            .build();
        binary.truncate(60);
        assert!(matches!(
            Elf::read(&binary, None),
            Err(ElfError::Malformed(_))
        ));
    }

    #[test]
    fn reads_big_endian_32_bit_headers() {
        let binary = Image::new(false, true, elf::EM_PPC)
            .segment(elf::PT_GNU_STACK, elf::PF_R | elf::PF_W, empty())
            .segment(elf::PT_LOAD, elf::PF_R | elf::PF_W | elf::PF_X, empty())
            .segment(elf::PT_LOAD, elf::PF_R | elf::PF_X, empty())
            .build();
        let elf = Elf::read(&binary, None).unwrap();
        assert_eq!(elf.machine, Machine::Other);
        assert!(!elf.position_independent);
        assert!(elf.nx_stack);
        assert_eq!(elf.wx_segments, 1);
        assert_eq!(elf.relro(), Some(Relro::None));
        assert_eq!(elf.dynamic, Some(Dynamic::default()));
        assert_eq!(elf.control_flow, None);
    }

    #[test]
    fn missing_stack_header_means_an_executable_stack() {
        let binary = Image::new(true, false, elf::EM_X86_64).build();
        assert!(!Elf::read(&binary, None).unwrap().nx_stack);
    }

    #[test]
    fn unreadable_dynamic_section_leaves_relro_unknown() {
        let outside = Contents::At {
            offset: 0x10_0000,
            size: 16,
        };
        let binary = Image::new(false, true, elf::EM_PPC)
            .segment(elf::PT_GNU_RELRO, elf::PF_R, empty())
            .segment(elf::PT_DYNAMIC, elf::PF_R | elf::PF_W, outside)
            .build();
        let elf = Elf::read(&binary, None).unwrap();
        assert_eq!(elf.dynamic, None);
        assert_eq!(elf.relro(), None);
    }

    fn control_flow(
        machine: elf::Machine,
        kind: elf::GnuPropertyType,
        value: u32,
    ) -> Option<ControlFlow> {
        let image = Image::new(true, false, machine);
        let note = image.gnu_property(kind, value);
        let binary = image.segment(elf::PT_NOTE, elf::PF_R, note).build();
        Elf::read(&binary, None).unwrap().control_flow
    }

    #[test]
    fn reads_cet_from_the_x86_property() {
        let both = elf::GNU_PROPERTY_X86_FEATURE_1_IBT | elf::GNU_PROPERTY_X86_FEATURE_1_SHSTK;
        let kind = elf::GNU_PROPERTY_X86_FEATURE_1_AND;
        assert_eq!(
            control_flow(elf::EM_X86_64, kind, both),
            Some(ControlFlow {
                branch: true,
                ret: true
            })
        );
        assert_eq!(
            control_flow(elf::EM_X86_64, kind, elf::GNU_PROPERTY_X86_FEATURE_1_SHSTK),
            Some(ControlFlow {
                branch: false,
                ret: true
            })
        );
    }

    #[test]
    fn reads_bti_and_pac_from_the_aarch64_property() {
        let both =
            elf::GNU_PROPERTY_AARCH64_FEATURE_1_BTI | elf::GNU_PROPERTY_AARCH64_FEATURE_1_PAC;
        assert_eq!(
            control_flow(
                elf::EM_AARCH64,
                elf::GNU_PROPERTY_AARCH64_FEATURE_1_AND,
                both
            ),
            Some(ControlFlow {
                branch: true,
                ret: true
            })
        );
    }

    #[test]
    fn ignores_another_machines_property() {
        let off = Some(ControlFlow::default());
        assert_eq!(
            control_flow(elf::EM_X86_64, elf::GNU_PROPERTY_AARCH64_FEATURE_1_AND, 3),
            off
        );
        assert_eq!(
            control_flow(elf::EM_AARCH64, elf::GNU_PROPERTY_X86_FEATURE_1_AND, 3),
            off
        );
    }

    #[test]
    fn unreadable_notes_leave_control_flow_unknown() {
        let binary = Image::new(true, false, elf::EM_X86_64)
            .segment(elf::PT_NOTE, elf::PF_R, Contents::Bytes(vec![0xff; 12]))
            .build();
        assert_eq!(Elf::read(&binary, None).unwrap().control_flow, None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_a_hardened_build() {
        let dir = Dir::new("hardened");
        dir.write("a.c", PROGRAM);
        let flags = [
            "-O2",
            "-fPIE",
            "-pie",
            "-Wl,-z,relro,-z,now",
            "-fstack-protector-all",
            "-D_FORTIFY_SOURCE=2",
            "a.c",
            "-o",
            "a",
        ];
        let Some(binary) = dir.cc(&flags, "a") else {
            return;
        };
        let elf = Elf::read(&binary, None).unwrap();
        assert!(elf.position_independent);
        assert_eq!(elf.relro(), Some(Relro::Full));
        assert!(elf.nx_stack);
        assert_eq!(elf.wx_segments, 0);
        assert!(elf.stack_protector);
        assert!(elf.fortified.contains(&"__strcpy_chk".to_owned()));
        assert!(!elf.unfortified.contains(&"strcpy"));
        assert!(!elf.rust);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_a_build_without_hardening() {
        let dir = Dir::new("soft");
        dir.write("a.c", PROGRAM);
        let flags = [
            "-O0",
            "-no-pie",
            "-Wl,-z,norelro",
            "-Wl,-z,execstack",
            "-Wl,-rpath,/opt/x",
            "-fno-stack-protector",
            "-U_FORTIFY_SOURCE",
            "a.c",
            "-o",
            "a",
        ];
        let Some(binary) = dir.cc(&flags, "a") else {
            return;
        };
        let elf = Elf::read(&binary, None).unwrap();
        assert!(!elf.position_independent);
        assert_eq!(elf.relro(), Some(Relro::None));
        assert!(!elf.nx_stack);
        assert!(elf.dynamic.unwrap().search_path);
        assert!(!elf.stack_protector);
        assert!(elf.fortified.is_empty());
        assert_eq!(elf.unfortified, ["memcpy", "strcpy"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lazy_binding_is_partial_relro() {
        let dir = Dir::new("lazy");
        dir.write("a.c", PROGRAM);
        let Some(binary) = dir.cc(&["-Wl,-z,relro,-z,lazy", "a.c", "-o", "a"], "a") else {
            return;
        };
        assert_eq!(
            Elf::read(&binary, None).unwrap().relro(),
            Some(Relro::Partial)
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn finds_text_relocations() {
        let dir = Dir::new("textrel");
        dir.write(
            "t.c",
            "extern int g;\nlong f(void) { long r; __asm__(\"movabs $g, %0\" : \"=r\"(r)); return r; }\n",
        );
        let flags = ["-shared", "-O2", "t.c", "-Wl,-z,notext", "-o", "t.so"];
        let Some(binary) = dir.cc(&flags, "t.so") else {
            return;
        };
        let elf = Elf::read(&binary, None).unwrap();
        assert!(elf.dynamic.unwrap().text_relocations);
        assert_eq!(elf.machine, Machine::X86_64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_symbols_from_a_debug_file() {
        let dir = Dir::new("debug");
        dir.write(
            "r.c",
            "void rust_begin_unwind(void) {}\nint main(void) { rust_begin_unwind(); return 0; }\n",
        );
        let Some(full) = dir.cc(&["r.c", "-o", "full"], "full") else {
            return;
        };
        let stripped = dir
            .cc(&["-s", "r.c", "-o", "stripped"], "stripped")
            .unwrap();
        assert!(!Elf::read(&stripped, None).unwrap().rust);
        assert!(Elf::read(&stripped, Some(&full)).unwrap().rust);
        assert!(matches!(
            Elf::read(&stripped, Some(b"not an object")),
            Err(ElfError::Symbols(_))
        ));
    }
}
