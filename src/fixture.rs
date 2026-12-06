//! Builds ELF fixtures for tests, either with the system C compiler or byte by byte.

use std::{path::PathBuf, process::Command};

use object::elf::{self, ProgramFlags, ProgramType};

/// A temporary directory, removed when dropped.
pub(crate) struct Dir(PathBuf);

impl Dir {
    pub(crate) fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("binshield-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub(crate) fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub(crate) fn write(&self, name: &str, contents: &str) {
        std::fs::write(self.join(name), contents).unwrap();
    }

    /// Runs `cc` in the directory and returns `out`'s contents, or `None` when `cc` is missing.
    pub(crate) fn cc(&self, args: &[&str], out: &str) -> Option<Vec<u8>> {
        let output = match Command::new("cc").current_dir(&self.0).args(args).output() {
            Ok(output) => output,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("skipping: no `cc` on PATH");
                return None;
            }
            Err(e) => panic!("couldn't run cc: {e}"),
        };
        assert!(
            output.status.success(),
            "cc {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Some(std::fs::read(self.join(out)).unwrap())
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Where a segment's contents come from.
pub(crate) enum Contents {
    /// These bytes, appended to the file.
    Bytes(Vec<u8>),
    /// A range that may lie outside the file.
    At { offset: u64, size: u64 },
}

/// An ELF executable with program headers only. Each segment loads at its file offset.
pub(crate) struct Image {
    wide: bool,
    big_endian: bool,
    machine: elf::Machine,
    segments: Vec<(ProgramType, ProgramFlags, Contents)>,
}

impl Image {
    pub(crate) fn new(wide: bool, big_endian: bool, machine: elf::Machine) -> Self {
        Self {
            wide,
            big_endian,
            machine,
            segments: Vec::new(),
        }
    }

    pub(crate) fn segment(
        mut self,
        kind: ProgramType,
        flags: ProgramFlags,
        contents: Contents,
    ) -> Self {
        self.segments.push((kind, flags, contents));
        self
    }

    pub(crate) fn build(&self) -> Vec<u8> {
        let (header_size, entry_size) = if self.wide { (64, 56) } else { (52, 32) };
        let count = u16::try_from(self.segments.len()).unwrap();
        let mut offset = u64::from(header_size) + u64::from(entry_size) * u64::from(count);

        let mut out = vec![0x7f, b'E', b'L', b'F'];
        out.push(if self.wide { 2 } else { 1 });
        out.push(if self.big_endian { 2 } else { 1 });
        out.push(1);
        out.resize(16, 0);
        self.half(&mut out, 2);
        self.half(&mut out, self.machine.0);
        self.word(&mut out, 1);
        self.address(&mut out, 0);
        self.address(&mut out, u64::from(header_size));
        self.address(&mut out, 0);
        self.word(&mut out, 0);
        for half in [header_size, entry_size, count, 0, 0, 0] {
            self.half(&mut out, half);
        }

        let mut data = Vec::<u8>::new();
        for (kind, flags, contents) in &self.segments {
            let (at, size) = match contents {
                Contents::Bytes(bytes) => {
                    let at = offset;
                    offset += bytes.len() as u64;
                    data.extend(bytes);
                    (at, bytes.len() as u64)
                }
                Contents::At { offset, size } => (*offset, *size),
            };
            self.program_header(&mut out, kind.0, flags.0, at, size);
        }
        out.extend(data);
        out
    }

    /// A `NT_GNU_PROPERTY_TYPE_0` note holding one 32-bit property.
    pub(crate) fn gnu_property(&self, kind: elf::GnuPropertyType, value: u32) -> Contents {
        let align = if self.wide { 8 } else { 4 };
        let mut out = Vec::new();
        self.word(&mut out, 4);
        self.word(&mut out, 8 + align);
        self.word(&mut out, elf::NT_GNU_PROPERTY_TYPE_0.0);
        out.extend(b"GNU\0");
        self.word(&mut out, kind.0);
        self.word(&mut out, 4);
        self.word(&mut out, value);
        out.resize(out.len() + align as usize - 4, 0);
        Contents::Bytes(out)
    }

    fn program_header(&self, out: &mut Vec<u8>, kind: u32, flags: u32, at: u64, size: u64) {
        self.word(out, kind);
        if self.wide {
            self.word(out, flags);
        }
        for value in [at, at, at, size, size] {
            self.address(out, value);
        }
        if !self.wide {
            self.word(out, flags);
        }
        self.address(out, if self.wide { 8 } else { 4 });
    }

    fn half(&self, out: &mut Vec<u8>, value: u16) {
        out.extend(if self.big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        });
    }

    fn word(&self, out: &mut Vec<u8>, value: u32) {
        out.extend(if self.big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        });
    }

    fn address(&self, out: &mut Vec<u8>, value: u64) {
        if self.wide {
            out.extend(if self.big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            });
        } else {
            self.word(out, u32::try_from(value).unwrap());
        }
    }
}
