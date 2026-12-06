//! The `binshield` command.

use std::path::{Path, PathBuf};

use bloatviz_bloaty::executor::Command;
use bpaf::Bpaf;
use thiserror::Error;

use crate::{
    audit::Audit,
    bloaty,
    elf::ElfError,
    report::{self, Units},
    units,
};

/// Audits an ELF binary's exploit mitigations and prints a Markdown report.
#[derive(Debug, Clone, Bpaf)]
#[bpaf(options, version)]
pub struct Args {
    /// The bloaty executable, used to name the compile units that keep branch protection off.
    #[bpaf(long, env("BLOATY_PATH"), argument("PATH"), fallback("bloaty".into()))]
    pub bloaty_path: PathBuf,
    /// Debug information for a stripped binary.
    #[bpaf(long, argument("PATH"))]
    pub debug_file: Option<PathBuf>,
    /// How many compile units to list.
    #[bpaf(long, argument("N"), fallback(15))]
    pub units: usize,
    /// The binary to audit.
    #[bpaf(positional("BINARY"))]
    pub binary: PathBuf,
    /// Where to write the report. Standard output by default.
    #[bpaf(positional("OUT"))]
    pub out: Option<PathBuf>,
}

/// The command couldn't finish.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CliError {
    /// A file couldn't be read.
    #[error("couldn't read '{}'", .0.display())]
    Read(PathBuf, #[source] std::io::Error),
    /// The binary couldn't be audited.
    #[error(transparent)]
    Elf(#[from] ElfError),
    /// The report couldn't be written.
    #[error("couldn't write '{}'", .0.display())]
    Write(PathBuf, #[source] std::io::Error),
}

/// Audits `args.binary` and writes the report.
///
/// # Errors
///
/// When a file can't be read or written, or the binary can't be audited. bloaty failing only
/// leaves the compile units out.
pub fn run(args: &Args) -> Result<(), CliError> {
    let binary = read(&args.binary)?;
    let debug = args.debug_file.as_deref().map(read).transpose()?;
    let audit = Audit::read(&binary, debug.as_deref())?;
    let name = args.binary.file_name().map_or_else(
        || args.binary.display().to_string(),
        |n| n.to_string_lossy().into(),
    );
    let report = report::markdown(&name, &audit.checks(), &compile_units(args, &audit));
    match &args.out {
        Some(path) => std::fs::write(path, report).map_err(|e| CliError::Write(path.clone(), e)),
        None => {
            print!("{report}");
            Ok(())
        }
    }
}

/// Every error in `error`'s chain, outermost first.
#[must_use]
pub fn chain(error: &dyn std::error::Error) -> String {
    let mut out = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        out.push_str(": ");
        out.push_str(&cause.to_string());
        source = cause.source();
    }
    out
}

fn read(path: &Path) -> Result<Vec<u8>, CliError> {
    std::fs::read(path).map_err(|e| CliError::Read(path.to_owned(), e))
}

fn compile_units(args: &Args, audit: &Audit) -> Units {
    let Some(pad) = audit.elf.machine.landing_pad() else {
        return Units::NotNeeded;
    };
    if !audit.needs_units() {
        return Units::NotNeeded;
    }
    let executor = Command::new(args.bloaty_path.clone());
    match bloaty::unit_symbols(executor, &args.binary, args.debug_file.as_deref()) {
        Ok(symbols) => Units::Ranked {
            pad,
            units: units::rank(&audit.functions, &symbols),
            limit: args.units,
        },
        Err(e) => Units::Unavailable(chain(&e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Dir;

    fn parse(argv: &[&str]) -> Args {
        args().run_inner(argv).unwrap()
    }

    #[test]
    fn parses_paths_and_defaults() {
        let parsed = parse(&["--units", "3", "app", "out.md"]);
        assert_eq!(parsed.binary, Path::new("app"));
        assert_eq!(parsed.out.as_deref(), Some(Path::new("out.md")));
        assert_eq!(parsed.units, 3);
        assert_eq!(parse(&["app"]).units, 15);
    }

    #[test]
    fn a_missing_binary_is_a_read_error() {
        let error = run(&parse(&["/nonexistent/binshield-test"])).unwrap_err();
        assert!(matches!(error, CliError::Read(..)));
        assert!(chain(&error).starts_with("couldn't read '/nonexistent/binshield-test': "));
    }

    #[test]
    fn a_file_that_isnt_elf_is_an_error() {
        let dir = Dir::new("not-elf");
        dir.write("x", "plain text");
        let path = dir.join("x");
        let error = run(&parse(&[path.to_str().unwrap()])).unwrap_err();
        assert_eq!(error.to_string(), "the binary isn't an ELF file");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    mod end_to_end {
        use std::os::unix::fs::PermissionsExt;

        use super::*;

        fn build(dir: &Dir) -> Option<PathBuf> {
            dir.write(
                "main.c",
                "int helper(int x) { return x * 3; }\nint main(void) { return helper(1); }\n",
            );
            dir.cc(
                &["-O1", "-fcf-protection=none", "main.c", "-o", "app"],
                "app",
            )?;
            Some(dir.join("app"))
        }

        fn audit_with(dir: &Dir, bloaty: &Path, binary: &Path) -> String {
            let out = dir.join("report.md");
            let argv = [
                "--bloaty-path",
                bloaty.to_str().unwrap(),
                binary.to_str().unwrap(),
                out.to_str().unwrap(),
            ];
            run(&parse(&argv)).unwrap();
            std::fs::read_to_string(out).unwrap()
        }

        #[test]
        fn ranks_units_with_bloaty() {
            let dir = Dir::new("e2e-bloaty");
            let Some(binary) = build(&dir) else {
                return;
            };
            dir.write(
                "bloaty",
                "#!/bin/sh\nprintf 'compileunits\\trawsymbols\\tvmsize\\tfilesize\\nmain.c\\tmain\\t8\\t8\\nmain.c\\thelper\\t4\\t4\\n'\n",
            );
            let fake = dir.join("bloaty");
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
            let report = audit_with(&dir, &fake, &binary);
            assert!(report.starts_with("# Mitigation audit: app\n"));
            assert!(report.contains("| Indirect branch tracking (CET IBT) | off; "));
            assert!(report.contains("| `main.c` | "), "{report}");
        }

        #[test]
        fn reports_without_units_when_bloaty_is_missing() {
            let dir = Dir::new("e2e-no-bloaty");
            let Some(binary) = build(&dir) else {
                return;
            };
            let report = audit_with(&dir, &dir.join("no-bloaty"), &binary);
            assert!(report.contains("| Position-independent code (ASLR) | "));
            assert!(
                report.contains("bloaty couldn't list them: couldn't run bloaty"),
                "{report}"
            );
        }
    }
}
