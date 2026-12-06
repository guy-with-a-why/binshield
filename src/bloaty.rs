//! Asks bloaty which compile unit defines each symbol.

use std::path::Path;

use bloatviz_bloaty::{Analysis, Args, InfoSource, executor::Executor};
use thiserror::Error;

use crate::units::UnitSymbol;

/// Each symbol in `binary` with the compile unit that defines it, read with `executor`.
///
/// # Errors
///
/// When bloaty can't run, fails or prints something other than its table.
pub fn unit_symbols<E>(
    executor: E,
    binary: &Path,
    debug: Option<&Path>,
) -> Result<Vec<UnitSymbol>, BloatyError>
where
    E: Executor,
    E::Error: std::error::Error + Send + Sync + 'static,
{
    let mut args = Args::new(binary.to_owned());
    args.no_limit()
        .with_source(InfoSource::CompileUnits)
        .with_source(InfoSource::RawSymbols)
        .tsv();
    if let Some(debug) = debug {
        args.with_debug_file(debug.to_owned());
    }
    match bloatviz_bloaty::run(&args, executor).map_err(|e| BloatyError::Run(Box::new(e)))? {
        Analysis::Data { data, .. } => Ok(data
            .iter()
            .filter_map(|row| {
                Some(UnitSymbol {
                    unit: row.get(InfoSource::CompileUnits)?.to_owned(),
                    symbol: row.get(InfoSource::RawSymbols)?.to_owned(),
                })
            })
            .collect()),
        Analysis::Error { err, .. } => Err(BloatyError::Failed(err.trim().to_owned())),
        Analysis::Raw(_) => Err(BloatyError::Failed("it printed no table".to_owned())),
    }
}

/// bloaty couldn't list the compile units.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BloatyError {
    /// bloaty couldn't be run, or its output couldn't be parsed.
    #[error("couldn't run bloaty")]
    Run(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// bloaty ran and reported an error.
    #[error("bloaty failed: {0}")]
    Failed(String),
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, ffi::OsStr};

    use bloatviz_bloaty::{data::DataError, executor::ExecutedOutput};

    use super::*;

    struct Fake {
        stdout: &'static str,
        stderr: &'static str,
        seen: RefCell<Vec<String>>,
    }

    impl Fake {
        fn new(stdout: &'static str, stderr: &'static str) -> Self {
            Self {
                stdout,
                stderr,
                seen: RefCell::default(),
            }
        }
    }

    impl Executor for &Fake {
        type Error = DataError;

        fn run(&self, args: &[&OsStr]) -> Result<ExecutedOutput, DataError> {
            *self.seen.borrow_mut() = args.iter().map(|a| a.to_string_lossy().into()).collect();
            Ok(ExecutedOutput {
                stdout: self.stdout.to_owned(),
                stderr: self.stderr.to_owned(),
            })
        }
    }

    #[test]
    fn pairs_each_symbol_with_its_unit() {
        let fake = Fake::new(
            "compileunits\trawsymbols\tvmsize\tfilesize\nsrc/a.c\tmain\t10\t10\nsrc/b.c\thelper\t4\t4\n",
            "",
        );
        let pairs = unit_symbols(&fake, Path::new("app"), Some(Path::new("app.debug"))).unwrap();
        assert_eq!(
            pairs,
            [
                UnitSymbol {
                    unit: "src/a.c".to_owned(),
                    symbol: "main".to_owned()
                },
                UnitSymbol {
                    unit: "src/b.c".to_owned(),
                    symbol: "helper".to_owned()
                },
            ]
        );
        let seen = fake.seen.borrow().join(" ");
        assert!(seen.contains("-d compileunits,rawsymbols"), "{seen}");
        assert!(seen.contains("--debug-file app.debug"), "{seen}");
    }

    #[test]
    fn reports_what_bloaty_wrote_to_stderr() {
        let fake = Fake::new("", "bloaty: unknown file type\n");
        let error = unit_symbols(&fake, Path::new("app"), None).unwrap_err();
        assert_eq!(
            error.to_string(),
            "bloaty failed: bloaty: unknown file type"
        );
    }

    #[test]
    fn unparsable_output_is_a_run_error() {
        let fake = Fake::new("", "");
        assert!(matches!(
            unit_symbols(&fake, Path::new("app"), None),
            Err(BloatyError::Run(_))
        ));
    }
}
