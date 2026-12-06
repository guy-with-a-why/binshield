//! Renders checks and ranked compile units as Markdown.

use std::fmt::Write as _;

use crate::{
    check::{Check, Status},
    units::Unit,
};

/// What the report says about compile units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Units {
    /// Branch protection is on or doesn't apply, so no table.
    NotNeeded,
    /// The units to rebuild, most likely first.
    Ranked {
        /// The landing pad's name in prose.
        pad: &'static str,
        /// The ranked units.
        units: Vec<Unit>,
        /// How many to list.
        limit: usize,
    },
    /// The units couldn't be found, for this reason.
    Unavailable(String),
}

/// A Markdown report on `binary`.
#[must_use]
pub fn markdown(binary: &str, checks: &[Check], units: &Units) -> String {
    let mut out = format!("# Mitigation audit: {binary}\n\n{}\n\n", summary(checks));
    out.push_str("| Mitigation | Status | Recommendation |\n|---|---|---|\n");
    for check in checks {
        let advice = check.advice.as_deref().unwrap_or_default();
        let _ = writeln!(out, "| {} | {} | {advice} |", check.name, check.detail);
    }
    match units {
        Units::NotNeeded => {}
        Units::Ranked { pad, units, limit } => unit_table(&mut out, pad, units, *limit),
        Units::Unavailable(reason) => {
            let _ = write!(
                out,
                "\n## Compile units without landing pads\n\nbloaty couldn't list them: {reason}\n"
            );
        }
    }
    out
}

fn summary(checks: &[Check]) -> String {
    let count = |status| checks.iter().filter(|c| c.status == status).count();
    let gaps = match count(Status::Gap) {
        0 => "No gaps".to_owned(),
        1 => "1 gap".to_owned(),
        n => format!("{n} gaps"),
    };
    match count(Status::Unknown) {
        0 => format!("{gaps}."),
        n => format!("{gaps}, {n} unknown."),
    }
}

fn unit_table(out: &mut String, pad: &str, units: &[Unit], limit: usize) {
    if units.is_empty() {
        return;
    }
    let _ = write!(
        out,
        "\n## Compile units without landing pads\n\n\
         Functions an indirect branch can reach must start with {pad}. Units with none at all \
         come first: they were most likely built without the flag.\n\n\
         | Compile unit | Functions | Without {pad} | Bytes without |\n|---|--:|--:|--:|\n"
    );
    for unit in units.iter().take(limit) {
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} |",
            unit.name, unit.functions, unit.without, unit.bytes_without
        );
    }
    if let Some(more) = units.len().checked_sub(limit).filter(|&n| n > 0) {
        let noun = if more == 1 { "unit" } else { "units" };
        let _ = writeln!(out, "\n{more} more compile {noun}.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(name: &'static str, status: Status, advice: Option<&str>) -> Check {
        Check {
            name,
            status,
            detail: "detail".to_owned(),
            advice: advice.map(str::to_owned),
        }
    }

    fn unit(name: &str) -> Unit {
        Unit {
            name: name.to_owned(),
            functions: 3,
            without: 2,
            bytes_without: 40,
        }
    }

    #[test]
    fn renders_a_row_per_check() {
        let checks = [
            check("PIE", Status::Pass, None),
            check("RELRO", Status::Gap, Some("Link with `-z now`.")),
        ];
        let report = markdown("app", &checks, &Units::NotNeeded);
        assert_eq!(
            report,
            "# Mitigation audit: app\n\n1 gap.\n\n\
             | Mitigation | Status | Recommendation |\n|---|---|---|\n\
             | PIE | detail |  |\n\
             | RELRO | detail | Link with `-z now`. |\n"
        );
    }

    #[test]
    fn summarises_gaps_and_unknowns() {
        assert_eq!(summary(&[check("a", Status::Pass, None)]), "No gaps.");
        let checks = [
            check("a", Status::Gap, Some("x")),
            check("b", Status::Gap, Some("y")),
            check("c", Status::Unknown, None),
        ];
        assert_eq!(summary(&checks), "2 gaps, 1 unknown.");
    }

    #[test]
    fn lists_units_up_to_the_limit() {
        let units = Units::Ranked {
            pad: "`endbr64`",
            units: vec![unit("a.c"), unit("b.c"), unit("c.c")],
            limit: 2,
        };
        let report = markdown("app", &[], &units);
        assert!(
            report.contains("| Compile unit | Functions | Without `endbr64` | Bytes without |")
        );
        assert!(report.contains("| `a.c` | 3 | 2 | 40 |\n| `b.c` | 3 | 2 | 40 |\n"));
        assert!(!report.contains("`c.c`"));
        assert!(report.ends_with("\n1 more compile unit.\n"));
    }

    #[test]
    fn an_empty_ranking_prints_no_table() {
        let units = Units::Ranked {
            pad: "`endbr64`",
            units: Vec::new(),
            limit: 15,
        };
        assert!(!markdown("app", &[], &units).contains("Compile units"));
    }

    #[test]
    fn says_why_units_are_missing() {
        let report = markdown("app", &[], &Units::Unavailable("not found".to_owned()));
        assert!(report.ends_with("bloaty couldn't list them: not found\n"));
    }
}
