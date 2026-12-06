//! Ranks compile units by the functions they build without a landing pad.
//!
//! The linker keeps control-flow protection only when every object asks for it, so one unit built
//! without the flag turns it off for the whole binary.

use std::collections::HashMap;

use crate::landing::Function;

/// A symbol and the compile unit that defines it, as bloaty's `compileunits,rawsymbols` sources
/// pair them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitSymbol {
    /// The compile unit, usually its source path.
    pub unit: String,
    /// The raw symbol name.
    pub symbol: String,
}

/// A compile unit's functions and how many of them lack a landing pad.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// The unit's name, shortened.
    pub name: String,
    /// Functions it defines.
    pub functions: usize,
    /// Functions it defines without a landing pad.
    pub without: usize,
    /// Bytes in those functions.
    pub bytes_without: u64,
}

impl Unit {
    /// None of its functions has a landing pad, so it was almost certainly built without the flag.
    #[must_use]
    pub fn has_no_landing_pads(&self) -> bool {
        self.without == self.functions
    }
}

/// The compile units with functions that lack a landing pad.
///
/// Units without any landing pad come first. Compilers leave landing pads off functions that are
/// only called directly, so a unit with some is likely built with the flag.
#[must_use]
pub fn rank(functions: &[Function], symbols: &[UnitSymbol]) -> Vec<Unit> {
    let mut unit_of = HashMap::new();
    for pair in symbols {
        unit_of
            .entry(pair.symbol.as_str())
            .or_insert(pair.unit.as_str());
    }
    let mut grouped = HashMap::<String, Unit>::new();
    for function in functions {
        let name = unit_of
            .get(function.name.as_str())
            .filter(|u| !u.starts_with('['))
            .map_or_else(|| "(no compile unit)".to_owned(), |u| short_name(u));
        let unit = grouped.entry(name).or_insert_with_key(|name| Unit {
            name: name.clone(),
            functions: 0,
            without: 0,
            bytes_without: 0,
        });
        unit.functions += 1;
        if !function.landing_pad {
            unit.without += 1;
            unit.bytes_without += function.size;
        }
    }
    let mut units = grouped
        .into_values()
        .filter(|u| u.without > 0)
        .collect::<Vec<_>>();
    units.sort_by(|a, b| {
        b.has_no_landing_pads()
            .cmp(&a.has_no_landing_pads())
            .then(b.without.cmp(&a.without))
            .then_with(|| a.name.cmp(&b.name))
    });
    units
}

/// A compile unit's name without Rust's codegen unit suffix or the registry and toolchain prefix.
fn short_name(unit: &str) -> String {
    let unit = unit.split("/@/").next().unwrap_or(unit);
    if let Some((_, rest)) = unit.split_once("/registry/src/") {
        return rest.split_once('/').map_or(rest, |(_, r)| r).to_owned();
    }
    if let Some((_, rest)) = unit.split_once("/rustlib/src/rust/") {
        return rest.to_owned();
    }
    unit.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn function(name: &str, size: u64, landing_pad: bool) -> Function {
        Function {
            name: name.to_owned(),
            size,
            landing_pad,
        }
    }

    fn pair(unit: &str, symbol: &str) -> UnitSymbol {
        UnitSymbol {
            unit: unit.to_owned(),
            symbol: symbol.to_owned(),
        }
    }

    #[test]
    fn short_names_drop_rust_suffixes_and_prefixes() {
        assert_eq!(
            short_name(
                "/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/bpaf-0.9.20/src/lib.rs/@/bpaf.abc"
            ),
            "bpaf-0.9.20/src/lib.rs"
        );
        assert_eq!(
            short_name("/rustc/abc/library/../rustlib/src/rust/library/core/src/lib.rs"),
            "library/core/src/lib.rs"
        );
        assert_eq!(short_name("src/legacy.c"), "src/legacy.c");
    }

    #[test]
    fn units_without_any_landing_pad_come_first() {
        let functions = [
            function("big_a", 10, false),
            function("big_b", 10, false),
            function("big_c", 10, false),
            function("big_entry", 10, true),
            function("legacy", 7, false),
            function("pad", 4, true),
            function("orphan", 3, false),
        ];
        let symbols = [
            pair("big.c", "big_a"),
            pair("big.c", "big_b"),
            pair("big.c", "big_c"),
            pair("big.c", "big_entry"),
            pair("legacy.c", "legacy"),
            pair("clean.c", "pad"),
            pair("[section .text]", "orphan"),
        ];
        let units = rank(&functions, &symbols);
        let names = units.iter().map(|u| u.name.as_str()).collect::<Vec<_>>();
        assert_eq!(names, ["(no compile unit)", "legacy.c", "big.c"]);
        assert!(units[1].has_no_landing_pads());
        assert_eq!(
            units[2],
            Unit {
                name: "big.c".to_owned(),
                functions: 4,
                without: 3,
                bytes_without: 30,
            }
        );
    }

    #[test]
    fn the_first_unit_named_for_a_symbol_wins() {
        let units = rank(
            &[function("dup", 1, false)],
            &[pair("first.c", "dup"), pair("second.c", "dup")],
        );
        assert_eq!(units[0].name, "first.c");
    }
}
