//! Turns what a binary records into one check per mitigation, with a recommendation for each gap.

use crate::{
    elf::{ControlFlow, Elf, Machine, Relro},
    landing::Function,
};

/// How a mitigation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// It's on.
    Pass,
    /// It's off, and the check recommends a fix.
    Gap,
    /// The data that decides it couldn't be read.
    Unknown,
    /// It doesn't apply to this binary.
    NotApplicable,
}

/// One mitigation's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// The mitigation.
    pub name: &'static str,
    /// How it stands.
    pub status: Status,
    /// What the binary records about it.
    pub detail: String,
    /// What to change, for a gap.
    pub advice: Option<String>,
}

impl Check {
    fn new(name: &'static str, status: Status, detail: impl Into<String>) -> Self {
        Self {
            name,
            status,
            detail: detail.into(),
            advice: None,
        }
    }

    fn pass(name: &'static str, detail: impl Into<String>) -> Self {
        Self::new(name, Status::Pass, detail)
    }

    fn gap(name: &'static str, detail: impl Into<String>, advice: impl Into<String>) -> Self {
        Self {
            advice: Some(advice.into()),
            ..Self::new(name, Status::Gap, detail)
        }
    }

    fn unknown(name: &'static str, what: &str) -> Self {
        Self::new(
            name,
            Status::Unknown,
            format!("unknown; couldn't read {what}"),
        )
    }
}

/// Every check for `elf`, whose defined functions are `functions`.
#[must_use]
pub fn checks(elf: &Elf, functions: &[Function]) -> Vec<Check> {
    let mut checks = vec![
        position_independent(elf),
        relro(elf),
        nx_stack(elf),
        wx_segments(elf),
        text_relocations(elf),
        search_path(elf),
        stack_protector(elf),
        fortify(elf),
    ];
    checks.extend(control_flow(elf, functions));
    checks
}

fn position_independent(elf: &Elf) -> Check {
    const NAME: &str = "Position-independent code (ASLR)";
    if elf.position_independent {
        Check::pass(NAME, "on")
    } else {
        Check::gap(NAME, "off", "Link with `-pie` so ASLR can move the image.")
    }
}

fn relro(elf: &Elf) -> Check {
    const NAME: &str = "RELRO";
    match elf.relro() {
        Some(Relro::Full) => Check::pass(NAME, "full"),
        Some(Relro::Partial) => Check::gap(
            NAME,
            "partial",
            "Link with `-z now` so the GOT turns read-only before `main`.",
        ),
        Some(Relro::None) => Check::gap(NAME, "off", "Link with `-z relro -z now`."),
        None => Check::unknown(NAME, "the dynamic section"),
    }
}

fn nx_stack(elf: &Elf) -> Check {
    const NAME: &str = "Non-executable stack";
    if elf.nx_stack {
        Check::pass(NAME, "on")
    } else {
        Check::gap(
            NAME,
            "off",
            "Find the object that asks for an executable stack, usually assembly without a \
             `.note.GNU-stack` section, or link with `-z noexecstack`.",
        )
    }
}

fn wx_segments(elf: &Elf) -> Check {
    const NAME: &str = "Writable and executable segments";
    match elf.wx_segments {
        0 => Check::pass(NAME, "none"),
        n => Check::gap(
            NAME,
            n.to_string(),
            "Keep code and data in separate segments. A writable, executable segment defeats NX.",
        ),
    }
}

fn text_relocations(elf: &Elf) -> Check {
    const NAME: &str = "Text relocations";
    match elf.dynamic.map(|d| d.text_relocations) {
        Some(false) => Check::pass(NAME, "none"),
        Some(true) => Check::gap(
            NAME,
            "present",
            "Rebuild the objects with `-fPIC`. Text relocations leave code writable while it loads.",
        ),
        None => Check::unknown(NAME, "the dynamic section"),
    }
}

fn search_path(elf: &Elf) -> Check {
    const NAME: &str = "RPATH or RUNPATH";
    match elf.dynamic.map(|d| d.search_path) {
        Some(false) => Check::pass(NAME, "none"),
        Some(true) => Check::gap(
            NAME,
            "set",
            "Drop it, or make it absolute and root-owned. A relative or writable path lets an \
             attacker plant libraries (CWE-426).",
        ),
        None => Check::unknown(NAME, "the dynamic section"),
    }
}

fn stack_protector(elf: &Elf) -> Check {
    const NAME: &str = "Stack protector";
    match (elf.stack_protector, elf.rust) {
        (true, _) => Check::pass(NAME, "linked"),
        (false, true) => Check::gap(
            NAME,
            "not linked",
            "Rust adds no canaries. Build any C or C++ objects with `-fstack-protector-strong`, \
             and keep `unsafe` blocks small and fuzzed.",
        ),
        (false, false) => Check::gap(NAME, "not linked", "Build with `-fstack-protector-strong`."),
    }
}

fn fortify(elf: &Elf) -> Check {
    const NAME: &str = "FORTIFY_SOURCE";
    let plain = list(&elf.unfortified);
    match (elf.fortified.len(), elf.unfortified.is_empty()) {
        (0, true) => Check::new(NAME, Status::NotApplicable, "no fortifiable imports"),
        (0, false) => Check::gap(
            NAME,
            format!("no checked imports; plain: {plain}"),
            if elf.rust {
                "Doesn't apply to Rust code. Build any C or C++ objects with \
                 `-O2 -D_FORTIFY_SOURCE=3`."
            } else {
                "Build with `-O2 -D_FORTIFY_SOURCE=3`."
            },
        ),
        (n, true) => Check::pass(NAME, plural(n, "checked import")),
        (n, false) => Check::pass(
            NAME,
            format!(
                "{}; plain where the size wasn't known: {plain}",
                plural(n, "checked import")
            ),
        ),
    }
}

/// Branch and return protection, named for `machine`.
struct Names {
    branch: &'static str,
    ret: &'static str,
    flags: &'static str,
}

impl Names {
    fn of(machine: Machine) -> Option<Self> {
        match machine {
            Machine::X86_64 => Some(Self {
                branch: "Indirect branch tracking (CET IBT)",
                ret: "Shadow stack (CET SHSTK)",
                flags: "Build every object with `-fcf-protection=full`, or the unstable \
                        `-Z cf-protection=full` for Rust.",
            }),
            Machine::Aarch64 => Some(Self {
                branch: "Branch target identification (BTI)",
                ret: "Pointer authentication (PAC)",
                flags: "Build every object with `-mbranch-protection=standard`, or the unstable \
                        `-Z branch-protection=bti,pac-ret` for Rust.",
            }),
            Machine::Other => None,
        }
    }
}

fn control_flow(elf: &Elf, functions: &[Function]) -> Vec<Check> {
    let (Some(names), Some(pad)) = (Names::of(elf.machine), elf.machine.landing_pad()) else {
        return vec![Check::new(
            "Control-flow protection",
            Status::NotApplicable,
            "checked on x86-64 and AArch64 only",
        )];
    };
    let Some(ControlFlow { branch, ret }) = elf.control_flow else {
        return vec![
            Check::unknown(names.branch, "the notes"),
            Check::unknown(names.ret, "the notes"),
        ];
    };
    let with = functions.iter().filter(|f| f.landing_pad).count();
    let counted = if functions.is_empty() {
        "no function symbols to check; pass the debug file".to_owned()
    } else {
        format!("{with} of {} functions start with {pad}", functions.len())
    };
    let branch = if branch {
        Check::pass(names.branch, format!("on; {counted}"))
    } else {
        Check::gap(
            names.branch,
            format!("off; {counted}"),
            format!(
                "{} The linker turns it off if any object lacks it. See the compile units below.",
                names.flags
            ),
        )
    };
    let ret = if ret {
        Check::pass(names.ret, "on")
    } else {
        Check::gap(
            names.ret,
            "off",
            "The same flags. It also needs kernel and libc support at run time.",
        )
    };
    vec![branch, ret]
}

/// `n` and `noun`, with an `s` unless `n` is 1.
pub(crate) fn plural(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

fn list(names: &[&str]) -> String {
    names
        .iter()
        .map(|n| format!("`{n}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::Dynamic;

    fn hardened() -> Elf {
        Elf {
            machine: Machine::X86_64,
            position_independent: true,
            relro_segment: true,
            dynamic: Some(Dynamic {
                bind_now: true,
                ..Dynamic::default()
            }),
            nx_stack: true,
            wx_segments: 0,
            control_flow: Some(ControlFlow {
                branch: true,
                ret: true,
            }),
            stack_protector: true,
            fortified: vec!["__memcpy_chk".to_owned()],
            unfortified: Vec::new(),
            rust: false,
        }
    }

    fn soft() -> Elf {
        Elf {
            position_independent: false,
            relro_segment: false,
            dynamic: Some(Dynamic {
                text_relocations: true,
                search_path: true,
                ..Dynamic::default()
            }),
            nx_stack: false,
            wx_segments: 2,
            control_flow: Some(ControlFlow::default()),
            stack_protector: false,
            fortified: Vec::new(),
            unfortified: vec!["strcpy"],
            ..hardened()
        }
    }

    fn function(landing_pad: bool) -> Function {
        Function {
            name: "f".to_owned(),
            size: 4,
            landing_pad,
        }
    }

    fn find<'c>(checks: &'c [Check], name: &str) -> &'c Check {
        checks.iter().find(|c| c.name == name).unwrap()
    }

    #[test]
    fn a_hardened_binary_passes_every_check() {
        let checks = checks(&hardened(), &[function(true)]);
        assert_eq!(checks.len(), 10);
        assert!(
            checks
                .iter()
                .all(|c| c.status == Status::Pass && c.advice.is_none())
        );
        assert_eq!(
            find(&checks, "Indirect branch tracking (CET IBT)").detail,
            "on; 1 of 1 functions start with `endbr64`"
        );
    }

    #[test]
    fn each_gap_has_advice() {
        let checks = checks(&soft(), &[function(true), function(false)]);
        assert!(checks.iter().all(|c| c.status == Status::Gap));
        assert!(checks.iter().all(|c| c.advice.is_some()));
        assert_eq!(
            find(&checks, "Writable and executable segments").detail,
            "2"
        );
        assert_eq!(
            find(&checks, "FORTIFY_SOURCE").detail,
            "no checked imports; plain: `strcpy`"
        );
        assert_eq!(
            find(&checks, "Indirect branch tracking (CET IBT)").detail,
            "off; 1 of 2 functions start with `endbr64`"
        );
    }

    #[test]
    fn plain_calls_beside_checked_ones_are_not_a_gap() {
        let elf = Elf {
            unfortified: vec!["memcpy"],
            ..hardened()
        };
        let check = fortify(&elf);
        assert_eq!(check.status, Status::Pass);
        assert_eq!(
            check.detail,
            "1 checked import; plain where the size wasn't known: `memcpy`"
        );
        let none = Elf {
            fortified: Vec::new(),
            ..hardened()
        };
        assert_eq!(fortify(&none).status, Status::NotApplicable);
    }

    #[test]
    fn plurals_count_their_nouns() {
        assert_eq!(plural(1, "unit"), "1 unit");
        assert_eq!(plural(2, "unit"), "2 units");
        assert_eq!(plural(0, "unit"), "0 units");
    }

    #[test]
    fn partial_relro_recommends_binding_now() {
        let elf = Elf {
            dynamic: Some(Dynamic::default()),
            ..hardened()
        };
        let check = relro(&elf);
        assert_eq!(
            (check.status, check.detail.as_str()),
            (Status::Gap, "partial")
        );
    }

    #[test]
    fn advice_for_rust_names_c_objects() {
        let elf = Elf {
            rust: true,
            ..soft()
        };
        let checks = checks(&elf, &[]);
        for name in ["Stack protector", "FORTIFY_SOURCE"] {
            let advice = find(&checks, name).advice.as_deref().unwrap();
            assert!(advice.contains("C or C++ objects"), "{name}: {advice}");
        }
    }

    #[test]
    fn unreadable_data_is_unknown() {
        let elf = Elf {
            dynamic: None,
            control_flow: None,
            ..hardened()
        };
        let checks = checks(&elf, &[]);
        let unknown = checks
            .iter()
            .filter(|c| c.status == Status::Unknown)
            .map(|c| c.name)
            .collect::<Vec<_>>();
        assert_eq!(
            unknown,
            [
                "RELRO",
                "Text relocations",
                "RPATH or RUNPATH",
                "Indirect branch tracking (CET IBT)",
                "Shadow stack (CET SHSTK)"
            ]
        );
    }

    #[test]
    fn stripped_binaries_ask_for_the_debug_file() {
        let checks = checks(&soft(), &[]);
        assert_eq!(
            find(&checks, "Indirect branch tracking (CET IBT)").detail,
            "off; no function symbols to check; pass the debug file"
        );
    }

    #[test]
    fn aarch64_names_bti_and_pac() {
        let elf = Elf {
            machine: Machine::Aarch64,
            ..soft()
        };
        let checks = checks(&elf, &[]);
        let advice = find(&checks, "Branch target identification (BTI)")
            .advice
            .as_deref()
            .unwrap();
        assert!(advice.contains("-Z branch-protection=bti,pac-ret"));
        assert_eq!(
            find(&checks, "Pointer authentication (PAC)").status,
            Status::Gap
        );
    }

    #[test]
    fn other_machines_skip_control_flow() {
        let elf = Elf {
            machine: Machine::Other,
            ..hardened()
        };
        let checks = checks(&elf, &[]);
        assert_eq!(checks.len(), 9);
        assert_eq!(checks[8].status, Status::NotApplicable);
    }
}
