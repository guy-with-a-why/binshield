<h1><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/guy-with-a-why/binshield/main/assets/logo-dark.svg"><img src="https://raw.githubusercontent.com/guy-with-a-why/binshield/main/assets/logo.svg" alt="binshield" width="300" height="80"></picture></h1>

binshield audits how a binary was hardened and what that hardening costs. It reads an ELF file's exploit mitigations, recommends a fix for each gap and names the compile units that hold a mitigation back.

Hardening and speed pull against each other. Some mitigations are free, some cost a few percent on hot paths and some need a different build or design. binshield shows where a binary sits between the two, so its build can be tailored to the job it does.

## Install

binshield needs Rust 1.91.

```sh
cargo install --locked --git https://github.com/guy-with-a-why/binshield
```

[bloaty](https://github.com/google/bloaty) is optional. binshield runs it only to name the compile units that keep branch protection off. Packaged bloaty is v1.1 from 2020, so build a recent one with [BloatViz](https://github.com/guy-with-a-why/BloatViz)'s `just bloaty`. Then set `BLOATY_PATH`, pass `--bloaty-path` or put `bloaty` on your `PATH`.

## Usage

```sh
binshield target/release/myapp
```

This prints a Markdown report. Pass a second path to save it instead, and `--debug-file` with the debug information of a stripped binary. `--units` sets how many compile units to list.

On a C program linked from two objects built with `-fcf-protection=full` and one without, the report ends:

```text
| Indirect branch tracking (CET IBT) | off; 4 of 6 functions start with `endbr64` | Build every object with `-fcf-protection=full`, … |
| Shadow stack (CET SHSTK) | off | The same flags. It also needs kernel and libc support at run time. |

## Compile units without landing pads

| Compile unit | Functions | Without `endbr64` | Bytes without |
|---|--:|--:|--:|
| `legacy.c` | 2 | 2 | 109 |
```

## What it checks

- Position-independent code, so ASLR can move the image.
- RELRO, so relocation data turns read-only once the binary has loaded.
- A non-executable stack, and no segment that is both writable and executable.
- No text relocations, which leave code writable while it loads.
- No RPATH or RUNPATH that could let an attacker plant libraries.
- The stack protector and `_FORTIFY_SOURCE`, with advice for Rust binaries that names their C objects.
- Control-flow protection: IBT and the shadow stack on x86-64, BTI and PAC on AArch64. The linker turns them off for the whole binary when one object lacks them, so binshield reads the first instruction of every function and ranks compile units by the functions without a landing pad. Units with none at all come first.

It reads 32-bit and 64-bit ELF in either byte order. A check whose data can't be read shows as unknown.

## Roadmap

- **Cost tiers**: sort each recommendation by what it costs: free, cheap where code is cold, a measured trade-off or structural. Measured trade-offs come from A/B builds and `perf diff`.
- **Hot against exposed**: decode each function with a decoder such as [`iced-x86`](https://docs.rs/iced-x86) and weigh how often it runs against how reachable it is, so hardening goes where it protects most and speed is kept where it pays.
- **Per-symbol export**: write each symbol's protection so [BloatViz](https://github.com/guy-with-a-why/BloatViz) can colour its treemap by it.

## Contributing

Read [AGENTS.md](https://github.com/guy-with-a-why/binshield/blob/main/AGENTS.md) before your first change. It covers the commands, the conventions and how to use AI here.

## Licence

Apache 2.0. See [LICENSE](https://github.com/guy-with-a-why/binshield/blob/main/LICENSE).

binshield reads ELF with [`object`](https://docs.rs/object) and runs bloaty through BloatViz's `bloatviz_bloaty` crate.
