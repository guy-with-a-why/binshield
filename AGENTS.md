# binshield

binshield audits a binary's exploit mitigations and weighs hardening against performance. It reads ELF files with [`object`](https://docs.rs/object) and runs [bloaty](https://github.com/google/bloaty) through [BloatViz](https://github.com/guy-with-a-why/BloatViz)'s `bloatviz_bloaty` crate.

This file is for contributors and the agents they work with. Read it before your first change.

## Commands

```sh
cargo test <module::tests::name>
```

Every pull request passes this gate. Run it before you push.

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --locked
cargo deny --locked check
cargo llvm-cov --locked --fail-under-lines 95
typos
```

- Tests build their ELF fixtures with `cc`. A fixture test skips when `cc` is missing or rejects a flag, and says so on stderr.
- Tests don't need bloaty, but the compile-unit table does. Build it with BloatViz's `just bloaty`, which caps jobs and memory. Never run an unbounded parallel C++ build: it freezes the host.
- Coverage needs `rustup component add llvm-tools-preview` and `cargo install cargo-llvm-cov --locked`. Raise the line floor when coverage rises, never lower it.
- After touching a workflow, run `actionlint` and `zizmor`.

## Architecture

`cli::run` drives the pipeline:

- `elf` reads the headers, dynamic section, notes and imports into `Elf`.
- `landing` reads each function's first instruction from the loaded segments, taking symbols from the debug file when there is one.
- `audit` holds both, and `check` turns them into one `Check` per mitigation.
- `bloaty` asks bloaty for each symbol's compile unit, only when branch protection is off, and `units` ranks them.
- `report` renders checks and units as Markdown. Data and rendering stay apart, so another format is another renderer.
- `fixture` builds test binaries with `cc` or byte by byte.

## Docs and comments

- `README.md` compiles into rustdoc. Use absolute URLs only, and tag every code fence with a non-Rust language such as `sh` so it doesn't run as a doctest.
- Every public item has a doc comment.
- A code comment says only what the code can't. History and rejected alternatives go in the pull request.

## Commits and pull requests

- Commits follow Conventional Commits, scoped by module or area (`elf`, `report`, `cli`, `ci`). One line each, one concern each.
- Requirements are caret, and `Cargo.lock` is committed.
- Issues and pull requests live on [guy-with-a-why/binshield](https://github.com/guy-with-a-why/binshield).
- A pull request addresses one concern in at most 400 lines. Split larger work into stacked pull requests on branches named `<issue>-<part>-<slug>`.
- No drive-by refactors, formatting sweeps or dependency bumps.
- Each review comment gets a reply naming the commit that addresses it.

## Using AI

AI speeds up work on this project and helps explore what the tool could do. It doesn't lower the bar a change has to clear.

You own what you submit:

- Understand every line before you commit it. If you can't explain a line, rewrite it or remove it.
- Defend the change in review in your own words. "The model wrote it" is no answer.
- Run the gate yourself and read the result. An agent reporting a pass is no evidence.
- Back claims with evidence. A bug fix comes with a test that fails without it, and a size or speed claim with a measurement.
- Code from elsewhere, found or generated, needs a licence compatible with Apache-2.0. Say where it came from.

AI helps with finding your way around the code, drafting code, tests and docs, review passes and trying ideas on a branch.

Keep these to people:

- Decisions that are hard to reverse. Make them yourself and record the reasoning in the pull request.
- Review conversations. An agent may draft comments, but a person approves each one before it's posted and answers questions in their own words.
- Secrets and private data. Never put them in a prompt.

Agents working here:

- Push, open pull requests and post comments only on the contributor's go-ahead. Never merge.
- Keep to the task, and ask when a requirement is unclear.

Credit AI wherever it was used:

- A commit ends with a `Co-Authored-By: Claude <model> <noreply@anthropic.com>` trailer for each model that wrote it.
- A pull request description has one line naming the model and effort, such as `AI was used: Claude Opus 5.5 at high effort.` Name each if more than one worked on it.
- Model and effort change between sessions. Take them from the session that did the work, never from an earlier commit or pull request.
- No "Generated with" footer.
