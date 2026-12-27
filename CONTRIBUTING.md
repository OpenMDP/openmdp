# Contributing

- **The specification decides.** If the code and `spec/` disagree, the code is wrong, or the specification needs its own change first. Please open an issue before changing how the protocol behaves.
- **Report security problems privately.** See [SECURITY.md](SECURITY.md).
- **Keep changes small**, with a test that fails without the change.

Before a pull request, in `ref/mdp`:

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

Run the same two commands in `ref/mdp-messages` or `ref/mdp-ffi` if you change them, and `npm ci`, `npm run build`, `npm run types` and `npm test` in `packages/node`. A change in one can break those that build on it: `ref/mdp`, then `ref/mdp-messages`, `ref/mdp-ffi`, and `packages/node` with the React Native package.

Some tests need two IPv4 addresses or a particular system. They print `skipped:` or `not run:` and still count as passed, so use `python .github/scripts/run_tests.py all` from the top folder to list them. The CI fails on a skip that `.github/allowed-skips.txt` does not name.

If you change a file in `tests/vectors/`, run its generator with `--write`. The generators must stay independent of the Rust code.

Comments such as "review C23" or "QA 07" point to internal review notes, and `core-api.md` and `architecture.md` to internal design notes. They are not in this repository; the comment itself gives the reason.

Unless you say otherwise, any contribution you submit is licensed under MIT or Apache 2.0, as the project is, without additional terms.
