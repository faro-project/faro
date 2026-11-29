# Contributing to Faro

Thank you for helping. Faro is a monitoring tool that people trust with their privacy, so every change is reviewed against a short list of guarantees it must never weaken.

Everyone who takes part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Before you start

- **Read the design first.** [ARCHITECTURE.md](docs/ARCHITECTURE.md) explains what Faro does and why. [STATUS.md](docs/STATUS.md) says which parts are built. [DEVELOPMENT.md](docs/DEVELOPMENT.md) covers building, testing and the crate map.
- **Know the invariants.** [DEVELOPMENT.md, "Invariants every change must keep"](docs/DEVELOPMENT.md#invariants-every-change-must-keep) lists the seven rules reviewers check on every pull request. In short:
  1. No unblurred image leaves memory.
  2. The instance only sees ciphertext and header metadata.
  3. Devices encrypt only to keys the member endorsed.
  4. Tamper alerts can't be silenced (they can only be moved to the digest).
  5. Clients trust the project's signatures for updates, never the instance.
  6. Disabling or deleting an account is never silent.
  7. Groups never grant access or activate an alliance.

  The linked section has the full wording and the code that enforces each one.
- **For anything large, open an issue first,** so we can agree on the approach before you spend time on it.
- **Security problems:** don't open a public issue. Follow [SECURITY.md](SECURITY.md).

## Making a change

1. Work on a branch and keep each pull request to one change. Open it against `main`, unless a maintainer has asked for a release or integration branch.
2. Run the checks CI runs:

   ```sh
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo deny check
   ```

   For changes in `web/`, also run `npm run lint`, `npm run check` and `npm test` there (`npm ci` first). DEVELOPMENT.md lists what each part needs to build, including the iPhone and Android apps, which are built with Xcode and Gradle.
3. Update the documentation your change makes wrong: the guides, ARCHITECTURE.md, PROTOCOL.md or DEVELOPMENT.md. A change to what members, allies or operators see also changes the guide that describes it.
4. Add a test that fails without your change wherever that is practical.
5. Explain in the pull request what changed and why, and how you tested it. Say what you couldn't test, such as anything that needs a real Mac, PC or iPhone.

Issues and pull requests have templates; the pull request template asks the questions above.

## Licence and the CLA

The licence position is stated in one place, the [License section of the README](README.md#license): Faro is under the [GNU AGPL, version 3 or later](LICENSE), and contributions come in under the [Contributor License Agreement](CLA.md). What that means for you as a contributor:

- **You keep the copyright** in your contribution.
- **You grant the maintainer a licence** to use it, including under terms other than the AGPL, for example an app-store build (app-store terms conflict with the GPL family) or a commercial edition.
- **The maintainer promises** that every contribution stays publicly available under the AGPL or another open-source licence.
- **You confirm** that you have the right to contribute it: it is your own work, or you have permission, and you have reviewed any part an AI tool wrote.

Before your first pull request can be merged, you sign the CLA by posting this comment on it, exactly (a bot asks you to, and records it):

> I have read the Faro CLA Document and I hereby sign the CLA

Third-party code, models and data you add must be under a permissive licence (Apache-2.0, MIT, BSD and similar; see [ARCHITECTURE.md §11](docs/ARCHITECTURE.md#11-licensing)). `cargo deny check` enforces this for Rust dependencies.

The "Faro" name and logo aren't covered by the licence; see [assets/brand](assets/brand/README.md).
