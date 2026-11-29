## What changed and why

<!-- One change per pull request. Link the issue: "Closes #123" or "Part of #123". -->

## How you tested it

<!-- Commands you ran, and anything you could not test (for example on a real Mac, PC or iPhone). -->

## Checklist

- [ ] `cargo fmt --all`, `cargo clippy` and the tests for the crates I changed pass. In `web/`: `npm run check`, `npm test` and `npm run lint` pass.
- [ ] I kept the [invariants](https://github.com/faro-project/faro/blob/main/docs/DEVELOPMENT.md#invariants-every-change-must-keep), or this change says why one has to move.
- [ ] I updated the documentation this change makes wrong (the guides, ARCHITECTURE, PROTOCOL, DEVELOPMENT, STATUS).
- [ ] I added a test that fails without this change, or I say why that isn't practical.
- [ ] This contains no real person's data, no real instance's reports and no secret.
- [ ] I have signed the [CLA](https://github.com/faro-project/faro/blob/main/CLA.md) (the bot asks on a first pull request).

## Needs the maintainer's decision

<!-- Product behaviour, protocol or signed-format changes, security trade-offs. Leave empty if none. -->
