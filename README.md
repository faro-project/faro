<p align="center">
  <img src="assets/brand/faro-wordmark.svg" alt="Faro" width="360">
</p>

<p align="center"><strong>Free, open-source, self-hosted screen accountability.</strong></p>

Faro is an accountability tool, not a surveillance tool. A person chooses to install it on their own computer and invites people they trust (their **allies**). Faro detects explicit content **on the device** and sends allies an **end-to-end-encrypted** report: a summary, a timeline and heavily blurred thumbnails. Allies are also told when monitoring stops or is tampered with.

There is no central Faro service. A church, a college, a small group or one person runs their own **Faro instance**. The instance operator can't read anyone's reports, with one limit: members and allies use the instance's web app, so they trust its operator not to change that page ([ARCHITECTURE.md §5.3](docs/ARCHITECTURE.md#53-trusting-the-instance-operator)).

> **Status: closed beta, in preparation (0.9.0-beta.1).** The instance, the web app and the Mac, Windows and iPhone clients are built, for a few pilot instances to try first. **No release is published yet:** the project has no signed release and no update root of trust, and no signed Windows installer. Before the first release, the [releases page](https://github.com/faro-project/faro/releases) may have unsigned development builds for people who agreed to test ([BETA.md](docs/BETA.md#if-you-were-given-a-test-build)). The Android app is still being built. [STATUS.md](docs/STATUS.md) says what is built, what is partly built and what is only planned, dated.

## How it's private by construction

- **No unblurred image is ever stored, by anyone,** including the member's own device. Frames exist only in memory long enough to classify and blur, and are then zeroized.
- **The instance is an encrypted mailbox.** It stores ciphertext plus the minimal metadata it needs for routing, liveness and notification timing. It never runs ML or decrypts anything.
- **Members control the keys.** Devices only encrypt to ally keys signed by the member, so neither the operator nor an attacker who breaks into the server can add an eavesdropper. The member approves each ally after checking that the key is really theirs: through a private link the member sends themself, which the operator must not see, or by comparing a safety code.
- **Tamper-evident, not tamper-proof.** Every event is signed and hash-chained. Allies are told when monitoring stops, gets tampered with, or has events removed, or at least see the computer stop checking in. Someone with administrator rights on their own computer can still switch Faro off.
- **Updates are signed by the project,** not the instance, so a compromised instance can't push code to clients. The signing and checking code is built, but the project's root key hasn't been created and no release is published, so no client has been updated this way yet ([STATUS.md](docs/STATUS.md)).

## Documentation

**Using Faro**

- [Closed beta](docs/BETA.md): for the pilot instances and the people they enroll: what the beta is, setting up, the alerts to expect, reporting problems and leaving.
- [Adding your Mac, Windows PC or iPhone](docs/MEMBER-GUIDE.md): a plain-language guide for members, from the enrollment link to approving the computer or phone, and to leaving.
- [Ally guide](docs/ALLY-GUIDE.md): a plain-language guide for allies, from accepting an invitation to having the conversation.
- [Self-hosting](docs/SELF-HOSTING.md): running a Faro instance, for operators.
- For operators: a [privacy notice template](docs/operators/PRIVACY-NOTICE.md) and [what to do about apparently illegal material](docs/operators/ILLEGAL-MATERIAL.md).

**How it works**

- [Architecture](docs/ARCHITECTURE.md): the full design, threat model and roadmap.
- [Status](docs/STATUS.md): what is built, partly built and only planned, dated. Read it alongside the architecture.
- [Wire protocol](docs/PROTOCOL.md): byte-level signing, hashing and encryption formats.
- [Groups](docs/GROUPS.md): groups, proposals, reach outs and check-ins.
- [Blocking websites](docs/BLOCKING.md): member-chosen site blocking, built on the Mac and Windows clients and in beta, with an unblock delay and alerts to allies. Android and the iPhone joining the shared list are still to come.
- [Platform parity](docs/PARITY.md): the target for every platform, feature by feature, and the work to get there. A plan, not a record of what is built.
- [Linux client](docs/LINUX.md): the design for Faro on Linux, and which parts of it are written. The monitoring is, for X11, GNOME, KDE and (best effort) sway, and so are the packages; it has run only on desktops without a screen, never on one a person uses. Website blocking and Faro's own windows are not written, and no package is released: there are only development builds for testers.
- [iOS client](docs/IOS.md): the iPhone client, which blocks rather than watches, and what it can and can't do.
- [Android client](docs/ANDROID.md) and [its README](apps/android/README.md): the design and build notes for the Android app, which isn't published.
- [Faro Ally](docs/ALLY-APP.md): an app for allies (Mac, Windows, Linux, iPhone and Android), so that reading reports doesn't depend on code the instance serves. In development and not released; [the plan](docs/ALLY-APP-PLAN.md) says what is built.

**Working on Faro**

- [Contributing](CONTRIBUTING.md): how to build, test and send a change, and the licence your change falls under.
- [Development](docs/DEVELOPMENT.md): building, testing, crate map and the invariants every change must keep.
- [Key ceremony](docs/KEY-CEREMONY.md): the maintainer's runbook for creating and rotating the update signing keys.
- [Security policy](SECURITY.md): how to report a vulnerability, and what's in scope.
- [Code of conduct](CODE_OF_CONDUCT.md) and [changelog](CHANGELOG.md).

## Repository layout

```
crates/        Rust crates: faro-proto, faro-crypto, faro-core, faro-client, faro-detect, faro-dnsfilter,
               faro-ipc, faro-update, faro-platform (+ -macos, -windows), faro-service, faro-agent,
               faro-mobile (iPhone) and faro-android
server/        faro-server, the self-hosted instance
web/           the web app (SvelteKit) that every instance serves
apps/          the iPhone app (apps/ios), the Android app (apps/android) and Faro Ally (apps/ally, in development)
relay/         the push relay (faro-push-relay) that the project runs; a test one is up, for Android only
deploy/        the Dockerfile, Docker Compose file, systemd unit and example settings for an instance
installers/    the Mac package and the Windows MSI
release/       the scripts that build and sign a release
docs/          guides, architecture, protocol and development docs
assets/        brand assets (logo, colours)
```

## License

This section is where the project states its licence. Other documents point here.

Copyright © 2026 Isaiah Zimmerman.

Faro is free software under the [GNU Affero General Public License, version 3 or later](LICENSE) (AGPL-3.0-or-later). You may use, study, modify and share it. If you distribute a modified version, or run one that people use over a network (a modified `faro-server`, for example), you must offer those people its source under the same licence. Running an unmodified Faro instance asks nothing extra of you.

Everything in this repository is under that licence: the clients, the server, the web app, the installers and the tooling. Third-party code, models and data that Faro includes must be under permissive licences, so that every edition of Faro can carry them ([ARCHITECTURE.md §11](docs/ARCHITECTURE.md#11-licensing)).

Contributions are accepted under the [Contributor License Agreement](CLA.md). Contributors keep their copyright and grant the maintainer a licence that also allows distributing Faro under other terms (for example an app-store build or a commercial edition). In return, the CLA promises that every contribution stays publicly available under the AGPL or another open-source licence. See [CONTRIBUTING.md](CONTRIBUTING.md).

The "Faro" name and logo are not covered by the licence and are reserved for official, project-signed builds (see [ARCHITECTURE.md §11](docs/ARCHITECTURE.md#11-licensing) and [assets/brand](assets/brand/README.md)). Forks are welcome under their own name.

Faro is built on open-source software by others. The licences and copyright notices of everything it ships with are generated at build time and travel with it ([how](docs/DEVELOPMENT.md#third-party-notices)):

- **On a Mac:** `/Library/Faro/notices/`, `third-party.txt` for the Rust crates, next to the image model's, the domain list's (`domains.txt`) and ONNX Runtime's notices.
- **On Windows:** the MSI installs them in `C:\Program Files\Faro\notices`.
- **The server image:** `/usr/share/faro/notices/`, `third-party.txt` for the Rust crates in `faro-server` and `third-party-web.txt` for the web app's npm packages.
- **The server binaries:** `faro-server-<version>-linux-<arch>-third-party.txt`, next to each binary in the release.
- **The web app:** the **Licences** page (`/licenses`, linked from every page's footer) of any instance.
