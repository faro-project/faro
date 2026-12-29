# The Faro closed beta

**Who this is for:** the people taking part in Faro's closed beta. That means the operators of the two or three pilot instances (one person running Faro for themselves, a church and a college) and the members and allies they enroll.

This guide covers what is different about the beta, and what to expect from it. For the step-by-step instructions it links to the other guides:

- [Self-hosting Faro](SELF-HOSTING.md), for operators: setting up, email, backups, upgrading.
- [Adding your Mac, Windows PC or iPhone to Faro](MEMBER-GUIDE.md), for members: enrolling a computer or phone, checking that Faro works, problem reports.
- [A guide for allies](ALLY-GUIDE.md), for allies: accepting an invitation, reading alerts, having the conversation.
- [Developing Faro](DEVELOPMENT.md), for anyone who wants the technical detail behind this guide.

*Checked against the code on 2026-11-29, for `0.1.1-beta.1`. Nothing is published yet: there is no signed release, so the download and update steps below describe how it will work.*

Notes in the form **[TO FILL IN: …]** mark things the Faro project still has to fill in or confirm. Until a note is resolved, don't rely on that part.

## Contents

1. [What the beta is](#1-what-the-beta-is)
2. [For operators](#2-for-operators)
3. [For members](#3-for-members)
4. [Known limitations and false alarms](#4-known-limitations-and-false-alarms)
5. [Reporting problems](#5-reporting-problems)
6. [Leaving the beta](#6-leaving-the-beta)

---

## 1. What the beta is

Which platforms can you use today?

- **Mac: available now.** The Mac package runs on Apple Silicon and Intel Macs with macOS 13 or later. The installer accepts macOS 13.0, but nobody has tried Faro on 13.0 to 13.2, and the library that runs the image checks (ONNX Runtime) is built for macOS 13.3. [TO FILL IN: confirm the minimum macOS for the beta.]
- **Windows: not yet.** The Windows client is built, but no installer is published until the project has chosen a company to sign it, and an unsigned one is not safe to use on anyone ([3.1](#31-download-only-the-signed-package)). When it is published, it is a Windows installer file (an MSI) for Windows 10 22H2 (build 19045) and Windows 11, on 64-bit (x64) PCs. Windows on ARM comes later.
- **iPhone: not yet.** The app is built (it is in the repository and passes its tests) to be installed through Apple's TestFlight, but that needs Apple's approval for each part of the app first, and some things about iPhones haven't been checked on real phones ([3.9](#39-on-an-iphone), [4.6](#46-on-an-iphone)). It blocks rather than watches.
- **Linux: not yet.** No package is released, only test builds for a few testers. The app's monitoring is built and has never run on a desktop that a person uses ([A Linux test build](#a-linux-test-build)).
- **Android: not in this beta.** The app is still being built and no package is published. Nothing about Android below applies yet.
- **Website blocking is new in this beta.** On a Mac, and on Windows once its installer is published, a member can block websites for themselves from the web app ([the member guide](MEMBER-GUIDE.md#blocking-websites)). It is built and is being tested first on real computers, so expect rough edges ([4.4](#44-not-yet-tested-on-real-macs), [4.5](#45-on-windows)). Blocking on Android and the iPhone's sharing the same list are not built yet.

Also in this beta:

- **One version: `0.9.0-beta.1`.** The Mac app, the Windows client and the server have the same version number. The iPhone app carries the version without the suffix, `0.9.0`.
- **The `beta` update channel.** Members' computers get updates through their instance, and the instance offers one channel. A `0.9.0-beta.1` release goes to `beta` only. `stable` gets nothing until `0.9.0`, so every pilot instance must choose **Beta** ([2.2](#22-choose-the-beta-update-channel)).
- **Small on purpose.** A few instances and the people they invite, so problems are found while they are easy to fix. Expect some false alarms ([section 4](#4-known-limitations-and-false-alarms)), and please report what goes wrong ([section 5](#5-reporting-problems)).

### What works

The Windows items below describe the client as built. No Windows package is published yet, so nothing on Windows can be installed in this beta.

- **The instance** (`faro-server`), with its web app: setup, sign-in by emailed link, the admin console, and the member and ally pages. SQLite only: Postgres is experimental and not supported in the beta ([SELF-HOSTING.md](SELF-HOSTING.md)).
- **Groups, reach outs and check-ins.** Members and allies can join groups, propose alliances, reach out when they're struggling, and write check-ins ([the member guide](MEMBER-GUIDE.md#groups), [the ally guide](ALLY-GUIDE.md#10-groups)). A group shows nothing about anyone's computer unless that person chooses.
- **The Mac app**, one package with two parts: the Faro service, which checks the screen, and **Faro Agent**, the Faro icon in the menu bar. Members enroll from the web app's **Open in Faro** button or the menu's **Enroll this computer…**, with an administrator of the Mac approving in macOS's own password dialog. The service refuses an agent that isn't running with the hardened runtime when the package sets a signing requirement, as the signed package does.
- **The Windows client**, one MSI with two parts: the **Faro Service** (`FaroService`), which checks the screen, and **Faro Agent**, the tray icon in the notification area. Members enroll from the link in the web app, or **Enroll this computer…** in the tray menu. An administrator approves through the Windows UAC prompt and then a second box, **Faro: allow enrollment?**. The service starts by itself and is restarted by Windows after a failure.
- **Image checks**, with Yahoo's OpenNSFW model, which the Mac package and the Windows installer both include.
- **Website categories (adult and gambling sites).** The package includes the list, so this works from the moment Faro is installed, even before the Mac has reached the update channel. The update channel can replace the list with a newer one without a new version of the app. The list's sources and their credits are in `/Library/Faro/notices/domains.txt`. On a Mac, Faro can only tell which website is open with the Accessibility permission, in Safari, Chrome, Edge, Brave, Arc, Firefox, LibreWolf, Waterfox or Zen ([3.5](#35-screen-recording-and-accessibility)). On Windows it reads the address bar in Edge, Chrome, Brave, Firefox, LibreWolf, Waterfox, Zen and Floorp, and needs no permission.
- **Tamper alerts**, including "Screen Recording is off", a window hidden from Faro, and Faro not seeing the screen ([section 4](#4-known-limitations-and-false-alarms)). On Windows: a stopped service, a killed agent, a changed clock, or Faro's files made writable by a non-administrator ([4.5](#45-on-windows)).
- **The status menu** in the Faro icon (the tray icon on Windows): what Faro is doing and what to do about it, **Report a problem…** and **About Faro…** ([the member guide's table](MEMBER-GUIDE.md#checking-that-faro-is-working)).
- **`sudo /Library/Faro/bin/faro-service status`** (and `--json`), which shows whether monitoring is working, and **`faro-service diagnose`**, which makes a problem report ([section 5](#5-reporting-problems)).
- **On Windows,** run `& "C:\Program Files\Faro\faro-service.exe" status` in a terminal opened as administrator (in Command Prompt, leave out the leading `& `). A problem report is made the same way, with `diagnose` ([section 5](#5-reporting-problems)).
- **Logs** in `/Library/Logs/Faro/faro-service.log` (any administrator of the Mac can read it) and `~/Library/Logs/Faro/faro-agent.log` for each account ([Faro's logs](MEMBER-GUIDE.md#faros-logs)).
- **Logs on Windows:** `C:\ProgramData\Faro\logs\faro-service.log` (Administrators can read it) and `%LOCALAPPDATA%\Faro\Logs\faro-agent.log` for each account. A log file is replaced by a new one when it reaches about 5 megabytes, and 3 old files are kept.
- **Signed updates** for the Mac app, the image model and the website list, through the instance ([2.3](#23-updates-for-members-computers)). On Windows, the service checks the project-signed update metadata first, as on a Mac, and then installs the signed installer file (MSI) after checking its publisher's signature (Windows calls this Authenticode) and that its version is the expected, newer one.
- **Licences.** The notices for the software Faro is built from are in `/Library/Faro/notices/` on the Mac (**About Faro…** has a button that opens the folder), and on the **Licences** page (`/licenses`) of every instance's web app.
- **Admin changes are never silent.** Disabling or re-enabling an account is in the admin log and is emailed to the other admins, and the person and their allies are always told.

### What isn't built yet

- **Linux.** No package is released. The app's monitoring is written and was only run on desktops without a screen; blocking, the icon and the sign-in notice aren't written. A few testers may be given a build ([A Linux test build](#a-linux-test-build)).
- **Windows on ARM.** Only x64 is supported for now.
- **Signed Windows packages.** No Windows release is published until a signing provider is chosen. Until then there are only unsigned development builds, which are not safe to use on anyone.
- **Passkey sign-in.** Everyone signs in with an emailed link. A passkey can open your keys in a browser, but it doesn't sign you in ([the member guide](MEMBER-GUIDE.md#ways-to-open-your-keys)).
- **Web Push and phone notifications.** Alerts come by email only.
- **S3 storage.** Encrypted attachments are kept on the instance's own disk.
- **The browser extension.** Faro reads the website from the browser's address bar instead: through the Mac's Accessibility permission, and, on Windows, through Windows' accessibility features (called UI Automation). Neither can tell a private window from an ordinary one.
- **Pausing.** There is no way for a member to pause monitoring yet: neither the web app nor the menu has one. The service would end any pause by itself after 24 hours, and a restart ends it.
- **A member's own settings.** How often Faro checks, which flags are urgent and whether the report lists apps and sites can't be changed from a page or menu: they are in a protected file an administrator edits, announced to allies when they change.
- **A note on a flag.** A member can't add a note to a flagged moment yet.
- **An allowlist for apps that hide their windows.** Every third-party app that does it is reported by name ([4.3](#43-a-window-was-hidden-from-faro)).
- **A desktop app for allies.** Allies read their alerts in the instance's web app.
- **Sending a problem report from the menu.** **Report a problem…** explains how to make one in Terminal and copies the command; it doesn't make or send the report itself.
- **Android.** The app is still being built and has no installable package ([ANDROID.md](ANDROID.md)). Its website blocking is not built either.
- **An iPhone on the shared block list.** The iPhone keeps its own choices until the shared list is built ([BLOCKING.md §15](BLOCKING.md#15-rollout)).
- **Hiding the icon.** On macOS 26 and later, the member can switch off the Faro icon in the menu bar (System Settings → Menu Bar) and Faro doesn't notice. On Windows, hiding the tray icon in the notification area's overflow isn't noticed either. Monitoring keeps running. The icon is for people who use the computer, not a tamper signal.

### If you were given a test build

Before the first signed release, the Faro project gives a few people a **development build** to test. Its name ends in `-dev.pkg` on a Mac, `-dev-x64.msi` on Windows, `-android-debug.apk` on Android, or `-dev-amd64.deb`, `-dev-x86_64.rpm` or `-dev-x86_64.pkg.tar.zst` on Linux. It comes from the maintainer directly, or from a pre-release called "development builds for testers" on the project's own [releases page](https://github.com/faro-project/faro/releases), and from nowhere else. Install one only if you agreed to test and your instance invited you. What is different about it:

- **It is for trying Faro out, not for relying on it.** A program on the computer can stand in for Faro and hide what is on the screen. Tell your allies it is a test build, so they don't treat its reports as they would a release's.
- **It doesn't update itself.** The maintainer tells you when there is a new build, and you install it by hand.
- **On a Mac, every new build asks for Screen Recording again.** Your allies get "Screen Recording is off" until you allow it ([4.1](#41-alerts-you-may-see-while-a-member-is-setting-up)). macOS may also refuse to open the package because it is unsigned: an administrator allows it in System Settings → Privacy & Security.
- **On Android, uninstall Faro before you install a new build,** then enroll the phone again. Android won't install one test build over another.
- **When the first signed release exists, the test build goes.** Uninstall it ([3.8](#38-uninstalling)), install the signed package ([3.1](#31-download-only-the-signed-package)) and enroll again.

Nothing else in this guide changes. Where it says to install only a signed package, a test build from the project is the one exception, and only until there is a signed release.

### A Linux test build

No package for Linux is released. A test build is a `.deb`, `.rpm` or `.pkg.tar.zst` file. The maintainer gives it to a tester directly, or it is in a pre-release "development builds for testers", whose notes then list it under **Linux**. Before that, the maintainer may send you a **tester's kit**, which monitors nothing: it is a set of small programs with a script that asks you to lock the screen, unplug a monitor and so on, and writes down what your desktop did. Everything in "If you were given a test build" above holds, and:

- **It has never run on a desktop that a person uses.** You would be the first. It ran on desktops without a screen, in tests ([LINUX.md §19](LINUX.md#19-phases-and-tasks)). Don't use it on a computer you can't do without.
- **The kit comes first.** It is an archive called `faro-tester-kit-…-x86_64.tar.gz`; unpack it and follow its `README.txt`. It takes about 15 minutes for each desktop. It sends nothing: you read `~/faro-results.txt` and pass it on yourself. It holds no picture, window title, website or name of yours, but it does name the apps that were in front.
- **It isn't signed,** and it can't update itself: the package key in it is made for that build alone and thrown away. Compare the file's checksum with the one in the pre-release's `SHA256SUMS`, or ask the maintainer for it.
- **How to install, enroll and uninstall Faro itself** is in [the member guide](MEMBER-GUIDE.md#on-linux). You enroll in a terminal.
- **What is missing:** the Faro icon, the notice at sign-in, website blocking, and a window for enrolling. So tell the other people who use the computer.
- **The image check may be missing.** A build made without the model judges the screen by app names, window titles and websites alone. `sudo faro-service status` then says **Image model: none**.
- **Alerts to expect:** "Faro couldn't see the screen" if you take long to answer GNOME's question, "Screen sharing is off" if you answer no, and "Faro can't see one of the monitors" if you leave a screen out ([the ally guide](ALLY-GUIDE.md#14-if-the-member-uses-linux) has them all). Tell your allies that you are testing.

---

## 2. For operators

### 2.1 Set up or upgrade the instance

**Since `0.4.0-beta.1`, Faro starts on a new, empty database.** There is no upgrade from a version before that (`0.9.0-beta.1` upgrades a `0.4.0-beta.1`, `0.5.0-beta.1`, `0.6.0-beta.1`, `0.6.1-beta.1` or `0.7.0-beta.1` database by itself; none was published), so a pilot instance that already has accounts starts again: everyone makes an account and keys again, enrolls their computers and phones again, and compares safety codes again. A server started on an old database that still has accounts refuses to start and says why. Keep the old database file until you are sure you don't need it. [SELF-HOSTING.md, section 10](SELF-HOSTING.md#10-upgrading) has the steps.

Follow [SELF-HOSTING.md](SELF-HOSTING.md): what you need, the three ways to host it, the first admin account, email, `doctor`, backups and upgrading. Everything there applies to the beta.

**Get the `0.9.0-beta.1` server.** [TO FILL IN: how pilot operators get the `0.9.0-beta.1` server. A release tags the container image `ghcr.io/faro-project/faro-server:0.9.0-beta.1`, and the GitHub Release has the `faro-server` binaries. The repository is public, but the container package `ghcr.io/faro-project/faro-server` still refuses anonymous pulls: until that changes, log in to ghcr.io or build from source ([SELF-HOSTING.md, Path B](SELF-HOSTING.md#4-path-b-a-raspberry-pi)).] Until a release exists, the development image `:main` from SELF-HOSTING.md is the latest code, which can be broken.

**Before every upgrade, make a backup** and copy it off the server ([section 9](SELF-HOSTING.md#9-backups-and-restore) and [section 10](SELF-HOSTING.md#10-upgrading) of SELF-HOSTING.md). Database changes only go forward: the only way back to an older version is restoring the backup you made before upgrading. (`0.4.0-beta.1` is the exception: it doesn't change an older database, so see section 2.1 above.) Keep a copy of `faro.env` too, which isn't in the backup.

### 2.2 Choose the beta update channel

On the admin console's **Settings** page, under **Software updates**, choose **Beta** and save. (If that section says the server isn't passing on updates yet, set up the mirror first: [2.3](#23-updates-for-members-computers).) You can also set `FARO_UPDATES_CHANNEL=beta` in `faro.env`, or `channel = "beta"` in the `[updates]` section of `faro.toml`. A choice saved on the Settings page wins over the file.

On **Stable**, the default, members' computers on `0.9.0-beta.1` get no updates at all until `0.9.0` exists. **One release behind** has nothing to offer either.

### 2.3 Updates for members' computers

Members' computers get updates only through your instance, and only if its update mirror is on. It needs two settings ([Updates for members' computers](SELF-HOSTING.md#updates-for-members-computers)):

```sh
FARO_UPDATES_ROOT=/usr/share/faro/update-root.json   # the project's root of trust
FARO_UPDATES_UPSTREAM=https://updates.faro-project.org/   # updates.upstream in faro.toml
```

- The official image includes `update-root.json` once the project has made it (the key ceremony). An instance without the image downloads the file and points `FARO_UPDATES_ROOT` at it.
- Check your copy with `shasum -a 256 update-root.json` and compare it with **[TO FILL IN: the SHA-256 of `update-root.json` for `0.9.0-beta.1`]**.
- [TO FILL IN: confirm when `https://updates.faro-project.org/` serves `0.9.0-beta.1`. Until the first real release, nothing is published there, and the mirror has nothing to fetch.]

Your instance can't change an update: every computer checks the project's signature itself. A Mac checks your instance for updates about every 6 hours, and a Windows PC checks on the same schedule. If your instance offers nothing for a week, the computer's menu says its update check is failing (allies aren't told). On Windows, the project-signed update metadata is checked first, as on a Mac, and then the installer's publisher signature and version.

### 2.4 What to watch in `faro-server doctor`

Run `faro-server doctor` after setting up, after every upgrade and whenever something seems wrong ([section 8](SELF-HOSTING.md#8-checking-your-instance-faro-server-doctor) of SELF-HOSTING.md). It only reads, never changes anything, and its output contains no secrets. For the beta, look at these lines:

| Line | What you want | If it says something else |
|---|---|---|
| `updates` | `[OK  ]` `release metadata version …` | `off: clients get no updates through this instance`: set the two settings in [2.3](#23-updates-for-members-computers). `no release mirrored yet`: the mirror hasn't fetched a release; check the upstream address and the log. `… has expired`: the latest refreshes failed, so Macs take no update until the next good one. |
| `smtp` | `[OK  ]` | Fix email first ([section 7](SELF-HOSTING.md#7-email-smtp) of SELF-HOSTING.md). Without email, nobody can sign in, allies get no alerts, and account deletions wait. |
| `deletions` | `no account deletions pending` | A `WARN` means a deletion has waited more than a week past its 7-day hold, almost always because email isn't getting through. |
| `database` | `sqlite reachable, schema up to date` | A `postgres` `WARN` line means you're on Postgres, which the beta doesn't support. |
| `workers` | every background worker `ok` | `FAIL` means a worker has stopped, or the server stopped ticking (a crash): read the log. `WARN` means a worker's last passes failed. |
| `tls` | built-in HTTPS, or `--behind-proxy` | `FAIL` although you run behind a proxy: run `doctor --behind-proxy` ([Behind a reverse proxy](SELF-HOSTING.md#behind-a-reverse-proxy)). |
| `disk` | plenty free | Make room before the next backup. |
| `backups` | (always the same) | `doctor` can't see your backups. Make sure the nightly backup runs and the copies leave the server. |

`doctor` doesn't show the update channel: check it on the **Settings** page. `faro-server updates status` shows when the instance last checked for a release and which files it holds.

### 2.5 Before you invite members

- **Read what you can and can't see** ([section 11](SELF-HOSTING.md#11-what-you-as-the-operator-can-and-cannot-see) of SELF-HOSTING.md), publish your own privacy notice ([template](operators/PRIVACY-NOTICE.md)), and read [what to do about apparently illegal material](operators/ILLEGAL-MATERIAL.md). Give that guide to your allies before anything happens.
- **Only people who choose Faro for themselves.** Don't enroll minors. Faro monitors **every account** on a Mac, including ones added later and the guest account. On Windows, it monitors every signed-in session of every account, including Remote Desktop. Everyone who logs in is told. So only install it on a member's own computer, never on a shared computer such as a lab or office Mac or PC that other people use without having chosen Faro.
- **Send your members and allies this guide,** especially [section 4](#4-known-limitations-and-false-alarms), so allies aren't alarmed by the alerts that setting up causes.
- **Make a second admin** ([More than one admin](SELF-HOSTING.md#more-than-one-admin)), so the instance doesn't depend on one person's email.
- **If a proxy sits in front of Faro,** set it up as [Behind a reverse proxy](SELF-HOSTING.md#behind-a-reverse-proxy) says, or every member shares one rate limit.
- **Warn people before you restore a backup.** Every computer that uploaded since the backup raises an urgent chain-gap alert ([section 9 of SELF-HOSTING.md](SELF-HOSTING.md#9-backups-and-restore)).
- **If someone tells you they were pressured to use Faro,** believe them, and talk to them privately. Show them the exits that need no administrator password: **Computers → Remove…** (the computer stops reporting at once) and **Settings → Delete your account** ([If this wasn't your choice](#310-if-this-wasnt-your-choice)). Be honest about what you can't do: you can't make an exit quiet (their allies are always told), you can't stop monitoring on the computer yourself (disabling an account stops sign-in, not monitoring), and an account you delete is still held for 7 days. Don't pressure them to stay, and don't tell the allies more than Faro already does.

---

## 3. For members

The order that works best:

1. Accept the invitation to your instance and set up your keys ([3.3](#33-your-account-your-keys-and-your-allies)).
2. Invite your allies and approve them. Then they see everything from the start, including the alerts setting up causes, and they know what to expect ([section 4](#4-known-limitations-and-false-alarms)). (The web app's Home checklist lists keys, then the computer, then an ally. That differs from this order on purpose: it lists what Faro needs to start, while this order is best for your allies.)
3. Download and install Faro ([3.1](#31-download-only-the-signed-package), [3.2](#32-install-it)).
4. Enroll the computer ([3.4](#34-enroll-the-computer)) and grant the permissions straight away ([3.5](#35-screen-recording-and-accessibility)).
5. Check that Faro is working ([3.6](#36-check-that-it-works)).

### 3.1 Download: only the signed package

Download Faro from **[TO FILL IN: download link for 0.9.0-beta.1]**.

**Only install a signed, notarized package from that link.** The Faro project also makes unsigned test packages for its own testing (their names end in `-dev.pkg`). They are not safe to use on anyone: an unsigned package's service accepts any program running in a logged-in account as its agent. (The signed package's service accepts only the signed agent, and refuses one that isn't running with the hardened runtime.) If someone sends you a Faro package any other way, don't install it. The one exception, until there is a signed release, is a test build from the project that you agreed to test ([If you were given a test build](#if-you-were-given-a-test-build)).

To check the package before you open it, run in Terminal (with the real file name):

```sh
pkgutil --check-signature ~/Downloads/Faro-0.9.0-beta.1.pkg
```

It must say the package is signed with a **Developer ID Installer** certificate and is **notarized** by Apple, and name **[TO FILL IN: the Developer ID name and Team ID pilots should see]**. If it says `no signature`, delete the file. The package's name has no `-dev` in it.

**On Windows,** the installer will be `Faro-0.9.0-beta.1-x64.msi`. No Windows package is published yet, because the company that will sign it isn't chosen, so there is no Windows link for the beta. Don't install an unsigned build. To check the signature once there is a package, right-click the file, choose **Properties**, then **Digital Signatures**. [TO FILL IN: the publisher name to expect, which depends on the signing provider.]

### 3.2 Install it

Double-click the package and follow the installer. Faro installs for the whole Mac, so macOS asks for an administrator name and password. The installer's first page says what Faro does: read it, especially the part about every account being monitored. If the guest account is on, turn it off first (System Settings → Users & Groups).

After installing, the Faro icon is in the menu bar and its menu says **Status: Not enrolled**. Faro monitors nothing until you enroll the computer.

On Windows, the MSI installs Faro to `C:\Program Files\Faro` for the whole computer, so Windows asks for an administrator. The Faro Service starts by itself. The tray icon is in the notification area, and its menu also says **Status: Not enrolled**.

### 3.3 Your account, your keys and your allies

1. **Accept the invitation.** Your operator invites you by email. Open the link and sign in: Faro emails you a sign-in link (there is no password). The link opens a page with a **Sign in** button: click it.
2. **Set up your keys.** On the web app's Home page, choose **Set up keys**. (The **Your keys** page is also at `/keys`, and it is shown in **Settings**.) Choose a passphrase and click **Make my keys**, or, on a device with a fingerprint or face check in the Faro Ally app or a passkey in a browser, leave the passphrase out. Then save the recovery code the page shows once; it always opens your keys. Faro signs your first recipient list (the list of allies your computers send reports to) by itself later, when you approve your first computer with your keys unlocked. Read [If you lose your keys](MEMBER-GUIDE.md#if-you-lose-your-keys) now: your recovery code is the one thing you must keep, and replacing lost keys costs your allies' links.
3. **Invite your allies** on the **Allies** page: type their email address, leave **I'll send the link myself** chosen, and click **Make the link**. Send that private link in a text or a messenger, or let them scan the QR code, but don't email it. Or choose **Email it for me** and Faro emails them. Each invitation works for 7 days ([Inviting an ally](MEMBER-GUIDE.md#inviting-an-ally)). Send them the [ally guide](ALLY-GUIDE.md).
4. **Approve each ally** on the **Allies** page once they have accepted. If they used your private link, there is usually nothing to compare: check that the address is the person you invited, check the list, and click **Approve**. If Faro emailed the invitation, or the page asks for it, compare the safety code with them first, in person or on a call ([Comparing the safety code](ALLY-GUIDE.md#4-comparing-the-safety-code)). You do this once for the two of you. Allies only see what happened after you approved them.

### 3.4 Enroll the computer

Follow [Adding your Mac or Windows PC to Faro](MEMBER-GUIDE.md): click **Add a device** on the **Computers** page, open the link with **Open in Faro** (or **Enroll this computer…** in the Faro icon's menu), check the instance and the list of accounts, and let an administrator approve in macOS's password dialog. Keep the **Computers** page open: it approves the computer by itself. If you closed it, open it again and click **Approve**. If you typed the code, or used a terminal, instead of using the link, compare the fingerprint first. Monitoring starts within a minute of the approval. Keep the link and the QR code to yourself: anyone who uses them before your computer does can add a device to your account. If Faro says the code didn't work and you hadn't used it, remove any device you don't recognise.

On Windows, the link opens the running Faro Agent, and an administrator approves **twice**: first the Windows UAC prompt, then a second box, **"Faro: allow enrollment?"**, with **Yes** and **No** (No is the default, so pressing Enter alone cancels). Cancelling or refusing either one cancels enrolling, and Faro says **Enrolling needs an administrator**. Nothing has changed: choose **Enroll** again. If you opened an enrollment link, Faro first shows its address and waits for **Continue**. The enrollment preview and confirmation show the same content and button names as on a Mac, as ordinary Windows dialog windows: the accounts list, the guest-account warning, and the confirm button.

### 3.5 Screen Recording and Accessibility

**Screen Recording is required.** Without it Faro can't see the screen, and your allies are told. After you approve the computer, macOS asks every account on the Mac, once, to let **Faro Agent** record the screen. Allow it straight away: if captures keep failing for a few minutes (5 of 10), your allies get **"Screen Recording is off"**.

If you missed the question, or the menu says **Status: Screen Recording is off**: choose **Open Screen Recording Settings…** in the menu, or open System Settings → Privacy & Security → **Screen & System Audio Recording** (called **Screen Recording** on macOS 13 and 14), and switch on **Faro Agent**. If it is on already, select it, remove it with **−** and add it again (`/Library/Faro/Faro Agent.app`). [TO FILL IN: confirm whether Faro Agent needs a log out and in after Screen Recording is first switched on.]

**Accessibility is optional, but without it Faro can't tell which website a browser shows,** so the website categories don't work, and Faro doesn't see window titles. macOS never asks for it: switch it on yourself in System Settings → Privacy & Security → **Accessibility** (add **Faro Agent** if it isn't listed). While it is off, the menu shows **Monitoring** with a note about it and an **Open Accessibility Settings…** item. Turning it off after it was on sends your allies an urgent alert. Never turning it on sends nothing.

[TO FILL IN: whether recent versions of macOS ask again from time to time if Faro Agent may keep recording the screen, and what members should answer.]

**On Windows,** there is no Screen Recording or Accessibility permission, and Windows asks for nothing. Websites are read with no permission. The lock screen, UAC prompts and the Ctrl+Alt+Del screen can't be captured, so they are recorded as unavailable, not as tamper. Video with copy protection shows black in Faro's captures.

### 3.6 Check that it works

Click the Faro icon (the tray icon on Windows). **Status: Monitoring** means Faro is working. The [member guide's table](MEMBER-GUIDE.md#checking-that-faro-is-working) says what every other status means and what to do. For more detail, someone with an administrator password can run:

```sh
sudo /Library/Faro/bin/faro-service status
```

If it ever shows **`Thresholds: LOWERED FOR TESTING`**, the Mac has an unsigned test package, which flags ordinary screens on purpose. Uninstall it and install the signed package ([3.1](#31-download-only-the-signed-package)). A signed package ignores those test settings.

### 3.7 Pausing

You can't pause monitoring in the beta. The menu can say **Paused until …**, but nothing in the beta starts a pause yet (a pause would end by itself after 24 hours at most). If you need Faro off for a while, the honest way is to tell your allies first: anything that stops Faro reaches them as an alert.

### 3.8 Uninstalling

Uninstalling is one of [four ways to stop using Faro](MEMBER-GUIDE.md#the-four-ways-to-stop-using-faro). The others are removing the computer, **Leave Faro** on an iPhone, and deleting your account.

In Terminal, with an administrator password:

```sh
sudo /Library/Faro/bin/faro-uninstall
```

It tells your allies first, with an urgent **"Faro stopped on a computer"** ("Faro was uninstalled from this computer"), then removes Faro, its settings and its logs. If your instance can't be reached, it removes nothing, so that allies aren't left in the dark: try again when the Mac is online. `--force` removes Faro anyway, and allies then see a missed check-in instead.

On Windows, uninstall in **Settings → Apps**, or run `msiexec /x` with the MSI. Faro tells the allies first. If the instance can't be reached, it still uninstalls, but then it can't tell them.

Uninstalling needs an administrator's name and password, on a Mac and on Windows. If an ally holds that password, you can't uninstall Faro yourself, and the ally can ([If this wasn't your choice](#310-if-this-wasnt-your-choice)).

To stop a computer reporting without uninstalling, remove it on the **Computers** page (**Remove…**). This needs no administrator password. Your allies get an urgent alert that a computer was removed. Uninstall Faro on it afterwards, too.

### 3.9 On an iPhone

The iPhone app blocks adult websites and apps on the phone. It doesn't watch the screen. The steps are in [Adding your iPhone](MEMBER-GUIDE.md#adding-your-iphone). Before you start:

- **Not available yet.** The route below needs Apple's approval for each part of the app first, and that isn't confirmed.
- **Get the app through TestFlight.** In the beta the iPhone app is meant to come through Apple's TestFlight (Apple's app for testing unreleased apps), not the App Store. [TO FILL IN: confirm how pilot members are invited to TestFlight, and by whom.]
- **The phone needs iOS 17 or later.**
- **Setup asks for Screen Time and the VPN,** and can't be finished without them. Turning either one off later is reported to your allies.
- **The version is 0.1.0.** The iPhone app doesn't carry the `-beta.1` suffix of the Mac and Windows builds. The project builds it as version 0.1.0, build 1. [TO FILL IN: confirm the version and build number that TestFlight shows.]
- **To remove Faro,** use **Leave Faro** in its Settings ([Leaving Faro](MEMBER-GUIDE.md#9-leaving-faro)). You can't delete the app while Faro protects itself.

### 3.10 If this wasn't your choice

Faro is for people who choose it for themselves. If someone pressured you to install it, or you are using it because you were made to, read this.

- **What Faro is.** It looks at your screen on the computer, checks what it finds there, and sends the allies you chose a report with blurred pictures. It tells them if it is switched off or tampered with.
- **Everyone who uses the computer is told.** Every account on it is monitored, and each one sees the Faro icon and a notice that the computer is monitored.
- **There is no quiet way out.** Every exit tells your allies first. If leaving openly is unsafe for you, put your safety first: Faro isn't more important than that. Talk to someone you trust, or, in an emergency, the emergency services.
- **Ways out that need no administrator password:**
  - **Computers → Remove…** in the web app. The computer stops reporting at once, and your allies get an urgent alert. Faro stays installed on it until an administrator uninstalls it.
  - **Settings → Delete your account** in the web app. Your allies are emailed straight away, or in their next digest. For 7 days nothing else changes and the computer is still monitored, then everything about you is removed from the instance and it stops accepting your computers.
- **Uninstalling needs an administrator's name and password.** If someone else keeps it, you can't uninstall Faro yourself, but the two exits above still work, and removing the computer in the web app stops it reporting. Allies who hold the password are asked not to use it to stop you leaving ([ally guide](ALLY-GUIDE.md#an-ally-holding-the-administrator-password)).
- **Your allies are told** in each case. Faro can't hide it.

The [member guide](MEMBER-GUIDE.md#if-this-wasnt-your-choice) says the same in more detail.

---

## 4. Known limitations and false alarms

**For allies, members and operators.** Faro is new, and in the beta some alerts will have innocent causes, especially while someone is setting up. This section says which ones to expect. It doesn't make any alert meaningless: when one arrives, ask ([Having the conversation](ALLY-GUIDE.md#9-having-the-conversation)). The [ally guide's alert table](ALLY-GUIDE.md#tamper-alerts) says what every alert means.

### 4.1 Alerts you may see while a member is setting up

| What happens on the Mac | What allies may see | Is it expected? |
|---|---|---|
| The computer is approved, but Screen Recording isn't allowed yet in the account being used | After about 5 failed captures (a few minutes): **Possible tampering**, which unlocks to **"Screen Recording is off on *computer*"**, saying Faro doesn't have the permission on this computer | Yes, if the member was slow to allow it. It should stop once they do ([3.5](#35-screen-recording-and-accessibility)). |
| Faro is reinstalled, or a new test package installed | **"Screen Recording is off"**, because the reinstall dropped the permission even though System Settings may still show Faro Agent switched on | Yes for unsigned test packages: **every** reinstall of one drops the permission. The fix is to remove Faro Agent with **−** in System Settings and add it again. [TO FILL IN: confirm whether an update from one signed package to the next keeps the permission.] |
| Faro is reinstalled or updated | **Computer shut down** and **Computer started** (not urgent): installing stops Faro and starts it again | Yes. |
| A second account on the Mac logs in for the first time | **"Screen Recording is off"** for that account, until that account allows it too. Every account is asked once. | Yes, on a Mac with several accounts. |
| Someone uses an account in which Faro Agent isn't running, for more than about 90 seconds | **Possible tampering**: "Someone used the account *name* while Faro wasn't running in it." | Rarely innocent. If Faro Agent didn't start after an install, logging out and in again starts it. |
| Faro Agent stops and starts again in the same account | **Faro kept restarting** (normal; allies can switch it off) | Once in a while, yes. **Three times within 10 minutes** becomes **Possible tampering**: "Faro was stopped 3 times in 10 minutes." |
| Faro Agent is running, but Faro takes no screenshot for about 5 minutes while the Mac is in use | **Possible tampering**: "Faro couldn't see the screen 5 times in a row." | It shouldn't happen. A locked screen, sleep and logging out don't count. Idle time with the screen on does not pause Faro: it checks less often (about every 3 minutes instead of every minute), so a video playing untouched is still watched. But that has only been tested with simulated events, not on a real Mac (see [4.4](#44-not-yet-tested-on-real-macs)), so a false alarm here is possible: please report it. |
| Screenshots keep failing (5 of 10) for any other reason | The same **"Faro couldn't see the screen … times in a row"** | Worth a problem report ([section 5](#5-reporting-problems)). |
| Accessibility is switched off after being on | **Possible tampering**: "A permission Faro needs was turned off (accessibility)." | Sometimes innocent (a macOS update can switch permissions off), but ask. |
| The Mac restarts, sleeps or is switched off | Nothing urgent. If it stays offline longer than the instance allows (3 hours unless the operator changed it): **"*Computer* stopped checking in"**, then **"*Computer* is back online"** | Yes: a closed laptop is the usual reason ([Missed check-ins](ALLY-GUIDE.md#missed-check-ins)). |
| The instance itself is down | Nothing is blamed on the member. Faro keeps what it records and sends it later. | Yes. |
| A file in Faro's installed folder is removed or changed (the image model or the website list) | **Possible tampering**: "A part of Faro was changed or damaged (domain list (missing))", or `image model (missing)` and similar | Not from setting up. Reinstalling the signed package puts the files back. |
| A VPN is on, including iCloud Private Relay, Tailscale and work VPNs | Not an alert: the daily report's **Health** may say "A VPN was on." | Yes: many ordinary tools look like a VPN to Faro. |

### 4.2 What Faro doesn't flag

- **Ordinary swimwear and other suggestive images aren't flagged.** The image model (OpenNSFW) has no "suggestive" output, only explicit or not. It rates an ordinary swimwear photo about 0.06 to 0.15, and Faro only counts a screen as low at 0.40 and flags it at 0.60. That is deliberate, but it means Faro is mostly blind to suggestive content.
- **It makes mistakes the other way too.** Faro decides on the Mac, by itself, and a flag is a reason to ask, not a verdict. How the screenshot is prepared for the model is still being decided by the project, so the image checks may change during the beta, through an update.
- **Websites only with Accessibility, and only in Safari, Chrome, Edge, Brave, Arc, Firefox, LibreWolf, Waterfox and Zen.** To read a Firefox-family browser, Faro has to make it turn on its accessibility support, which stays on until that browser quits and can make it a little slower; of these, LibreWolf is the one that has been tried. In any other browser, or without Accessibility ([3.5](#35-screen-recording-and-accessibility)), Faro doesn't know which website is open and judges by the screen alone. Private windows can't be told apart from ordinary ones. On Windows, the browsers are listed in [4.5](#45-on-windows).
- **Adult sites are flagged; gambling sites are counted.** A site on the adult list is flagged as medium (high if the screen also looks explicit). A gambling site is rated low, which only shows in the daily report's counts.
- **Faro looks at screenshots now and then, not all the time.** What it doesn't happen to catch isn't reported.

### 4.3 "A window was hidden from Faro"

Any app can keep a window out of screenshots and screen recordings. Faro then can't see what it shows, so when a large window of an app does this, allies get **Possible tampering**, which unlocks to **"A window was hidden from Faro on *computer*"**, naming the app (never the window's title).

**In the beta, legitimate apps will set this off.** There is no list of trusted third-party apps yet, so every app that hides a window is reported by name. Expect it from:

- **password managers;**
- **Zoom or Teams while sharing the screen;**
- **video players with copy protection.**

Only macOS's own windows (password and Touch ID prompts, the screenshot toolbar, Stage Manager, the lock screen) are left out. Thin strips such as toolbars and call controls don't count until an app has 5 or more of them. An app is reported once its large window has been hidden for two checks in a row, again every hour while it goes on, and forgotten after 5 minutes without one. The alert names the app and who signed it, for example "Viewer (signed by Example Inc.)" or "Viewer (unsigned)", so two apps with the same name can be told apart.

So when an alert names a password manager or a video-call app, the member was probably using it. A browser, an image viewer or an app you don't recognize deserves a question. A member who doesn't need the window can close it, or turn off the app's setting that hides its windows from screen sharing, if it has one.

On Windows, the same applies to windows excluded from capture: Faro reports the app by name, with the same kind of alert. Windows' own programs in `System32` and `SystemApps` are allowed, except script hosts ([4.5](#45-on-windows)).

### 4.4 Not yet tested on real Macs

The Faro project tests a lot automatically, but some things can only be checked by a person on a real Mac, and these haven't been yet. If any of them goes wrong for you, please send a problem report ([section 5](#5-reporting-problems)).

- **Enrolling:** macOS's administrator dialog itself (its wording, the app name it shows), whether clicking **Open in Faro** reaches the running Faro Agent, and the enrollment windows' layout. If clicking the link does nothing, use **Enroll this computer…** in the menu. If Faro says "This computer can't be enrolled from here", an administrator can enroll it in Terminal ([the member guide](MEMBER-GUIDE.md#if-something-goes-wrong)).
- **Adding a device and an ally without comparing a code** (new in `0.9.0-beta.1`). The web pages were tried in a browser with made-up devices and people, but no real computer or phone has enrolled against them yet, and no phone has scanned the longer QR code. If a page doesn't approve your device by itself, use **Approve** or compare the fingerprint, and tell us.
- **The status menu:** none of it has run on a real Mac yet. Times are shown in 24-hour format whatever the Mac's setting. **Can't reach *your instance*** shows from the first failed check-in, so a short network blip can show it briefly.
- **The "Screen Recording is off" notice** on the Mac, and its **Open System Settings** button (on macOS 13 and 14 the setting is called Screen Recording).
- **The "couldn't see the screen" check** with a real locked screen, display sleep, fast user switching and Power Nap, which may cause a false alarm ([4.1](#41-alerts-you-may-see-while-a-member-is-setting-up)).
- **Hidden windows:** which of macOS's own windows read as hidden (a false alarm naming a part of macOS is possible), and which common apps hide windows large enough to be reported ([4.3](#43-a-window-was-hidden-from-faro)). The signer names ("signed by …", "(unsigned)") have only been tried on a few apps.
- **The hardened-runtime check:** it was tried on test programs and a third-party app, not on a release-signed Faro agent. If Faro Agent doesn't connect after you install a signed package, send a problem report.
- **Uninstalling:** the uninstaller now ignores Ctrl+C once you have confirmed (it takes up to about 90 seconds), and resets Faro Agent's Screen Recording and Accessibility permissions, so a reinstall asks again. This has run only against stand-ins.
- **Website list:** that the installed Faro loads the list the package includes, and the alert when it is missing.
- **`faro-service status`** on an installed Mac. Right after the Mac wakes, it can look out of date for up to 30 seconds.
- **`faro-service diagnose`** with `sudo` on an installed Mac, including writing to the Desktop ([section 5](#5-reporting-problems)).
- **The log files** written by the installed Faro, rotation, and the logs showing in the Console app. If Faro Agent's log is missing, its output went nowhere: say so in your report.
- **The uninstaller** on a real Mac.
- **Website blocking** on a real Mac. Its DNS and `pf` settings, the restore when Faro is stopped or removed, the block screen's window over the browser and its **Go back** button, the 500 ms address-bar reads, and the unblock delay after a restart are compiled and tested only with fakes. If the Mac loses its internet connection after you turn blocking on, an administrator can run `sudo /Library/Faro/bin/faro-service restore-dns`, which puts the Mac's own DNS settings back, and then tell whoever runs your instance.
- **Older Macs and Intel:** macOS 13.0 to 13.2 hasn't been tried, and Intel Macs have only been checked by the project's automated tests.

### 4.5 On Windows

The same kinds of alert apply to a Windows PC, with these differences.

- **Website blocking** has not run on a Windows PC. The name-resolution rule, the per-adapter DNS fallback, the firewall rules that stop encrypted DNS, the hosts-file check and the block screen are tested with fakes only. There is no installer in this beta to try them with.

- **Tamper alerts.** The service stopped (its check-ins stop, so allies get a missed check-in alert), an agent is killed, the clock is changed, or Faro's program files are made writable by someone who isn't an administrator. A VPN is not an alert, as on a Mac: the daily report's **Health** may mention it ([4.1](#41-alerts-you-may-see-while-a-member-is-setting-up)). A virtual machine is treated the same as on a Mac.
- **Hidden windows.** A window excluded from capture is reported by app name and signer, as on a Mac ([4.3](#43-a-window-was-hidden-from-faro)). Windows' own programs in `System32` and `SystemApps` are allowed, except script hosts.
- **Windows' own protection of Faro.** The agent is started with some of Windows' extra protections against loading other code. They stop short of a signature rule, because that would stop some graphics drivers' files loading, so a member's own program can still get code into it by other routes. Allies are told if the agent stops, as always.
- **A desktop the member made.** A program that creates its own desktop and shuts the agent out of it looks like the secure desktop (UAC, the lock screen): captures from it fail and count towards "Faro couldn't see the screen".
- **Updates and the signer.** A build with a signer compiled in ignores `ipc.agent_requirement` in `service.toml`, and the installer no longer writes one.
- **The lock screen.** The lock screen, UAC prompts and the Ctrl+Alt+Del screen can't be captured. They are recorded as unavailable, not as tamper. Video with copy protection shows black.
- **Some sessions.** Some Remote Desktop sessions and virtual machines can't be captured the usual way, so Faro falls back to an older Windows method (called GDI), which is slower and may miss some windows.
- **Websites.** Faro reads the address bar of Edge, Chrome, Brave, Firefox, LibreWolf, Waterfox, Zen and Floorp. Only the site's name leaves the computer (for example `https://example.com/`), never the page or what was typed in it. Private windows can't be told apart, and Chrome hides `http://`, so a plain-http site shows as https (the host is right). Browsers are recognized by their program's file name, so a renamed copy of a browser is judged by the screen alone, as an unknown app.
- **The notice.** The monitoring notice at sign-in is a window, not a notification, because Focus Assist and full-screen apps silently drop notifications.
- **Not yet tested on a real Windows PC:** several monitors; Remote Desktop sessions; fast user switching; the lock screen and UAC screen being recorded as unavailable; Brave, Waterfox, Zen and Floorp; a real VPN or virtual machine; signed builds and updates; the image model. As on a Mac ([4.4](#44-not-yet-tested-on-real-macs)), please report anything that goes wrong.

### 4.6 On an iPhone

The alerts an iPhone can send, and what to say about each, are in the [ally guide's section 11](ALLY-GUIDE.md#11-if-the-member-uses-an-iphone). These are the limits to expect in the beta:

- **It blocks; it doesn't watch.** There are no screen checks, no pictures and no image model. Allies see blocked lookups by category and host, and how often a blocked app was opened, never which app.
- **Some sites get around the DNS filter.** Sites reached through some private DNS services or apps aren't blocked. Sites reached by IP address, or on brand-new domains, aren't covered by the DNS filter either. Apple's filter still covers adult sites in Safari and other web views.
- **For a moment after a network change, lookups aren't filtered.** Faro needs to read the network's DNS servers, which takes well under a second each time the network changes. Lookups in that moment go unfiltered.
- **One VPN at a time.** Another VPN takes over, and Faro reports it as **Another VPN took over**.
- **Bursts may be noise.** A burst of blocked lookups is flagged from its count and timing. Adverts and link previews can cause one, and the thresholds are set from beta data.
- **Silence looks like a missed check-in.** A phone that is asleep, switched off or out of signal is reported with the title ***name* hasn't checked in for *N* hours** until it reconnects. The grace period for phones is the same as for computers, for now. [TO FILL IN: confirm after the beta shows how long phones sleep (IOS.md §19).]
- **A restore starts Faro over.** The app's files are kept out of iPhone backups. If you restore a phone or set up a new one from a backup, Faro finds its enrollment without its keys and starts again: enroll the phone again, and your allies see a new phone. Whether iOS honours the exclusion for this folder hasn't been confirmed on a real phone.
- **Offline removal is invisible at once.** If a member turns off Screen Time access and deletes the app without a connection, the alert never leaves the phone. Allies get a missed check-in instead.
- **Expected alerts while you test.** Turning off the VPN, Connect On Demand or Screen Time to test them sends the alerts in the ally guide. Tell your allies first, so these don't come as a surprise.
- **Problem reports from an iPhone.** Use **Settings → Report a problem** in the app ([section 5](#5-reporting-problems)). The screen is built but hasn't been tried on a real iPhone yet.
- **Before the pilot.** [TO FILL IN: confirm that the eight device checks listed in [IOS.md §17](IOS.md#17-spikes-what-to-confirm-on-a-device-first) (Apple features the design depends on and that Apple's documentation doesn't settle) have been answered on real iPhones.]

---

## 5. Reporting problems

When something doesn't work, make a **problem report** on the Mac. Someone with an administrator password runs this in Terminal, from the member's own account:

```sh
sudo /Library/Faro/bin/faro-service diagnose
```

It lists what it will put in the report and writes nothing until you agree: **s** shows everything, **y** writes it, anything else stops. The report is a zip on the Desktop, `faro-report-`*date*`-`*time*`Z.zip`, that only your account can open. Web addresses, email addresses, other computers' and websites' names, window titles, app names, and the names of this computer and its accounts are taken out. It never contains keys, passwords, screenshots, or what Faro reported. **Report a problem…** in the Faro icon's menu shows the same steps and copies the command. The details are in [Reporting a problem](MEMBER-GUIDE.md#reporting-a-problem) and, for the technically minded, [Problem reports](DEVELOPMENT.md#problem-reports).

- If macOS asks whether Terminal may access the Desktop, allow it, or save the report elsewhere: `sudo /Library/Faro/bin/faro-service diagnose --output ~/Documents`.
- Read it before you send it, if you like: it is a folder of plain-text files.

On Windows, run `& "C:\Program Files\Faro\faro-service.exe" diagnose` in a terminal opened as administrator, and approve the administrator prompt. Faro lists what is in the report before it writes anything: **s** reads all of it, **y** writes it, **n** stops. The file is saved on your Desktop as `faro-report-….zip`; `--output <folder>` saves it elsewhere. The tray menu's **Report a problem…** explains this and copies the command. The report holds the same kind of content as on a Mac, with private details removed: status, versions, the service state, sessions and agents, and recent service and agent logs.

**On an iPhone,** no computer or password is needed: open Faro, then **Settings → Report a problem**. Faro lists the files the report will hold and what was taken out, and writes nothing yet. **Show everything** prints every file in full so you can read it. **Save and share** then writes the zip and opens the iPhone's share sheet, where you choose where it goes (a mail app, Messages, Files). Faro never sends it itself, and deletes the file when you leave the screen. The report holds the same kind of content as on a computer (status, versions, which permissions are on, the phone's model and free space, the kinds and times of any alerts, and the last lines of Faro's own log), with names, web addresses and sites taken out. It never holds keys, your choices, or the list of what is blocked. *(Written before the screen was tried on a real iPhone: check that the share sheet opens and that the file is gone afterwards.)*

**On an Android phone**, open Faro, then **Settings → Report a problem**. Faro gets the report ready and shows what it holds. Tap **Show everything** to read all of it. Nothing is saved yet. **Save and share** saves the zip for a moment and opens Android's share sheet, where you choose where it goes (an email to the person helping you, for example). Faro never sends it itself, and deletes the file when you come back to the app. It leaves out web addresses, email addresses, names, and the names of your apps and sites, and it never holds keys or screenshots. This is built but hasn't been tried on a phone yet.

Send the zip to **[TO FILL IN: where to send problem reports]**, with a few words on what went wrong and when.

**Operators:** for a problem with the instance itself, send the output of `faro-server doctor` and the relevant log lines ([Troubleshooting](SELF-HOSTING.md#13-troubleshooting)). Never send `faro.env`, `identity.key`, backup files, setup tokens or sign-in links.

**Allies:** if an alert puzzles you, ask the member first. If something in the web app doesn't work, tell your operator.

---

## 6. Leaving the beta

### A member leaving

1. **Tell your allies** first, so the alerts don't come as a surprise.
2. **Uninstall Faro on each computer** ([3.8](#38-uninstalling)). Allies get "Faro was uninstalled". Problem reports you saved on the Desktop are your own files: Faro doesn't remove them.
3. **Delete your account** in the web app: **Settings**, then **Delete your account** at the bottom. Your allies are emailed straight away, or in their next digest. For 7 days nothing else changes and you can cancel. After that, once everyone has been told, the instance removes everything about you.

If you delete your account without uninstalling, your computers keep being monitored until the 7 days are up; after that the instance refuses them, and they report nothing more. Uninstall Faro on them anyway.

On an iPhone, there is no uninstall step for Faro itself. Use **Leave Faro** in Faro's Settings instead. It tells your allies first, then turns Faro off, and then you delete the app ([Leaving Faro](MEMBER-GUIDE.md#9-leaving-faro)). Step 3 still applies.

### An ally leaving

Use **Stop being *name*'s ally…** on the member's page, or delete your own account in **Settings** ([If you want to stop being an ally](ALLY-GUIDE.md#7-if-you-want-to-stop-being-an-ally)). The member and their other allies are told.

### What the operator keeps

Once a deleted account is removed, the instance keeps:

- **its backups,** which still hold the account until they are rotated out. Keep backups no longer than your retention period, and tell the person when the last one is gone ([Deleting someone's account](SELF-HOSTING.md#deleting-someones-account)). Restoring an older backup brings the account back;
- **the admin log,** whose entries Faro never removes, with the person's name taken out;
- **a hash of each of their computers' tokens,** so that a computer still running Faro is told the account is gone instead of being accepted.

The operator never had the person's reports, screenshots or keys: those were encrypted on the Mac for the member and their allies only.
