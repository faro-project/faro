# Changelog

What changed in each version, for the people who use and run Faro. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). No signed release exists yet, so these are versions of the code, not downloads. Before the first one, the releases page may have unsigned development builds for testers ([BETA.md](docs/BETA.md#if-you-were-given-a-test-build)). The full history is in the pull requests.

## 0.8.2-beta.1 (in preparation)

The same protocol version as `0.8.1-beta.1`, with three database migrations: `0032` keeps everyone's notifications as they were, and `0033` and `0034` each add an empty column. The instance, the web app, Faro Ally and every device app change. Older devices, pages and instances keep working beside the new ones: where one side doesn't know the new links, you compare the fingerprint or the safety code as before. An older Faro Ally still saves email choices through the old address, and the instance turns them into the new ones.

### Added

- **Adding a computer or phone no longer ends with comparing a fingerprint.** Use the link or the QR code and keep the Computers page open: the page adds the device by itself within a few seconds, names it, and shows who it will encrypt to. That list is beside the link from the start, and if it is a different one by the time the device appears, the page asks you instead. If you closed or reloaded the page, or the link ran out more than 2 minutes ago, the device waits there with an **Approve** button and nothing to compare, for up to a day after the link expired. The link now carries a secret that the instance is never sent, and the device uses it to prove to your browser that its key is its own. You still compare the fingerprint if you typed the code by hand, if you used a command from **Or use a terminal** (it leaves the secret out), if the device has an older Faro, or if the proof doesn't check out. The page warns you when something looks wrong, for example when two waiting devices say they used one link. **Treat the link and the QR code like a key for the ten minutes they work:** someone who uses them before your own device does is approved without a fingerprint check, which a comparison would have caught. If your own device says the code didn't work, remove any device you don't recognise; the device now says so too. Nothing about confirming the instance or the administrator's approval on the device changed. The page was tried in a browser with simulated devices and a simulated hostile instance; the time limits and the devices' new message have unit tests only; no real computer or phone has enrolled against it yet, no phone has scanned the longer QR code, and the changed screens on the iPhone and Android were not compiled.
- **Adding an ally can be done without reading out a safety code.** On the Allies page you now choose how the invitation reaches them. **I'll send the link myself**, the default, makes a private link for you to send in a text or a messenger, or to show as a QR code. After accepting, your ally is asked whether you sent them the link yourself. If they say yes, neither of you compares anything, and you approve them with one click after checking the address you made the link for and the new recipient list. If they say no or aren't sure, they see the safety code as before. You can still approve them without it, and what they see of you stays marked as unconfirmed until the two of you compare. If the link and the instance disagree about your keys, your ally is told to stop, and their acceptance is withdrawn. You compare the safety code too when the link was made more than two weeks ago, when two people say they used the same link, or when their key isn't the one in your last signed list. A link can't show that someone else got it first, or that it is really your ally writing, as reading a code to each other does; compare the code if you want to be sure. **Don't send the link by email:** it proves your ally's keys only if the people who run the instance can't read it on the way. It works for 7 days, only for the address you typed, and can't be shown again once you close it or your keys lock. **Email it for me** works as invitations did before, safety code included, and an ally who replaced their keys always needs the safety code. Tried in a browser against a test instance with simulated people and a simulated hostile instance; Faro Ally was not run, and an invitation link still opens in a browser, not in the app.
- **One Notifications page for how you hear about everyone.** Email choices were set on each person's own page, one person at a time, and a push to your phone came only with an email sent right away. **Notifications**, linked at the top of Settings, now holds one default: for urgent, normal and quiet items, whether an email goes right away, in the hourly digest or not at all, and whether a push goes to your phones. You can make an exception for any one person, yourself included, and one set of quiet hours covers everyone. Push is its own choice: a push can go for something you hear about only in the digest, and an email right away can go without one. A push still says nothing about what happened. A push that comes without an email right away waits until 2 minutes after the last push to that person, and what comes in between goes together as one. Reach outs and the switch for this phone in Faro Ally are on the same page, and the page lists what is always sent. Tamper alerts still always arrive by email, at least in the hourly digest, whatever you choose. The migration keeps what you had: anyone whose choices for a person differed from the defaults gets an exception for that person with the same emails, and a push wherever an email went right away. Where you had quiet hours for more than one person, the ones you set for yourself are kept, or else one member's, taken by a fixed rule (the lowest account id), so check them on the new page. "Emails about your own activity" and "Reach outs" have moved here from Settings. Tested on SQLite with the server's and the web app's tests; the migration is not yet run on Postgres, the page was looked at 360 px wide in a browser against a test instance with no allies, and it was not opened in Faro Ally on a phone.
- **Linux: an X11 session is captured** ([LINUX.md](docs/LINUX.md)). The Linux agent could not see the screen in any session: every capture failed, saying the build had no capture. In a session of type `x11` (Xorg, on any desktop) it now captures each monitor, and reads the app in front, its window title, the idle time and whether the display is off. There is still no Linux package, no window or status icon, and no website blocking. Tested against Xvfb, and by hand against Xorg's dummy driver; not yet run on a Linux desktop, and a display switched off was never seen.
- **Linux: a Wayland session is captured through the desktop's screen share** ([LINUX.md §6.2](docs/LINUX.md)). On Wayland no program may read the screen without the desktop's say, so every capture failed. The agent now asks the desktop to share the screen (the "Share Screen" dialog, with every monitor and "remember" asked for), keeps that one share open, and reads each monitor from PipeWire when a capture is due. The service keeps the token that restores the share, for each account and outside the member's home, so the next login shares again with no dialog. Declining or cancelling the dialog is reported as `permission_revoked` for `screen_cast` ("Screen sharing is off on …" in the web app), and the dialog coming back after a share had been approved as `wayland_token_lost`. This is the backend for GNOME, and the fallback on KDE. The desktop's portal refuses a program that hides itself from the member's other programs, as the agent does, so a small helper process of the agent's own (`faro-agent portal-share`) talks to it while the screen is shared, and ends with the agent. Two IPC messages are added (`ScreenCastToken`, each way); the protocol version is unchanged. Building the workspace on Linux now needs `libpipewire-0.3-dev` and libclang. Tested against a stand-in portal and a private PipeWire, and run by hand as an ordinary user against a headless GNOME Shell 46 with the real portal (the dialog, a restore without one, a decline, the portal's programs restarted). Not run on a desktop a person uses, and not on KDE: whether the share survives logging out, a monitor change, a lock or sleep is not known. On GNOME a monitor that the member leaves out of the share, or plugs in later, counts as a display that keeps failing and is reported as `capture_failing`, while the shared ones are still captured (tried on a headless GNOME with two monitors). Not built yet: Faro's own explanation before the dialog, the same check on KDE, and bringing the dialog back when a monitor is added.
- **Linux: KDE's Wayland session is captured through KWin** ([LINUX.md §6.3](docs/LINUX.md)). In a KDE Plasma session on Wayland the agent now asks KWin for a picture of each screen when a capture is due, instead of sharing the screen through the desktop's portal: no dialog, nothing held open, no token. KWin allows it because the package's new desktop file (`installers/linux/org.faro-project.Faro.desktop`) names the agent. The agent believes only the system's own KWin. When KWin refuses twice in a row, the agent falls back to the desktop's screen share, and returns to KWin once it answers again. Tested against a stand-in KWin and run on a headless KWin 5.27 as an ordinary user; not run on a desktop a person uses, nor on Plasma 5.24 or 6. The fallback gets as far as KDE's own dialog; no share has been completed through it yet.
- **Linux: the app in front on GNOME's Wayland session** ([LINUX.md §7.1](docs/LINUX.md)). GNOME tells no ordinary program which window has the focus, so on Wayland the agent knew neither the app nor the window's title. Faro now has a GNOME Shell extension (`installers/linux/gnome-shell-extension`) that tells the agent, and only the agent: it answers only a process in the control group where Faro's service puts the agent, which only root can do, so window titles don't become readable by every program in the session. The agent switches the extension on when it starts, believes it only from GNOME Shell's own bus connection, and reports it being turned off as `permission_revoked` for `gnome_shell_extension` ("Faro's GNOME Shell extension is off on …"). The extension never reads the screen. Run as an ordinary user on a headless GNOME Shell 46 with the real extension, with the control group made by hand rather than by systemd; the copy for GNOME 42 to 44 is written and has never run. No package installs the extension yet, and a first install needs one logout before GNOME sees it.
- **Linux: the app in front on KDE's Wayland session** ([LINUX.md §7.1](docs/LINUX.md)). The agent now has KWin run a small script that tells it which window is active: the app, the window's title and the process, at each change. Nothing is installed for it and nothing is shown. The agent listens only to the system's own KWin, loads the script again when it stops or KWin restarts, and unloads it when it stops itself; for that, an agent on Linux now takes up to 1.5 seconds longer to stop. The script being unloaded is not reported to allies. Tested against a stand-in KWin and run on a headless KWin 5.27 as an ordinary user; not run on a desktop a person uses, with a window under Xwayland, nor on Plasma 5.24 or 6 (written for 6, never run there).
- **Linux: a desktop started from a text console, and root's, are no longer missed** ([LINUX.md §9](docs/LINUX.md)). The service monitored only the sessions the login program called graphical. Someone who signed in on a text console and ran `startx` or `sway` had a desktop with no agent, and nothing said so. The service now looks for a running display server in such a session, and treats it as any other: an agent, or `unmonitored_user_session` when none can run there. A desktop of root's gets no agent and is always reported. Two people at once, one at the computer and one over the network or at a second seat, are told apart: the main screen comes first. Run against a stand-in for logind and with headless display servers, not on a real login.

### Changed

- **"Add a device" shows the code, the QR code and the link at once.** You no longer click **Create an enrollment code** first. When a code has expired or been used, **Create a new code** makes another.
- **Devices say how they get approved.** After you enroll with a link, the computer's result window, its status menu, the command line, and the iPhone and Android waiting screens say that the open page approves the device by itself, or to choose **Approve**. The fingerprint is still there in case the web app asks for it. Android's message after approval now reads "This phone is approved. Monitoring has started.", because you may not have approved it by hand.
- **An ally's safety code is always at hand.** Click **Safety code** beside an approved ally on the Allies page. Before, that page showed it only while they waited for your approval.
- **"Code checked" now reads "Keys checked"** beside a person's name, since a private link can check their keys too. "Not compared yet" is now "Not checked yet", and other messages say "checked" where they said "compared".
- **A recipient list marks an ally whose key changed as "New key".** It marked only people who were new to the list.
- **The email that says an ally accepted no longer tells you to compare safety codes.** It asks you to open Faro to approve them, and says that Faro tells you there whether you have a safety code to compare first.

### Fixed

- **Go back on a computer's block screen closes a tab that has nothing to go back to.** A link opened from another app lands in a new tab with no earlier page, so **Go back** did nothing and the block screen stayed over it, tab strip included. When the tab is still on the same address about 2 seconds after the press, Faro now closes it (Ctrl+W on Windows, ⌘W on a Mac). A tab that did go back is left alone. On a Mac, both this and Back now go to the key that types the letter on your keyboard layout, so AZERTY and Dvorak keyboards work too. Not yet tried on a real Mac or Windows computer.
- **An iPhone's tamper report written to an out-of-date event log is no longer lost.** `0.8.1-beta.1` fixed this for computers and Android phones, which share their upload code. An iPhone has its own: after its event log was put back to an older copy, a tamper event written before the phone had heard from the instance was refused and dropped. The phone now writes it again past the instance's last event, at most twice, as a computer does. Tested against a test instance, not on an iPhone.
- **Linux: a member could stop the service from noticing new logins.** Changing the lock hint of one's own session a few hundred times in a row, which needs no password, filled a queue the service waited on for ever. It then kept its old list of sessions: a later login got no agent, and no signal was raised. The service now keeps up, and connects again when logind doesn't answer within five seconds. Nor can a member hold it up by opening a very large number of files in a session it searches for a desktop: the search runs on its own and has a limit, and a session beyond it is reported as unmonitored. If the list of sessions can't be read for five minutes, allies are told that a session may be unmonitored. A session is also no longer taken for ended, and its agent stopped, because one read of it failed.
- **Linux: a member could have an empty screen monitored in place of their own** ([LINUX.md §5.2](docs/LINUX.md)). The service took the display's name from settings the member can write. It now checks that the display belongs to the session and that a system program runs it, on X11 and on Wayland. If not, no agent is started and allies are told that the session is unmonitored.
- **Linux: agents are started and kept more reliably.** A systemd that doesn't answer no longer delays or prevents an agent. An agent from before an update is found and stopped. None is started while the service is stopping. An agent is replaced when its session's desktop or display changes, and allies aren't told that it was killed. A debugger attached to one of the agent's helper processes is reported too, with the account's name. The agent and its helpers start with none of the open files of the process that starts them, other than the ones they are handed. Run with the real agent on Xorg and a headless KWin, with stand-ins for the login service and systemd, not on a real login.
- **Linux: the agent's log is written.** It goes to `~/.local/state/faro/faro-agent.log`, where `diagnose` looks for it; it went nowhere before.
- **Linux: locking the screen on GNOME no longer costs the screen share** ([LINUX.md §6.7](docs/LINUX.md)). GNOME ends every share when its lock screen comes up. The agent asked for it back at once, behind the lock: GNOME then forgot the member's approval, showed its dialog to nobody, and allies were told that screen access was lost. The agent now waits for the unlock and restores the share then, with no dialog. GNOME also puts its lock screen up when it only blanks the screen, and ends the share then too: that now pauses captures like a lock, where every capture would have failed. Tried on a GNOME Shell without a screen, not on a desktop.
- **Linux: fewer questions, and fewer false "screen access was lost"** ([LINUX.md §6.5](docs/LINUX.md)). The desktop's approval is kept as soon as it is given, one for each desktop, and survives an agent stopped while it restores the share. No dialog shows before the service has said what it holds, so none does on a computer that isn't enrolled. The desktop's portal is started when it isn't running. After a change of monitors or a desktop update, allies are told only when the member hasn't approved again within ten minutes, and the captures that fail meanwhile don't tell them sooner. Those ten minutes are counted for the account, so logging in again gives no others. A desktop notification says what the dialog is for.
- **Linux: "Screen sharing is off" is sent only when sharing was declined.** It was also sent at every login after the first share, before the desktop had restored it, and in sessions that need no sharing (X11, KDE).
- **Linux: saying the screen is locked no longer pauses captures while it isn't** ([LINUX.md §7.3](docs/LINUX.md)). Any program of the member's may tell the system that the session is locked or idle, and may answer in place of GNOME's own idle counter. The agent now also asks the desktop itself, the system's own GNOME Shell or KWin, and goes on when that says the screen is unlocked. A screen locked by Xfce's or MATE's screen saver, which the system never hears of, is now recognised. On GNOME the agent knows when the display is off. Sleep is reported as it begins. A system service that stops answering while the screen is locked no longer leaves the agent believing the lock.
- **Linux: a locked KDE session stays paused** ([LINUX.md §7.3](docs/LINUX.md)). The agent couldn't tell how long a KDE computer had been idle, so Faro stopped believing a real lock after about ten minutes, tried to capture and reported failures. KWin now tells the agent when somebody last touched the keyboard or mouse, and which screens are off. Captures pause when all of them are, and a monitor that is off beside one that is on is left out, not reported as failing. A monitor on which nothing moved could also go on giving no picture after an unlock, and be reported as failing; it no longer does. One case remains: a video left playing behind the lock screen. Run on a headless KWin 5.27 only.
- **Linux: locking the screen on GNOME no longer looks like turning Faro's extension off** ([LINUX.md §7.1](docs/LINUX.md)). GNOME switches extensions off behind its lock screen, which it also puts up when it blanks the screen without locking it, and after ten seconds of that allies would have been told. Nor does an extension that GNOME is slow to load count as turned off. An extension that can't run (a GNOME release it doesn't list, a fault, or a computer that hides programs from each other) now has words of its own, "can't run on …", and blames nobody. A copy of the extension in the member's own folder, which GNOME prefers to the installed one, is not believed and counts as turned off. A shell that is slow to start is asked again, and one whose file an update replaced is still recognised. The extension also runs on GNOME 50 and 51.
- **Unlocking for a moment no longer renews a false lock.** Capture pauses while the screen is locked, and Faro stops believing a lock when someone goes on using the computer behind it for about ten minutes. Any unlock started those minutes again, so a program that said "locked" and let go for a second every ten minutes kept capture off. The minutes now add up, and only real idle time or a good while of unlocked use clears them. Taking the lock again at each short pause, or switching to another session and back, doesn't get around that. Ordinary locks are not affected. This is for every kind of computer; tested with a stand-in for the agent.
- **Linux: `faro-service enroll` no longer races the running service.** Without `--no-wait` it waited for your approval and activated the computer itself, while the installed service did the same. It now leaves that to the service when systemd runs it, as on macOS and Windows.

## 0.8.1-beta.1 (in preparation)

The same protocol version as `0.8.0-beta.1`, which was never published, and no database migration. An instance has one more setting, off until an admin turns it on, and an older server or page simply doesn't offer it.

### Added

- **Home can show a passage of Scripture each day.** Home had nothing of the kind. When an admin turns on **A daily passage on Home** in Admin → Settings (off by default, and separate from the block screen setting), Home asks each person once whether to show it. Someone who says yes sees the day's passage above the Struggling? card, with the day's engraving beside it, in the web app and in Faro Ally. The day decides the passage, so everyone who has it on reads the same one, and Faro never chooses it from anything it knows about a person. The 217 passages follow the Western church year: Advent, Christmas, Lent, Holy Week and Easter have their own, and the named days (Christmas Day, Good Friday, Easter Day and eight more) each have one. In Settings, under **Daily passage**, each person picks the translation (the same four), the pictures (all twenty-four, the twelve without depictions of Christ, which is what you get until you choose, or none) and whether the season is named. Those choices are kept in the browser or app, not in the account. Looked at in a browser in light, dark and at phone width; not yet opened in Faro Ally.
- **Faro Ally on a phone offers push notifications.** The switch was on the accounts page, where you had to look for it. Home now asks once, for each account: **Turn on notifications** or **Not now**, with the same words about what the project's relay learns. Your answer is kept on the phone. Only where the instance uses the relay; checked in a browser with the app's core faked, not yet on a phone.
- **Pull down to refresh in Faro Ally.** On a touch screen, dragging down from the top of a page loads it again without locking your keys. A phone's app is not told of changes while a page is open, so until now a page showed what it had loaded until you left it and came back. Checked in a browser with the app's core faked, not yet on a phone.
- **Faro tells you when your device's clock is wrong.** When the clock is more than 10 minutes off the instance's, the Android waiting and status screens and the Mac and Windows status menu say how far off it is and which way, and to switch on the automatic time. Faro keeps working meanwhile. A certificate error that a wrong date can cause now says to check the date and time. The Android screens are not yet run on a phone; the iPhone app doesn't say it yet.

### Fixed

- **An Android phone whose clock is wrong is no longer stuck waiting for approval.** A phone whose clock was more than 5 minutes off was refused on every check, so it showed "Waiting for approval" for good, even after you approved it. Faro corrects for a wrong clock from the instance's answers, but the phone forgot the correction between checks. It now keeps it, and a request the instance refuses for its time is sent once more, corrected, on every platform. Tested against a real instance with a clock 20 minutes off each way, not on a phone.
- **The Android waiting screen shows a problem that lasts.** If checking for approval fails 3 times in a row, the screen now says why and keeps checking. Before, a check that failed every time looked the same as waiting.
- **A reach out with nothing written says so, however it was sent.** One sent from a computer's block screen said "Sent without a message." One sent from the web app with your keys open and nothing written said nothing at all. Both now say it, and the signed one keeps its signature mark.
- **"Unlock with your fingerprint or face" fits a narrow phone.** On a phone 360 points wide the button was wider than its card. A button whose label names the device's fingerprint check now breaks its line instead.
- **A tamper report written to an out-of-date event log is no longer lost.** After a computer's event log was lost or put back to an older copy, a tamper event written before the computer had heard from the instance landed at a position the instance already held another event at. The instance refused it and the computer dropped it, so allies saw only the instance's own alert about the log, not what the computer had said (its "event log missing" report among them). The computer now writes the same report again past the instance's position. Found through a test that failed on a slow Mac runner.

## 0.8.0-beta.1 (in preparation)

The same protocol version as `0.7.5-beta.1`, which was never published, and no database migration. Three things are added to what is signed and sent, and older servers, pages and devices keep working beside them: a block list can carry the member's block screen ([PROTOCOL.md §12.6](docs/PROTOCOL.md)), a device can say that something it reported is back on (§3.7), and the domain list is now version `1.1.0` with one more category. Most of what follows for Android, and all of it for the Mac's and Windows' block screens, is written and compiled but has not yet been run on a phone, a Mac or a PC; each entry says so.

### Added

- **Your block screen can show words you chose.** When Faro blocks a website it showed only its own words. You can now choose, on the Blocking page, a passage of Scripture or words of your own for that moment, and a picture beside them. The passage is looked up from four translations that come with Faro (Berean Standard Bible, World English Bible, King James Version, Douay-Rheims), so nothing is fetched from anywhere else. The pictures are twenty-four engravings and etchings by Dürer and Rembrandt from the Metropolitan Museum's open-access collection, a different one each day and the same one on all your devices; a second set leaves out the twelve that depict Christ. It is yours alone: the words are signed with your keys and sealed with your list, so the server can't read them, your allies aren't told, and they are never shown beside an alert or a report. Everyone who uses a shared computer does see its block screen. A computer and an Android phone show the words and the picture; an iPhone shows the words only, on the shield for what you picked in Apple's picker, and a passage too long for the shield shows as its reference alone. A device that already has your list picks them up by itself once it is updated: a computer and an Android phone within a few minutes of starting, an iPhone when you next open Faro. The web app's part is tested and was looked at in a browser; the Mac, Windows, Android and iPhone drawing is not yet run on a device.
- **An admin decides whether the instance offers it.** Words and pictures for the block screen are off until an admin turns on **Words and pictures on the block screen** in Admin → Settings. Turning it off later leaves members able to see and remove what they chose.
- **An alert that something is off says how it stands now.** "Screen Recording is off on Laptop-X" and "Faro's web filter is off on Phone-X" only said what happened at that moment. Under the alert there is now a **Now:** line: "Screen Recording has been back on since today at 14:05", "was back on, then off again", or "Not known: Laptop-X stopped checking in". It is worked out in your own browser or in Faro Ally from what you can already open, and a device that only went quiet is never taken as fixed. It covers Screen Recording and the Mac's Accessibility permission, Android's accessibility service, failing captures, the web filter on a computer and an Android phone, missed check-ins, and an iPhone's filter and Screen Time, which follow its daily report and so lag behind.
- **Computers and Android phones say when something is back on.** So that the line above has something to go on, a device now sends "Laptop-X: Screen Recording is back on" when it sees that for itself. It is a normal item, goes in the digest, and the instance learns only that something resumed. Tested in the shared Rust; the Android part is not yet run on a phone.
- **You can block archive and proxy sites.** A site you block could still be seen through the Wayback Machine, archive.today, a web proxy, or a page translated through Google or Bing Translate. The Blocking page has a new kind of website for them, **Archive and proxy sites**, from a list Faro keeps. It says what you lose: the Wayback Machine and translating whole web pages; the rest of archive.org stays open. On a first list it is ticked together with adult sites, and members who already block adult sites are asked once. Nothing changes until you save, turning it off waits like any unblock, and being on one of these sites never counts in a report.
- **Faro Ally on Android can unlock your keys with your fingerprint or face.** Until now only a Mac or an iPhone could. Turn it on in Settings, under Your keys. The copy of your keys it keeps opens only on that phone and only with a strong sensor's match, and it stops working for good when a fingerprint or face is added, after which you unlock another way and can turn it on again. The shared part is tested; the Android part is not yet run on a phone.
- **One script sets the version everywhere.** The version was edited by hand in about twenty files, and `release/check-versions.sh` checked only some of them. `release/set-version.sh <version>` now sets it in all of them, raises the Android and iPhone build numbers, and runs the check. The check covers every place, and CI tests the script on a copy.

### Changed

- **On Android, a saved block list arrives in seconds while the phone is in use.** The phone looked for a new list only with its 5-minute heartbeat. It now keeps the connection that tells it about a new list open while the screen is on, and looks as soon as the screen comes on. While the screen is off nothing is held open, so the battery is spared. Tested against a real instance in Rust; not yet run on a phone.
- **The Blocking page says how soon each device takes up a list.** A device that is behind now says whether it takes the list within seconds (a computer, an Android phone in use) or within 5 minutes (an iPhone while awake).
- **The Android status screen says what the web filter is really doing.** It said "On" whenever the VPN had been allowed. It now says whether the VPN is connected, whether a block list has reached the phone, whether the filter is using it, and whether Private DNS goes around it. A new Block screen row says whether the "Blocked by Faro" page is on. Not yet run on a phone.
- **Faro Ally says where it keeps the copy of your keys.** It said "this device's keychain" everywhere. It now names Windows' Credential Manager on Windows and the app's own storage on Android.
- **A test build says what it is.** Before the first signed release, the project gives a few people a development build to test, by hand or as a pre-release on its releases page. Its installer now says, on its first page, that its monitoring can be got around, that it does not update itself, and that it is only for someone the project gave it to. The pre-release's notes say the same. [BETA.md](docs/BETA.md#if-you-were-given-a-test-build) says what a tester should expect, and [DEVELOPMENT.md](docs/DEVELOPMENT.md#development-builds-for-testers) how one is handed over and replaced by the first signed release. The key ceremony is still needed before that release, not before a test build.

### Fixed

- **A newly added device no longer says protection is being loosened.** A computer or phone taking up your block list for the first time reported an allowed site in it as an urgent unblock, so the feed said "Protection on Phone-X is being loosened", asked for at the moment the device was added. A device that blocked nothing has nothing to loosen. Its first list is still applied at once and is now announced as a normal change. Alerts already in the feed keep their old wording.
- **On Android, "Block connections without VPN" no longer cuts the phone off without a word.** Faro's VPN only looks up the names of sites, so with that Android setting on, every other connection was blocked and nothing loaded. Faro now notices it, shows a notification that opens the VPN settings, says so on the status screen, and asks in setup for it to be turned off. Keep Always-on VPN on. Not yet run on a phone.
- **On Android, the web filter could start before it had the block list.** The filter could come up a moment before the list was handed to it and then block nothing until the next change. It now gets the list whichever comes first, and each lookup goes out on the network its DNS server belongs to, which also makes pages quicker to start on mobile data. Not yet run on a phone.
- **A passkey that can't open your keys says so, and why.** A passkey saved in Bitwarden can't hold a copy of your keys, because Bitwarden doesn't give the secret Faro needs (the passkey "PRF" extension). Faro said only that the authenticator lacked an extension, after the passkey was already in your vault. It now says that Bitwarden saved the passkey, that Faro didn't keep it and that you can delete it there, and asks the browser to forget it. **Add a passkey** says beforehand which passkeys work: your phone's or computer's own, or a security key.
- **A Mac no longer reports its own Stage Manager.** With Stage Manager on, Faro said "WindowManager (signed by Apple) keeps one of its windows out of screenshots and screen recordings" and told the member's allies. That is macOS's own window, and it is now on the short list of system programs allowed to do so, checked by its exact path and as part of macOS. Not yet run on a Mac.
- **"Enroll this computer…" is only offered on a computer that isn't enrolled.** The menu-bar and tray menu kept offering it on a computer that was waiting for approval or already approved. It is now there only while the computer has no enrollment, and not while the service can't be reached.
- **A name before a notice has a space after it.** "You:samsung SM-G991U has not reported a block list yet" had lost a space, as had the error notice, the daily-report bundle and "Invited by". A test now checks for it.
- **Saying no when turning fingerprint or face unlock on is no longer an error.** On Windows and Android, cancelling the system's question showed "The device couldn't keep the key". Now nothing is kept and nothing is shown.

## 0.7.5-beta.1 (in preparation)

The same protocol version as `0.7.4-beta.1`, which was never published. The server adds one database migration (`0031`, the reach outs a person dismissed) and applies it by itself on start, so a `0.7.4-beta.1` database keeps everything in it.

### Changed

- **One Add a device on the Computers page.** There were two buttons, **Add a computer** and **Add an iPhone**, that made the same one-time code and showed it differently: the computer's steps had the code but no QR code, the iPhone's the QR code but not the code. There is now one, in the web app and Faro Ally, and it shows the code, the QR code for a phone, and **Open in Faro** and **Copy link** for a computer. The Faro apps for iPhone and Android name the new button.
- **A reach out leaves Home after a week, or when you dismiss it.** Reach outs to you and from you stayed on the Home page for as long as the instance kept them, 90 days by default. Each now has **Dismiss**, and one that is a week old leaves the list by itself. **Show earlier reach outs** under the list brings them back. A dismissal is for your account: the instance keeps it (`POST /v1/reach-outs/{id}/dismiss`, and `dismissed_at_ms` in `GET /v1/me/reach-outs`), so the reach out is gone on every device you are signed in on. Nobody else is told, and it changes nothing for the person who reached out or the others it went to.

### Fixed

- **A text box can't be dragged wider than the page.** The corner handle of a message or note box could be dragged sideways until the box stuck out of its card or dialog. It now makes the box taller only, and no taller than most of the window, in the web app and Faro Ally.
- **A reach out's signature mark is beside its title.** On Home, the check mark that says a reach out's message is signed had a line to itself under the message. It is now on the line that says who is reaching out.

## 0.7.4-beta.1 (not published)

The same protocol version and database as `0.7.3-beta.1`, which was never published.

### Fixed

- **On Android, Allow the VPN did nothing.** The setup step for the web filter opened Android's question about the VPN in a way that made Android close it at once, without asking, so the filter could not be turned on. It is now asked the way Android expects, from setup and from the status screen's **Turn on the web filter**, and the filter starts as soon as you choose OK.
- **The Android QR scanner is a screen of its own.** It was a bare camera picture in the middle of a page of text. The camera now fills the screen, darkened outside a square frame that shows where to hold the code, with what to do and the way back to pasting the link under it. Back returns to the link and no longer leaves enrolling, and the phone ticks when a code is read. The whole picture is still searched, and nothing the camera sees is kept.
- **A long drop-down no longer pushes a page sideways on a phone.** A drop-down was as wide as its longest choice, so the time zone and **Lock my keys again** in Settings were wider than a narrow screen and the whole page scrolled to the right. A drop-down is now never wider than what it is in, in the web app and Faro Ally; the chosen text is cut short with an ellipsis and the open list shows every choice whole.
- **Faro Ally on Android has the dark lighthouse icon.** Its Android build still carried the icon of Tauri, the toolkit it is built with. It now has the Faro app's lighthouse on charcoal, as on the iPhone, so the two apps are told apart by the colour behind the same drawing. Android's themed icons get the one-colour lighthouse.

## 0.7.3-beta.1 (not published)

The same protocol version and database as `0.7.2-beta.1`, which was never published.

### Added

- **On a Mac, Faro reads the website in LibreWolf, and so can block there.** The Firefox family was written for the Mac without one to try it on, and didn't work: LibreWolf's identifier was wrong, and Firefox shows nothing to Accessibility until it is asked. Faro now asks, which turns on the browser's accessibility support until it quits and can make it a little slower. Tried with LibreWolf 162 on macOS 27, where the website is read from a cold start and with the address bar in use; the block screen over it, and its **Go back**, have not been seen. Firefox, Waterfox and Zen use the same code and have not been tried.

### Fixed

- **On a Mac, the block screen no longer flashes on and off over a busy page.** While a heavy page loaded in Safari, the page answered too slowly, Faro took that for "no website", and the block screen went away and came back, each time counted as shown again. Faro now reads the address bar when the page doesn't answer, and keeps the last website for up to 3 seconds when nothing does. The same page loads that lost the website four times in a row lose it no more; the block screen itself was not watched during them.
- **Faro Ally on Android lost its push address as push was turned on.** Turning push on made the phone's push address, which woke the app, whose refresh found no account using push yet and gave the address up; the registration then went through with a dead address and no push ever arrived. The address is now kept until the account is recorded. Seen on a phone against the test relay; the fix has a test and has not been tried on a phone.

## 0.7.2-beta.1 (not published)

The same protocol version and database as `0.7.1-beta.1`, which was never published.

### Added

- **Faro Ally on Android has push notifications, not yet tried on a phone.** When you turn push on, the app asks to show notifications and gets the phone's push address from Google's Firebase; before that it doesn't start Firebase at all, and when no account uses push any more it deletes the address. Alerts arrive on two channels, "Urgent alerts" and "Other news", so you can silence one. A phone without Google Play services is told so, and keeps getting email. A build needs Firebase's options (`FARO_ALLY_FCM_*`, [apps/ally/README.md](apps/ally/README.md)); without them it offers no push. **It compiles in CI, where its unit tests pass, but it has not run on a phone or in an emulator, and no push has reached a phone.** The part in the shared core is tested.
- **A test push relay answers at `push.faro-project.org`,** for Android only: it has no key for iPhones. No push has gone through it, and the note of who runs it and what it logs isn't published, so it is for testing ([relay/README.md](relay/README.md)).

## 0.7.1-beta.1 (not published)

The same protocol version and database as `0.7.0-beta.1`, which was never published.

### Added

- **On an iPad, Faro's screens turn with it.** The iPhone app follows an iPad into landscape and upside down, and the QR scanner's picture stays upright. An iPhone stays in portrait. Faro Ally already turned. Turned in an iPad Simulator, where the screens follow; not yet tried on an iPad, and the scanner's picture is untested (the Simulator has no camera).

### Changed

- **The web app and Faro Ally move.** Going between pages cross-fades, and on a phone-sized screen a page you go into slides in from the right and going back slides it away, with the header staying put. The menu drops down over the page instead of pushing it, and a tap outside closes it. A dialog fades in, comes up from the bottom of a phone's screen as a sheet with full-width buttons, and closes on a tap outside it. Buttons answer a press, "Loading…" has a spinner, and on a touch screen buttons are finger-sized and typing in a field no longer zooms the page. Hover colours no longer stick after a tap. All of it is off with the system's "reduce motion" setting. Checked in Chromium at phone and desktop sizes, light and dark, with a stand-in for the app's shell; not on a phone.
- **Faro Ally on Android no longer flashes white** when it starts or opens an account: the window behind the pages has their background colour, by day and by night, and the pages fade in over it. A long press on a button or a link no longer selects its label or raises the web view's link preview. The Kotlin and the resources are not compiled here; `check-android.sh` compares the colours with the pages'.

### Fixed

- **The iPhone app compiles again.** In `0.7.0-beta.1` the problem report named a type that the shared unblock delay had replaced, so the app didn't build.
- **Faro Ally's header never showed which instance you were in:** the account switcher beside the logo was drawn before the app knew which account it had, and not again.
- **Faro Ally on Android could not open an account or a link.** Since the pages moved to `ally.faro-project.org`, the rule that keeps the window on the app's own pages no longer knew their address, so the reload that opens an account was refused. Found by reading the code and fixed with a test; not run on a phone.

## 0.7.0-beta.1 (not published)

The platform parity work ([PARITY.md](docs/PARITY.md)): what each platform does is brought closer together. The server's database is unchanged from `0.6.1-beta.1`, which was never published. Much of this version could not be run where it was written: no Kotlin or Swift was compiled, no Mac or Linux code has run on a Mac or a Linux computer, and nothing has run on a phone. Each entry says what was checked.

### Added

- **A monthly notice on computers and Android.** About every 30 days, the person at the device is reminded that it is monitored by Faro, for which instance, and how many allies can see its activity. Tested in the shared runtime.
- **A problem report on phones.** Android and the iPhone get **Settings → Report a problem**: the report is built and redacted in the core, shown in full on request, and written only when the member shares it. Both phones' cores now keep their own log file for it. The builder and the redaction are tested; the screens are not compiled.
- **Android: blocking.** A DNS-only VPN, a block screen with **Reach out**, the web block list with its unblock delay on a clock the member can't set, and an urgent alert when the filter is turned off. Also QR scanning to enroll, and the phone's keys wrapped by the Android Keystore. The Rust is tested; the Kotlin is not compiled.
- **iPhone: the shared web block list.** The iPhone fetches and checks the list the member edits in the web app, with the same signature, pin and rollback checks as a computer, and waits 24 to 72 hours before an unblock applies. Its own choices' delay moved into the core. The Rust is tested; the Swift is not compiled.
- **macOS: addresses in Firefox, LibreWolf, Waterfox and Zen** (#81), and **a check of who may change Faro's program files and of their code signature.** Type-checked for the Mac; never run on one.
- **Capture from every session in use** on macOS and Windows (#210): a second person signed in and active at the same time is captured under their own account. Tested with fake agents.
- **A Linux client, in part** ([LINUX.md](docs/LINUX.md)): sessions through logind, one agent per session, journal logging, the program-file check, polkit approval, signed package updates, `diagnose`, and deb, rpm and Arch packaging. Type-checked for Linux; never linked or run. Blocking, screen capture and the window and tray are not written.
- **Faro Ally on Windows and Linux, in part:** the Windows Credential Manager and the Linux Secret Service as key stores, Windows Hello, a link that opens a member from a notification, installer configurations and CI jobs. The Windows shell compiles; the installers and the Linux build have not run. The relay can send through FCM.

### Changed

- **Faro Ally on Android needs Android 11** and no longer takes part in backups, as its design says.
- **The web app on a narrow screen** (and so Faro Ally on a phone) has a menu button instead of a row of links, and **Sign out asks first.** An info note no longer runs off the side of the screen.
- **`faro-service status`** shows a "Programs:" line for the program-file check.

### Fixed

- **Signing out in Faro Ally could stay on "Loading…".**

## 0.6.1-beta.1 (not published)

The same protocol version as `0.6.0-beta.1`, which was never published. The server adds three database migrations (`0028`, a time zone for each person; `0029`, notes on Activity items; `0030`, an ally's own resolved marks) and applies them by itself on start, so a `0.4.0-beta.1`, `0.5.0-beta.1` or `0.6.0-beta.1` database keeps everything in it. **Set the instance's time zone** (`FARO_INSTANCE_TIME_ZONE`, or **Admin → Settings**): until you do, it is UTC.

### Added

- **Time zones.** An instance has a time zone, and each person can pick their own in **Settings**. Their computers end each daily report at midnight in it, with daylight saving, and the web shows dates and times in it, so a browser that hides its zone (LibreWolf says UTC) no longer shows times hours off or splits days at the wrong midnight.
- **Resolve and explain.** A member can mark an item in their own Activity resolved, which hides it until **Show resolved** is ticked; only they are ever told. They can also explain an item ("a medical site for class"): the explanation is signed with their key and sealed to them and their allies, who see it under the item once it checks out. Sending one also resolves the item. An ally can resolve items in the activity of people they support the same way, for themself alone: neither that person nor their other allies are told.

### Changed

- **Calmer pages.** Longer explanations on Home, Blocking, Computers, Allies and Settings sit behind a small "i" that opens on hover or click. A signature shows as a check mark, with who signed it behind the mark. The "i" sits level with the text beside it and highlights as a circle, the Resolve and Explain controls on each Activity row are small and quiet, and cards no longer run into the heading after them.
- **One row for a day's reports.** Everything shows each person's daily reports of a day as one row that opens to show each computer's; the Reports filter still lists them one by one.
- **On Windows, the tray icon opens a panel in Faro's look** instead of a plain menu, with the same items. The monitoring notice and Faro's other windows, including the administrator's approval, use the same look. The panel's first line carries the version, for example "This computer is monitored by Faro (0.6.1-beta.1)", on macOS too. The Mac's menu and windows are otherwise unchanged.

### Fixed

- **A reach out refreshes the sender's own pages at once,** as it already did for the people it went to.

## 0.6.0-beta.1 (not published)

The same protocol version as `0.5.0-beta.1`, which was never published. The server adds one database migration (`0027`, a column for signed computer names) and applies it by itself on start, so a `0.4.0-beta.1` or `0.5.0-beta.1` database keeps everything in it. **An instance behind nginx needs the WebSocket lines** now in [SELF-HOSTING.md](docs/SELF-HOSTING.md) for live updates; without them everything still works, at the old pace.

### Added

- **Live updates.** The instance tells open pages, Faro Ally and members' computers the moment something they read changes, over a WebSocket ([PROTOCOL.md §9](docs/PROTOCOL.md#9-live-hints)). A saved block list reaches computers in seconds instead of at their next 5-minute check-in, and Activity and reach outs refresh as things happen. The message says only what changed, never what; the client fetches and checks it as before, and the old polling stays as a fallback. Not yet in the Android and iPhone apps, or in Faro Ally on a phone. Email is unchanged: urgent items at once, the rest in the hourly digest.
- **One Activity list** for a person and everyone they support as an ally, newest first, with a **Person** filter beside the time range and Everything / Urgent / Reports. Allies who aren't members see Activity too. Each person's items are still checked against that person's own keys.
- **Computer names allies can trust.** When a member approves a computer, their browser signs its name with their key, and computers approved earlier get theirs signed the next time the member opens **Computers**. Allies see the name instead of "A computer" once it checks out against the member's key, so the instance can't relabel a computer.
- **Reach out from the block screen.** The desktop block screen has a **Reach out to my allies…** button that opens the same question as the menu; nothing is sent unless the person confirms.

### Changed

- **The shortest wait before unblocking a website is 24 hours** (it was 0), and the longest is still 72. Computers, Android and the iPhone treat a saved setting under 24 hours as 24, so a list saved with no wait no longer unblocks at once. A computer's very first block list still applies at once.
- **The block screen** on Windows and macOS uses Faro's look (the card, the amber edge, light and dark), and its words make room for something heavier going on. On macOS it has not yet been looked at on a real Mac.

## 0.5.0-beta.1 (not published)

The same protocol and the same database as `0.4.0-beta.1`, which was never published. Moving from a `0.4.0-beta.1` development build to this one needs nothing; moving from anything earlier is as described under `0.4.0-beta.1` below.

### Changed

- **A release dry run also builds the Android app and Faro Ally,** so its draft has something for every platform that has a build: a debug APK of the Android app, and unsigned Faro Ally builds for Apple Silicon Macs and 64-bit Windows. They are development builds for testing, not releases: nothing signs them yet, and they aren't on the update channel. There is still no Linux client, and no Faro Ally for Linux.
- **Faro Ally builds for Android,** from the same Tauri project as the other platforms (`apps/ally/src-tauri/gen/android`), for Android 7 or later. A release dry run's draft has a development APK for arm64 phones and x86_64 emulators, signed with a throwaway key. A development build was run in an emulator against a local instance: adding the instance, signing in with a pasted link, the pages, and the session lasting past a restart all work, and Android hands `faro-ally://` links to the app. There is no push on Android yet: that needs a Firebase project and an FCM plugin.
- **The key ceremony can be run on Arch Linux** as well as on a Mac ([KEY-CEREMONY.md](docs/KEY-CEREMONY.md)). Nobody has run the Arch steps on a real computer yet, and the runbook says so.
- **The server image** is built with Rust 1.100.1 and Node 26.
- **Dependencies:** serde 1.0.230, because 1.0.229 was withdrawn by its authors.

## 0.4.0-beta.1 (not published)

**An instance running an earlier version cannot be upgraded to this one.** This version speaks protocol version 2, which changes how keys work, and version 1 keys and version 2 keys can't be converted. An instance whose database has any account in it and was last run by an earlier version refuses to start, with a message that says so and changes nothing. Start this version with a new, empty database. Nobody's keys, allies, reports or settings carry over; everyone signs up again. No release has been published, so there is nothing to upgrade from outside testing. See [PROTOCOL.md §15.11](docs/PROTOCOL.md#1511-moving-to-version-2).

### Protocol version 2: one key set for each account

- **Each account has one set of keys,** made in the browser from one secret. A member, an ally and a facilitator all use the same kind. Before, a member and an ally each had their own kind, so one person who was both needed two. Making them gives a recovery code. See [PROTOCOL.md §4.3](docs/PROTOCOL.md#43-account-keys).
- **Ways to open the keys:** the recovery code (always), a passphrase (optional), up to 8 passkeys in a browser (optional; they unlock keys, they don't sign anyone in), or keys sent from another device. Each is a separate copy; changing one doesn't change the others, and each change is signed by the account.
- **Sending keys to another device.** **Settings → Send my keys to another device** and **Get my keys from another device** hand the keys over with a link or QR code, and six digits that one device shows and you type on the other. A transfer lasts 5 minutes and can be used once.
- **One safety code for each pair,** the same for both people. A person who compares it signs a note saying so, kept by the instance, so each person compares once for any number of computers and apps. A member's approval of an ally, and a pair's comparison in a group, use the same note.
- **Replacing lost keys** works for any account, not only allies: **Settings → Replace lost keys**, after a fresh sign-in, at most once a day. The old keys are revoked, every ally link in either direction goes back to waiting and is approved again after comparing a new code, the account's computers are removed (enroll them again), and its recipient lists, block lists and endorsements are deleted. Those people are told by an alert that can't be switched off. What was shared with the old keys stays closed.
- **The recipient list is in format 4 only.** It carries each ally's signing and encryption keys and the name the member gave them.
- **Faro Ally:** unlocking with Touch ID or Face ID keeps the one key secret of the account. The commands name the account, not a kind of key.

### Faro Ally (in development)

- **Faro Ally,** a new app for allies, for macOS, Windows, iPhone and Android. It is not released, not signed, and has never run on a real phone; the desktop build has only been run by hand on a Mac against a local instance. It shows what is new for each person an ally supports, and can hold more than one account (one active per window). See [ALLY-APP-PLAN.md](docs/ALLY-APP-PLAN.md).
- **Unlocking with Touch ID or Face ID** in Faro Ally, on a Mac with Touch ID or an iPhone, for whoever turns it on. It keeps a copy of the account's key secret on that device, encrypted so that only that device's Secure Enclave opens it, and only for a fingerprint or face enrolled when it was turned on. Without it, keys are never stored. The passphrase still works. Not on Windows or Android, and never in a browser. See [ALLY-APP.md §9.3](docs/ALLY-APP.md#93-unlocking-with-a-fingerprint-or-face).
- **Keys with no passphrase,** in Faro Ally on a device with Touch ID or Face ID. New keys can be made to open with the fingerprint or face on that device and with the recovery code anywhere else, with nothing to remember. The recovery code is then the only way in besides that device, and the app says so where the choice is made. A passphrase can be added later in Settings, and a key that has one can stop having it there. Never in a browser. See [ALLY-APP.md §9.4](docs/ALLY-APP.md#94-keys-with-no-passphrase).
- **"Until I quit the app"** as a choice for how long keys stay unlocked in Faro Ally (below).

### Changed for members and allies

- **Replacing lost keys** (above) took over from the shorter version this release first had for allies only (**Replace a lost ally key**, `POST /v1/me/ally-key/replace`, migration `0025`), which was never published.
- **How long keys stay unlocked is a choice.** Settings has **Lock my keys again**: after 30 minutes without use (as before, and still the default), 2 hours or 8 hours, and in Faro Ally also only on Lock or quitting. Kept per browser or device.
- **Items sealed to a key you replaced** read as "Not shared with you" in the feed, not as damaged.

### Changed for operators

- **App sign-in and app sessions.** Allies can sign in from the Faro Ally app with an emailed link (`POST /v1/auth/app/start` and `/finish`). An app session is sent as `Authorization: Bearer`, lasts 90 days from last use, and is never an admin session: admin routes refuse it with `403 app_session`. Migration `0024_app_sessions_push.sql`.
- **Where you're signed in.** Settings lists a person's sessions (browser and app) and lets them end any of them (`GET /v1/me/sessions`, `DELETE /v1/me/sessions/{id}`).
- **Push notifications, off by default.** `[push] relay_url` (`FARO_PUSH_RELAY_URL`) lets an instance wake the Faro Ally app through a push relay, `faro-push-relay` (new, in `relay/`), which the Faro project is meant to run. A push carries no words: the relay shows one of two fixed sentences. It needs the operator to set the URL and each ally to turn push on in the app. There is no production relay yet. With no URL set, nothing is sent to any relay. Operators who turn it on must say so in their privacy notice ([template](docs/operators/PRIVACY-NOTICE.md)).
- **Protocol version 2 in the server.** Migration `0026_account_keys.sql` drops `member_keys`, `ally_keys` and `participant_sign_keys` and adds `account_keys`, `person_endorsements` and `key_transfers`. New routes: `PUT /v1/me/keys` and the rest of `/v1/me/keys` (make, rewrap, replace), `/v1/me/endorsements`, `/v1/me/key-transfers`; the ally-key routes and the group signing key routes are gone. `GET /v1/me/allies` and `GET /v1/ally/members` gain `rekeyed_at_ms`, an `ally_removed` alert's detail can be `rekeyed:<id>`, and `device_removed` can say `keys_replaced`. The server refuses a version 1 database (above). Full list: [PROTOCOL.md](docs/PROTOCOL.md), [ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **`GET /v1/ally/summary`** answers, in one request, how many new and urgent items there are for each person the caller supports.
- **`/.well-known/faro`** gains `ally_app`, which says the instance supports the app and which push relay it uses.

### Changed for the update path

- **The update format tolerates target kinds it doesn't know.** A client skips them, and the signer refuses to sign one. `ally` is a new kind.

## 0.1.1-beta.1 (in preparation)

The review of the first beta ([#280](https://github.com/faro-project/faro/issues/280)) and what it found. Tracking issue: [#348](https://github.com/faro-project/faro/issues/348).

### Changed for members and allies

- **Report-lapse alerts.** An ally is now told when a computer keeps checking in but sends no new report for more than a day.
- **Quiet hours follow a time zone** and so follow daylight-saving changes. Hours saved before this change keep a fixed offset until saved again.
- **Tamper and deletion notices queued before an ally was removed still reach them.** Tamper-class emails are held by quiet hours for at most 12 hours.
- **Pauses end by themselves after 24 hours,** and don't survive a restart. Nothing in the beta starts a pause yet.
- **The problem report** also takes out the computer's name, the enrolled device name and the account names.
- **Windows enrollment** is two prompts, the Windows UAC prompt and then a second box, "Faro: allow enrollment?". A cancelled approval has its own screen.
- **The macOS agent is checked more strictly:** the service refuses an agent that isn't running with the hardened runtime. Hidden-window alerts name the app's signer, for example "Viewer (signed by Example Inc.)" or "(unsigned)", and report an app again every hour while it goes on.
- **iPhone:** nothing in the app group goes into a backup, and a phone restored from a backup starts setup again. A refused recipient list shows a warning.
- **Fingerprints and safety codes have separate names.** The 16-character value of a key is its **fingerprint**; **safety code** is only the 60-digit code that a member and an ally compare.

### Phones

- **Signing in works on Android and iPhone.** Both apps trusted no certificate authority at all, so every `https://` instance failed (Android said "network error"). Android now reads the system's certificate folders; the iPhone verifies through Apple's own trust evaluation, so a root installed and trusted with a configuration profile works too. A certificate failure now says so: "Couldn't verify this instance's certificate".
- **The Android app has a new look** that matches the web app and the iPhone app: the same colours, type, wording and screens, in light and dark.
- **Android:** a secure window is no longer covered by Settings in a split screen; a phone that was removed can enroll again; Leave Faro, a screen-lock check before enrolling and the device-protection signal are in; a missing domain list is an urgent alert.
- **iPhone:** a missing domain list is an urgent alert and the filter reports off; lookups and daily reports survive clock changes; a stricter App Store rating no longer looks like settings were cleared; the tunnel's state reports itself honestly.

### Changed for groups

- **Offering the facilitator role needs the person's agreement.** It is an offer for 14 days, one at a time per group.
- **Invitation limits:** 200 open invitations and 200 new ones a day per person, 3 a day to one address, and 10 join requests a day per person (2 per group). A declined invitation can't be repeated until it would have expired.
- **A person can leave an archived group** and stop sharing in a group that is read-only.

### Changed for operators

- **Behind a reverse proxy,** Faro trusts `X-Forwarded-For` only from a loopback or private peer, and `faro-server doctor --behind-proxy` checks the setup. [SELF-HOSTING.md](docs/SELF-HOSTING.md) has an nginx example.
- **Background work is isolated and visible.** One bad row or a panic no longer stops a worker, `doctor` and the admin overview show worker status, and a second `serve` on the same data refuses to start.
- **Connections:** a stalled TLS handshake, an idle connection or a client that stops reading is cut off.
- **Backups and restore:** symlinked files are archived as their bytes, leftovers are swept, and the restore steps warn about chain gaps.
- **A server on `dev` mode with an `https://` public URL is refused** unless `dev_allow_https` is set.
- **The admin groups list is paged** and `GET /admin/api/groups` answers `{groups, next_offset}`.

### Changed for the update path

- A mirror serves older roots it holds, limits on-demand fetches, and a client's status menu says when its instance has offered nothing for a week. A model ONNX Runtime refuses is retried, not blacklisted. Windows applies `min_os`.
- **Windows signer pinning:** a build with a compiled-in signer ignores `ipc.agent_requirement` in `service.toml`, and the MSI no longer writes it. The service restarts after failures that aren't crashes.

### Fixed

- **Monitoring can't stop quietly.** If the capture side ends, the image model panics or keeps failing, or the event log is lost, the service raises an urgent alert (and restarts after a stopped capture).
- **Detection:** a classification is reused for at most five captures in a row, and only for a near-identical screen.
- **Windows:** the agent starts with a mitigation policy against loaded code, captures cover the whole monitor at any scaling, and a user-made desktop no longer passes as the secure desktop.

- A device restored to an older copy now moves past what the instance holds and says so, instead of losing every new event.
- A client under a path prefix signs the path the server sees.
- The feed pages newest first, and a long window drops the oldest items, not the newest.
- The web app approves the key on screen, not a snapshot of it. Passphrases are normalised (NFC).
- Ed25519 verification is strict on both sides, and values have one parse on both sides.
- A display that fails while another works is reported on a Mac, as on Windows.

### For contributors

- Every GitHub Action is pinned to a commit and checked in CI; release signing refuses a rollback or a wipe of what was published before, and starting a new root of trust works with the release scripts. Fuzz crash inputs and dev packages are no longer published openly.
- Duplicate code was merged across the Rust crates, the web app and the iPhone app (about 30 places), with tests that pin the shared behaviour.

### Documentation

- README, STATUS, the guides, BETA, SELF-HOSTING and the design documents were brought in line with the code. CONTRIBUTING, a code of conduct, a changelog and issue and pull-request templates were added.

## 0.1.0-beta.1

The first closed-beta build, with the instance and web app, groups, the Mac, Windows and iPhone clients, website blocking on Mac and Windows, and the update mirror. It was built as a release dry run only and was never published.
