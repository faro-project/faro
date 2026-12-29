# Adding your Mac or Windows PC to Faro

**Who this is for:** a **member**: someone who chose to use Faro on their own computer. You need your Faro web app, the computer, and someone who knows an administrator name and password for it. That can be you.

If you use an iPhone, read the last section, [Adding your iPhone](#adding-your-iphone). It works differently from the computer steps. There is no Android app in the beta. Faro for Linux isn't released: if you were given a test build of it, read [On Linux](#on-linux).

*Checked against the code on 2026-11-29, for `0.1.1-beta.1`. The steps for adding a computer or an iPhone, and [Inviting an ally](#inviting-an-ally), were checked again on 2026-12-23, for `0.8.2-beta.1`. [On Linux](#on-linux) was written on 2026-12-29, for `0.9.0-beta.1`.*

These guides use the same words everywhere:

| Word | What it means |
|---|---|
| **Instance** | The Faro service your account lives on, run by a church, a college, a small group or one person. Its name is at the top of each page. |
| **Operator** | The person or people who run your instance. (The admin console is where they work.) |
| **Computer** | A Mac or a Windows PC, or a Linux computer with a test build ([On Linux](#on-linux)). The web app's **Computers** page also lists iPhones, under **Monitored computers**. |
| **Ally** | Someone you chose to see your reports and alerts. |
| **Your keys** | The keys Faro makes for you in the web app, once, the first time something needs them. They approve your allies and your computers, and nobody else can use them. |
| **Enrollment link** | The link the web app makes to add a computer or phone. The QR code holds the same link. It works once, for 10 minutes. It carries a secret that your instance is never sent, so your web app can tell that a device really had your link. Treat it like a key while it works. |
| **Fingerprint** | The 16 letters and numbers that identify one key. If you added a device with the enrollment link or QR code, there is normally nothing to compare. Otherwise you compare the **device key fingerprint** (a computer's or phone's key) on the device with the one in the web app, to check that the key you approve is the one you mean. |
| **Safety code** | Only the 60 digits (12 groups of 5) that you and an ally compare out loud, in person or on a call. It is the same on both screens. You compare it before you approve an ally, unless they accepted with a private link you sent them yourself ([Inviting an ally](#inviting-an-ally)). You do this once for each pair of people, and you can look at the code again at any time: click **Safety code** next to an ally's name on your **Allies** page. Once you have checked someone's keys, by a link or a code, Faro shows **Keys checked** beside their name. |
| **Recipient list** | The list of allies your computers send reports to, signed with your keys. |
| **Blurred picture** | The small, heavily blurred image that goes with a flagged moment. |
| **Web filter** | The part of Faro that blocks the websites you chose. It answers the device's name lookups (DNS: the step where a browser turns `example.com` into an address) and refuses blocked names. A **blocked lookup** is one of those refusals. |

If someone made you install Faro, read [If this wasn't your choice](#if-this-wasnt-your-choice) first.

## What your allies see

Once an ally is approved, they can read what your computer reports, in their web browser, after they unlock their keys. They see:

- **Flagged moments.** When Faro rates what is on your screen as worth a look, your allies see how it was rated and why, the app you were in, the window's title, the website (only the site's name, such as `https://example.com/`, never the page or anything you typed), and the name of the computer account you were using. 
- **A blurred picture** for each flagged moment. It is blurred heavily on your computer before anything is saved or sent, and the clear picture is thrown away, so Faro never shows anyone a clear image. A blurred picture can still be recognisable and upsetting.
- **A daily report.** A bar for the day showing when the computer was in use, idle (the screen was on but you weren't typing or clicking; Faro keeps checking, less often), locked, asleep, paused or off, with the account used, and any time it wasn't monitored. It also counts the screen checks that were clean, low, medium or high, and says if anything went wrong. **Most used apps** and **Most visited sites** are left out. They are shared only if you switch them on, and the beta has no control for that (see [what the beta can't do yet](#what-the-beta-cant-do-yet)).
- **Alerts** when Faro is switched off, interfered with, stops checking in or stops sending its reports, is uninstalled, a computer is removed, your settings change, or you delete your account.

They don't see everyday screen checks that found nothing, one by one, only the counts. They see nothing from before you approved them. You see exactly what they see, on your own **Activity** page. The operator of your instance sees only that something happened and when, not what it was, with one limit: you and your allies read reports in a web page that your instance sends you ([the ally guide](ALLY-GUIDE.md#8-what-the-operator-can-and-cant-see) says more; [The web app and your keys](#the-web-app-and-your-keys) gives the limit).

## What other people who use this computer see

Faro monitors **every account** on the computer, including ones added later and the guest account. There is no way to leave one out. Everyone who uses the computer sees:

- **The Faro icon**: in the menu bar on a Mac, in the notification area on Windows. Its menu says what Faro is doing. Nothing on its menu switches Faro off or hides it.
- **A notice when they sign in**, saying that the computer is monitored by Faro for a member of your instance (it names the instance, not you), that screenshots are blurred and shared only with the member and their allies, and how many allies there are. It doesn't name you or your allies, and says that switching to another account doesn't turn monitoring off.

If other people use the computer, tell them before you install Faro. Only install it on a computer that is yours, not on a shared one such as a lab or office computer.

## The web app and your keys

This is the limit on "the operator can't read your reports". The web page you use to unlock your keys comes from your instance. If the person running it changed that page on purpose, they could in principle capture what you type to unlock your keys: your passphrase or your recovery code. For you that matters more than for an ally, because your keys approve your allies and your computers, so someone with them could add themselves as an ally or approve a computer you didn't enroll. So use an instance run by someone you trust. **What this instance can see**, at the bottom of every Faro page, says what its operator can and can't see. A separate app for members and allies, which wouldn't depend on the server for this, is planned.

## If this wasn't your choice

Faro is for people who choose it for themselves. If someone pressured you to install it, you are using it because you were made to, or you no longer want it and are afraid to say so, this is for you.

- **What Faro is.** It looks at your screen on this computer, checks what it finds there, and sends the allies you chose a report with blurred pictures. It tells them if it is switched off or tampered with. The operator of your instance can't read your reports (but see [the limit](#the-web-app-and-your-keys)).
- **Everyone who uses the computer is told.** See [what other people who use this computer see](#what-other-people-who-use-this-computer-see).
- **There is no quiet way out.** Faro is built so that every way out either tells your allies or leaves them seeing your computer stop checking in. It can't hide that, and that is by design. If your computer can't reach your instance when Faro is removed, your allies are not told straight away: they see a missed check-in, which they can't tell from a closed laptop, so they will probably ask. If leaving openly isn't safe for you, your safety comes first: talk to someone you trust, or, in an emergency, the emergency services. [The four ways to stop using Faro](#the-four-ways-to-stop-using-faro) are set out side by side below.
- **Two ways out need no administrator password:**
  - **Computers → Remove…** in the web app. The computer stops reporting at once. Your allies get an urgent alert that a computer was removed. Faro stays installed on that computer until an administrator uninstalls it, but it sends nothing more.
  - **Settings → Delete your account** in the web app. You need to have signed in within the last 10 minutes and you type your email address to confirm. Your allies are emailed straight away, or in their next digest. For 7 days nothing else changes: the computer is still monitored and you can cancel. After that, everything about you is removed from the instance and it stops accepting your computers.
- **Uninstalling Faro needs an administrator's name and password** on the computer, on a Mac and on Windows. If someone else keeps that password, you can't uninstall it yourself. The two exits above still work. Don't hand anyone the password to hold if that would leave you unable to leave: [the ally guide](ALLY-GUIDE.md#an-ally-holding-the-administrator-password) tells allies the same.
- **Your allies are told in every case**: uninstalling, removing a computer, and deleting your account. The exception is an uninstall that can't reach your instance (see the table below), which they see as a missed check-in.

If you can't use the web app, the operator of your instance can start the account deletion for you, with the same 7 days and the same notices.

## The four ways to stop using Faro

They are different actions with different effects. Pick the one that does what you want.

| | What it does | Needs an administrator password | What your allies see | When it takes effect |
|---|---|---|---|---|
| **Uninstall** Faro (Mac or Windows) | Takes Faro off this computer, with its settings and logs ([BETA.md](BETA.md#38-uninstalling)) | Yes | An urgent **Faro stopped on a computer**, sent first. If your instance can't be reached, the Mac uninstaller removes nothing unless you add `--force`, and a Windows uninstall goes ahead without telling them: either way they only see the computer stop checking in | At once |
| **Remove** the computer (**Computers → Remove…**) | Your instance refuses that computer's key from now on. Faro stays installed and sends nothing more | No | An urgent **Computer was removed** | At once |
| **Leave Faro** (iPhone, in Faro's **Settings**) | Tells your instance, then turns the phone's protection off. You then delete the app ([Leaving Faro](#9-leaving-faro)). Turning off Faro's Screen Time access in iPhone Settings also works, and allies are told | No | An urgent **Faro was removed from** *the phone* | As soon as your instance has the message |
| **Delete your account** (**Settings → Delete your account**) | After 7 days, everything about you is removed from your instance, and it stops accepting your computers. Faro stays installed on them until you uninstall it | No, but you must have signed in within the last 10 minutes | An email straight away, or in their next digest, and they hear again if you cancel | After 7 days. Until then nothing changes and you can cancel |

Uninstalling and removing a computer are separate: do both when you are done with a computer. If a computer is lost or can't be reached, remove it in the web app.

## Before you start

- **In the closed beta,** read [BETA.md](BETA.md) first: where to download Faro, the permissions to grant, and the alerts your allies may see while you set up.
- **Faro is installed** on the computer, from the official installer. After installing, the Faro icon is in the menu bar on a Mac (a lighthouse) or in the notification area on Windows (the tray icon). Faro monitors nothing until you finish the steps below.
- **Your keys are set up** in the web app. On Home, choose **Set up keys**, or open **Your keys** under **Settings**. Keep your recovery code safe, and read [If you lose your keys](#if-you-lose-your-keys) first.

**The beta can't do some things yet:** see [what the beta can't do yet](#what-the-beta-cant-do-yet).

## 1. Get an enrollment link

1. In your Faro web app, open **Computers** and click **Add a device**.
2. Unlock your keys if the page asks.
3. The page shows a code, a QR code for a phone, and **Open in Faro** and **Copy link** for the enrollment link, which starts with `faro://enroll`. They work once, for 10 minutes. If they run out, click **Create a new code**. Beside the link, under **This device will send its reports to**, is the list of people who will see this device's reports: you and your allies. Check it now, before the device uses the link.
4. **Keep the page open** until the computer appears on it. Then the page can approve the computer by itself ([step 5](#5-get-the-computer-approved)).

**Treat the link and the QR code like a key while they work.** Until your own device has used it, anyone who gets the link can add a device of theirs to your account, and the web app approves it without asking you to compare anything. So send the link only to yourself, not by email, and don't show the QR code to anyone else.

## 2. Open the link on your computer

- **If the web app is open on this computer:** click **Open in Faro** (Mac).
- **On Windows:** click the link in the web app. It opens the running Faro Agent.
- **If it is open on another device** (a phone, say): click **Copy link** and send the link to the computer, for example in a message to yourself. Don't email it: the people who run your instance may be able to read your email. On a Mac, click the Faro icon in the menu bar, choose **Enroll this computer…**, paste the link into the first field and click **Continue**. You can also type your Faro address in the first field and the code in the second, but then you compare a fingerprint at the end. On Windows, the tray icon's menu has the same **Enroll this computer…** item.

## 3. Check and confirm

**If you opened a link** (**Open in Faro**, or a `faro://` link), Faro first shows a short window, **"Enroll this computer?"**, that names the address in the link. It exists because any web page can open such a link. Faro looks nothing up until you click **Continue**. Click **Cancel** if you didn't mean to enroll this computer. If you pasted the link into **Enroll this computer…** yourself, this window is skipped.

Faro then shows a window titled **"Enroll this computer with *name*?"**. Check:

- The **name** and **address** are your Faro instance. If you don't recognize them, click **Cancel**.
- The list of **accounts**. Faro monitors every account on this computer, including ones added later. If the guest account is on, Faro says so: anyone could use the computer without a password, so consider turning it off in System Settings > Users & Groups.

On Windows, the preview and confirmation windows show the same content and button names as on a Mac, as ordinary Windows dialog windows: the name and address, the list of accounts, the guest-account warning, and the **Enroll** button. The text about the administrator's approval differs, because Windows asks twice (below).

Click **Enroll**.

## 4. An administrator approves

macOS asks for an **administrator's name and password**. This is macOS's own window, and it names your Faro instance. Faro only enrolls the Mac if an administrator approves here. If you are not an administrator of this Mac, ask someone who is to type theirs.

On Windows, an administrator approves in **two** steps, and both must be answered Yes:

1. **The Windows UAC prompt.** If you aren't an administrator, an administrator types their password into it.
2. **A second box, "Faro: allow enrollment?"**, which names your instance and asks *Allow "name" (address) to monitor this PC?* Choose **Yes** only if you expect this. The default button is **No**, so pressing Enter alone cancels.

Cancelling either one cancels enrolling. Nothing is changed, and Faro shows **"Enrolling needs an administrator"**: choose **Enroll** again and have an administrator approve.

## 5. Get the computer approved

Faro shows **"This computer is enrolled"** and says what happens next. That depends on how you enrolled it.

**If you used the link** (opened it or pasted it):

- **The page you made the link on is still open.** You do nothing. Within a few seconds the page says that the computer was added, by name, and shows the list of people it will encrypt to: you and your allies. Look at both. If you didn't just set up that computer, or your own computer says **The code didn't work**, someone else used the link first: click **Remove…** next to the one that was added, under **Monitored computers** (your allies get an alert that a computer was removed, so tell them why). If someone on the list shouldn't be there, check your **Allies** page.
- **You closed or reloaded the page, or used the link at the very last minute.** The page adds a computer by itself only until about two minutes after the link runs out. Open **Computers**. The computer is under **Waiting for your approval**. If the button says **Unlock to approve**, click it and unlock your keys. Check that it is your computer and that the list of people is right, then click **Approve**. There is no fingerprint to compare. If you didn't set the computer up, or you removed it before, click **Not mine**. This works for a day after the link expired. After that, the page asks you to compare the fingerprint.
- **The page is open but didn't approve the computer, because your list of people isn't the one it showed beside the link.** That is normal if you approved or removed an ally in the meantime. Read the list carefully, then click **Approve**. If it names someone who shouldn't be there, don't approve.

**If you typed the code,** used a terminal, or the computer has an older version of Faro, or the web app can't confirm that the computer had your link, you compare a fingerprint:

1. Open **Computers** in the web app, find the computer under **Waiting for your approval**, click **Review and approve**, and unlock your keys if the page asks.
2. The page shows a **device key fingerprint** of 16 letters and numbers. Check that it is exactly the one on the computer. Then tick **The fingerprint on the computer is the same, and so is the list above**, and click **Approve** *name*. If it differs, or you didn't just set up this computer, click **Not mine** and don't approve.
3. If the page says the key it lists for the computer changed while you were looking, the tick clears. Check the new fingerprint against the computer again.

**If the page warns you about a waiting computer,** take it seriously:

- **"Something is wrong with this device"** or **"Something is wrong here"**: the computer's key doesn't fit your link, or two devices say they used the same link. Approve only a computer in front of you that shows exactly the fingerprint on the page. Click **Not mine** for any other.
- **It says you already approved the device, removed it or chose "Not mine"**, and it is waiting again: don't approve it unless you know why.

**Either way,** if the computer also asks you to check a **member key fingerprint**, compare it with the **Fingerprint** under **Your keys** on your **Settings** page. If they differ, don't approve the computer, and remove it if it is already approved.

Monitoring starts within a minute of the approval. The first time, macOS asks every account on the Mac to let **Faro Agent** record the screen. Windows asks for no such permission ([BETA.md](BETA.md#35-screen-recording-and-accessibility)).

**Why no comparison after a link?** The comparison is there so that your instance can't put a key of its own in place of your computer's. The link does the same job: it carries a secret from your browser straight to the computer, and your instance never sees it. One thing is different. Comparing also shows you when someone else has used your link, because the fingerprints don't match. The link can't tell you that: whoever uses it first is let in. So keep the link private, and look at the name of what was added.

## If something goes wrong

| Faro says | What to do |
|---|---|
| The code didn't work | Each enrollment code works once and expires after 10 minutes. If you didn't use it yourself, someone else may have: open **Computers** and remove any device you don't recognise. Then create a new code and try again. |
| Faro can't reach your instance | Check that the computer is online and the address is right. |
| Not approved (Mac) | Nothing changed. Try again when an administrator can type their password. |
| Enrolling needs an administrator (Windows) | The UAC prompt or the **Faro: allow enrollment?** box was cancelled, or answered No. Nothing changed. Choose **Enroll** again and have an administrator approve both. |
| Enrollment stopped to keep you safe | The instance answered with a key that doesn't match your link. Don't continue. Remove the new computer in the web app if it appears there, and tell whoever runs your instance. |
| This computer can't be enrolled from here | An administrator can enroll it in Terminal instead: `sudo /Library/Faro/bin/faro-service enroll --link '…'`. Copy the whole command from the **Computers** page, under **Or use a terminal**, rather than pasting your own link: the link in it leaves out the secret, because other people on the computer could see it there, so you compare the fingerprint afterwards ([step 5](#5-get-the-computer-approved)). On Windows, an administrator can run `& "C:\Program Files\Faro\faro-service.exe" enroll --link '…'` in a terminal opened as administrator; the page has that command too. |
| Faro can't see one of your windows | An app (it names it) keeps a window out of screenshots and screen recordings, so Faro can't check it, and your allies are told which app. Close the window if you don't need it, or turn off the app's setting that hides its windows from screen sharing, if it has one. |
| Nothing happens when you click the link | Restart the computer, or log out and in again, and try again. If it still doesn't open, use **Enroll this computer…** from the Faro icon (in the menu bar on a Mac, the tray icon on Windows) and paste the link. |

If you used the link and the web app still asks for a fingerprint, compare it as [step 5](#5-get-the-computer-approved) describes. The page may say why. The usual reasons are the command from **Or use a terminal**, an older version of Faro on the device, a link that expired more than a day ago, or keys you have replaced since. If the fingerprints differ, don't approve.

### Faro's logs

If something doesn't work and you want to see why, or someone helping you asks for the logs, Faro keeps them on the computer:

- **The service:** `/Library/Logs/Faro/faro-service.log`. Any administrator of the Mac can read it.
- **The menu-bar agent, for each account:** `~/Library/Logs/Faro/faro-agent.log`, readable only by that account.
- **On Windows, the service:** `C:\ProgramData\Faro\logs\faro-service.log`. Administrators can read it.
- **On Windows, the agent, for each account:** `%LOCALAPPDATA%\Faro\Logs\faro-agent.log`.

Open them in the Console app (under **Log Reports**), or follow them in Terminal with `tail -F /Library/Logs/Faro/faro-service.log`. Older entries are in the same folder, in files ending `.1`, `.2` and `.3`. On Windows, a log file is replaced by a new one when it reaches about 5 megabytes, and 3 old files are kept. At their usual level, the logs never contain the web addresses or window titles Faro sees, or anything from your screen.

## Checking that Faro is working

Click the Faro icon in the menu bar (the tray icon in the notification area on Windows). The line under **This computer is monitored by Faro** says what Faro is doing. Click it to see what it means and what to do; when something can fix it, an item just below opens it.

| The menu says | What to do |
|---|---|
| **Status: Monitoring** | Nothing: Faro is working. |
| **Status: Paused until** *time*, or **Status: Paused** | Not in the beta: nothing can start a pause yet ([what the beta can't do yet](#what-the-beta-cant-do-yet)). If you do see it, your allies were told, and a pause ends by itself after 24 hours at most. |
| **Status: Starting…** | Wait a minute. Faro is getting ready to take its first screenshot. |
| **Status: Faro is stopping** | Nothing. The Faro service is stopping for an update or a restart and starts again by itself. If this lasts more than a few minutes, restart the computer. |
| **Status: Not enrolled** | Faro monitors nothing yet. Follow the steps at the top of this guide. |
| **Status: Waiting for approval in the web app** | Choose **Open the Computers Page…**, and click **Approve** next to the computer. If the page shows a fingerprint, compare it with the one the computer showed first ([step 5](#5-get-the-computer-approved)). If you used the link and the page that made it is still open, it approves the computer by itself. |
| **Status: Connecting to the Faro service…** | Wait a minute. If it stays, log out and in again, or restart the computer. |
| **Status: Screen Recording is off** (Mac only) | Choose **Open Screen Recording Settings…** and switch on **Faro Agent**. If Faro Agent is not in the list, or is on but the message stays (after reinstalling Faro, for example), remove it with **−** if it is there, then click **+** and add Faro Agent from the Faro folder on the startup disk. Your allies are told while it is off. Once it is back on, they are told that too, and the alert they saw says since when. |
| **Status: Can't reach** *your instance* | Check that the computer is online. Faro keeps what it records and sends it once your instance answers. |
| **Status: Faro can't take screenshots** | Restart the computer. If it still says so, tell whoever runs your instance. |
| **Status: Faro can't see the screen** (Windows only) | Windows has no Screen Recording permission, so this is unexpected, and your allies are told. Restart the PC. If it still says so, tell whoever runs your instance. |
| **Status: This Mac's clock is wrong** (**This PC's** on Windows) | Switch on the automatic time: on a Mac, **System Settings → General → Date & Time → Set time and date automatically**; on Windows, **Settings → Time & language → Date & time → Set time automatically**. Faro keeps monitoring meanwhile, but your allies are told the clock is wrong. |
| **Status: Faro stopped sending to** *your instance* | Your instance no longer has the identity this computer was enrolled with. Tell whoever runs your instance. |
| **Status: The Faro service isn't running** | Restart the computer. If it still says so, tell whoever runs your instance. |

If you use website blocking, the menu also shows **Web filter: on** with a count of what is blocked, and **unblock waiting** when one is pending ([Blocking websites](#blocking-websites)). If something turns the filter off, the line says so and why.

The menu also has **Open Faro** (your Faro web app), **Reach out to my allies…** ([Reaching out and check-ins](#reaching-out-and-check-ins)), **Show the monitoring notice…** (shows again the notice everyone who signs in to the computer sees), **Enroll this computer…**, **Report a problem…** ([Reporting a problem](#reporting-a-problem)) and **About Faro…** (the versions, your instance, and the licences of the software Faro includes). Nothing on the menu turns Faro off, pauses it or hides anything. On Windows there is no Exit item either.

For more detail, someone who knows an administrator password can check in Terminal:

```sh
sudo /Library/Faro/bin/faro-service status
```

It shows what Faro is doing, never what was on the screen. The lines to look at:

| It says | What it means |
|---|---|
| **Service:** not running | Faro's service has stopped. Restart the Mac. If it still says so, tell whoever runs your instance; the **Log** line names the file that says why ([Faro's logs](#faros-logs)). |
| **Capture:** active | Faro is working. `paused` because the screen is locked, the Mac is asleep or nobody is using it is normal too. |
| **Capture:** none: the agent of *account* is not connected | Faro Agent isn't running in that account. Log out of it and in again. Your allies are told if this lasts. |
| **Permissions:** Screen Recording denied, or **Failures:** permission denied: screen_recording | Open System Settings > Privacy & Security > Screen Recording (Screen & System Audio Recording on newer macOS) in that account and turn on **Faro Agent**. |
| **Image model:** none | Faro can't check images on this Mac and rates the screen from the apps and websites in use only. Reinstall Faro, and tell whoever runs your instance if it stays. |
| **Updates:** last check … failed | Faro couldn't check for updates. It tries again later; if it keeps failing, tell whoever runs your instance. |

On Windows, run `& "C:\Program Files\Faro\faro-service.exe" status` in a terminal opened as administrator. It shows the same details.

## Ways to open your keys

Your keys are made once, the first time something needs them. The screen appears by itself, or you can open **Your keys** (also under **Settings**). It makes no difference whether you are a member, an ally or both: you have one set of keys.

Your keys always have a **recovery code**: 32 letters and numbers, shown once when they are made. Save it somewhere safe, because it always opens your keys. Everything else is optional:

- **Passphrase.** Like a password, longer, and chosen by you. You can leave it out.
- **Fingerprint or face** (Touch ID or Face ID) in the Faro Ally app, on that device.
- **Passkey** in a browser. Your device's own check, such as a fingerprint, face or PIN, opens your keys in that browser instead of typing. A passkey doesn't sign you in. Each has a name, such as "Work laptop". Under **Your keys**, **Passkeys** lists them, with **Add a passkey** and **Remove**. When you're asked where to save a passkey, choose your phone's or computer's own passkeys, or a security key. A passkey kept in a password manager works only if that password manager supports the passkey "PRF" extension. Bitwarden doesn't yet, in its browser extension or on a phone: Faro then says so, doesn't keep the passkey, and you can delete it from Bitwarden. If Bitwarden's browser extension offers to save or use a passkey for Faro, choose its option to use your device or another passkey instead.
- **Keys from another device.** See [Getting your keys on another device](#getting-your-keys-on-another-device).

Leaving out the passphrase is fine when the device has a fingerprint, face or passkey way in. On a device with none of these and no passphrase, you type the recovery code each time you unlock there.

## Getting your keys on another device

Use this to open your keys on a new phone or computer without typing your passphrase or recovery code there. Only do it with a device that is yours and in front of you.

1. On the new device, choose **Get my keys from another device**, on the unlock screen or under **Your keys**. It shows a QR code and a link.
2. On a device where your keys are already unlocked, open **Settings**, go to **Your keys**, and choose **Send my keys to another device**. Paste the link there, or scan the QR code with the phone's camera, which opens the same page. Click **Continue**, then **Send my keys**. Faro asks you to unlock again.
3. The device you sent from now shows six digits, and keeps showing them until the new device has them. Type them into the new device and click **Unlock my keys**. The new device gives you three tries.

The link works once, for a few minutes.

## If you lose your keys

Faro can't reset your keys, and neither can the people who run your instance. Under **Your keys** (in **Settings**), the section **Passphrase and recovery code** lets you change them while you are unlocked:

- **Change my passphrase…** sets a new passphrase. **Add a passphrase…** does the same when you have none. **Remove my passphrase…** takes it away, if a fingerprint, face or passkey can still open your keys.
- **Get a new recovery code…** replaces your recovery code. The old one stops working, and the new one is shown once, so save it.

If you still have another way in, use it: on an unlock screen, **Forgot it? Use the recovery code** unlocks with the recovery code, and the unlock screen also offers a passkey, a fingerprint or face, or keys from another device.

### If you lose every way to open your keys

If you can't unlock your keys in any way, not your passphrase, your recovery code, a passkey, a fingerprint or face, nor another device where they are unlocked, nobody can open them for you. Use **Replace lost keys** in **Settings**. Deleting your account does not get you new keys: it deletes the account.

1. **Tell your allies first,** so it isn't a surprise, and so they know it was really you.
2. Open **Settings**, find **Replace lost keys**, and click **Replace my keys…**. The unlock screen links to it too, under **Lost your recovery code too?**
3. Click **Confirm it's you**. Faro emails a sign-in link to your address, and the page brings you back. This needs a sign-in from the last 10 minutes.
4. Choose how the new keys are locked: a passphrase, or none. Tick **I can't unlock my keys**, and understand what it costs (below). Click **Replace my keys**. Faro shows a new recovery code once. Save it.
5. Enroll each of your computers and phones again, and compare codes again with each person you are linked with (below).

**What it costs:**

- **Every ally link, in both directions, goes back to waiting.** Each person you support, and each of your allies, compares the new code with you again and approves you again. Until then you see nothing of theirs, and they see nothing of yours.
- **Your computers and phones stop reporting** until you enroll each one again ([a new, replaced, wiped or lost computer](#a-new-replaced-wiped-or-lost-computer)).
- **Your allies and the people you support are told** straight away, by an alert they can't switch off, and by email.
- **What was sent to your old keys stays unreadable**, for good. That includes what you shared before. Faro can't open it again with the new keys.
- **In groups**, you receive what people share with the whole group again once a facilitator confirms your new keys.
- You can do this **once a day**.

If you still have any way to open your keys, use it instead. Nothing changes then.

## Inviting an ally

Set up your keys first. In the web app, open **Allies** and find **Invite an ally**. Type the person's email address, then choose how the invitation reaches them.

**I'll send the link myself** (already chosen). This is the simpler way, because there is usually no code to compare afterwards.

1. Click **Make the link**, and unlock your keys if the page asks.
2. The page shows a private link as a QR code, with **Copy link** and, on some devices, **Share…**. Send it in a text or a messenger, or let them scan the code in person. **Don't put it in an email.** The link is what proves your ally's keys are theirs, and the people who run your instance may be able to read mail.
3. The page can't show the link again once you close it or your keys lock. It works for 7 days, only for the address you typed. If you need another, invite them again.

**Email it for me.** Click **Send invitation**, and Faro emails them. An invitation sent this way can't prove their keys, so the two of you compare a safety code before you approve them. **Copy the link**, which the page offers afterwards, gives you that same link, to pass on if the email doesn't arrive. Only the address you typed can use it, and you still compare the code.

**Then approve them.** They accept by signing in with that address, and Faro emails you. Open **Allies** and look under **Waiting for your approval**. If the button says **Unlock to approve**, click it and unlock your keys.

- **If they used your private link,** the page names the **email address** you made the link for, and says there is no code to compare. Check that it is the person you invited, and check the list of people your computers will encrypt to. Then click **Approve** *their address*. Someone marked **New key** in that list has a different key from the one you approved before: ask them why first. If you removed or declined this person before, don't approve them. You can click **Compare the safety code instead** if you would rather. If they tell you Faro is showing them a safety code, compare it with them, now or after you approve.
- **Otherwise,** click **Compare codes and approve**. Ask them to read you their safety code, in person or on a call, not by email or text. If it is exactly the one on your screen, tick that it is the same and click **Approve** *name*. The page also asks for this when more than two weeks have passed since you made the private link, when their key isn't the one you approved before, and when something is wrong, such as two people who say they used the same link. Read what it says before you go on.

**What the code tells you that a link doesn't.** Reading the code to each other means you hear that it's really them, right now. A private link shows only that whoever accepted had your link and, as far as your instance says, that email address. It can't show that someone else got the link first. If you want to be sure, or something seems odd, compare the code: before you approve, or at any time after. Click **Safety code** next to their name under **Allies**, and they read theirs to you.

If they tell you that Faro said **Stop here**, don't approve them if they are still waiting. If you replaced your keys after you sent the link, that is the reason: invite them again. If you didn't, find out why first. [The ally guide](ALLY-GUIDE.md#if-the-page-says-stop-here) says what it means and what to do.

They see only what happens after you approve them. Send them the [ally guide](ALLY-GUIDE.md).

## If an ally replaces their keys

An ally who loses every way to open their keys can't read what you share with them, and nobody can unlock their keys for them. They can replace their keys instead (**Replace lost keys**). When they do:

- You get an email, **"*Name* replaced their keys"**, and your feed and your other allies' feeds say the same. From that moment they see nothing of yours.
- Your **Allies** page shows **Confirm your updated ally list**. Unlock your keys and click **Sign the updated list**. Until you do, your computers keep locking new items for the key they lost, which nobody can open.
- They then appear under **Waiting for your approval**, marked **Replaced their keys**. Click **Compare codes and approve**, compare the safety code with them again, in person or on a call, and approve. The code is new, because their keys are. Replaced keys always need this, however you first invited them.
- **If they didn't tell you they were doing this, ask them before you approve.** Someone who got into their account could have made the new key. The safety code is how you tell: read it with the person you know, not with whoever emailed you.
- They read what you share from the approval on. What you shared before stays locked for their old keys.

## A new, replaced, wiped or lost computer

Every computer has its own enrollment. Your allies are told about each change.

- **A new computer.** Install Faro on it and enroll it ([step 1](#1-get-an-enrollment-link)). You need your keys unlocked to make the enrollment code. If you use the link or the QR code and keep the page open, the page approves the computer by itself ([step 5](#5-get-the-computer-approved)).
- **A replaced computer you still have.** Uninstall Faro on the old one first ([BETA.md](BETA.md#38-uninstalling) has the command). Your allies are told **"Faro stopped on a computer"**, which is expected. Then enroll the new one. If the old one can't be reached, remove it in the web app instead (below).
- **A wiped or reinstalled computer.** Faro is gone from it, and it can't tell your allies. They will see **"*Computer* stopped checking in"** after a few hours. Remove the old entry on the **Computers** page (**Remove…**; your allies get **"*Computer* was removed"**), then install Faro and enroll again with a new code. A computer where Faro is still installed says it is already enrolled, and won't enroll again until Faro is uninstalled.
- **A lost or stolen computer.** Open **Computers** and choose **Remove…** for it. Its key stops working on the instance, so it can't report. Tell your allies why, so the alerts don't alarm them.

## Reaching out and check-ins

**Reaching out.** When you're struggling, you can tell people, right away and without details.

- **In the web app,** every signed-in person's **Home** page has a **Struggling?** card with a **Reach out** button. It tells your allies. They get an urgent note, "*Your name* is reaching out", and can answer **I'll call** or **I'm here**. You can add a message. It is encrypted to your allies and signed with your keys; if your keys aren't unlocked, it is sent with no message and marked as one that can't be verified. To reach a group's facilitators, people you choose or the whole group, use the **Struggling?** card on that group's page, which needs the group's verified member list.
- **From the Faro icon's menu,** **Reach out to my allies…** asks you to confirm, and then your allies get an urgent alert that you're reaching out, with no message. To choose who or write a message, pick **Choose who, or write a message…** in the same window, which opens the web app. On an iPhone it is the **Reach out** button ([The status screen](#7-the-status-screen)).
- It works once this computer or phone is enrolled and approved, and you can send at most 3 an hour, counting the web app's. Your answers show on your Home page.
- **When someone reaches out to you,** you see "*Name* is reaching out" on Home and can answer **I'll call** or **I'm here**. A reach out, to you or from you, stays on Home for a week, or until you choose **Dismiss**. Dismissing is for your account, so it is gone on every device you are signed in on, and nobody else is told. **Show earlier reach outs** under the list brings back the ones your instance still keeps. Under **Notifications → Reach outs** (linked at the top of **Settings**) you choose, for each person, whether theirs come right away, in your hourly digest, or are switched off, and whether a reach out may come through your quiet hours. They still show in Faro.

**Check-ins** are in groups ([Groups](#groups)). A check-in is a short update you write for your group, usually before a meeting: how it's going from 1 to 5, what went well, and what was hard. It is encrypted in your browser and signed by you, and you choose who can read it: your allies in the group (the default), the facilitators, people you choose, or the whole group. A check-in never sends anyone a notification, and others can reply to you privately.

## A daily passage on Home

If your instance offers it, **Home** asks you once: **A passage of Scripture here each day?** Choose **Show it** and Home shows a passage each day, above the Struggling? card, with an engraving beside it. Choose **No thanks** and Home doesn't ask again.

- **The day decides the passage.** Everyone on your instance who has this on reads the same one that day. Faro doesn't choose it from anything it knows about you, and it never appears with an alert or a report.
- **It follows the church year.** Advent, Christmas, Lent, Holy Week and Easter have their own passages, by the Western calendar.
- **You choose the rest** in **Settings**, under **Daily passage**: turn it on or off, pick the translation (Berean Standard Bible, World English Bible, King James Version or Douay-Rheims), pick the pictures (all the engravings, the ones without depictions of Christ, or none) and choose whether the season is named beside the date. Until you choose, you get the pictures without depictions of Christ.
- **It is kept on this device.** Your choices are stored in this browser or app, not in your account, so each browser or phone asks for itself. Nobody is told what you chose.

## Blocking websites

On a Mac or a Windows PC you can block websites for yourself. Blocking is new and in the closed beta, so read [BETA.md](BETA.md#4-known-limitations-and-false-alarms) first. It isn't on Android yet. An iPhone blocks differently: see [Choose what is blocked](#8-choose-what-is-blocked).

### Choosing what is blocked

Open **Blocking** in the web app, from the **Computers** page. Unlock your keys if the page asks. You can choose:

- **Websites to block.** Type a name such as `example.com`, or paste a link. It blocks that site and everything under it.
- **Kinds of website.** Adult sites, gambling sites, and archive and proxy sites, from a list Faro keeps. Nothing is blocked until you turn a kind on and save. The page recommends adult sites, but doesn't turn them on for you.
  - **Archive and proxy sites** are sites that show you other sites, so a site you block could still be seen through them: web archives such as the Wayback Machine and archive.today, web proxies, and whole pages translated through Google or Bing Translate. Blocking them, you lose the Wayback Machine for research and old links, and translating whole web pages; translating typed text still works, and the rest of archive.org (books, audio, video) stays open. On your first list, ticking adult sites ticks this too, and you can untick it before you save. If your list already blocks adult sites, the page asks you once whether to add it. Being on one of these sites never counts against you in a report: Faro only blocks them.
- **Websites to allow.** A site that a kind blocks but that you need, such as a work site. A site you block yourself stays blocked.
- **Wait before unblocking.** From 0 to 72 hours. It starts at 24.

Tap **Save**. Each save makes a new version of your list, signed with your keys, and sends it to each of your computers. Blocking more takes effect within a few minutes. The page warns you when a computer is behind the latest version. Nothing is blocked on a computer until you save a list.

### Unblocking waits

Removing a site, turning a kind off, allowing a site, or shortening the wait all unblock something, so they wait. The wait is the one set before your save, and it runs on each computer from the moment that computer receives the change.

- **Your allies are told at once** when you ask. They get the alert within about a minute, and they can talk with you before it takes effect. They can't stop it.
- **The old blocking stays** until the wait is over. The Blocking page lists each waiting site, with the time it will unblock. **Keep it blocked** saves a list that puts it back.
- **The wait runs on a clock you can't set.** It counts the time the computer has been running and waiting, not the date and time on the computer. Changing the clock, forward or back, doesn't shorten or lengthen the wait.
- **A restart can make the wait longer, never shorter.** If the computer was off or asleep and restarted, the time it was off counts only once Faro can be sure it passed.

Your allies are also told when the wait is over, or when you cancel it.

### The block screen

A blocked site doesn't load: the browser says it can't find it. In the browsers Faro can read the address bar of (see [BETA.md](BETA.md#4-known-limitations-and-false-alarms)), Faro also covers the page with a screen that says **Blocked by Faro. You chose to block** *the site*. It has one button, **Go back**, which goes back a page in the browser, or closes the tab a moment later when there is no page to go back to (a link you opened from another app). The screen goes away when you leave that site.

Faro also drops encrypted DNS to known public resolvers, so a browser that uses its own secure DNS falls back to Faro's filter. The Faro icon's menu shows whether the web filter is on and whether an unblock is waiting.

If something turns the filter off, such as switching on encrypted DNS for the whole computer, a VPN that sets its own DNS, or a changed DNS setting, Faro says so, and your allies are told. A blocked site that opens anyway also alerts them.

### Words for your block screen

If your instance offers it, the Blocking page has a card, **Words for your block screen**. You can choose words to see at the moment a site is blocked, chosen now for that moment:

- **A passage of Scripture.** Pick a translation (Berean Standard, World English, King James or Douay-Rheims) and type a reference such as `1 Corinthians 10:13`. The page looks it up in the texts that come with Faro and shows the words. The Douay-Rheims numbers most Psalms one lower than the others.
- **Your own words**, up to 600 characters, with an optional line saying where they are from.
- **A picture** beside them, or a picture alone: one of twenty-four engravings by Dürer and Rembrandt, or the twelve of them that don't depict Christ. A different one shows each day, the same on all your devices.

**Save** signs your choice with your keys and sends it with your list, as a new version with the same sites. Nothing is unblocked or waits, and your allies aren't told: it is yours alone, and the server can't read it. Computers and Android phones show the words and the picture; an iPhone shows the words only, on the sites its own Screen Time shield covers. Everyone who uses a shared computer sees its block screen, and so your words. Turn it off, or remove your words, at any time, even if your instance stops offering it. You need a saved list first.

### Every account on the computer

Blocking covers every account on the computer, including guest accounts and accounts added later. The computer's DNS is shared, so the filter can't be set per account. Anyone who uses the computer can see the block screen. Tell them before you turn blocking on, as you would about monitoring ([what other people who use this computer see](#what-other-people-who-use-this-computer-see)).

## Groups

A **group** is a place for people doing this together, such as a recovery group or a small group at church. Groups are in the web app under **Groups**. Being in one shares nothing about your computer or your reports, and nobody in a group sees them. A group shows **nothing about you unless you choose**. Two opt-in settings, under **What this group can see about me**, let you share more:

- **Show my status.** A dot beside your name: Monitoring on, Paused, Not checked in or No computer yet. Never your reports, flags or anything about tampering.
- **Show my allies in this group.** Which people in this group are your allies, and whose ally you are. Allies outside the group are never shown.

Nobody is told when you change them, and they change only what other people in the group see. Your allies keep seeing what they see.

- **Joining and leaving.** Accept an invitation from its email, or from **Look at it** under **Invitations** on the **Groups** page, then choose **Join this group**. To leave, open the group, choose **Leave group…**, then **Leave group**. Your alliances stay as they are. You can leave a group that has been archived or closed, and untick your sharing settings there.
- **Asking someone to be your ally.** In a group's **People** list, choose **Ally…** next to a person. Then choose **Ask to be my ally**, **Offer to be their ally** or **Partner up**. A proposal is only a question. Nothing becomes active until you both compare safety codes and the link is approved on your **Allies** page, as in [the ally guide](ALLY-GUIDE.md#4-comparing-the-safety-code).
- **Stopping proposals from someone.** Under **Ally…**, choose **Don't let them send me proposals**. They aren't told.
- **Answering proposals.** Proposals to you, and safety codes to compare, are under **Waiting for you** on the group's page. If you say no, the other person is never told that you did.
- **Meetings.** A facilitator can set a meeting day, time and place. Under **Meeting**, tick **Remind me before each meeting**, and **Also email me** if you want the reminder by email. In a large group, email reminders start switched off. A reminder email says only that your group meets. It never names the group.
- **Finding a group.** Choose **Find a group** on the **Groups** page and search by name. You can ask to join a listed group, and its facilitators decide. A group doesn't say why it said no.
- **Writing in a group.** Anyone with their keys can write check-ins, replies and notes, and can be a facilitator, whether or not they are someone's ally.
- **Facilitating.** A group has at least one facilitator. Facilitators can edit the group, invite people, remove people and close it, on the **Manage** tab. They can't see anyone's reports or alerts. A facilitator can only *ask* someone to facilitate (**Ask to facilitate**). The person becomes a facilitator only by accepting, within 14 days, and a group has one open request at a time.
- **Limits on invitations.** One person can have at most 200 invitations open and send 200 new ones a day, and one address gets at most 3 invitation emails a day from anyone. If you decline an invitation, it can't be sent to you again until it would have run out (7 days). Asking to join listed groups is limited to 10 a day, and 2 a day for one group, counting the ones you withdraw.

## Reporting a problem

If Faro isn't working and you'd like help, make a **problem report**: one file with what Faro is doing on your Mac and its recent logs, with private details taken out. Someone who knows an administrator password runs, in Terminal, from your account:

```sh
sudo /Library/Faro/bin/faro-service diagnose
```

**Report a problem…** in the Faro icon's menu shows these steps too, and its **Copy Command** button puts that line on the clipboard, ready to paste into Terminal.

1. Faro gathers the report and lists the files in it, with what each one is. Nothing is written yet.
2. Type **s** to read everything in it first, **y** to write it, or **n** to stop.
3. It writes **`faro-report-`*date*`-`*time*`Z.zip`** to your **Desktop** (for example `faro-report-20261125-101500Z.zip`; the time is in UTC). The file is yours, and only your account can open it.
4. Send that file to **[TO FILL IN: where to send problem reports]**. Say what went wrong and when.

The zip holds one folder of plain-text files, so you can open any of them before you send it:

| File | What it says |
|---|---|
| `README.txt` | what the report is and when it was made |
| `status.txt`, `status.json` | what `faro-service status` shows ([Checking that Faro is working](#checking-that-faro-is-working)) |
| `permissions.txt` | whether Faro Agent may record the screen |
| `system.txt` | the versions of Faro and macOS, the Mac's model, and free disk space |
| `launchd.txt` | whether Faro's service and agent are running, and how often they restarted |
| `package.txt` | which Faro package is installed, and its signatures |
| `files.txt` | the names, sizes and permissions of Faro's files, never what is in them |
| `config.txt` | Faro's settings on this Mac |
| `logs/faro-service.log`, `logs/faro-agent.log` | the last 2000 lines of the service's log and of **your** account's agent log ([Faro's logs](#faros-logs)) |
| `logs/update-install.log` | if Faro has updated itself, what the installer said |

**On an iPhone**, open Faro and choose **Settings → Report a problem**. Faro lists what the report would hold and writes nothing yet. **Show everything** lets you read every file. **Save and share** makes the zip and opens the share sheet, so you choose where it goes. Faro never sends it itself, and the file is deleted when you leave the screen. It holds Faro's status and versions, which permissions are on, the phone's model and free space, the kinds and times of any alerts, and the last lines of Faro's own log. Send it to **[TO FILL IN: where to send problem reports]**. *(Not yet tried on a real iPhone.)*

**Taken out of every file:** web addresses, email addresses, the names and addresses of other computers and websites (your Faro instance's address stays), window titles and app names, and the names of this computer, the name you gave it in Faro and the accounts on it. **Never in it:** keys, passwords, what Faro recorded or reported (events, reports, screenshots or thumbnails), and other accounts' logs. Your instance's own name stays in the report, because it is the instance's public name.

- To save it somewhere else than the Desktop: `sudo /Library/Faro/bin/faro-service diagnose --output ~/Documents`.
- To read it all in Terminal without saving anything: `sudo /Library/Faro/bin/faro-service diagnose --print`.
- Fewer or more log lines: `--lines 500`.
- On an Android phone: open Faro, then **Settings → Report a problem**. Faro shows what the report holds, and **Show everything** lets you read all of it. **Save and share** then saves the zip for a moment and opens Android's share sheet, where you choose where it goes. Faro never sends it itself and deletes the file when you come back. The report has `permissions.txt` (which of Faro's permissions are on, such as the accessibility service, battery saving and USB debugging) and `system.txt` (the versions of Faro and Android and the phone's model), and the same things are taken out. This is built but hasn't been tried on a phone yet.
- On Windows: run `& "C:\Program Files\Faro\faro-service.exe" diagnose` in a terminal opened as administrator, and approve the administrator prompt. Faro lists the report's contents before it writes anything, as on a Mac. The file is saved on your Desktop as `faro-report-….zip`, or use `--output <folder>` to save it elsewhere. The tray menu's **Report a problem…** explains this and copies the command.

## What the beta can't do yet

Some things you may read about, or see in a menu, don't work in the beta:

- **Pausing.** Nothing starts a pause. The menu can say **Paused**, and a pause would end by itself after 24 hours, but there is no button for it. If you need Faro off for a while, tell your allies first: anything that stops Faro reaches them.
- **Your own settings.** How often Faro checks, which flags are urgent, and whether your **Most used apps** and **Most visited sites** are in the daily report are settings that exist only in a protected file on the computer, which an administrator edits, and every change is announced to your allies. There is no page or menu for them. The report leaves out apps and sites.
- **A note on a flag.** You can't add a note to a flagged moment yet.
- **Android.** There is no Android app to install.
- **Linux.** No package is released, and a test build has no icon, no notice at sign-in and no blocking ([On Linux](#on-linux)).

## On Linux

**Faro for Linux is not released.** There are only test builds, and nothing here has been tried on a desktop that a person uses: what is described was seen on desktops without a screen, in tests. If the project gave you a test build ([BETA.md](BETA.md#a-linux-test-build)), this is how it works. What comes before and after (your keys, your allies, approving, removing a computer) is as described above.

Two things are missing that a Mac and a Windows PC have, so tell everyone who uses the computer yourself:

- **No Faro icon and no notice at sign-in.** Nothing on the screen says that the computer is monitored, or what Faro is doing. All accounts are monitored, as everywhere.
- **No website blocking.** The Blocking page says so for a Linux computer. Your list has no effect there.

### Which desktops

Faro is made for Ubuntu 22.04 or later, Fedora (the releases the Fedora project still supports) and Arch Linux, on ordinary 64-bit (x86_64) computers. On Fedora Silverblue and other systems whose own files can't be changed, it can't add its part to GNOME, so it doesn't know there which app is in front.

| Desktop session | What Faro can see | What it can't |
|---|---|---|
| **GNOME** (the usual session of Ubuntu and Fedora) | The screen, once you share it; the app in front and its window's title, after you logged out and in once; the website, in browsers it can read | Which app is in front while Faro's GNOME extension is off |
| **KDE Plasma** | The screen, with nothing to answer; the app, the title and the website | |
| **An "Xorg" or X11 session** (also Xfce, Cinnamon and MATE) | The screen, with nothing to answer; the app, the title and the website | |
| **sway and other Wayland desktops** | It tries, but they aren't supported. Often the screen; on sway also the app and the website | Whether the screen is locked. On some, nothing: your allies are then told that Faro can't see that kind of desktop |

**The website** is known in Chromium and Firefox, and in GNOME Web not always. Chrome, Brave, Edge, Vivaldi, Opera and the relatives of Firefox should work and haven't been tried, nor has any browser installed as a Snap (Ubuntu's own Firefox is one) or a Flatpak. In a browser that Faro can't read, your screen is still checked, and the daily report says that the address couldn't be read.

### Install and enroll

You need an administrator's password for the computer (one that works with `sudo`), and [your keys](#before-you-start).

1. **Install the package** you were given, in a terminal, from the folder it is in. If your file has another name, type that name after the `./`:

   ```sh
   sudo apt install ./Faro-*-dev-amd64.deb             # Ubuntu
   sudo dnf install ./Faro-*-dev-x86_64.rpm            # Fedora
   sudo pacman -U ./Faro-*-dev-x86_64.pkg.tar.zst      # Arch
   ```

2. **Get the command.** In your Faro web app, open **Computers**, click **Add a device**, and copy the line for Linux under **Or use a terminal**. It works once, for 10 minutes. **Open in Faro** does nothing on Linux yet.
3. **Run it** in a terminal: `sudo faro-service enroll --link '…'`. It names your instance and asks whether to enroll. Check the name and address, then type `y`.
4. **Compare the fingerprint.** The command leaves out the link's secret, so the web app asks you to compare: the 16 letters and numbers in the terminal with those on the **Computers** page. Then approve ([step 5](#5-get-the-computer-approved), "If you typed the code").
5. **On GNOME, log out and in once.** GNOME loads Faro's extension only at a login. Until then Faro can't tell which app is in front.

### Sharing your screen (GNOME)

GNOME lets no program see the screen without asking you. So soon after the approval, and again if the permission is lost, two things show: a notification, **Share your screen with Faro**, and GNOME's own window, **Share Screen**.

1. **Choose every screen.** If one is left out, GNOME asks again and your allies may be told that Faro can't see one of the monitors.
2. **Leave "Remember this selection" on.** Otherwise it asks at each login.
3. Click **Share**.

GNOME's window doesn't say that it is Faro that asks. If you see it with no notification of Faro's, and you didn't start a call or a recording, find out what asked before you share. While your screen is shared, GNOME may show its sign for a shared screen all the time. That is normal.

**If you decline,** your allies are told that screen sharing is off, and GNOME asks again later. After you plug in another monitor, or after an update of the desktop, it may ask once more: you have ten minutes before your allies are told.

**On KDE** you aren't asked. If your desktop asks there all the same, KDE has refused Faro the usual way: share every screen.

### Checking that it works

There is no menu, so use a terminal:

```sh
sudo faro-service status
```

The table under [Checking that Faro is working](#checking-that-faro-is-working) explains **Service** and **Capture**. **GNOME part** says how Faro's extension stands. The service's log is in the system's journal: `sudo journalctl -u faro-service`. The agent's is in each account's own `~/.local/state/faro/faro-agent.log`. For a [problem report](#reporting-a-problem), run `sudo faro-service diagnose`.

| Your allies see | What to do |
|---|---|
| **Screen sharing is off**, or **Faro lost its access to the screen** | Share every screen when GNOME asks. Logging out and in brings the question back |
| **Faro can't see one of the monitors** | If GNOME asks what to share, choose every screen |
| **Faro's GNOME Shell extension is off** | Open the **Extensions** app and switch on **Faro** |
| **Faro's GNOME Shell extension can't run** | Log out and in. If it stays, tell whoever gave you Faro which version of GNOME you have |
| **KDE's permission for Faro to see the screen is off** | Delete any file for Faro in `~/.local/share/applications`, then log out and in |
| **Faro can't read the browser's address** | Log out and in, then start the browser again |

### Uninstalling

```sh
sudo /usr/lib/faro/faro-uninstall
```

It tells your allies first (they see **Faro stopped on a computer**), then removes Faro. If your instance can't be reached, nothing is removed, unless you add `--force`: your allies then see only that the computer stopped checking in. Removing the package with `apt` or `dnf` does the same and is refused in the same case. On Arch, `pacman -R` tells them first too, but it can't be stopped: when they can't be told, Faro is removed all the same, and they see only that the computer stopped checking in. On Ubuntu, `sudo apt purge faro` afterwards also removes Faro's settings.

---

## Adding your iPhone

**Who this is for:** a **member** who wants Faro on their own iPhone. You need your Faro web app and your iPhone. You don't need a computer, and no administrator password.

Faro on an iPhone **blocks**. It doesn't watch your screen and never takes screenshots. It blocks adult websites in Safari, in other browsers and in apps. If protection is ever turned off, loosened or removed, the allies you chose are told.

### Before you start

- **In the closed beta,** read [BETA.md](BETA.md#39-on-an-iphone) first: how to get the app through TestFlight, and the limits.
- **The app needs iOS 17 or later.**
- **Your keys are set up** in the web app (the **Your keys** page).

### What setup asks, and what it costs

Setup begins with a page called **Faro on your iPhone**. Read it, then tap **I understand, continue**. It says:

- **Apps can't be deleted.** While Faro is protecting itself, no app on the phone can be deleted, Faro included. To remove Faro, turn off its Screen Time access in Settings, or use **Leave Faro** in Faro's settings.
- **No other VPN at the same time.** Faro uses a VPN setting to check website names. An iPhone runs only one VPN at a time, so a work or privacy VPN won't work while Faro is on.
- **iCloud Private Relay is turned off.** Private Relay hides website names from Faro's filter, so the two can't run together.
- **Date and time stay automatic.** Faro locks this setting so the clock can't be used to get around it. Explicit music, podcasts, books and TV are also blocked in Apple's apps. You can change that later.

The same page says what your allies see. They see when each protection was on, how often something was blocked, **the names of blocked adult and gambling sites**, and how many times a blocked app was opened. They don't see which app. Faro never sees your pages, messages or anything else you do, because the VPN carries only website name lookups. Some private DNS services and apps can get around the filter, so Faro can't block everything. Your allies are told that too.

Setup can't be finished without the Screen Time step and the VPN step. There is no skip. Faro's files on the phone are kept out of backups, so if you set up a new phone from a backup, or restore this one, Faro starts over and the setup page says so. Enroll the phone again: your allies see it as a new phone. Faro's optional blocks, such as gambling sites, are not part of setup. You choose them later ([section 8](#8-choose-what-is-blocked)).

### 1. Get an enrollment link

In the Faro web app, open **Computers**, click **Add a device**, and unlock your keys if the page asks. It is the same button and the same code as for a computer. The page shows the enrollment link as a **QR code**, with **Open in Faro** and **Copy link** beside it. The link starts with `faro://enroll`. It works once, for 10 minutes. Keep the page open until the phone appears on it.

The page makes the QR code in your browser. The link is never sent to another service to draw it. Beside it is the list of people this phone will report to: check it. Treat the link and the QR code like a key while they work: anyone who uses them before your phone does can add a device of theirs to your account, without a fingerprint check.

### 2. Open the link on the iPhone

- **Scan the QR code.** In the Faro app, on the **Add this phone** screen, tap **Scan the QR code** and point the phone's camera at the code on your screen.
- **If the web app is open on the iPhone,** tap **Open in Faro** instead.
- **Otherwise,** copy the link and send it to the phone, for example in a message to yourself. Don't email it: the people who run your instance may be able to read your email. Then, in the Faro app, paste it into the box on the **Add this phone** screen and tap **Use this link**.

If Faro says **That isn't a Faro enrollment link**, check that the link starts with `faro://enroll`, and copy it again.

### 3. Check the instance and name the phone

Faro shows **Is this your instance?**, with the **Name**, **Address** and **Instance key** of your Faro instance. If you don't recognize them, tap **Use a different link**. Otherwise tap **Yes, this is it**. Faro remembers the key. If the instance ever shows a different one, Faro stops talking to it.

If the link doesn't name your keys, Faro says so. Then compare the fingerprint of your keys with the one under **Your keys** in your web app's **Settings** when the phone shows it, in step 4.

Next, **Name this phone**. The name appears in the web app and in your allies' reports. Tap **Add this phone**.

If Faro says the code didn't work and you didn't use it yourself, someone else may have. Open **Computers** in the web app, remove any device you don't recognise, and make a new code.

### 4. Wait for approval

**If you used the QR code or the link,** the phone shows **Waiting for approval**. If the page you made the link on is still open, it approves the phone by itself within a few seconds and says so. If you closed it, open **Computers** in the web app and click **Approve** next to the phone. There is nothing to compare, unless the web app asks for a fingerprint. If the phone says to check the **Member key fingerprint**, compare it with the **Fingerprint** under **Your keys** on your **Settings** page. If they differ, remove the phone on the **Computers** page.

**If the phone shows Waiting for you to approve,** you compare first. In the web app, open **Computers** and click **Review and approve** next to the phone. Check that the page shows the same **device key fingerprint** as the phone, and that the **Member key fingerprint** on the phone matches the **Fingerprint** under **Your keys** on your **Settings** page. Approve the phone only if both match.

Until the phone is approved, it doesn't count. It checks every few seconds. Tap **Check now** to check at once. [Step 5 for a computer](#5-get-the-computer-approved) says more about both ways.

### 5. Turn on Screen Time

Tap **Turn on Screen Time**. You confirm with Face ID or your passcode. Faro then:

- turns on Apple's adult website filter, which is the same one as **Limit Adult Websites** in Content Restrictions;
- stops apps from being deleted while Faro is protecting itself;
- blocks explicit music, podcasts, books and TV in Apple's apps;
- keeps the date and time automatic.

To undo the Screen Time step, turn off Faro's access under **Settings**, then **Screen Time**. Your allies are told if you do.

### 6. Allow the VPN

Tap **Allow the VPN**. iPhone asks you to allow the VPN setting. After that:

- The VPN starts by itself after a restart or a network change. Turning it off, or turning off **Connect On Demand** in Settings, is reported to your allies.
- Once a month, Faro sends a notification that shows who it reports to.

### 7. The status screen

After setup, the **Faro** screen shows what is on and what isn't. Your allies are told when any of the protection below is turned off.

| The screen says | What to do |
|---|---|
| **Screen Time: On** | Nothing. |
| **Screen Time: Off.** Faro can be deleted and settings aren't applied | Tap **Turn Screen Time back on**. |
| **Website filter: On** | Nothing. |
| **Website filter: Starting** or **Stopping** | Wait a moment. |
| **Website filter: Off** or **Not set up** | Tap **Turn the filter back on**. |
| **Starts by itself: Connect On Demand is off** | Tap **Turn the filter back on**. |
| **Waiting to send** | Nothing. Faro keeps what it records and sends it once your instance answers. |

Near the top, under **Struggling?**, the **Reach out** button tells your allies you're reaching out. It appears once the phone is approved.

- Tap **Reach out**, then confirm with **Reach out**. Your allies get an urgent alert right away. It carries no message and no details. You see who answers in the web app.
- **Choose who, or write a message** opens the web app's Reach out page instead, and sends nothing from the phone.
- Faro sends at most 3 reach outs an hour, counting the ones from the web app. If you have no allies yet, or the phone can't reach your instance, Faro says so and nothing is sent.

Under **Never out of sight**, **Who Faro reports to** lists your allies. It shows each ally by the name you signed and a safety code, and says how many there are. The safety code belongs to the two of you. You can compare it at any time, whether or not you did before you approved them. Your web app shows the same code on the **Allies** page when you click **Safety code** next to the ally's name, and the ally has it on their **Safety code** tab. **Next monthly notice** shows when the next reminder is due. If notifications for Faro are off, the reminder can't appear. You can still open the same list from this screen.

### 8. Choose what is blocked

Tap **Choose what is blocked** on the status screen. Adult sites are always blocked. You can add:

- **Gambling sites**, under **Websites**. They are blocked in Safari and in every app.
- **Sites you choose**, under **Sites you choose**. Type a name such as `example.com`. It blocks that site and everything under it.
- **Apps and categories**, under **Apps**. Tap **Choose apps and categories**. Blocked apps show Faro's block screen. Faro never learns which apps you picked, only how many.
- **Other limits**: block explicit music, podcasts and books, and choose an **App Store age limit** (None, 4+, 9+, 12+ or 17+).

Tap **Save** under **Your changes** to apply them. Faro shows what each change does before you save.

- **Blocking more takes effect at once.**
- **Blocking less waits.** **Wait before loosening** sets how long, from 0 to 72 hours. It starts at 24 hours. Your allies are told when you ask, and again when the change takes effect. Until then, the old blocking stays. Under **Waiting to take effect**, tap **Cancel this change** to stop it. Once the time has passed, the change has taken effect, and it can't be cancelled.
- **Making the wait shorter also waits.** The current wait still has to pass first.

### 9. Leaving Faro

Tap **Settings**, then **Leave Faro**. Faro asks you to confirm with **Tell my allies and leave**. Then, in order:

1. Faro tells your instance that you are leaving. Your allies are told that Faro was removed from this phone.
2. Only when your instance has that message does Faro turn its protection off. Apps can be deleted again, Faro's Screen Time settings are cleared, and its VPN is removed.
3. Delete the Faro app: touch and hold its icon, then choose **Remove App**.

If the phone is offline, nothing changes. Faro says **Your allies haven't been told yet**. Tap **Try again** when the phone can reach your instance. If the message has been written but your instance hasn't confirmed it yet, Faro is still on. It has stopped sending anything else, and it leaves as soon as your instance has the message.

Turning off Faro's Screen Time access in Settings also works. Your allies are told about it.

#### If your instance is gone for good

Faro can't say goodbye through an instance that no longer exists, so **Leave Faro** can't finish. Do this instead:

1. Under **Settings**, go to **Screen Time** and turn off Faro's access.
2. Delete the Faro app.
3. If Settings still lists a Faro VPN, remove it under **General**, then **VPN & Device Management**.

Faro can't tell your allies this way, because the instance that would tell them is gone. Tell them yourself.
