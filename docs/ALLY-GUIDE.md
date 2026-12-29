# A guide for allies

**Who this is for:** someone who has been asked to be an **ally** in Faro: a friend, a mentor, a spouse, a small-group leader. You don't need to know anything about computers beyond using email and a web browser.

Someone you know has chosen to use Faro on their own computer, and they want you to help keep them accountable. Faro looks at their screen *on their computer*, and when something is flagged or Faro is switched off, it lets you know. You read what it found on a web page, and then the two of you talk.

That last part is the point. Faro exists to make honest conversations easier, not to catch anyone out.

## Contents

1. [A few words you'll see](#1-a-few-words-youll-see)
2. [Accepting the invitation](#2-accepting-the-invitation)
3. [Your keys and recovery code](#3-your-keys-and-recovery-code)
4. [Comparing the safety code](#4-comparing-the-safety-code)
5. [Reading what Faro shows you](#5-reading-what-faro-shows-you)
6. [Choosing how you're notified](#6-choosing-how-youre-notified)
7. [If you want to stop being an ally](#7-if-you-want-to-stop-being-an-ally)
8. [What the operator can and can't see](#8-what-the-operator-can-and-cant-see)
9. [Having the conversation](#9-having-the-conversation)
10. [Groups](#10-groups)
11. [If the member uses an iPhone](#11-if-the-member-uses-an-iphone)
12. [If the member blocks websites on a computer](#12-if-the-member-blocks-websites-on-a-computer)
13. [A daily passage on Home](#13-a-daily-passage-on-home)
14. [If the member uses Linux](#14-if-the-member-uses-linux)

---

*Checked against the code on 2026-11-29, for `0.1.1-beta.1`. Sections 2 and 4 were checked again on 2026-12-23, for `0.8.2-beta.1`. Section 14 was written on 2026-12-29, for `0.9.0-beta.1`.*

## 1. A few words you'll see

- **Member:** the person who uses Faro on their computer and invited you. Faro's pages call them one of the "People you support".
- **Ally:** you. Someone a member trusts to see their reports and alerts.
- **Your keys:** the one set of keys Faro makes for you, once, the first time something needs them. It's the same whether you are an ally, a member, or both.
- **Instance:** the Faro service your invitation came from. A church, a college, a small group or one person runs it. Its name is at the top of each page.
- **Operator:** the person or people who run your instance. (The admin console is where they work. This guide doesn't say "admin" or "server" for them.)
- **Passphrase:** like a password, but longer, for example a few unrelated words strung together. You choose it, or leave it out if your device can open your keys another way. It unlocks what the member shares with you.
- **Recovery code:** a long code Faro makes for you, as a spare key. It always opens your keys. If you forget your passphrase, the recovery code unlocks things instead. You can get a new one in **Settings**.
- **Passkey:** a way to open your keys in a browser, with your device's own check (such as a fingerprint, face or PIN) instead of typing. Save it in your phone's or computer's own passkeys, or on a security key: passkeys kept in some password managers, such as Bitwarden, can't open your keys yet, and Faro says so if you try.
- **Web filter:** the part of Faro that blocks websites a member chose, on a computer or an iPhone. It answers the device's name lookups (DNS: the step where a browser turns `example.com` into an address) and refuses blocked names. A **blocked lookup** is one of those refusals.
- **Private link:** an invitation link the member sends you themself, in a text or a messenger, or as a QR code you scan. It proves to each of you that the other's keys are real, so there is usually nothing to compare.
- **Safety code:** the 60 digits (12 groups of 5) that you and the member compare when you didn't use a private link, to make sure the member is approving *you* and not an impostor. You compare one code for the two of you, once. It is the same on both screens. It is not the 16-character **fingerprint** that identifies a key, which you may see under **Settings → Your keys**.

## 2. Accepting the invitation

The invitation reaches you in one of two ways:

- **The member sends you a private link themself,** in a text or a messenger, or as a QR code you scan with your phone. Keep that link to yourself, and don't put it in an email.
- **Faro emails you,** with the subject **"*Name* invited you to be their ally on *instance*"**.

Either way, it only works for the email address the member typed, for 7 days, and only once. If you have both, use the one the member sent you themself.

1. **Open the link** in the message or email, or scan the code. The page says **"You're invited to *instance*"**.
2. **Sign in.** Click **Sign in with *your email***, then **Email me a sign-in link**. There is no password: Faro emails you a link instead. Open that link within 15 minutes, on the same computer and browser. The page it opens says you opened a sign-in link: click **Sign in** on it. That brings you back to the invitation. (If it doesn't, open the invitation link again: the one you started from, not the sign-in email.)
3. **Make your keys.** The first time, the page shows **"Make your keys"**. Read [section 3](#3-your-keys-and-recovery-code) first. Choose how your keys open:
   - A **Passphrase**, typed twice (under **Type it again**). It must be at least 10 characters.
   - Or, if this device has a fingerprint or face check in the Faro Ally app, or a passkey in a browser, click the link that says so, for example **Use a passkey instead, with no passphrase**. Then no passphrase is needed.

   Click **Make my keys**. It takes a few seconds.
4. **Save your recovery code.** The page **"Save your recovery code"** shows it once and never again. Write it down, print it (**Print**) or copy it into a password manager (**Copy**). Then tick **I have saved my recovery code somewhere safe** and click **Continue**.
5. **Accept.** The page now shows **Your name** and the button **Accept *Name*'s invitation**:
   - Type **Your name** as the member knows you. They see it when they approve you, and the member signs it into the list of people their devices report to, so their iPhone shows it too. If you change your name later, their phone shows the new one after the member next changes their allies.
   - Click **Accept *Name*'s invitation**.
6. **Answer one question, or compare the safety code.** The page now says **"Invitation accepted"**.
   - **If you opened a private link,** it asks **"Did “*Name*” send you this link themself?"** The name is in quotation marks because it is only what your instance says the member is called. The question means the invitation link you opened first, not the email you got to sign in. Choose **Yes** only if *Name* sent it to you in a message or showed you the code, then click **Continue**. The page says **"You're done, and there is nothing to compare."** If it came in an email, even one with their name on it, choose **No**. If you can't remember, choose **I'm not sure**. Neither is a problem: you compare a safety code instead. The member may approve you before you have. Compare it all the same: until you do, what you see of them is marked as unconfirmed.
   - **If Faro emailed you the invitation,** or you chose **No** or **I'm not sure**, the page shows a long row of numbers. That is the safety code. See [section 4](#4-comparing-the-safety-code).
7. **Wait for the member to approve you.** Faro emails you when they do.

Until the member approves you, you see nothing about them, and the **Supporting** page lists them under **Waiting for approval**.

**If you already have keys** (because you are someone else's ally, or a member), step 3 is different: the page says **"Unlock your keys"**. Unlock with your passphrase or another way ([section 3](#3-your-keys-and-recovery-code)), type **Your name** if the page asks, then click **Accept *Name*'s invitation**. You use the same keys for everyone you support.

**If something goes wrong:**

- **"You're signed in as … but this invitation is for …"**: you signed in with a different email address. Click **Sign out and switch** and sign in with the address the invitation was sent to.
- **"This invitation no longer works"**: it expired, was already used, or the link was cut short when copying it. Ask the member to send a new one.
- **No sign-in email?** Check your spam folder. On the sign-in page, **Send another link** tries again.
- **You closed the page before you answered the question?** Faro doesn't ask it again. Compare the safety code instead ([section 4](#4-comparing-the-safety-code)).
- **"…the link couldn't be checked just now"**: click **Check again**.

### If the page says "Stop here"

After you accept with a private link, Faro checks that the link and your instance agree about whose keys are the member's. If they don't, the page says **"Stop here"** and **"This link doesn't match the keys this server lists for “*Name*”."** Nothing was signed with your keys. The page also takes your acceptance back, so you aren't left waiting for approval.

1. **Don't go on.** Check that the page says **"Your acceptance was withdrawn"**. If it says it couldn't be, click **Try to withdraw again**.
2. **Tell the member, in person or on a call.** Don't use Faro or email for this. Read them what the page said.
   If the page couldn't take your acceptance back, also ask them not to approve you, and to click **Decline** next to your name.
3. **Find out why together.** There is one harmless reason: the member replaced their keys after sending the link. If they did, ask them for a new invitation, and start again with that link. If they didn't, someone may have changed the link, or your instance may be giving you the wrong keys for them. Until you know, don't trust anything your instance shows you as theirs.

## 3. Your keys and recovery code

What the member shares with you is locked on their computer before it is sent, and only your keys can unlock it. It's unlocked inside your own browser. Your instance never sees your passphrase or your keys, so **nobody can reset them for you**, not even the people who run it.

Your keys always have a **recovery code**. A **passphrase** is optional. Your keys can also open with a fingerprint or face check in the Faro Ally app, with a passkey in a browser, or with keys sent from another device. In the app, that check is Touch ID or Face ID on a Mac, iPhone or iPad, Windows Hello on Windows (which also accepts your Windows Hello PIN), and your fingerprint or face on an Android phone with a strong sensor; Linux has none. You turn it on for each device in **Settings**, under **Your keys**. On Windows and Android, turning it on asks for the check once. Adding a fingerprint or face on an Android phone, like changing Touch ID or Face ID, makes the device's copy stop working: unlock another way, then turn it on again.

**Choosing a passphrase:**

- Use at least 10 characters. A few unrelated words, like `kettle orbit marigold canyon`, are easy to remember and hard to guess.
- Don't use one you use anywhere else, and don't tell anyone, including the member.
- A password manager is a good place to keep it.
- You can leave it out if this device has a fingerprint or face check, or a passkey. Without a passphrase, and without either of those on the device, you type your recovery code each time you unlock there.

**Getting your keys on another device:** on the new device, choose **Get my keys from another device** on the unlock screen. It shows a QR code and a link. On a device where your keys are already unlocked, open **Settings**, under **Your keys**, and choose **Send my keys to another device**. Scan the QR code with the phone's camera, or paste the link. Confirm, and unlock again. The device you sent from then shows six digits. Type them into the new device; it gives you three tries. Only do this with a device that is yours and in front of you.

**Keeping the recovery code safe:**

- It's 32 letters and numbers in 8 groups of 4.
- Keep it somewhere other than the computer you use Faro on: on paper in a drawer, or in a password manager.
- Anyone with the recovery code, and access to your email, could read what the member shares with you. Treat it like a house key.

**When Faro asks you to unlock:**

You unlock your keys on the **Supporting** pages whenever Faro needs to show you details, with your passphrase or another way above. It stays unlocked in that browser tab until you click **Lock** (top of the page), sign out, close or reload the tab, or leave it alone for 30 minutes. If that is too often, **Settings**, under **Your keys**, has **Lock my keys again**, where you can choose 2 or 8 hours instead; the choice is for that browser only. On a shared computer, keep it at 30 minutes, and click **Lock** and **Sign out** when you're done.

**If you forget your passphrase, or have none:** on any unlock screen, click **Forgot it? Use the recovery code** and type the recovery code instead. Then, in **Settings**, under **Your keys**, Faro asks you to choose a passphrase or add a passkey, so that you don't need the recovery code next time. Your recovery code keeps working afterwards.

**Changing your passphrase or recovery code:** open **Settings** (your name, top right). Under **Your keys**, in the part called **Passphrase and recovery code**:

- **Change my passphrase…** sets a new passphrase. (If you have none, the button says **Add a passphrase…**.) Tick **Also make a new recovery code** if you want a new code too.
- **Remove my passphrase…** takes the passphrase away. It's offered only when a fingerprint, face or passkey can still open your keys.
- **Get a new recovery code…** replaces your recovery code and keeps your passphrase. Use it if you lost the code, or think someone else has seen it. The old code stops working, and the new one is shown once, so save it.

Faro may ask you to unlock first. Nothing changes for the members you support: your safety code stays the same, they aren't told, and you can still read everything they share.

### If you lose every way to open your keys

If you lose your recovery code and every other way to open your keys (your passphrase if you have one, your passkeys, and your fingerprint or face), Faro can't get them back, and nobody can reset them, not even the people who run your instance. You can't read what the members you support share with you, and until you do something about it they don't know that. What you can do is **replace your keys with new ones**. You keep your account, and each member approves you again:

1. **Tell each member first,** so the email they get isn't a surprise, and so they know it was really you.
2. Open **Settings** and find **Replace lost keys** (the unlock screen links to it too, under **Lost your recovery code too?**). Click **Replace my keys…** and read what it will do.
3. **Confirm it's you.** Click **Confirm it's you**. Faro emails you a sign-in link, because this needs a sign-in from the last 10 minutes. Open it, and you're back on the same card.
4. **Choose how the new keys are locked:** a passphrase, or none. Tick the box that says you can't unlock your keys, and click **Replace my keys**. Faro shows a **new recovery code** once. Save it, tick **I have saved my recovery code somewhere safe**, and click **Continue**.
5. **Compare safety codes again** with each member ([section 4](#4-comparing-the-safety-code)). Your code is new, because your keys are. New keys always need this, even if you first accepted with a private link. It's on **People you support**, under **Waiting for approval**. When a member has approved you, you see what they share from then on.

What happens when you replace your keys:

- Each member you supported is emailed (**"*your name* replaced their keys"**), and it shows in their feed and their other allies' feeds as **"*your name* replaced their keys"**. Nobody can switch that off.
- You stop being their ally until they approve you again. Until then you see nothing of theirs and get no emails about them.
- What was shared with your old keys stays unreadable, for good. Faro shows those items as **Not shared with you**.
- In groups, you receive what people share with the whole group again once a facilitator confirms your new keys. If you were a group's only facilitator, there is nobody who can confirm it; that was already so once the keys were lost, and the group needs starting again.
- You can replace your keys once a day.

If you get an email saying your keys were replaced and it wasn't you, someone else got into your account: sign in, end the other sessions under **Settings**, and tell the members you support **not** to approve the new keys.

If you only want to stop being someone's ally, you can do that without your keys ([section 7](#7-if-you-want-to-stop-being-an-ally)).

## 4. Comparing the safety code

When you accept, the member has to approve you. Before they do, Faro makes sure that the person they are approving is really you, and that nobody (not even someone who broke into the instance) has slipped in their own key instead. There are two ways, and you need only one of them.

- **A private link.** If the member sent you the link themself, and you answered **Yes** when the page asked, you're done. You can skip the rest of this section. The link carried a secret that your instance never saw, so it stands in for the comparison. That works only because the link came straight from the member. If the people who run your instance could read it on the way, for example in an email, it would prove nothing. And it can't tell you who was really writing: if someone had taken over the member's phone or messenger account, a link from there would look the same. If you have any doubt, compare the safety code too. You can do that at any time.
- **A safety code:** 12 groups of 5 numbers that both of your screens show. You compare it when:
  - Faro emailed you the invitation;
  - you answered **No** or **I'm not sure**, or closed the page before you answered;
  - the page says your instance didn't take the proof from your link;
  - you became someone's ally through a group ([section 10](#10-groups));
  - you or the member replaced your keys;
  - the member's page asks them for it.

If you opened a private link and are comparing anyway, the member may approve you before you have compared. That's fine for them, because the link proved your keys to them. It didn't prove theirs to you, so compare the code with them all the same, before or after they approve you.

To compare the code:

1. **Meet in person or call each other.** Don't send the code by email or text message: the point is to hear it from each other.
2. **Read your code out loud.** You find it on the **"Invitation accepted"** page, on the **Supporting** page under **Waiting for approval** (unlock your keys first if it asks), or later in the **Safety code** tab on the member's page.
3. **The member checks it** against the code on their screen on their **Allies** page. While you wait, it's under **Compare codes and approve** or **Compare the safety code instead**: they tick that it is the same and click **Approve *your name***. Once they have approved you, it's under **Safety code** beside your name.
4. **On your side, click We compared it and it matches.** The code then shows **✓ Checked**. From then on Faro shows **Keys checked** beside their name wherever you are linked, and it counts on every device you use. If you answered **Yes** about a private link, you see the same without comparing.

You compare one code for the two of you. If you are each other's ally, you compare it once, not twice.

After that, if the member replaces their keys, you see **"*Name* replaced their keys"** wherever they are named. That's normal if they replaced them after losing them. If they didn't, ask them before you trust anything from them, and compare the new code.

If unlocking ever answers **"These are not the keys your account has now, so they were not used."** and you didn't replace your keys yourself, don't let the member approve anything. Tell them and the person who runs the instance.

## 5. Reading what Faro shows you

Click **Supporting** at the top of any page to see **"People you support"**. Click a name, or **Open**, to see that person's page. It has three tabs: **Activity**, **Notifications** and **Safety code**.

### Unlocking the details

At first, the **Activity** tab shows only what your instance knows: *what kind* of thing happened and *when*, with **🔒 Details encrypted** underneath. Unlock your keys in the box headed **"Unlock to see the details"**, with your passphrase or another way ([section 3](#3-your-keys-and-recovery-code)). Faro then opens each item in your browser.

You only see things from after the member approved you. Older items say **"Not shared with you"**.

### Finding your way around

- The drop-down list picks how far back to look: **Last day**, **Last 7 days**, **Last 30 days** or **Last 90 days**.
- **Everything**, **Urgent** and **Reports** filter the list.
- The list refreshes itself every couple of minutes, or click **Refresh**.
- Items marked **Server** were noticed by the instance itself (for example, a computer that stopped checking in), rather than sent by the member's computer.

### Is it really from their computer?

Each computer signs what it sends, and the member's key vouches for each computer. Your browser checks every item against the member's key, which you checked with a private link or a safety code ([section 4](#4-comparing-the-safety-code)), so your instance can't make up an item, change one, or quietly drop one without it showing:

- **✓ Every event and report below is signed by one of their computers, and their history has no gaps** means everything checked out.
- **Unconfirmed** next to items, and a note at the top, means you haven't checked this person's keys yet, with a private link or a safety code. The items may be real, but nothing proves your instance didn't make them up. Compare the safety code: yours is in the **Safety code** tab.
- **Not verified** means the item isn't what the member's computer signed. Its details aren't shown. Ask the member, and tell whoever runs the server.
- **The history the server provided has gaps** lists events from a computer that are missing, or that your instance holds but didn't list. A computer that couldn't send for a long time can lose events too; your instance then also shows a **chain gap** alert. A **chain gap** alert after your instance was restored from a backup is also expected: the operator should have warned you. Either way, it is worth a conversation.

### Urgent, normal and daily items

- **Urgent** items have an **Urgent** label. They are things you'd probably want to hear about soon: something on screen rated **high** or **medium** (both urgent by default), signs that Faro was switched off or interfered with, a computer that stopped checking in, or Faro being uninstalled.
- **Normal** items have no label. They are worth knowing but not pressing: a change to Faro's settings, an ally being added or removed, or the member keeping their history for less time. (Monitoring being paused or resumed would show here too, but nothing in the beta can start a pause, so you shouldn't see one.)
- **Daily reports** are titled **Daily report**. Once a day the member's computer sums up the day: how many times it checked the screen and how many were flagged. Click **Show the report** to see:
  - **Activity**: a bar showing when the computer was in use, idle (screen on, no keyboard or mouse use; checks continue, less often), locked, asleep or off, and any time it was **Not monitored** (a pause would show here, but the beta has none);
  - **Screen checks**: how many checks were **clean**, **low**, **medium** or **high**;
  - **Flagged moments**: each flagged moment, with its blurred picture and the reasons;
  - **Most used apps** and **Most visited sites**, only if the member shares them. The beta has no page for that, so expect to see neither;
  - **Health**: **✓ No problems**, or a list of anything that went wrong.

Everyday screen checks that found nothing don't show up one by one. They're only counted in the daily report.

### Flagged moments

When an item says **"Something was flagged"**, unlocking it shows how it was rated and why (for example "from what was on screen" or "from the website"), which app it was in, the window's title, the web address if it was in a browser, and which account on the computer was being used.

Faro decides what to flag by itself, on the member's computer, and it makes mistakes. A flag is a reason to ask, not a verdict.

### Why the pictures are blurred

The small pictures (called **Blurred picture** in Faro) are blurred on the member's computer, heavily, before anything is saved or sent. They show the general idea, such as "a video with a person in it", without the explicit detail. The clear picture is thrown away straight after, so Faro can't un-blur it: not for you, not for the member, not for the operator. There is no setting to turn this off.

This protects you as well as the member. **Faro never shows you a clear image**, but a blurred picture can still be recognisable and upsetting. If one is, close the page and take a break, and talk to the member or someone you trust.

**If something looks like child sexual abuse material** (a sexual picture of someone who might be under 18, or a website name or window title that points to it), don't download it, save it, screenshot it, photograph it or send it to anyone, not even the person who runs your instance. Click **Lock**, close the page, and read [what to do if you see apparently illegal material](operators/ILLEGAL-MATERIAL.md): it says how to report it and what Faro keeps.

### Tamper alerts

Anyone who controls their own computer can switch Faro off. Faro can't prevent that. What it does is make sure you are told, or at least see the computer stop checking in. A missed check-in can't tell a closed laptop from Faro being removed: an uninstall that can't reach the instance (`faro-uninstall --force` on a Mac, or a Windows uninstall while the instance is unreachable) shows up only that way. These are the alerts you may see for a computer. Alerts about an iPhone are different: see [section 11](#11-if-the-member-uses-an-iphone). A Linux computer has some of its own: see [section 14](#14-if-the-member-uses-linux).

| What it says | What it means |
|---|---|
| **Possible tampering** | Something interfered with Faro. Unlocked, it says what: a permission Faro needs was turned off, Faro was stopped several times, part of Faro was changed, the computer's clock was changed, or someone used an account on the computer while Faro wasn't running in it. |
| **Screen Recording is off on *computer*** | What a **Possible tampering** alert becomes once unlocked, when the cause is that Faro doesn't have the Mac's Screen Recording permission, so it can't see the screen. Macs only: Windows has no such permission. It says whether the permission was turned off or Faro never had it on that computer (a new install, or a reinstall, which can drop it). The member is told on the computer too. To fix it, they open System Settings → Privacy & Security → Screen & System Audio Recording and switch on Faro Agent, or, if it's already on, remove it with − and add it again. |
| **A window was hidden from Faro on *computer*** | What a **Possible tampering** alert becomes once unlocked, when an app on the member's Mac or Windows PC kept one of its windows out of screenshots and screen recordings. Faro's captures then show whatever is behind that window, so Faro couldn't see what it showed. The alert names the app and who signed it, for example "Viewer (signed by Example Inc.)", "(team ABCDE12345)" or "(unsigned)", but never the window's title. Faro reports the same app again every hour while it goes on. Some apps do this on purpose: password managers, video players with copy protection, screen-sharing tools. But any app can, so it is also a way around Faro, and a browser or viewer doing it deserves a question. The member is told on the computer too. |
| **Faro can't see one of the monitors on *computer*** | What a **Possible tampering** alert becomes once unlocked, when Faro sees the other monitors but not this one. A screen that is failing or just being plugged in can do it. |
| **Faro kept restarting** | Faro was stopped and had to restart several times within an hour. |
| **Faro stopped on a computer** | Faro was uninstalled, moved to another instance, or the member deleted their account. |
| ***Computer* isn't sending what it records** | The computer is online, but something is holding back what Faro records. |
| ***Computer* isn't sending its reports** | The computer keeps checking in, but no new report has arrived from it for more than a day. A computer that was away first gets time to send what it kept. |
| **Events from *computer* are missing** | Some records never arrived, or were removed. |
| ***Computer* sent something that didn't verify** | Something arrived that the member's computer didn't really send, or that was changed on the way. |
| ***Computer*'s clock is wrong** | The computer's time is very different from the server's. |
| ***Computer* was removed** | The member removed the computer from Faro, so it no longer reports. |

### Is it still off?

An alert says what happened at that moment. Under the alerts that say part of Faro is off (**Screen Recording is off**, **Accessibility is off**, Faro couldn't see the screen, **Faro's web filter is off**, **Screen Time protection is off**, a computer that stopped checking in), Faro adds a line that starts with **Now:** and says how things stand since:

| Now: … | What it means |
|---|---|
| **Screen Recording has been back on since today at 14:05** | The computer itself reported it back on at that time. Faro only says this when the device says so. |
| **… was back on yesterday at 09:10, then off again today at 08:02. See the later alert.** | It came back, then went off again. The later alert has its own **Now:** line. |
| ***Mac-X* hasn't said Screen Recording is back on.** | The computer is still checking in, but hasn't reported it on again. It may still be off. Computers and Android phones with an older Faro never report it, so this is what you see for them even after it was fixed: ask. |
| **Not known: *Mac-X* stopped checking in …** | The computer went quiet after the alert. A quiet computer is never taken as fixed. |
| **… was back on …, but *Mac-X* stopped checking in …, so how it is now isn't known.** | It came back, and then the computer went quiet. |

Times are in your time zone, like the rest of the page. The line is worked out in your own browser or Faro Ally from what you can already open: later items from the same computer or phone (a **back on** item, a later alert, an iPhone's daily report) and the instance's check-in alerts. Only items that pass their checks count. The line adds context: the alert stays urgent and keeps its place, and **Resolved** is still yours to choose. The emails can't say any of this, because an email can't change after it is sent; open the alert in Faro to see it.

When something comes back on, you also see an item of its own, for example **"*Mac-X*: Screen Recording is back on"** or **"*Phone-X*: Faro's web filter is back on"**. It is a normal item, in the hourly digest, and you can switch it off with the other normal items. An older web page or Faro Ally shows it as **Monitoring resumed**.

Some of these have innocent causes: a system update can switch a permission off, for example. During the closed beta, setting up Faro also causes some of them: [BETA.md](BETA.md#4-known-limitations-and-false-alarms) says which to expect. Others are hard to explain away. Either way, the right response is to ask.

### Missed check-ins

Every computer with Faro checks in with the instance every few minutes. If one goes quiet for longer than the instance allows (3 hours unless the instance's admin changed it), you get an urgent **"*Computer* stopped checking in"** alert. It says what the computer last reported, for example **going to sleep** or **shutting down**. When it comes back, you see **"*Computer* is back online"**, with how long it was silent, and the earlier alert's **Now:** line says it has been checking in again since then.

A missed check-in often just means the laptop was closed, switched off or away from the internet for a while. Faro can't tell that from Faro being removed, so treat it as a question, not an answer. "Going to sleep" before a long silence usually means exactly that. A computer that was "in use" and then went silent is more worth asking about.

**If the instance itself goes down, that's never blamed on the member.** Instances run by churches and small groups sometimes go offline: a power cut, a restart. Faro keeps track of its own downtime. It never counts time when your instance was down as the member's computer being silent, and after it starts again it waits a full grace period before judging anyone. Meanwhile the member's computer keeps its records and sends them once the instance is back, and if anything is missing, you'll see **"Events … are missing"**.

### Other items you might see

- **"The account was disabled by an admin"**: the operator stopped the member signing in. Their computers keep reporting to you. Faro always tells the person and their allies when an admin does this, and the same if an admin disables an ally's account.
- **"The account is being deleted"**: the member asked for their account to be deleted. The item gives the date. Until then nothing changes: their computers keep reporting to you, you can open what they sent, and they can still cancel. After that date, everything about them is removed from the instance. **"*Name* is deleting their account"** means the same thing for one of their other allies, who stops being an ally on that date. If someone cancels, you see **"…cancelled deleting their account"**. You're emailed about all of these.
- **"The details are no longer stored"**: the item is older than the instance (or the member) keeps things for.
- **"The details couldn't be decrypted"**: the item may have been damaged or tampered with. Worth mentioning to the member.

The member sees exactly what you see, on their own **Activity** page.

## 6. Choosing how you're notified

Everything about how Faro tells you is on one page, **Notifications**. Open it from the card at the top of **Settings**, or from a person's page: click the **Notifications** tab, which says whether alerts about them follow your default, and click **Change how you hear about *Name***. Emails and pushes never contain details, only that something happened, for example *"Urgent: new alert for Sam"*. You always sign in to Faro to read what it was.

**How you hear about people** is your default. It applies to everyone you hear about: each person you support, and yourself. For each kind of item, choose the email, **Email right away**, **Hourly digest** or **No email**, and, if your instance sends push notifications, tick **Push** to have Faro Ally wake your phone. The two are separate: a push can come without an email.

| Row | What it covers | Starts as |
|---|---|---|
| **Urgent** | Tamper, missed check-ins, high flags, medium flags | Email right away, and push |
| **Normal** | Settings and ally changes | Hourly digest, no push |
| **Everything else** | Low-rated items | No email, no push |

**Email right away** means straight away, unless quiet hours hold it. The **hourly digest** is one email that gathers up everything waiting, sent an hour after the first item in it. A push for an item that has no email right away comes on its own, and many items at once make one push, then at most one every two minutes.

Tick **Hold emails and pushes until quiet hours end** and pick the times if you don't want to hear from Faro overnight. You have one set of quiet hours, for everyone. Emails and pushes that come during them, urgent ones included, wait until the end. The alerts that can't be switched off (below) wait at most 12 hours, however long your quiet hours are. The times are in your browser's time zone when you save them, and they follow daylight-saving changes. If a note says the clocks changed since you saved, save again.

Under **Exceptions**, each person shows **Follows the default**. Click **Make an exception** to choose differently for one person: their rows replace your default for alerts about them. **Remove the exception** puts them back on the default. Click **Save** when you're done: it keeps the default, the quiet hours and the exceptions together.

**Push on your phones** lists the phones where Faro Ally has push turned on. Push is turned on in Faro Ally on the phone itself (the page has the switch when you open it there). If none of your phones has push on, the page says so: your push choices wait until one does. If your instance doesn't send push notifications, the page says that instead, and the push switches aren't shown. Whatever you choose, everything still appears on the **Activity** tab.

### Why some alerts can't be switched off

If you choose **No email** for **Urgent** or **Normal**, Faro tells you: **"Some alerts can't be switched off: Faro being stopped, removed or interfered with, a computer that stops checking in or isn't sending what it records, missing or unverified records, a computer being removed, an ally being removed or leaving, an account being disabled by an admin, and an account being deleted or its deletion cancelled. With No email, they still arrive in the hourly digest, whether push is on or off."** The page's **Always sent** section lists these too.

That's on purpose. If these alerts could be switched off, Faro could be quietly silenced: by accident, or by someone talking you into it. So the most you can do is move them into the hourly digest. These are the ones, by what they say in the list:

| What it says | Urgent or normal |
|---|---|
| **Possible tampering** | Urgent |
| **Faro stopped on a computer** | Urgent |
| ***Computer* stopped checking in** | Urgent |
| ***Computer* isn't sending what it records** | Urgent |
| ***Computer* isn't sending its reports** | Urgent |
| **Events from *computer* are missing** | Urgent |
| ***Computer* sent something that didn't verify** | Urgent |
| ***Computer* was removed** | Urgent |
| ***Name* was removed as an ally**, or ***Name* stopped being an ally** | Normal |
| **The account was disabled by an admin** | Urgent |
| ***Name*'s account was disabled by an admin** | Urgent |
| **The account is being deleted** | Urgent |
| ***Name* is deleting their account** | Normal |
| **The account deletion was cancelled**, or ***Name* cancelled deleting their account** | Normal |

You'll always hear about those, at least in the hourly digest. Everything else can be switched off, including flagged moments, **Faro kept restarting**, ***Computer* is back online**, and the items that say something is back on. If Faro is stopped again and again, you get **Possible tampering**, which can't be switched off.

## 7. If you want to stop being an ally

It's fine to step back. It's kinder to tell the person first, so it isn't a surprise and they can ask someone else.

1. Open the person's page from **Supporting**.
2. At the bottom, click **Stop being *Name*'s ally…**.
3. Read the message and click **Stop being their ally**. (Click **Cancel** if you change your mind.)

What happens:

- You lose access to their reports and alerts straight away, and you stop getting emails about them.
- Faro tells them by email (**"*your name* is no longer your ally"**) and in their feed (**"*your name* stopped being an ally"**). Their other allies see that in their feeds too.
- They're asked to confirm their updated list of allies. Until they do, their computer still locks new items for you, but the server won't give you anything.

If they invite you again later, you can accept with your existing keys.

**Deleting your Faro account** ends all of this at once: open **Settings** (your name, top right) and use **Delete your account** at the bottom. You need to have signed in within the last 10 minutes (it offers to send you a sign-in link), and you type your email address to confirm. Everyone you support, and their other allies, are emailed straight away, or in their next digest. For 7 days nothing else changes, you can still sign in, and every page has a **Cancel deletion** button. After that you stop being anyone's ally and your account, your keys and your settings are deleted.

If the member removes you as an ally, Faro tells you, and their page says **"You aren't an ally for this person (any more)"**. A member can't remove an ally without the other allies being told either.

## 8. What the operator can and can't see

Someone runs the Faro instance your invitation came from: maybe your church's IT volunteer, a college, or the member themselves. That is the **operator**. Faro is built so that **they can't read what's on anyone's screen**, with one limit, which comes at the end of this section.

**They can see:**

- names, email addresses and who is whose ally;
- the names of the member's computers and when each last checked in;
- *when* things happen, what *kind* of thing it was (a flag, a tamper alert, a pause) and whether it was urgent, but not what it was about;
- when emails were sent.

**They can't see:**

- reports, flagged moments, pictures, web addresses or what triggered an alert. These are locked on the member's computer and only unlocked in your browser and the member's;
- your passphrase, recovery code or keys;
- a way in: they can't make themselves (or anyone else) someone's ally, and an admin account gives no access to anyone's reports.

**One honest limit:** the web page you use to read reports comes from your instance. If the person running it changed that page on purpose, they could in principle capture what you type to unlock your keys, and with it read what the member shares with you. So it matters that the instance is run by someone you trust. A separate desktop app for allies, which wouldn't depend on the server for this, is planned.

Every instance publishes its own notice saying exactly what its operator can see. Click **What this instance can see** at the bottom of any Faro page to read it. The people who run your instance may also publish a longer privacy notice of their own, saying who they are, how long they keep backups and how to contact them (the Faro project gives them [a template](operators/PRIVACY-NOTICE.md)). Ask them for it if you can't find it.

## 9. Having the conversation

Faro's real goal is honest conversation, not policing. The person you support chose this for themselves, and chose *you*. Your job isn't to catch them out or keep score; it's to be someone they can be honest with.

- **Agree how you'll talk before anything comes up.** For example, a short call every week, plus a message from them if they have a hard day. Talk about what you'll each do when an alert arrives.
- **Ask before you assume.** Flags can be mistakes, and tamper alerts and missed check-ins often have ordinary explanations. Start with a question: "I saw something come up on Tuesday evening. What was going on?"
- **Stay calm.** If you react with shock or anger, honesty gets harder next time. Thank them for being open, even when the news is bad.
- **Remember they see the same thing.** Everything you see, they can see on their own page. There are no secrets about what you were shown.
- **Keep it between you.** Don't share what you see with other people unless they've agreed to it. The one exception is what looks like child sexual abuse material: report it, without copying it ([what to do](operators/ILLEGAL-MATERIAL.md)).
- **Look after yourself.** You're not responsible for their choices, and you don't have to read every report the day it arrives. If this becomes too much, say so; it's fine to [step back](#7-if-you-want-to-stop-being-an-ally).
- **Ask whether it is still their choice.** Faro is for someone who chose it. If the member seems to be there because someone made them, or says so, don't push them to stay: Faro has no quiet way out (every exit tells you), but a member can always leave. Removing a computer or deleting their account needs no administrator password. See [If this wasn't your choice](MEMBER-GUIDE.md#if-this-wasnt-your-choice) in the member guide.
- **Get help when it's beyond you.** If you're ever worried about someone's safety, contact people who can help, such as a pastor, a counsellor or, in an emergency, the emergency services. Faro isn't an emergency service.

### An ally holding the administrator password

Some members and allies agree that the ally keeps the administrator name and password of the member's Mac or Windows PC, so the member can't uninstall Faro alone. The Faro installers suggest it. That is their own arrangement: Faro doesn't set it up or rely on it, and can't tell whether anyone holds it.

Be careful with this, as with a passcode on an iPhone ([section 11](#an-ally-holding-the-screen-time-passcode)). Faro's rule is that a member can always leave. Uninstalling Faro needs that password, so holding it can stop a member from leaving by the front door. The member can still remove the computer (**Computers → Remove…**, which stops it reporting) or delete their account (**Settings → Delete your account**, which takes 7 days) without it, and you are told either way. Before you agree to hold the password, talk through what happens if the member wants out, agree on it in advance, and don't use it to keep someone in Faro who wants to leave.

## 10. Groups

Some people using Faro also belong to a **group**: a recovery group, a small group at church, a team that meets each week. Being in a group shares nothing about anyone's computer. Nobody in a group sees your reports or alerts, and you see no one else's unless you are their ally. A group shows **nothing about you unless you choose**: under **What this group can see about me** you can tick **Show my status** (a dot beside your name: Monitoring on, Paused, Not checked in or No computer yet) and **Show my allies in this group** (who in the group is your ally, and whose ally you are). Other people can choose the same, so you may see those two things about them, and never more.

- **Joining.** Someone invites you by email, or you ask to join a listed group (below). Open the invitation from the email, or choose **Look at it** under **Invitations** on the **Groups** page. Read the group's name, its description and who invited you, then choose **Join this group** or **No thanks**. Whoever invited you sees only whether you accepted.
- **Leaving.** Open the group, choose **Leave group…**, then **Leave group**. The facilitators are told, unless the group is archived. You can leave an archived group, and untick your sharing there. Your alliances stay as they are.
- **Writing and facilitating.** Anyone with their keys can write check-ins, replies and notes in a group, and can be asked to facilitate, whether or not they are someone's ally.
- **Being asked to facilitate.** A facilitator can only *ask* you to facilitate. You become one only by accepting, within 14 days. The notice names whoever asked, never the group.
- **Being asked, offered or partnered.** Proposals to you from people in a group wait under **Waiting for you** on the group's page. Someone can ask you to be their ally, offer to be yours, or suggest you partner up, which makes you allies of each other. Choose **Accept** or **Not now**, or **Decide later** to leave it. If you say no, the person is never told that. Their proposal shows as pending until it runs out after two weeks.
- **Comparing safety codes.** Accepting doesn't make the alliance active yet. It waits under **Compare at your next meeting**. Meet in person or on a call, choose **Compare codes**, and follow [section 4](#4-comparing-the-safety-code). Each of you approves only your own side.
- **Finding a group.** Choose **Find a group** on the **Groups** page. You can search by name, and only groups listed on this instance appear. You see whether a group is full, never who is in it. Choose **Ask to join**. The facilitators say yes or no and don't have to say why. If the answer is no, the page shows the date you can ask again.

### Reach outs and check-ins

- **Reach outs.** Every signed-in person has a **Struggling?** card on their **Home** page. When a member you support reaches out, you get an urgent alert, **"*Name* is reaching out"**, with no details in the email. Open Faro to see it, and any message they wrote (you can read it only with your passphrase). Answer **I'll call** or **I'm here**. Others who were told see that someone answered, so five people don't all call. They come right away unless you choose otherwise: under **Notifications → Reach outs** (a person appears there once you change something for them, for example **Let their reach outs through quiet hours**) you can choose, for each person, right away, in your hourly digest, or off. They always show in Faro, on Home, for a week or until you choose **Dismiss**. Dismissing is for your account, so it is gone on every device you are signed in on, and the person who reached out isn't told. **Show earlier reach outs** brings back the ones your instance still keeps. A reach out is a request for company, not a report: there is no screen content in it.
- **Check-ins.** In a group, a person can write a short check-in for the people they choose: how it's going from 1 to 5, what went well, what was hard. You see the ones sent to you under **Check-ins** on the group's page, and can reply privately. A check-in never sends a notification, so nobody is alerted that one was written.
---

## 11. If the member uses an iPhone

Some members use an iPhone. Faro on an iPhone works differently from Faro on a computer. It **blocks** adult websites and apps on the phone. It doesn't watch the screen, takes no screenshots and can't see what is on it. So an iPhone sends no screen checks, no pictures and no blurred screenshots. The member may also choose more things to block, such as gambling sites, sites they name, or apps. Faro counts how often a blocked app was opened, but never learns which app it was.

What you see is about the blocking: whether protection stayed on, what was blocked, and any change to it.

### The iPhone's alerts

An iPhone's alerts use the phone's name, such as **iPhone-X**. They are the ones you may see:

| What it says | What it means | What to say |
|---|---|---|
| **Screen Time protection is off on *iPhone-X*** | The member turned off Faro's Screen Time access. The blocks and app shields are gone, and Faro can now be deleted from the phone. This one is urgent. | "I saw that Faro's Screen Time access was turned off on your phone. What happened?" |
| **Faro's web filter is off on *iPhone-X*** | The VPN setting that checks website names has stopped. The alert says why: the VPN was switched off, Connect On Demand was turned off, another VPN took over, or the Faro VPN was deleted. Sometimes the phone doesn't say why. This one is urgent. | "Faro's web filter stopped on your phone. Do you know why?" |
| **Faro's Screen Time settings were changed on *iPhone-X*** | The settings Faro applies were cleared or changed, although Screen Time access is still on. This one is urgent. | "Some of Faro's Screen Time settings on your phone changed. What happened?" |
| **Protection on *iPhone-X* is being loosened** | The member asked to unblock something, or turn off a limit. It takes effect later. See [pending loosenings](#pending-loosenings) below. | "You asked to unblock something. Can we talk about it before it takes effect?" |
| **Faro settings changed** | The member blocked more, or a change took effect. It takes effect at once. | Nothing urgent. You might ask what prompted it. |
| **A change to *iPhone-X* was cancelled** | The member cancelled an unblocking before it took effect. Nothing changed. | Nothing to act on. |
| **Something was flagged** | A burst of blocked lookups came in a short time. The details say how many, and whether the phone's screen was on. Adverts and link previews can cause some of these. | "Your phone tried to reach a lot of blocked sites in a short time. What was happening?" |
| **Faro was removed from *iPhone-X*** | The member chose **Leave Faro** on the phone, so Faro was removed from it. This one is urgent. | "Did you remove Faro from your phone?" |
| ***iPhone-X* hasn't checked in for 3 hours** | The phone has been silent for longer than the instance allows. The alert says how long, and what the phone last reported. A phone that is switched off or out of signal looks like this. | Ask what happened, as you would for a computer ([missed check-ins](#missed-check-ins)). |

An iPhone doesn't send a **back on** item. Its daily report says when the web filter and Screen Time were on, so the **Now:** line under **Faro's web filter is off** or **Screen Time protection is off** ([Is it still off?](#is-it-still-off)) says the time it came back once the next daily report has arrived. Until then it says the phone hasn't said so.

**An Android phone** blocks websites the same way (a VPN that only checks website names), and its alerts read like these, with the phone's name. **Faro's web filter is off on *Phone-X*** says why: the VPN was switched off, another VPN took over, Always-on VPN was turned off for Faro, or the phone's Private DNS is set to a provider's name, which Faro can't see into. It is urgent, and you can ask the same question: "Faro's web filter stopped on your phone. Do you know why?" Once every cause has cleared, the phone sends **"*Phone-X*: Faro's web filter is back on"**, and the alert's **Now:** line says since when. **A site you blocked opened anyway** means a blocked site reached the screen without Faro's filter having blocked its lookup, for example through a browser's own secure DNS.

Some things are only context and don't come as alerts. An example is a VPN that is connected while Faro is on, or a phone that looks jailbroken. They appear in the daily report.

Blocked lookups and blocked app counts don't come as separate alerts. They are in the daily report.

### Pending loosenings

A loosening is when the member unblocks something, or turns off a limit. It doesn't take effect at once. It waits for the wait the member chose, which is 24 hours unless they changed it. The member can set it from 0 to 72 hours.

You hear about it twice:

- **When it is asked for**, for example: "Gambling sites will be unblocked on iPhone-X tomorrow at 21:04. That is after the member's 24 hours delay. The member can still cancel it."
- **When it takes effect, or is cancelled.** A cancelled change says the member cancelled it before it took effect, and that nothing changed.

Until the time has passed, the old blocking stays. Only the member can cancel a pending change. You can't, and Faro doesn't let you stop it. If you see one you didn't expect, talk to the member about it.

### What the iPhone report shows

The daily report for an iPhone has no activity timeline and no screen checks. It shows:

- **Protection:** for each period, whether Screen Time and the web filter were **on**, **off** or **unknown**. It says unknown when the phone couldn't tell.
- **Changes to protection:** each unblocking that was asked for, took effect, or was cancelled, with its time.
- **Blocked lookups:** for each day, how many were blocked, by category (**adult** or **gambling**). It lists the names of those sites, with how often each was blocked. Other sites are counted, not listed.
- **Blocked apps opened:** for each day, how many times a blocked app was opened, and how many times the block screen was closed. Faro never records which app.
- **Flagged bursts:** moments flagged for a burst of blocked lookups, with their reasons.

At the top of each iPhone report there is this notice: "Faro on iPhone blocks; it doesn't see the screen. It can't block sites reached through some private DNS services or apps."

### An ally holding the Screen Time passcode

Some members and allies agree that the ally holds the Screen Time passcode on the member's phone. This is the member's and the ally's own arrangement. Faro doesn't set it up, doesn't ask for the passcode and doesn't rely on it. Faro can't tell whether anyone holds it.

If a passcode is set, changing Faro's Screen Time settings may need it. Turning off Faro's Screen Time access may need it too, depending on how iOS handles this.

Be careful with this. Faro's rule is that a member can always leave. A passcode held by an ally can stop a member from leaving. Before you agree to hold one, talk through what happens if the member wants out, and agree on it in advance.

## 12. If the member blocks websites on a computer

Some members block websites on their own Mac or Windows PC, from their web app. The computer's filter blocks them, and a blocked site opens a screen in the browser instead. You can't choose what is blocked, and you can't change the list. What you see is the changes to it, and whether the filter stayed on. Alerts about a computer's filter name the computer, as they do for the iPhone.

| What it says | What it means | What to say |
|---|---|---|
| **The member asked to unblock example.com on *Mac-X*** (urgent) | It takes effect after the member's wait, unless the member cancels it. You get this alert within about a minute of the request, not in a digest. | "You asked to unblock a site. Can we talk about it before it takes effect?" |
| **Faro's web filter is off on *Mac-X*** | The computer's DNS no longer goes through Faro. The alert says why. Once the filter is seen on again, the computer sends **"*Mac-X*: Faro's web filter is back on"**, and the alert's **Now:** line says since when | "Faro's web filter stopped on your computer. Do you know why?" |
| **A blocked site was opened on *Mac-X* without going through Faro's web filter** | Something got around the DNS filter: a browser's own secure DNS, a cached name, a proxy | "A site you blocked opened anyway. What happened?" |

The first one is urgent, so it's emailed straight away unless you've chosen a digest for urgent alerts ([section 6](#6-choosing-how-youre-notified)). When it takes effect, or the member cancels it, you're told, as a normal item. Until the wait is over, the old blocking stays.

Other things you may see, which aren't alerts:

- **A block list warning** on a computer, when it hasn't yet received the member's latest list ("Mac-X has block list 4; the latest is 5"). It clears once the computer has the new list.
- **Blocked sites opened** in the daily report: how many times the block screen was shown, and how many times **Go back** was used, per day. It never names a site.

## 13. A daily passage on Home

If the instance offers it, **Home** asks you once whether to show a passage of Scripture there each day, with an engraving beside it. It is the same for allies and members.

- **The day decides the passage.** Everyone on the instance who has it on reads the same one. It has nothing to do with anyone's reports, yours or the member's.
- **You choose the rest** in **Settings**, under **Daily passage**: on or off, the translation, the pictures (all the engravings, the ones without depictions of Christ, or none) and whether the church season is named.
- **It is kept on this device,** in this browser or in Faro Ally, not in your account. Nobody is told what you chose.

## 14. If the member uses Linux

**Faro for Linux isn't released.** Only a few testers have it, and it has not been tried enough to rely on. What you see is as for a Mac or a Windows PC, with these alerts besides. Faro names the computer, here *Laptop-X*.

| What it says | What it means | What to say |
|---|---|---|
| **Screen sharing is off on *Laptop-X*** | The desktop asks whether Faro may see the screen. The member declined, stopped it, or never allowed it. Nothing on the screen is checked meanwhile. It asks again later and at each login | "Your computer asks to share the screen with Faro. Did you say no?" |
| **Faro lost its access to the screen on *Laptop-X*** | It had been allowed, and the desktop forgot it: after another monitor or an update, for example. The member had ten minutes to allow it again | "Faro can't see your screen since this morning. Can you share it again?" |
| **Faro can't see one of the monitors on *Laptop-X*** | The others are checked. Maybe one was left out when the member chose what to share | "Did you leave one screen out?" |
| **Faro can't see the screen in this kind of desktop session on *Laptop-X*** | Linux has many desktops, and a person can choose another one at each login. This one offers Faro no way to see it. The alert names it, and says which ones work | "Why did you use another desktop?" |
| **Faro's GNOME Shell extension is off on *Laptop-X*** | Somebody turned off the part that says which app is in front. The screen is still checked | "Did you turn Faro off in the Extensions app?" |
| **Faro's GNOME Shell extension can't run on *Laptop-X*** | The same part doesn't work with that version of the desktop. Nobody turned it off | Nothing to ask. Logging out and in, or a newer Faro, may help |
| **Faro's script in KDE is off on *Laptop-X*** | What tells Faro which app is in front keeps being stopped. The screen is still checked | "Something stops a part of Faro. Do you know what?" |
| **KDE's permission for Faro to see the screen is off on *Laptop-X*** | A file in the member's own folder took it away. Faro asks to share the screen instead | "There's a file that gets in Faro's way. Can you delete it?" |
| **A window was hidden from Faro on *Laptop-X*** | KDE lets anyone hide a window from screenshots, from the window's own menu, so here it was chosen for that window, or for that app by a rule | "Why was that window hidden?" |
| **Faro can't read the browser's address on *Laptop-X*** | A setting that lets Faro see which website is open was turned off. The screen is still checked. Turning off a screen reader or an on-screen keyboard can do it too, without meaning to | "Can you log out and in, and start the browser again?" |
| **Possible tampering**, saying that another program took the place of **PipeWire** or another part of the desktop | Faro sees the screen through programs of the desktop. One of them wasn't the system's own, was started with a setting that can change it, or was being watched by another program | "Something stood between Faro and your screen. What was it?" |

Most of these have a **Now:** line and an item of their own when it is over, for example **"*Laptop-X*: Faro can see the screen again"** ([Is it still off?](#is-it-still-off)). A hidden window and another program in the desktop's place have none.

**In the daily report** you also find which kind of session each account was in ("GNOME on Wayland", "KDE on Wayland", "X11"), and may find that Faro couldn't read the address in a browser. The first says how much a technical person could get around, below. The second is often no one's doing: Faro can't read every browser on Linux.

**What Faro can't promise there.** On Linux, part of the way from the screen to Faro goes through programs that run as the member, not as the system. A technical person can change what they show without an administrator's password. Faro looks once a minute whether they are the system's own, and tells you if not, but it can't catch everything. In an "X11" session it is easier still: any program there can read and change what Faro sees. So a quiet report from a Linux computer means a little less than one from a Mac. It is one more reason to talk, not to suspect.

Faro doesn't block websites on Linux yet, and shows neither an icon nor a notice when someone signs in, so other people who use the computer know of Faro only if the member told them.
