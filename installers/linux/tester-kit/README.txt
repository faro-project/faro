Faro tester kit
===============

For someone who wants to help Faro work on Linux. Faro itself is not in here,
and nothing is monitored: these are small programs that try one thing each, as
Faro would, and a script that asks you to lock the screen, switch windows and
so on, and writes down what came of it. It takes about 15 minutes for each
desktop. It sends nothing anywhere.

What you need: Ubuntu 22.04 or later, Fedora or Arch, with PipeWire's library
(every current desktop has it), and an administrator's password for the parts
"kwin" and "gnome". Faro must not be installed on that computer.

1. Unpack the archive in your home directory, and go into it in a terminal of
   the desktop you want to try:

       tar xf faro-tester-kit-*.tar.gz
       cd faro-tester-kit-*/
       ./faro-kit

2. Do what it asks. Skip what you can't or don't want to do (s and Enter).

3. On GNOME it asks you to log out and in once. Then:  ./faro-kit gnome browser
   After a login, a restart of the computer or an update of the desktop, or
   with another monitor:  ./faro-kit again login   (or reboot, update, dock)

4. Repeat it in the other desktops you have (GNOME, KDE, "on Xorg").

5. Read ~/faro-results.txt. It holds versions, times, sizes and the names of
   the apps that were in front while a part ran. The part "installed", which is
   for a computer with Faro, also names the programs that SELinux refused
   something, where they may be Faro's. No picture, window title, website,
   account name or computer name should be in it; if you find one, take it out
   and tell us. Then send it to whoever gave you this kit.

6. When you are done:

       ./faro-kit clean

   That removes the GNOME extension and the token with which your desktop
   remembers that it may share the screen with these programs. Until then any
   program of yours could use that token to see your screen. Your desktop may
   keep its own note of the permission.

docs/LINUX.md, section 18, in Faro's source says what each step is for, what
is expected and what another answer would mean.
