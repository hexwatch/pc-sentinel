# Ideas

What I want to build next. All of them fit one theme: **a PC that looks after
itself and talks to you on your phone.** Each idea starts from a common, real
problem, says how it would work, and names the smallest first version worth
shipping.

Ideas 2-9 are planned as PC Sentinel features or as small companion tools
that reuse its checks and notifiers.

Status: **Built**: works, in this repo. **Next**: being designed.
**Idea**: worth doing, not started.

---

## 1. PC Sentinel: alerts when something is wrong (Built)

This repository; see the [README](README.md). It watches antivirus,
crashes, frozen apps, disk health and space, memory and CPU, and pushes
plain-language alerts to your phone. Everything else on this list builds on
it.

---

## 2. Remote-Access Scam Alarm (Built in 0.2)

**Problem.** The most common way older people lose money online is a phone
call from "Microsoft support" or "the bank". The caller talks them into
installing AnyDesk or TeamViewer, takes over the PC and opens the banking
site. Antivirus doesn't stop it, because nothing malicious is installed.

**How it works.** It watches for the pattern, not the program:
- a remote-control tool starts (AnyDesk, TeamViewer, UltraViewer, Quick
  Assist, RustDesk, ...) **and**
- a banking or payment site, or a gift-card store, opens while that session
  is live, **or**
- a new remote tool is installed in the middle of a phone call (detected
  through the microphone being in use).

When the pattern matches, it shows a full-screen warning on the PC
("Someone is controlling this computer. Banks never ask for this. Hang up.")
and sends an urgent alert to a family member's phone.

**First version.** Process watch plus browser window titles, a list of
remote tools and bank domains, and alerts through PC Sentinel's notifiers.
No browser extension is needed at first.

---

## 3. Phone Remote: control your PC from a chat (Next)

**Problem.** You get an alert that your PC has a problem, and you're not at
home. Right now all you can do is worry.

**How it works.** Reply to the alert in Telegram:
`status`, `screenshot`, `top` (busiest programs), `kill chrome`, `lock`,
`sleep`, `restart in 10`, `cancel`. Only your own chat id is accepted.
Anything that changes the PC needs a one-time confirmation code that
appears on the phone. Every command is logged on the PC.

**First version.** Read-only commands (`status`, `screenshot`, `top`), then
`lock`, then the rest behind confirmations.

---

## 4. Download Guard: "is this file safe?" before you open it (Idea)

**Problem.** Most infections start with one downloaded file. People can't
tell a real installer from a fake one.

**How it works.** It watches the Downloads folder. For every new `.exe`,
`.msi`, `.zip`, `.js`, `.lnk`, `.iso` or Office file with macros, it:
1. runs a Defender scan on just that file;
2. checks the digital signature and who signed it;
3. looks up the file's hash on VirusTotal (free API key, hash only, the file
   is never uploaded);
4. flags tricks like `invoice.pdf.exe`, a different icon from the real file
   type, or a password-protected zip.

Then it shows one verdict in plain words: *safe*, *be careful (unsigned, new
file)* or *dangerous: don't open it*.

---

## 5. Fix-It Agent: an AI technician that asks before it touches anything (Idea)

**Problem.** "My PC is slow / Wi-Fi keeps dropping / printer won't print."
Forums give twenty answers, and AI chatbots tell you to paste commands you
don't understand.

**How it works.** A local model reads PC Sentinel's findings plus targeted
diagnostics, then proposes a fix as a short list of **exact, reversible
steps**. For each step it says what it does and how to undo it. It creates a
restore point first, runs only the steps you approve, and **checks that the
problem is actually gone** afterwards. Commands come from a vetted catalogue;
the model chooses among them and never writes new shell commands.

**First version.** Five common problems with a known fix each: full disk,
stuck Windows Update, DNS/Wi-Fi reset, print spooler, startup overload.

---

## 6. Where Did My Space Go? (Idea)

**Problem.** "Drive C is full" is the most common PC complaint, and the usual
answer, "run Disk Cleanup", frees 300 MB.

**How it works.** It takes a size snapshot of the drive every day, so it can
answer the real question: **what grew this week?** It knows the usual
offenders (Windows Update leftovers, browser and game caches, WhatsApp media,
old installers, hibernation file, duplicate downloads) and says for each
what it is, whether deleting it is safe, and what you'd lose. Nothing is
deleted without a click, and everything goes to the Recycle Bin first.

---

## 7. Who's on My Wi-Fi (Idea)

**Problem.** People have no idea what's connected to their home network, or
when something new joins.

**How it works.** It scans the local network every few minutes (ARP, mDNS)
and names devices by manufacturer ("Samsung phone", "Hikvision camera").
When an unknown device joins, it alerts your phone. "Mark as mine" learns it.
It also flags devices with well-known open ports, such as a camera with
telnet on.

---

## 8. Family PC Health Report (Idea)

**Problem.** The person who "knows computers" in a family looks after five
PCs they never see.

**How it works.** PC Sentinel on each family PC sends one short weekly
summary to the helper's phone: what broke, what was fixed, what needs a
visit. Urgent things (malware, scam alarm, dying disk) still alert straight
away. There's no central server: each PC sends its own message through ntfy
or Telegram.

---

## 9. Backup That Proves It Works (Idea)

**Problem.** People find out their backup is broken on the day they need it.

**How it works.** Once a week it restores a random sample of files from the
backup (File History, an external drive or a cloud sync folder) into a temp
folder, compares them to the originals and alerts you if anything is
missing, corrupted or too old. A backup that hasn't run in N days is an
alert too.
