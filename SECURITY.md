# Security policy

PC Sentinel is a security tool, so bugs in it can hurt the people it's
supposed to protect. Reports are taken seriously.

## Reporting

Please **don't open a public issue** for a vulnerability. Use GitHub's
private reporting instead: the **Security** tab of this repository, then
**Report a vulnerability**. You'll get a reply within a few days.

Things worth reporting:

- Anything that lets text PC Sentinel reads (window titles, file names,
  event log messages, threat names) run as a command or end up somewhere it
  shouldn't.
- Ways to make an alert go to someone other than the owner, or to leak the
  ntfy topic or a token.
- Ways for malware on the PC to silence PC Sentinel without it noticing.

## How PC Sentinel limits the damage it can do

- It runs as a normal user. It never asks for admin rights and installs no
  driver or service.
- It's read-only: it doesn't change, delete or "fix" anything on the PC.
- Text sent to the desktop notification goes through stdin, never into a
  command line. The autostart command passes paths to PowerShell through
  environment variables, for the same reason.
- The scam alarm reads process names and window titles only. It doesn't read
  page contents, keystrokes or the screen, and it never closes or blocks
  anything.
- Tokens are read from environment variables, never from the settings file.
- The optional AI explanation talks to a model on `127.0.0.1` unless you
  point it somewhere else.

## Supported versions

Only the latest release gets fixes while the project is at 0.x.
