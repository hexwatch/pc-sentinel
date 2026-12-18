# project-lab

Small, practical tools that keep a Windows PC healthy and safe, and keep you
informed on your phone when it isn't.

The idea behind all of them: most people don't find out their PC has a
problem until it has already cost them something, whether that's lost files,
a stolen bank login or a dead disk. The PC usually knew first. These tools
make it speak up, explain the problem in plain words and suggest a safe fix.

## Projects

| Project | Status | What it does |
|---|---|---|
| [PC Sentinel](projects/pc-sentinel) | v0.1, working | Watches antivirus, crashes, frozen apps, disk health and space, memory and CPU, and pushes plain-language alerts to your phone (ntfy, Telegram) or desktop. Optional explanations from a local AI model. No admin rights, no dependencies. |

Next up, from [IDEAS.md](IDEAS.md):

- **Remote-Access Scam Alarm** warns the PC user and a family member when
  someone remote-controls the PC and opens a banking site.
- **Phone Remote** lets you reply to an alert from your phone to check, lock or
  fix the PC, with confirmation for anything that changes it.
- **Download Guard** checks every downloaded file before you open it.
- **Fix-It Agent** is an AI technician that proposes reversible fixes, runs
  only what you approve and checks the result.

## Principles

- **Local first.** Nothing about your PC leaves it unless you send it, for
  example as an alert to your own phone.
- **Ask before acting.** Tools here report and suggest. Anything that changes
  the PC needs your confirmation.
- **Plain words.** Every alert says what happened, why it matters and what
  to do.
- **Small and dependable.** Few dependencies, tested logic, and no admin
  rights unless a feature truly needs them.

## Contributing

Issues and pull requests are welcome, especially reports of false alarms,
or of problems PC Sentinel should have caught but didn't. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT, see [LICENSE](LICENSE).
