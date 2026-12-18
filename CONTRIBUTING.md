# Contributing

Thanks for taking a look.

**Bug reports.** Please include your Windows version, the output of
`pc-sentinel check --json`, and what you expected instead. Before you post,
remove anything personal from the output, such as file paths with your name
or the PC name.

**False alarms and missed problems** are the most useful reports. If PC
Sentinel stayed quiet while something was clearly wrong, describe what
happened and, if you can, the Event Viewer entry it should have caught.

**Pull requests.**
- Keep PC Sentinel dependency-free (standard library only).
- New checks go in `checks.py`. Split the Windows call from the decision, and
  add a test for the decision part.
- Run `python -m unittest discover -s tests` from `projects/pc-sentinel`
  before you push.
- Tools in this repo never change the PC without the user's confirmation.

**Security issues** (for example a way to inject commands through a window
title or a file name): please open a private security advisory on GitHub
instead of a public issue.
