"""Core data types shared by checks, state and notifiers."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    WARNING = 1
    CRITICAL = 2

    @classmethod
    def parse(cls, value: str | "Severity") -> "Severity":
        if isinstance(value, Severity):
            return value
        try:
            return cls[str(value).strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity {value!r} (use info, warning or critical)") from None

    @property
    def label(self) -> str:
        return self.name.lower()


# "condition" findings describe a state that is true right now (disk is full,
# an app is frozen). They can clear, and a sustained condition has to show up
# on several cycles in a row before anyone is woken up.
# "event" findings are things that happened (a threat was detected, the PC
# crashed). They are reported once.
CONDITION = "condition"
EVENT = "event"


@dataclass
class Finding:
    key: str                      # stable id used for de-duplication, e.g. "disk:C:"
    check: str                    # which check produced it, e.g. "disk"
    severity: Severity
    title: str                    # one line, shown as the notification title
    detail: str = ""              # a few lines of facts
    advice: str = ""              # what a person could do about it
    kind: str = CONDITION
    sustain: bool = False         # condition must repeat before it alerts
    data: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.label
        return d


@dataclass
class CheckError:
    check: str
    message: str
