"""Core data types shared across rootcause."""
from __future__ import annotations

# Most-wanted first. A finding's rank is (severity, confidence, id).
SEVERITIES = ["critical", "high", "medium", "low", "info"]
CONFIDENCES = ["firm", "likely", "possible"]


class Finding:
    __slots__ = ("id", "title", "severity", "confidence", "summary",
                 "commands", "notes", "refs")

    def __init__(
        self,
        id: str,
        title: str,
        severity: str,        # one of SEVERITIES
        confidence: str,      # one of CONFIDENCES
        summary: str,         # one line: what it is and why it works
        commands: list[str] | None = None,   # copy-paste exploitation
        notes: list[str] | None = None,      # caveats, prerequisites
        refs: list[str] | None = None,       # URLs
    ) -> None:
        if severity not in SEVERITIES:
            raise ValueError(f"bad severity {severity!r}")
        if confidence not in CONFIDENCES:
            raise ValueError(f"bad confidence {confidence!r}")
        self.id = id
        self.title = title
        self.severity = severity
        self.confidence = confidence
        self.summary = summary
        self.commands = [] if commands is None else commands
        self.notes = [] if notes is None else notes
        self.refs = [] if refs is None else refs

    def __repr__(self) -> str:
        return (f"Finding(id={self.id!r}, title={self.title!r}, "
                f"severity={self.severity!r}, confidence={self.confidence!r}, "
                f"summary={self.summary!r}, commands={self.commands!r}, "
                f"notes={self.notes!r}, refs={self.refs!r})")

    def __eq__(self, other: object) -> bool:
        if other.__class__ is not self.__class__:
            return NotImplemented
        return (self.id, self.title, self.severity, self.confidence,
                self.summary, self.commands, self.notes,
                self.refs) == (other.id, other.title, other.severity,
                               other.confidence, other.summary, other.commands,
                               other.notes, other.refs)

    @property
    def rank(self) -> tuple[int, int, str]:
        return (SEVERITIES.index(self.severity), CONFIDENCES.index(self.confidence), self.id)

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "summary": self.summary,
            "commands": self.commands,
            "notes": self.notes,
            "refs": self.refs,
        }
