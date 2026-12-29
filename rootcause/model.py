"""Core data types shared across rootcause."""
from __future__ import annotations

from dataclasses import dataclass, field

# Most-wanted first. A finding's rank is (severity, confidence, id).
SEVERITIES = ["critical", "high", "medium", "low", "info"]
CONFIDENCES = ["firm", "likely", "possible"]


@dataclass
class Finding:
    id: str
    title: str
    severity: str        # one of SEVERITIES
    confidence: str      # one of CONFIDENCES
    summary: str         # one line: what it is and why it works
    commands: list[str] = field(default_factory=list)   # copy-paste exploitation
    notes: list[str] = field(default_factory=list)      # caveats, prerequisites
    refs: list[str] = field(default_factory=list)       # URLs

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity {self.severity!r}")
        if self.confidence not in CONFIDENCES:
            raise ValueError(f"bad confidence {self.confidence!r}")

    @property
    def rank(self) -> tuple[int, int, str]:
        return (SEVERITIES.index(self.severity), CONFIDENCES.index(self.confidence), self.id)
