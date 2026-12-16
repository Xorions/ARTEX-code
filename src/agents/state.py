"""Canonical data contracts shared by agents and memory."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from uuid import uuid4


class IntentType(str, Enum):
    """Supported planner task categories."""

    RECON = "recon"
    SCAN = "scan"
    FUZZ = "fuzz"
    ENUM = "enum"
    VERIFY = "verify"
    EXPLOIT_CHECK = "exploit_check"


class IntentStatus(str, Enum):
    """Lifecycle state of an Intent."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    DONE = "done"
    FAILED = "failed"
    BLOCKED = "blocked"
    SKIPPED = "skipped"


class ActionStatus(str, Enum):
    """Outcome of one sandbox action attempt."""

    SUCCESS = "success"
    ERROR = "error"
    TIMEOUT = "timeout"
    SCOPE_REJECTED = "scope_rejected"


class FindingSeverity(str, Enum):
    """Severity assigned to an observed finding."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingStatus(str, Enum):
    """Verification state of a Finding."""

    NEW = "new"
    VERIFIED = "verified"
    FALSE_POSITIVE = "false_positive"
    DUPLICATE = "duplicate"


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


@dataclass
class Intent:
    """A planner task assigned to a worker for an existing asset."""

    id: str = field(default_factory=lambda: str(uuid4()))
    type: IntentType = IntentType.RECON
    objective: str = ""
    target_asset_id: str = ""
    priority: int = 3
    status: IntentStatus = IntentStatus.PENDING
    parent_intent_id: str | None = None
    created_by: str = "planner"
    assigned_worker_id: str | None = None
    retry_count: int = 0
    max_retries: int = 3
    constraints: dict = field(default_factory=dict)
    created_at: datetime = field(default_factory=_utc_now)
    updated_at: datetime = field(default_factory=_utc_now)

    def __post_init__(self) -> None:
        """Normalize enum values and validate contract invariants."""
        self.type = IntentType(self.type)
        self.status = IntentStatus(self.status)
        if not self.id or not self.target_asset_id:
            raise ValueError("Intent id and target_asset_id must be non-empty")
        if not 1 <= self.priority <= 5:
            raise ValueError("Intent priority must be between 1 and 5")
        if self.retry_count < 0 or not 0 <= self.max_retries <= 3:
            raise ValueError("retry_count must be non-negative and max_retries at most 3")
        if not isinstance(self.constraints, dict):
            raise TypeError("Intent constraints must be a dictionary")


@dataclass
class ActionLog:
    """Evidence and output metadata for one worker execution attempt."""

    id: str = field(default_factory=lambda: str(uuid4()))
    intent_id: str = ""
    script_hash: str = ""
    tools_used: list[str] = field(default_factory=list)
    status: ActionStatus = ActionStatus.SUCCESS
    error_signature: str | None = None
    stdout_truncated: str = ""
    stderr_truncated: str = ""
    duration_ms: int = 0
    attempt_number: int = 1
    executed_at: datetime = field(default_factory=_utc_now)

    def __post_init__(self) -> None:
        """Normalize status and validate execution metadata."""
        self.status = ActionStatus(self.status)
        if not self.id or not self.intent_id:
            raise ValueError("ActionLog id and intent_id must be non-empty")
        if self.duration_ms < 0 or self.attempt_number < 1:
            raise ValueError("duration_ms must be non-negative and attempt_number positive")
        if not isinstance(self.tools_used, list):
            raise TypeError("tools_used must be a list")


@dataclass
class Finding:
    """A graph observation backed by an action log or explicit scope seed."""

    id: str = field(default_factory=lambda: str(uuid4()))
    source_intent_id: str = ""
    source_action_log_id: str | None = None
    asset_id: str = ""
    finding_type: str = ""
    severity: FindingSeverity = FindingSeverity.INFO
    confidence: Literal["certain", "likely", "unconfirmed"] = "unconfirmed"
    data: dict = field(default_factory=dict)
    status: FindingStatus = FindingStatus.NEW
    created_at: datetime = field(default_factory=_utc_now)

    def __post_init__(self) -> None:
        """Normalize enums and enforce evidence and seed exceptions."""
        self.severity = FindingSeverity(self.severity)
        self.status = FindingStatus(self.status)
        if self.confidence not in ("certain", "likely", "unconfirmed"):
            raise ValueError("Invalid Finding confidence")
        if not isinstance(self.data, dict):
            raise TypeError("Finding data must be a dictionary")
        if not self.id or not self.asset_id or not self.finding_type:
            raise ValueError("Finding id, asset_id and finding_type must be non-empty")
        scope_seed = self.finding_type == "seed_target" and self.data.get("source") == "scope_seed"
        if not self.source_action_log_id and not scope_seed:
            raise ValueError("Finding requires source_action_log_id unless it is a scope seed")
