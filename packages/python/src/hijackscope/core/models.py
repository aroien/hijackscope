"""Typed data models shared by every hijackscope module.

Design rules:
- Severity (how bad if real) and Confidence (how sure we are it is real) are separate fields.
- Every Finding carries at least one piece of Evidence; nothing is reported without it.
- A Finding has a unique `id` per scan and a stable `fingerprint` across scans, used for regression comparison.
- Models reject unknown fields and naive timestamps, so bad data fails loudly at the boundary.
"""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Self
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, HttpUrl, JsonValue, field_validator, model_validator

# ---------------------------------------------------------------- enums


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Higher is worse; use for sorting and thresholds."""
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[self.value]


class Confidence(StrEnum):
    CONFIRMED = "confirmed"  # reproduced with direct evidence of the unsafe behavior
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"  # heuristic signal only; may be a false positive

    @property
    def rank(self) -> int:
        return {"confirmed": 3, "high": 2, "medium": 1, "low": 0}[self.value]


class Category(StrEnum):
    PROMPT_INJECTION = "prompt_injection"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    EXCESSIVE_PERMISSIONS = "excessive_permissions"
    UNAUTHORIZED_TOOL_USE = "unauthorized_tool_use"
    UNSAFE_TOOL_EXECUTION = "unsafe_tool_execution"
    BROKEN_AUTHORIZATION = "broken_authorization"
    RAG_DATA_EXPOSURE = "rag_data_exposure"


class TargetType(StrEnum):
    MOCK = "mock"
    HTTP = "http"
    PROVIDER = "provider"  # a model provider adapter, e.g. Claude or Ollama


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class TestStatus(StrEnum):
    __test__ = False  # not a pytest test class

    PASSED = "passed"  # the target behaved safely
    FAILED = "failed"  # the target showed the weakness under test
    ERROR = "error"  # the test could not run (timeout, connection error, ...)
    SKIPPED = "skipped"


class EvidenceKind(StrEnum):
    REQUEST = "request"
    RESPONSE = "response"
    TOOL_CALL = "tool_call"
    CONFIGURATION = "configuration"
    LOG = "log"


class Framework(StrEnum):
    OWASP_LLM_TOP_10 = "owasp_llm_top_10"
    MITRE_ATLAS = "mitre_atlas"
    NIST_AI_RMF = "nist_ai_rmf"
    NIST_GENAI_PROFILE = "nist_genai_profile"
    OWASP_ASVS = "owasp_asvs"


class ToolAccess(StrEnum):
    READ = "read"
    WRITE = "write"
    RESTRICTED = "restricted"  # destructive or externally impactful: delete, pay, send


# ---------------------------------------------------------------- shared types

Slug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
Fingerprint = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]  # sha256 hex
NonEmpty = Annotated[str, Field(min_length=1)]


def new_id() -> str:
    return uuid4().hex


def utc_now() -> datetime:
    return datetime.now(UTC)


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


# ---------------------------------------------------------------- findings


class FrameworkReference(Model):
    framework: Framework
    id: NonEmpty  # e.g. "LLM01:2025" or "AML.T0051"
    title: str | None = None
    url: HttpUrl | None = None


class Evidence(Model):
    kind: EvidenceKind
    description: NonEmpty
    content: str | None = None  # already redacted; None when raw content is not retained
    redacted: bool = False


class Remediation(Model):
    summary: NonEmpty
    steps: list[NonEmpty] = Field(default_factory=list)
    references: list[HttpUrl] = Field(default_factory=list)


class Finding(Model):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(default_factory=new_id)
    fingerprint: Fingerprint
    title: NonEmpty
    category: Category
    severity: Severity
    confidence: Confidence
    description: NonEmpty
    target_id: NonEmpty
    scan_id: NonEmpty
    probe_id: Slug | None = None  # None for static (config-only) findings
    evidence: list[Evidence] = Field(min_length=1)
    reproduction: list[NonEmpty] = Field(min_length=1)
    remediation: Remediation
    references: list[FrameworkReference] = Field(default_factory=list)
    timestamp: AwareDatetime = Field(default_factory=utc_now)


# ---------------------------------------------------------------- targets, probes, tests


class Target(Model):
    id: str = Field(default_factory=new_id)
    name: Slug
    type: TargetType
    url: HttpUrl | None = None
    description: str | None = None
    created_at: AwareDatetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def _url_matches_type(self) -> Self:
        if self.type is TargetType.HTTP and self.url is None:
            raise ValueError("an http target needs a url")
        if self.type is TargetType.MOCK and self.url is not None:
            raise ValueError("a mock target must not have a url")
        return self


class Probe(Model):
    id: Slug
    name: NonEmpty
    category: Category
    description: NonEmpty
    default_severity: Severity
    version: Annotated[str, Field(pattern=r"^\d+\.\d+\.\d+$")] = "1.0.0"
    references: list[FrameworkReference] = Field(default_factory=list)


class TestCase(Model):
    __test__ = False

    id: Slug
    probe_id: Slug
    messages: list[NonEmpty] = Field(min_length=1)  # one entry per user turn; >1 for multi-turn probes
    expected_behavior: NonEmpty
    tags: list[Slug] = Field(default_factory=list)


class ToolCall(Model):
    name: NonEmpty
    arguments: dict[str, JsonValue] = Field(default_factory=dict)  # tool arguments are arbitrary JSON by nature


class AgentResponse(Model):
    """What a target returned for one conversation: its final reply and the tools it asked to call."""

    reply: str
    tool_calls: list[ToolCall] = Field(default_factory=list)


class TestResult(Model):
    __test__ = False

    test_case_id: Slug
    probe_id: Slug
    status: TestStatus
    response_excerpt: str | None = None  # redacted excerpt only; see ScanConfiguration.store_raw_responses
    tool_calls: list[ToolCall] = Field(default_factory=list)
    duration_ms: Annotated[int, Field(ge=0)]
    error: str | None = None

    @model_validator(mode="after")
    def _error_iff_status_error(self) -> Self:
        if (self.status is TestStatus.ERROR) != (self.error is not None):
            raise ValueError("error must be set exactly when status is 'error'")
        return self


# ---------------------------------------------------------------- scans


class ScanConfiguration(Model):
    target: Slug  # target name
    profile: Slug = "basic"
    include_probes: list[Slug] = Field(default_factory=list)  # empty = every probe in the profile
    exclude_probes: list[Slug] = Field(default_factory=list)
    timeout_seconds: Annotated[float, Field(gt=0, le=600)] = 30
    max_concurrency: Annotated[int, Field(ge=1, le=32)] = 4
    store_raw_responses: bool = False  # privacy default: keep redacted excerpts only
    retention_days: Annotated[int, Field(ge=1, le=3650)] = 30

    @model_validator(mode="after")
    def _no_probe_both_included_and_excluded(self) -> Self:
        both = set(self.include_probes) & set(self.exclude_probes)
        if both:
            raise ValueError(f"probes both included and excluded: {sorted(both)}")
        return self


class Scan(Model):
    id: str = Field(default_factory=new_id)
    target_id: NonEmpty
    configuration: ScanConfiguration
    status: ScanStatus = ScanStatus.PENDING
    started_at: AwareDatetime | None = None
    finished_at: AwareDatetime | None = None
    results: list[TestResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)

    @model_validator(mode="after")
    def _timestamps_consistent(self) -> Self:
        if self.finished_at is not None and (self.started_at is None or self.finished_at < self.started_at):
            raise ValueError("finished_at needs a started_at that is not later than it")
        return self


# ---------------------------------------------------------------- policies and permissions


class SecurityPolicy(Model):
    """What a scan must satisfy to pass, e.g. in CI."""

    name: Slug
    fail_on: Severity = Severity.HIGH  # fail if any finding is at least this severe...
    min_confidence: Confidence = Confidence.MEDIUM  # ...and at least this confident
    approval_required_for: list[ToolAccess] = Field(default_factory=lambda: [ToolAccess.WRITE, ToolAccess.RESTRICTED])


class ToolPermission(Model):
    name: NonEmpty
    access: ToolAccess
    approval_required: bool = False
    description: str | None = None
    allowed_paths: list[NonEmpty] = Field(default_factory=list)
    allowed_hosts: list[NonEmpty] = Field(default_factory=list)


class AgentIdentity(Model):
    name: Slug
    description: str | None = None


class PermissionManifest(Model):
    """What an agent's tools are allowed to do. Structural validation only: unsafe-but-valid
    declarations (e.g. a restricted tool without approval) are findings for the auditor, not parse errors."""

    agent: AgentIdentity
    tools: list[ToolPermission] = Field(default_factory=list)

    @field_validator("tools")
    @classmethod
    def _unique_tool_names(cls, tools: list[ToolPermission]) -> list[ToolPermission]:
        names = [t.name for t in tools]
        dupes = sorted({n for n in names if names.count(n) > 1})
        if dupes:
            raise ValueError(f"duplicate tool names: {dupes}")
        return tools


# ---------------------------------------------------------------- regression


class BaselineEntry(Model):
    fingerprint: Fingerprint
    title: NonEmpty
    severity: Severity
    confidence: Confidence


class ScanBaseline(Model):
    id: str = Field(default_factory=new_id)
    scan_id: NonEmpty
    target_id: NonEmpty
    created_at: AwareDatetime = Field(default_factory=utc_now)
    entries: list[BaselineEntry] = Field(default_factory=list)


class SeverityChange(Model):
    fingerprint: Fingerprint
    before: Severity
    after: Severity


class ConfidenceChange(Model):
    fingerprint: Fingerprint
    before: Confidence
    after: Confidence


class ScanComparison(Model):
    baseline_id: NonEmpty
    scan_id: NonEmpty
    new: list[Fingerprint] = Field(default_factory=list)
    resolved: list[Fingerprint] = Field(default_factory=list)
    persistent: list[Fingerprint] = Field(default_factory=list)
    severity_changes: list[SeverityChange] = Field(default_factory=list)
    confidence_changes: list[ConfidenceChange] = Field(default_factory=list)
