"""Detection rule schema. Rules are data: a fixed set of fields and operators, no code,
no expressions and no user-supplied regular expressions."""

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

RuleType = Literal["match", "event_count", "value_count", "value_sum", "sequence", "first_seen"]
Operator = Literal["eq", "neq", "in", "not_in", "contains", "contains_any", "startswith",
                   "endswith", "gt", "gte", "lt", "lte", "exists", "cidr"]

COLUMN_FIELDS = frozenset({
    "source_type", "event_category", "event_action", "event_outcome", "severity", "source_ip",
    "source_port", "destination_ip", "destination_port", "hostname", "username", "process_name",
    "parent_process", "command_line", "file_hash", "domain", "url", "network_protocol",
    "bytes_out", "message",
})
ATTRIBUTE_FIELDS = frozenset({
    "windows_event_id", "sysmon_event_id", "logon_type", "logon_kind", "auth_method",
    "invalid_user", "target_user", "subject_user", "user_domain", "group_name",
    "privileged_group", "task_name", "service_name", "file_path", "off_hours", "src_external",
    "dst_external", "src_country", "dst_country", "machine_account", "cmd_encoded",
    "cmd_hidden", "cmd_download", "cmd_user_writable_path", "registered_domain",
    "dns_label_length", "dns_entropy", "qtype", "rcode", "web_attack_pattern", "http_status",
    "http_method", "user_agent", "application", "mfa", "spf", "dkim", "dmarc", "sender_domain",
    "attachment", "device",
})
FIELDS = COLUMN_FIELDS | ATTRIBUTE_FIELDS
Text = Annotated[str, Field(min_length=1, max_length=500)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Condition(Strict):
    field: str
    op: Operator = "eq"
    value: Any = None

    @model_validator(mode="after")
    def _check(self) -> "Condition":
        if self.field not in FIELDS:
            raise ValueError(f"unknown field: {self.field}")
        scalar = isinstance(self.value, str | int | float | bool)
        if self.op in {"in", "not_in", "contains_any"}:
            if (not isinstance(self.value, list) or not 1 <= len(self.value) <= 200
                    or not all(isinstance(v, str | int | float | bool) for v in self.value)):
                raise ValueError(f"{self.op} needs a list of 1 to 200 plain values")
        elif self.op in {"gt", "gte", "lt", "lte"}:
            if isinstance(self.value, bool) or not isinstance(self.value, int | float):
                raise ValueError(f"{self.op} needs a number")
        elif self.op == "exists":
            if not isinstance(self.value, bool):
                raise ValueError("exists needs true or false")
        elif self.op in {"contains", "startswith", "endswith", "cidr"}:
            if not isinstance(self.value, str) or not self.value:
                raise ValueError(f"{self.op} needs text")
            if self.op == "cidr":
                import ipaddress
                ipaddress.ip_network(self.value)
        elif not scalar:
            raise ValueError(f"{self.op} needs a plain value")
        return self


class Selection(Strict):
    """Every `all` condition holds AND (no `any` list, or at least one of it holds)."""

    all: list[Condition] = Field(default_factory=list, max_length=20)
    any: list[Condition] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _not_empty(self) -> "Selection":
        if not self.all:
            raise ValueError("a selection needs at least one `all` condition")
        return self


class Step(Strict):
    name: Text
    selection: Selection
    min_count: int = Field(default=1, ge=1, le=10_000)


class Modifier(Strict):
    """Raises or lowers confidence when any evidence event meets the condition."""

    when: Condition
    confidence: int = Field(ge=-50, le=50)
    reason: Text


class AttackMapping(Strict):
    tactic: str
    technique: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")


class RuleDefinition(Strict):
    rule_id: str = Field(pattern=r"^SAI-\d{3}$")
    name: Text
    description: Annotated[str, Field(min_length=1, max_length=2000)]
    type: RuleType
    severity: Literal["informational", "low", "medium", "high", "critical"]
    confidence: int = Field(ge=0, le=100)
    event_source: list[str] = Field(min_length=1)
    selection: Selection | None = None
    steps: list[Step] = Field(default_factory=list, max_length=4)
    exclusions: list[Condition] = Field(default_factory=list, max_length=50)
    threshold: float = Field(default=1, gt=0)
    value_field: str | None = None
    time_window_seconds: int = Field(default=0, ge=0, le=86_400)
    lookback_days: int = Field(default=30, ge=1, le=90)
    min_history: int = Field(default=5, ge=0, le=1000)
    grouping_fields: list[str] = Field(min_length=1, max_length=4)
    modifiers: list[Modifier] = Field(default_factory=list, max_length=10)
    mitre: list[AttackMapping] = Field(min_length=1, max_length=8)
    investigation_guidance: list[Text] = Field(min_length=1)
    false_positives: list[Text] = Field(min_length=1)
    spl: str = ""
    enabled: bool = True
    version: int = Field(default=1, ge=1)

    @model_validator(mode="after")
    def _shape(self) -> "RuleDefinition":
        for name in self.grouping_fields:
            if name not in FIELDS:
                raise ValueError(f"unknown grouping field: {name}")
        if self.type == "sequence":
            if len(self.steps) < 2 or self.selection:
                raise ValueError("a sequence needs `steps` (two or more) and no `selection`")
        elif not self.selection or self.steps:
            raise ValueError(f"{self.type} needs `selection` and no `steps`")
        if self.type in {"value_count", "value_sum", "first_seen"}:
            if self.value_field not in FIELDS:
                raise ValueError(f"{self.type} needs a known `value_field`")
        elif self.value_field:
            raise ValueError(f"{self.type} does not use `value_field`")
        if self.type not in {"match", "first_seen"} and not self.time_window_seconds:
            raise ValueError(f"{self.type} needs `time_window_seconds`")
        return self

    @property
    def selections(self) -> list[Selection]:
        return [s.selection for s in self.steps] or [self.selection]  # type: ignore[list-item]
