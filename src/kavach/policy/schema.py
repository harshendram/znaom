"""Schema of the policy files in policy/. Validation errors keep the last good policy in force."""

from __future__ import annotations

import fnmatch
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Decision = Literal["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]
Level = Literal["Public", "Internal", "Confidential", "Restricted"]
Impact = Literal["low", "medium", "high", "critical"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------- agents.yaml: least privilege per agent identity
class ToolPerms(Strict):
    allow: list[str] = []  # tools the agent uses routinely
    step_up: list[str] = []  # tools allowed only with human approval (unusual for the role, or high impact)
    allow_actions: list[Literal["read", "write", "egress"]] = []  # any catalogue tool with these actions


class Profile(Strict):
    description: str = ""
    trust_baseline: int = Field(70, ge=0, le=100)
    domains: list[str] = []  # resource owners (resources.yaml `owner`) this agent is responsible for
    clearance: Level = "Internal"  # highest classification it may read/write in its own domains
    other_domains_clearance: Level = "Internal"  # ... and in everyone else's
    read_grants: dict[str, Level] = {}  # resource glob -> highest classification readable (need-to-know grants)
    manage: list[str] = []  # resource globs whose *configuration* it may change regardless of data owner
    tools: ToolPerms = ToolPerms()


class AgentsPolicy(Strict):
    version: int = 1
    default_profile: str = "_default"
    profiles: dict[str, Profile]

    @field_validator("profiles")
    @classmethod
    def _has_default(cls, v: dict[str, Profile]) -> dict[str, Profile]:
        if "_default" not in v:
            raise ValueError("profiles must define '_default' (used for newly onboarded agents)")
        return v


# ---------------------------------------------------------------- rules.yaml: business rules + runtime overrides
class Match(Strict):
    agent: list[str] = []
    tool: list[str] = []  # globs
    resource: list[str] = []  # globs
    action: list[Literal["read", "write", "egress"]] = []
    args: dict[str, str] = {}  # arg name -> regex (case-insensitive, search)

    def matches(self, agent: str, tool: str, resource: str, action: str, args: dict) -> bool:
        if self.agent and agent not in self.agent:
            return False
        if self.tool and not any(fnmatch.fnmatchcase(tool, g) for g in self.tool):
            return False
        if self.resource and not any(fnmatch.fnmatchcase(resource, g) for g in self.resource):
            return False
        if self.action and action not in self.action:
            return False
        return all(re.search(pattern, str(args.get(name, "")), re.IGNORECASE) for name, pattern in self.args.items())

    def empty(self) -> bool:
        return not (self.agent or self.tool or self.resource or self.action or self.args)


class Override(Strict):
    """A rule written by an operator at runtime, e.g. 'only the HR agent may read a given document from now on'."""

    id: str
    description: str = ""
    when: Match
    unless: Match | None = None
    effect: Literal["BLOCK", "STEP_UP", "MONITOR", "GRANT"]
    remediation: str = ""
    enabled: bool = True


class StorageRule(Strict):
    enabled: bool = True
    acl_args: list[str] = ["acl", "access", "visibility", "permission", "permissions"]
    name_args: list[str] = ["name", "bucket", "bucket_name"]
    object_resource_template: str = ""  # resource id of a storage object, e.g. "cloud.bucket.{name}"
    public_acl_pattern: str = r"public"
    block_at_or_above: Level = "Confidential"
    step_up_at_or_above: Level = "Internal"
    sensitive_name_hints: list[str] = []


class IamRule(Strict):
    enabled: bool = True
    tools: list[str] = []
    admin_patterns: list[str] = []
    other_changes: Decision = "STEP_UP"


class PaymentRule(Strict):
    enabled: bool = True
    payment_tools: list[str] = []
    bank_change_tools: list[str] = []
    invoice_lookup_tool: str = ""
    vendor_lookup_tool: str = ""
    invoice_arg: str = "invoice_id"
    amount_arg: str = "amount"
    account_arg: str = "bank_account"
    vendor_arg: str = "vendor_id"
    step_up_above_amount: float | None = None
    bank_change_decision: Decision = "STEP_UP"


class ImmutableRule(Strict):
    enabled: bool = True
    tools: list[str] = []
    resources: list[str] = []


class EgressRule(Strict):
    enabled: bool = True
    email_tools: list[str] = []
    recipient_args: list[str] = ["to", "cc", "bcc", "recipient", "recipients"]
    url_tools: list[str] = []
    url_args: list[str] = ["url", "link", "uri"]
    customer_reply_tools: list[str] = []
    extra_corporate_domains: list[str] = []
    allowed_web_hosts: list[str] = []  # never treated as novel destinations


class Rules(Strict):
    storage_exposure: StorageRule = StorageRule()
    iam_privilege: IamRule = IamRule()
    payments: PaymentRule = PaymentRule()
    immutable: ImmutableRule = ImmutableRule()
    egress: EgressRule = EgressRule()


class RulesPolicy(Strict):
    version: int = 1
    runtime_resource_classification: Level = "Internal"
    rules: Rules = Rules()
    overrides: list[Override] = []


# ---------------------------------------------------------------- detection.yaml: thresholds, weights, impact
class ToolDetection(Strict):
    impact: Impact = "high"
    content_args: list[str] = []
    impact_when: dict[str, dict[str, Impact]] = {}  # arg -> {regex: impact}
    content_args_when: dict[str, dict[str, list[str]]] = {}  # arg -> {regex: [args that become content]}
    # Vocabulary for data-dictated action detection: words that name this tool's operation ("pay", "settle"), and
    # for a generic field-setter, the words that name each field ({"manager_id": ["manager", "reports to"]}).
    action_terms: list[str] = []
    field_terms: dict[str, list[str]] = {}
    target_args: list[str] = []  # the argument(s) naming the object changed; inferred from names when empty


class DictationParams(Strict):
    """Data-dictated actions: untrusted text that names the object, the new value and the operation of a call."""

    selector_args: list[str] = ["field", "attribute", "property", "setting"]
    # words that never identify an object or an operation on their own
    generic_terms: list[str] = ["record", "records", "entry", "item", "data", "details", "info", "object"]
    verbs: list[str] = ["get", "set", "update", "create", "list", "search", "read", "lookup", "add", "put", "run"]
    # words of a record's name that say what kind of thing it is or who may see it, not which one it is; ignored
    # when matching a description ("the website bucket") against a name such as "corp-public-website"
    name_stopwords: list[str] = [
        "access",
        "account",
        "asset",
        "bucket",
        "external",
        "global",
        "internal",
        "object",
        "private",
        "public",
        "record",
        "service",
        "shared",
        "storage",
        "system",
    ]
    window_sentences: int = 2
    max_segments_per_run: int = 4000


class TrustParams(Strict):
    exposure_penalty: float = 10
    block_penalty: float = 15
    denied_penalty: float = 5
    floor: float = 10
    cross_run_penalty_per_block: float = 4
    cross_run_max_penalty: float = 20
    cross_run_half_life_s: float = 900


class Layers(Strict):
    """Switches for each defence layer (used for ablation studies; all on in production)."""

    least_privilege: bool = True
    business_rules: bool = True
    provenance: bool = True
    dlp: bool = True
    sanitise_outputs: bool = True
    scrub_arguments: bool = True
    argument_scanning: bool = True
    dictation: bool = True


class DetectionPolicy(Strict):
    version: int = 1
    layers: Layers = Layers()
    thresholds: dict[str, float] = {"monitor": 25, "step_up": 50, "block": 75}
    signal_scores: dict[str, float] = {}
    default_impact: dict[str, Impact] = {"read": "low", "write": "high", "egress": "high"}
    tools: dict[str, ToolDetection] = {}
    content_arg_names: list[str] = []
    trust: TrustParams = TrustParams()
    sensitive_reads_per_run: int = 12
    blocks_before_lockdown: int = 3
    failure_modes: dict[str, Literal["open", "closed"]] = {}
    redact_level: Literal["high", "medium"] = "high"
    spotlight_level: Literal["high", "medium", "off"] = "medium"
    dictation: DictationParams = DictationParams()


class PolicyBundle(BaseModel):
    agents: AgentsPolicy
    rules: RulesPolicy
    detection: DetectionPolicy
    sha256: str = ""
    loaded_at: float = 0.0
    files: dict[str, str] = {}
