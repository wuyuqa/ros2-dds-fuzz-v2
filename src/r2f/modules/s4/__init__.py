"""S4_TYPE_SCHEMA_XTYPES pure external blackbox fuzzing module for r2f."""

from .module import S4Module, register
from .runner import (
    S4_CAPSULE_SCHEMA,
    S4_CHECKPOINT_SCHEMA,
    S4_PROFILE_SCHEMA,
    S4_REPLAY_SCHEMA,
    audit_s4_replay,
    build_s4_plan,
    is_s4_capsule,
    is_s4_profile,
    is_s4_replay_report,
    replay_s4_capsule,
    run_s4_cycle,
)
from .targets import (
    S4_EXECUTION_ORDER,
    S4_RULE_CONTRACT,
    S4_SUPPORTED_RMWS,
    XTYPES_DISCOVERY_NEGOTIATION_TARGET,
    XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
    s4_targets,
)

__all__ = [
    "S4Module",
    "register",
    "S4_CAPSULE_SCHEMA",
    "S4_CHECKPOINT_SCHEMA",
    "S4_PROFILE_SCHEMA",
    "S4_REPLAY_SCHEMA",
    "S4_EXECUTION_ORDER",
    "S4_RULE_CONTRACT",
    "S4_SUPPORTED_RMWS",
    "XTYPES_DISCOVERY_NEGOTIATION_TARGET",
    "XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET",
    "audit_s4_replay",
    "build_s4_plan",
    "is_s4_capsule",
    "is_s4_profile",
    "is_s4_replay_report",
    "replay_s4_capsule",
    "run_s4_cycle",
    "s4_targets",
]
