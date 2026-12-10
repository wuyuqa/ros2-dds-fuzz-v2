"""S4_TYPE_SCHEMA_XTYPES registry module integrated into r2f.core.Registry."""

from __future__ import annotations

from r2f.core.interfaces import ExecutionServices
from r2f.runtime.xtypes_schema_carrier import XTypesSchemaCarrier

from .facts import S4FactProducer
from .mutators import S4MutationProvider
from .oracles import S4Oracle
from .targets import S4_EXECUTION_ORDER, s4_targets


class S4Module:
    """Registry module for S4_TYPE_SCHEMA_XTYPES pure external blackbox fuzzing."""

    id = "s4"
    execution_order = S4_EXECUTION_ORDER

    def __init__(self, *, carrier=None):
        self.targets = s4_targets()
        xt_carrier = XTypesSchemaCarrier() if carrier is None else carrier
        services = ExecutionServices(
            mutation_provider=S4MutationProvider(),
            carrier=xt_carrier,
            fact_producer=S4FactProducer(),
            oracle=S4Oracle(),
        )
        self.services = {tid: services for tid in self.targets}

    def resolve_rule_lineage(self, target_id: str, rule_id: str) -> dict:
        if target_id not in self.targets:
            raise KeyError(target_id)
        target = self.targets[target_id]
        if rule_id not in target.rule_contract:
            raise KeyError(f"unknown S4 rule_id {rule_id} for target {target_id}")
        return {
            "module_id": self.id,
            "target_id": target_id,
            "rule_id": rule_id,
            "description": target.rule_contract[rule_id],
            "taxonomy": "DDS_three.S4_TYPE_SCHEMA_XTYPES",
        }

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "targets": {k: v.to_dict() for k, v in self.targets.items()},
            "execution_order": list(self.execution_order),
        }


def register(registry, *, carrier=None) -> S4Module:
    """Register S4Module onto a shared r2f.core.Registry instance."""
    module = S4Module(carrier=carrier)
    registry.register(module)
    return module
