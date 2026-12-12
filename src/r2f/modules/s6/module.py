"""S6_TRANSPORT_LOCATOR_REACHABILITY registry module integrated into r2f.core.Registry."""

from __future__ import annotations

from r2f.core.interfaces import ExecutionServices
from r2f.runtime.transport_locator_carrier import TransportLocatorCarrier

from .facts import S6FactProducer
from .mutators import S6MutationProvider
from .oracles import S6Oracle
from .targets import S6_EXECUTION_ORDER, s6_targets


class S6Module:
    """Registry module for S6_TRANSPORT_LOCATOR_REACHABILITY pure external blackbox fuzzing."""

    id = "s6"
    execution_order = S6_EXECUTION_ORDER

    def __init__(self, *, carrier=None):
        self.targets = s6_targets()
        tr_carrier = TransportLocatorCarrier() if carrier is None else carrier
        services = ExecutionServices(
            mutation_provider=S6MutationProvider(),
            carrier=tr_carrier,
            fact_producer=S6FactProducer(),
            oracle=S6Oracle(),
        )
        self.services = {tid: services for tid in self.targets}

    def resolve_rule_lineage(self, target_id: str, rule_id: str) -> dict:
        if target_id not in self.targets:
            raise KeyError(target_id)
        target = self.targets[target_id]
        if rule_id not in target.rule_contract:
            raise KeyError(f"unknown S6 rule_id {rule_id} for target {target_id}")
        return {
            "module_id": self.id,
            "target_id": target_id,
            "rule_id": rule_id,
            "description": target.rule_contract[rule_id],
            "taxonomy": "DDS_three.S6_TRANSPORT_LOCATOR_REACHABILITY",
        }

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "targets": {k: v.to_dict() for k, v in self.targets.items()},
            "execution_order": list(self.execution_order),
        }


def register(registry, *, carrier=None) -> S6Module:
    """Register S6Module onto a shared r2f.core.Registry instance."""
    module = S6Module(carrier=carrier)
    registry.register(module)
    return module
