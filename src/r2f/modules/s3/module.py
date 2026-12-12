"""S3_RTPS_DELIVERY_TEMPORAL registry module integrated into r2f.core.Registry."""

from __future__ import annotations

from r2f.core.interfaces import ExecutionServices
from r2f.runtime.rtps_delivery_carrier import RtpsDeliveryCarrier

from .facts import S3FactProducer
from .mutators import S3MutationProvider
from .oracles import S3Oracle
from .targets import S3_EXECUTION_ORDER, s3_targets


class S3Module:
    """Registry module for S3_RTPS_DELIVERY_TEMPORAL bidirectional fuzzing."""

    id = "s3"
    execution_order = S3_EXECUTION_ORDER

    def __init__(self, *, carrier=None):
        self.targets = s3_targets()
        deliv_carrier = RtpsDeliveryCarrier() if carrier is None else carrier
        services = ExecutionServices(
            mutation_provider=S3MutationProvider(),
            carrier=deliv_carrier,
            fact_producer=S3FactProducer(),
            oracle=S3Oracle(),
        )
        self.services = {tid: services for tid in self.targets}

    def resolve_rule_lineage(self, target_id: str, rule_id: str) -> dict:
        if target_id not in self.targets:
            raise KeyError(target_id)
        target = self.targets[target_id]
        if rule_id not in target.rule_contract:
            raise KeyError(f"unknown S3 rule_id {rule_id} for target {target_id}")
        return {
            "module_id": self.id,
            "target_id": target_id,
            "rule_id": rule_id,
            "description": target.rule_contract[rule_id],
            "taxonomy": "DDS_three.S3_RTPS_DELIVERY_TEMPORAL",
        }

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "targets": {k: v.to_dict() for k, v in self.targets.items()},
            "execution_order": list(self.execution_order),
        }


def register(registry, *, carrier=None) -> S3Module:
    """Register S3Module onto a shared r2f.core.Registry instance."""
    module = S3Module(carrier=carrier)
    registry.register(module)
    return module
