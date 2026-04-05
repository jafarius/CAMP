"""Prometheus metrics for PRC operations."""

from typing import Dict, Optional
import time


class MetricCounter:
    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description
        self._value: Dict[str, float] = {"_total": 0.0}

    def inc(self, amount: float = 1.0, labels: Optional[Dict[str, str]] = None):
        key = self._label_key(labels) if labels else "_total"
        self._value[key] = self._value.get(key, 0.0) + amount

    def get(self, labels: Optional[Dict[str, str]] = None) -> float:
        key = self._label_key(labels) if labels else "_total"
        return self._value.get(key, 0.0)

    @staticmethod
    def _label_key(labels: Dict[str, str]) -> str:
        return ",".join(f"{k}={v}" for k, v in sorted(labels.items()))


class MetricHistogram:
    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description
        self._count = 0
        self._sum = 0.0

    def observe(self, value: float):
        self._count += 1
        self._sum += value

    @property
    def count(self) -> int:
        return self._count

    @property
    def total(self) -> float:
        return self._sum

    @property
    def avg(self) -> float:
        return self._sum / self._count if self._count > 0 else 0.0


class MetricsRegistry:
    def __init__(self):
        self.counters: Dict[str, MetricCounter] = {}
        self.histograms: Dict[str, MetricHistogram] = {}

    def counter(self, name: str, description: str = "") -> MetricCounter:
        if name not in self.counters:
            self.counters[name] = MetricCounter(name, description)
        return self.counters[name]

    def histogram(self, name: str, description: str = "") -> MetricHistogram:
        if name not in self.histograms:
            self.histograms[name] = MetricHistogram(name, description)
        return self.histograms[name]

    def to_prometheus_text(self) -> str:
        lines = []
        for name, counter in self.counters.items():
            lines.append(f"# HELP {name} {counter.description}")
            lines.append(f"# TYPE {name} counter")
            for key, value in counter._value.items():
                if key == "_total":
                    lines.append(f"{name}_total {value}")
                else:
                    lines.append(f"{name}{{{key}}} {value}")
        for name, hist in self.histograms.items():
            lines.append(f"# HELP {name} {hist.description}")
            lines.append(f"# TYPE {name} histogram")
            lines.append(f"{name}_count {hist.count}")
            lines.append(f"{name}_sum {hist.total}")
        return "\n".join(lines)


metrics = MetricsRegistry()

prc_verifications_total = metrics.counter(
    "prc_verifications_total", "Total provenance verifications performed"
)
prc_verifications_failed = metrics.counter(
    "prc_verifications_failed", "Total failed provenance verifications"
)
prc_assertions_verified_total = metrics.counter(
    "prc_assertions_verified_total", "Total assertions verified"
)
prc_assertions_failed_total = metrics.counter(
    "prc_assertions_failed_total", "Total assertions that failed verification"
)
prc_log_entries_total = metrics.counter(
    "prc_log_entries_total", "Total entries submitted to transparency log"
)
prc_log_entry_type_total = metrics.counter("prc_log_entry_type_total", "Total log entries by type")
prc_verification_duration_seconds = metrics.histogram(
    "prc_verification_duration_seconds", "Duration of provenance verification"
)
prc_content_hash_duration_seconds = metrics.histogram(
    "prc_content_hash_duration_seconds", "Duration of content hashing"
)
