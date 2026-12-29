"""Offline examples. No host metrics, service configuration or real network requests."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID

from agent_artifact import build_agent
from telemetry_agent import Config, VERSION
from telemetry_agent.collect import Observation
from telemetry_agent.spool import Spool
from verify import EXPECTED

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
BATCH = UUID("33333333-3333-4333-8333-333333333333")


def example_config(directory):
    return Config(node_id="example-node", installation_id="11111111-1111-4111-8111-111111111111",
                  generation=1, endpoint="https://example.invalid/api/v1/telemetry/ingest",
                  state_dir=Path(directory) / "state")


def example_observation():
    obs = Observation("22222222-2222-4222-8222-222222222222", NOW)
    obs.add("host.cpu.utilization_pct", 12.5)
    obs.add("host.memory.total_bytes", 2147483648)
    obs.add("host.memory.used_bytes", 536870912)
    obs.add("service.up", 1, "nodecore-agent.service", "a" * 32)
    obs.versions["nodecore-agent.service"] = VERSION
    return obs


def example():
    with TemporaryDirectory() as root, Spool(example_config(root)) as spool:
        with patch("telemetry_agent.spool.uuid4", return_value=BATCH):
            spool.append(example_observation())
        return json.loads(spool.next(NOW))


class Transparency(unittest.TestCase):
    def test_reference(self):
        self.assertEqual(VERSION, "0.1.1")
        self.assertEqual(sha256(build_agent()).hexdigest(), EXPECTED)

    def test_documented_example(self):
        doc = Path(__file__).with_name("example.json")
        self.assertEqual(example(), json.loads(doc.read_text(encoding="utf-8")))

    def test_extra_field_disabled_signal_and_unlisted_metric(self):
        with TemporaryDirectory() as root, Spool(example_config(root)) as spool:
            extra = example_observation()
            extra.samples[0]["extra"] = "unexpected"
            traffic = example_observation()
            traffic.add("vpn.rx_bytes", 123, "xray")
            other = example_observation()
            other.add("unknown.value", 0)
            for item in (extra, traffic, other):
                with self.assertRaises(ValueError):
                    spool.append(item)
            self.assertIsNone(spool.next(NOW))

    def test_queue_expires_on_next_read(self):
        with TemporaryDirectory() as root, Spool(example_config(root)) as spool:
            spool.append(example_observation())
            self.assertIsNotNone(spool.next(NOW + timedelta(seconds=3599)))
            self.assertIsNone(spool.next(NOW + timedelta(seconds=3600)))

    def test_queue_capacity(self):
        with TemporaryDirectory() as root, Spool(example_config(root)) as spool:
            for _ in range(61):
                spool.append(example_observation())
            self.assertEqual(spool.status(), {"queue_depth": 60, "dropped": 1})
            self.assertEqual(json.loads(spool.next(NOW))["sequence"], 2)


if __name__ == "__main__":
    unittest.main()
