"""Unprivileged Linux observations. Record gaps instead of inventing measurements."""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import shutil
import subprocess

from . import Config, DRIVERS, SELF, UNITS, VERSION, private_read, uuid4_text

HOST = {
    "host.memory.total_bytes", "host.memory.used_bytes", "host.swap.used_bytes",
    "host.disk.total_bytes", "host.disk.used_bytes", "host.load.1m", "host.uptime_seconds",
    "host.pressure.cpu_some_pct", "host.cpu.utilization_pct", "host.cpu.steal_pct",
}
SERVICES = {"service.up", "service.restarts"}
TRAFFIC = {"host.net.rx_bytes", "host.net.tx_bytes"}
VPN = {"vpn.rx_bytes", "vpn.tx_bytes"}
SOURCE_ERRORS = (OSError, ValueError, IndexError, KeyError, TypeError, OverflowError, subprocess.SubprocessError)


def _line(path):
    with path.open("rb") as stream:
        line = stream.readline(4097)
    if len(line) > 4096:
        raise ValueError()
    return line.decode("ascii").strip()


def _unit_info(unit):
    if unit not in UNITS:
        raise ValueError()
    status = subprocess.run(
        ["/usr/bin/systemctl", "show", unit, "--property=ActiveState,NRestarts,InvocationID,LoadState", "--no-pager"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2, check=True,
        env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
    )
    fields = dict(line.split("=", 1) for line in status.stdout.decode("ascii").splitlines())
    if fields["LoadState"] != "loaded":
        raise ValueError()
    return fields["ActiveState"], int(fields["NRestarts"]), fields.get("InvocationID", "")


@dataclass
class Observation:
    boot_id: str
    observed_at: datetime
    samples: list[dict] = field(default_factory=list)
    errors: set[str] = field(default_factory=set)
    versions: dict[str, str] = field(default_factory=dict)

    def add(self, metric, value, subject="system", identity=""):
        if (type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value < 2**63
                or metric.endswith("_pct") and value > 100):
            raise ValueError()
        generation = sha256(f"{self.boot_id}:{subject}:{identity}".encode()).hexdigest()
        self.samples.append({"metric_id": metric, "value": value, "subject_id": subject, "generation": generation})


class Collector:
    def __init__(self, config: Config, *, proc=Path("/proc"), net=Path("/sys/class/net"),
                 mount=Path("/"), unit_info=_unit_info):
        self.config, self.proc, self.net, self.mount = config, proc, net, mount
        self.unit_info = unit_info
        self.cpu = None
        self.previous = {}
        self.last_vpn = None

    def _memory(self, obs):
        fields = {}
        with (self.proc/"meminfo").open(encoding="ascii") as stream:
            for line in stream:
                key, _, remainder = line.partition(":")
                if key in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
                    value, unit = remainder.split()
                    if unit != "kB":
                        raise ValueError()
                    fields[key] = int(value) * 1024
        if not 0 <= fields["MemAvailable"] <= fields["MemTotal"] or not fields["MemTotal"]:
            raise ValueError()
        obs.add("host.memory.total_bytes", fields["MemTotal"])
        obs.add("host.memory.used_bytes", fields["MemTotal"] - fields["MemAvailable"])
        if not 0 <= fields["SwapFree"] <= fields["SwapTotal"]:
            raise ValueError()
        obs.add("host.swap.used_bytes", fields["SwapTotal"] - fields["SwapFree"])

    def _cpu(self, obs):
        text = _line(self.proc/"stat").split()
        if len(text) < 6 or text[0] != "cpu":
            raise ValueError()
        counters = tuple(map(int, text[1:9]))  # guest and guest_nice duplicate user and nice
        previous, self.cpu = self.cpu, (obs.boot_id, counters)
        if not previous or previous[0] != obs.boot_id or len(previous[1]) != len(counters):
            obs.errors.add("warmup")
            return
        deltas = [v - p for v, p in zip(counters, previous[1])]
        total = sum(deltas)
        if not total or min(deltas) < 0:
            obs.errors.add("reset")
            return
        # user, nice, system, irq and softirq are executed work. Stolen
        # ticks are a loss of capacity, not work performed by this guest.
        busy = sum(deltas[:3]) + sum(deltas[5:7])
        obs.add("host.cpu.utilization_pct", 100 * busy / total)
        if len(deltas) == 8:
            obs.add("host.cpu.steal_pct", 100 * deltas[7] / total)

    def _disk(self, obs):
        disk = shutil.disk_usage(self.mount)
        obs.add("host.disk.total_bytes", disk.total)
        obs.add("host.disk.used_bytes", disk.used)

    def _pressure(self, obs):
        value = re.match(r"^some avg10=(\d+(?:\.\d+)?)\b", _line(self.proc/"pressure/cpu"))
        if not value:
            raise ValueError()
        obs.add("host.pressure.cpu_some_pct", float(value[1]))

    def _pair(self, obs, subject, identity, rx, tx, prefix):
        if any(type(n) is not int or not 0 <= n < 2**63 for n in (rx, tx)):
            raise ValueError()
        previous = self.previous.get((prefix, subject))
        reset = 0
        if previous and previous[0] == identity:
            reset = previous[3]
            if rx < previous[1] or tx < previous[2]:
                reset += 1
                obs.errors.add("reset")
        elif previous:
            obs.errors.add("reset")
        self.previous[prefix, subject] = (identity, rx, tx, reset)
        for direction, value in (("rx", rx), ("tx", tx)):
            obs.add(f"{prefix}.{direction}_bytes", value, subject, f"{identity}:{reset}")

    def _interface(self, obs):
        name = self.config.interface
        base = self.net/name
        if (base/"bridge").exists():
            raise ValueError()
        index = int(_line(base/"ifindex"))
        rx = int(_line(base/"statistics/rx_bytes"))
        tx = int(_line(base/"statistics/tx_bytes"))
        if index <= 0 or int(_line(base/"ifindex")) != index:
            raise ValueError()
        self._pair(obs, name, str(index), rx, tx, "host.net")

    def _snapshot(self, obs, key, invocation, fields, max_age):
        raw = private_read(self.config.source_dir / (key + ".json"), 2048, root_owned=True)
        data = json.loads(raw)
        if (not isinstance(data, dict) or set(data) != {"boot_id", "invocation_id", "observed_at", *fields}
                or not isinstance(data["observed_at"], str)
                or data["boot_id"] != obs.boot_id or data["invocation_id"] != invocation):
            raise ValueError()
        when = datetime.fromisoformat(data["observed_at"].replace("Z", "+00:00"))
        if not when.tzinfo or not 0 <= (obs.observed_at - when).total_seconds() <= max_age:
            raise ValueError()
        return data

    def _service(self, obs, unit):
        state, restarts, invocation = self.unit_info(unit)
        if state not in {"active", "reloading", "failed", "activating", "inactive", "deactivating"}:
            raise ValueError()
        obs.add("service.up", int(state in {"active", "reloading"}), unit, invocation)
        if not re.fullmatch("[0-9a-f]{32}", invocation):
            raise ValueError()
        obs.add("service.restarts", restarts, unit, invocation)
        version = VERSION if unit == SELF else self._snapshot(obs, unit, invocation, {"version"}, 300)["version"]
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,4}(?:-[0-9]+)?", version) or len(version) > 40:
            raise ValueError()
        obs.versions[unit] = version

    def _driver(self, obs, driver):
        unit = DRIVERS[driver]
        state, _, invocation = self.unit_info(unit)
        if state != "active" or not re.fullmatch("[0-9a-f]{32}", invocation):
            raise ValueError()
        data = self._snapshot(obs, driver, invocation, {"rx_bytes", "tx_bytes"}, 10)
        state, _, after = self.unit_info(unit)
        if state != "active" or after != invocation:
            raise ValueError()
        self._pair(obs, driver, invocation, data["rx_bytes"], data["tx_bytes"], "vpn")

    def collect(self, now=None):
        now = now or datetime.now(timezone.utc)
        boot = self.proc/"sys/kernel/random/boot_id"
        obs = Observation(uuid4_text(_line(boot)), now)
        selected = self.config.signals

        def attempt(signal, operation, *args):
            try:
                operation(obs, *args)
            except SOURCE_ERRORS:
                obs.errors.add(signal)

        if "health" in selected:
            for operation in (self._cpu, self._memory, self._disk, self._pressure,
                              lambda o: o.add("host.load.1m", float(_line(self.proc/"loadavg").split()[0])),
                              lambda o: o.add("host.uptime_seconds", int(float(_line(self.proc/"uptime").split()[0])))):
                attempt("health", operation)
        if "traffic" in selected:
            attempt("traffic", self._interface)
        if "services" in selected:
            for unit in self.config.units:
                attempt("services", self._service, unit)
        if self.last_vpn is None or (now - self.last_vpn).total_seconds() >= 300:
            self.last_vpn = now
            for driver in DRIVERS:
                if driver in selected:
                    attempt(driver, self._driver, driver)
        if _line(boot) != obs.boot_id:
            self.cpu, self.previous, self.last_vpn = None, {}, None
            raise ValueError("generation_changed")
        return obs
