"""NodeCore telemetry agent. Only stdlib dependencies, no control-plane import."""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit
from uuid import UUID


VERSION = "0.1.1"
MAX_BATCH = 65536
MAX_SAMPLES = 96
MAX_DEPTH = 60
MAX_AGE = 3600
SIGNALS = ("health", "services", "traffic", "xray", "awg")
DRIVERS = {"xray": "nodecore-xray.service", "awg": "node-core-amneziawg3.service"}
SELF = "nodecore-agent.service"
UNITS = {*DRIVERS.values(), SELF, "nodecore-awg3-dns.service", "nodecore-hysteria.service", "AdGuardHome.service"}
ERRORS = {*SIGNALS, "warmup", "reset", "clock", "spool", "loss"}


def uuid4_text(value):
    parsed = UUID(value)
    if parsed.version != 4 or str(parsed) != value:
        raise ValueError("invalid_id")
    return value


def private_read(path: Path, limit: int, *, secret=False, root_owned=False):
    """Bounded regular files only. No pipes, symlinks or writable publisher state."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if path.is_symlink():
        raise ValueError("untrusted_source")
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("invalid_source")
        if os.name == "posix":
            if info.st_mode & (0o077 if secret else 0o022):
                raise ValueError("unsafe_permissions")
            if info.st_uid not in {0, os.geteuid()} or root_owned and info.st_uid != 0:
                raise ValueError("unsafe_owner")
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("source_too_large")
        return raw


@dataclass(frozen=True)
class Config:
    node_id: str
    installation_id: str
    generation: int
    endpoint: str
    credential_file: Path = Path("/etc/nodecore-agent/credential")
    state_dir: Path = Path("/var/lib/nodecore-agent")
    source_dir: Path = Path("/run/nodecore-agent-sources")
    ca_file: Path | None = None
    signals: tuple[str, ...] = ("health", "services")
    units: tuple[str, ...] = (SELF,)
    interface: str | None = None

    def __post_init__(self):
        uuid4_text(self.installation_id)
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", self.node_id):
            raise ValueError("invalid_node")
        if type(self.generation) is not int or not 1 <= self.generation < 2**63:
            raise ValueError("invalid_generation")
        endpoint = urlsplit(self.endpoint)
        if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username is not None
                or endpoint.password is not None or endpoint.query or endpoint.fragment
                or endpoint.path != "/api/v1/telemetry/ingest" or endpoint.port == 0
                or not re.fullmatch(r"https://[A-Za-z0-9.\[\]:-]+/api/v1/telemetry/ingest", self.endpoint)):
            raise ValueError("invalid_endpoint")
        for path in (self.credential_file, self.state_dir, self.source_dir, self.ca_file):
            if path is not None and (not path.is_absolute() or ".." in path.parts):
                raise ValueError("invalid_path")
        for values, supported in ((self.signals, SIGNALS), (self.units, UNITS)):
            if (not isinstance(values, tuple) or not set(values).issubset(supported)
                    or len(values) != len(set(values))):
                raise ValueError("invalid_selection")
        if not self.signals or ("services" in self.signals and not self.units):
            raise ValueError("empty_selection")
        if self.interface is not None or "traffic" in self.signals:
            if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", self.interface or "")
                    or self.interface == "lo" or self.interface.startswith(("docker", "veth", "br-", "virbr"))):
                raise ValueError("invalid_interface")

    @classmethod
    def load(cls, path):
        data = json.loads(private_read(path, 16384, root_owned=True))
        for key in ("credential_file", "state_dir", "source_dir", "ca_file"):
            if key in data:
                data[key] = Path(data[key])
        for key in ("signals", "units"):
            if key in data:
                if not isinstance(data[key], list):
                    raise ValueError("invalid_selection")
                data[key] = tuple(data[key])
        return cls(**data)
