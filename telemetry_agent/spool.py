"""Single producer, durable FIFO with exact-body replay and bounded age, bytes and rows."""
from hashlib import sha256
import json
import math
import os
import random
import re
import sqlite3

from . import Config, DRIVERS, ERRORS, MAX_AGE, MAX_BATCH, MAX_DEPTH, MAX_SAMPLES, VERSION, uuid4_text
from .collect import HOST, SERVICES, TRAFFIC, VPN, Observation
from uuid import uuid4


def _json(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _validate(obs, config):
    uuid4_text(obs.boot_id)
    if not obs.observed_at.tzinfo or obs.observed_at.utcoffset().total_seconds() != 0:
        raise ValueError("utc_required")
    if len(obs.samples) > MAX_SAMPLES or not obs.errors <= ERRORS or not (obs.samples or obs.errors):
        raise ValueError("invalid_observation")
    if obs.versions and ("services" not in config.signals or not set(obs.versions) <= set(config.units)):
        raise ValueError("invalid_versions")
    if any(len(v) > 40 or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,4}(?:-[0-9]+)?", v) for v in obs.versions.values()):
        raise ValueError("invalid_version")
    seen = set()
    for sample in obs.samples:
        if set(sample) != {"metric_id", "subject_id", "generation", "value"}:
            raise ValueError("unknown_field")
        metric, subject, value = sample["metric_id"], sample["subject_id"], sample["value"]
        if ((metric, subject) in seen or not re.fullmatch("[0-9a-f]{64}", sample["generation"])
                or type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value < 2**63
                or metric.endswith("_pct") and value > 100 or metric == "service.up" and value not in (0, 1)
                or (metric.endswith("_bytes") or metric in SERVICES) and type(value) is not int):
            raise ValueError("invalid_sample")
        if not (metric in HOST and "health" in config.signals and subject == "system"
                or metric in TRAFFIC and "traffic" in config.signals and subject == config.interface
                or metric in SERVICES and "services" in config.signals and subject in config.units
                or metric in VPN and subject in DRIVERS and subject in config.signals):
            raise ValueError("signal_not_enabled")
        seen.add((metric, subject))


class Spool:
    @staticmethod
    def prepare_state(config: Config):
        directory = config.state_dir
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = directory / "spool.sqlite"
        if directory.is_symlink() or path.is_symlink() or not directory.is_dir():
            raise ValueError("unsafe_state_directory")
        if os.name == "posix" and (directory.stat().st_uid != os.geteuid() or directory.stat().st_mode & 0o077):
            raise ValueError("unsafe_state_permissions")
        return path

    def __init__(self, config: Config):
        self.config = config
        path = self.prepare_state(config)
        self.db = sqlite3.connect(path, timeout=1)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA page_size=4096;
            PRAGMA journal_mode=DELETE;
            PRAGMA max_page_count=1280;
            PRAGMA synchronous=FULL;
            PRAGMA temp_store=MEMORY;
            CREATE TABLE IF NOT EXISTS queue (
                sequence INTEGER PRIMARY KEY, batch_id TEXT UNIQUE, observed_at REAL NOT NULL,
                body BLOB NOT NULL CHECK(length(body)<=65536)
            );
            CREATE TABLE IF NOT EXISTS state (
                id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL, sequence INTEGER DEFAULT 0,
                dropped INTEGER DEFAULT 0, loss INTEGER DEFAULT 0, clock INTEGER DEFAULT 0,
                failures INTEGER DEFAULT 0, resume_at REAL DEFAULT 0
            );
        """)
        scope = sha256(_json([config.endpoint, config.node_id, config.installation_id, config.generation,
                              config.signals, config.units, config.interface])).hexdigest()
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO state(id,scope) VALUES(1,?)", (scope,))
            if self._state()["scope"] != scope:
                self._drop(self.db.execute("DELETE FROM queue").rowcount)
                self.db.execute("UPDATE state SET scope=?, failures=0, resume_at=0", (scope,))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def _state(self):
        return self.db.execute("SELECT *, (SELECT count(*) FROM queue) AS depth FROM state").fetchone()

    def _drop(self, count):
        if count:
            self.db.execute("UPDATE state SET dropped=dropped+?, loss=1", (count,))

    def _prune(self, timestamp):
        stale = self.db.execute("DELETE FROM queue WHERE observed_at<=?", (timestamp-MAX_AGE,)).rowcount
        future = self.db.execute("DELETE FROM queue WHERE observed_at>?", (timestamp+30,)).rowcount
        self._drop(stale + future)
        if future:
            self.db.execute("UPDATE state SET clock=1, resume_at=0")

    def status(self):
        state = self._state()
        return {"queue_depth": state["depth"], "dropped": state["dropped"]}

    def append(self, obs: Observation):
        _validate(obs, self.config)
        stamp = obs.observed_at.timestamp()
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self._prune(stamp)
            if self._state()["depth"] >= MAX_DEPTH:
                self._drop(self.db.execute("DELETE FROM queue WHERE sequence=(SELECT min(sequence) FROM queue)").rowcount)
            state = self._state()
            errors = obs.errors | {name for name in ("clock", "loss") if state[name]}
            seq, identifier = state["sequence"] + 1, str(uuid4())
            body = _json({
                "schema_version": 1, "agent_version": VERSION, "node_id": self.config.node_id,
                "installation_id": self.config.installation_id, "generation": self.config.generation,
                "batch_id": identifier, "sequence": seq, "boot_id": obs.boot_id,
                "observed_at": obs.observed_at.isoformat(), "signals": self.config.signals,
                "versions": obs.versions, "samples": obs.samples,
                "health": {"queue_depth": state["depth"], "dropped": state["dropped"], "errors": sorted(errors)},
            })
            if len(body) > MAX_BATCH:
                raise ValueError("batch_too_large")
            self.db.execute("INSERT INTO queue VALUES(?,?,?,?)", (seq, identifier, stamp, body))
            self.db.execute("UPDATE state SET sequence=?, loss=0, clock=0", (seq,))

    def next(self, now):
        with self.db:
            self._prune(now.timestamp())
            if now.timestamp() < self._state()["resume_at"]:
                return None
            row = self.db.execute("SELECT body FROM queue ORDER BY sequence LIMIT 1").fetchone()
            return row[0] if row else None

    def ack(self, batch_id, sequence, *, rejected=False):
        with self.db:
            removed = self.db.execute(
                "DELETE FROM queue WHERE sequence=(SELECT min(sequence) FROM queue) AND batch_id=? AND sequence=?",
                (batch_id, sequence)).rowcount
            if removed:
                if rejected:
                    self._drop(1)
                self.db.execute("UPDATE state SET failures=0,resume_at=0")
            return bool(removed)

    def backoff(self, now, retry_after):
        with self.db:
            attempt = min(10, self._state()["failures"] + 1)
            backoff = min(600, 2 ** attempt)
            delay = max(min(MAX_AGE, retry_after), random.uniform(backoff * .5, backoff))
            self.db.execute("UPDATE state SET failures=?,resume_at=?", (attempt, now.timestamp()+delay))
            return delay
