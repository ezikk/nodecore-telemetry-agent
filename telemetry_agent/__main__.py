"""Single-process Linux sampler. Run as the dedicated non-root systemd user."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import random
import signal
import sqlite3
import threading
import time

from . import Config, VERSION
from .collect import Collector
from .spool import Spool
from .transport import deliver


def _utc():
    return datetime.now(timezone.utc)


class Agent:
    def __init__(self, config, spool, *, collector=None, sender=deliver, clock=_utc):
        self.config, self.spool = config, spool
        self.collector = collector or Collector(config)
        self.sender, self.clock = sender, clock
        self.stopped = threading.Event()
        self.pending_errors = set()
        self.retry_after = 0

    def stop(self, *_):
        self.stopped.set()

    def cycle(self, *, sample=True):
        """Serial collection and delivery. A slow cycle never overlaps the next one."""
        sent, collected = 0, False
        self.retry_after = 0
        if sample and not self.stopped.is_set():
            try:
                obs = self.collector.collect(self.clock())
                obs.errors.update(self.pending_errors)
                if (obs.samples or obs.errors) and not self.stopped.is_set():
                    self.spool.append(obs)
                    collected = bool(obs.samples)
                    self.pending_errors.clear()
            except (OSError, ValueError, sqlite3.Error):
                self.pending_errors.update(("spool", "loss"))
        try:
            for _ in range(4):
                if self.stopped.is_set():
                    break
                body = self.spool.next(self.clock())
                if body is None or self.stopped.is_set():
                    break
                entry = json.loads(body)
                receipt = self.sender(self.config, body)
                if receipt.status == "retry":
                    self.retry_after = self.spool.backoff(self.clock(), receipt.retry_after)
                    break
                if receipt.status not in {"accepted", "rejected"}:
                    raise ValueError("invalid_ack")
                removed = self.spool.ack(entry["batch_id"], entry["sequence"], rejected=receipt.status == "rejected")
                if receipt.status == "rejected" or not removed:
                    break
                sent += 1
            status = self.spool.status()
        except (OSError, ValueError, sqlite3.Error):
            self.pending_errors.add("spool")
            return {"status": "storage_unavailable", "acknowledged": sent, "version": VERSION}
        complete = collected and sent and not status["queue_depth"]
        return {"status": "delivered" if complete else "pending", "acknowledged": sent, "version": VERSION, **status}

    def run(self):
        # VPN-only interval never falls below the five-minute source window.
        interval = 60 if set(self.config.signals) & {"health", "traffic", "services"} else 300
        sample_at = send_at = 0
        while not self.stopped.is_set():
            due = time.monotonic() >= sample_at
            report = self.cycle(sample=due)
            now = time.monotonic()
            if due:
                sample_at = now + interval + random.uniform(0, 3)
            send_at = sample_at
            if self.retry_after:
                send_at = now + self.retry_after
            elif report["acknowledged"] == 4 and report.get("queue_depth"):
                send_at = now + 5  # drain a bounded burst, never an unbounded reconnect flood
            self.stopped.wait(max(0, min(send_at, sample_at) - now))


def _run(args):
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        return 2
    import fcntl

    os.umask(0o077)
    config = Config.load(args.config)
    Spool.prepare_state(config)
    lock = os.open(config.state_dir / "agent.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with Spool(config) as spool:
            agent = Agent(config, spool)
            signal.signal(signal.SIGTERM, agent.stop)
            signal.signal(signal.SIGINT, agent.stop)
            if args.once:
                report = agent.cycle()
                print(json.dumps(report, sort_keys=True))
                return 0 if report["status"] == "delivered" else 1
            agent.run()
            return 0
    finally:
        os.close(lock)


def main():
    parser = argparse.ArgumentParser(prog="nodecore-agent", allow_abbrev=False)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--config", type=Path, default=Path("/etc/nodecore-agent/config.json"))
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    try:
        result = _run(args)
    except (OSError, ValueError, TypeError, sqlite3.Error):
        # Input paths, upstream diagnostics and secrets never enter the journal.
        result = 2
    raise SystemExit(result)


if __name__ == "__main__":
    main()
