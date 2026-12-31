"""Bounded T11 CPU contention for an isolated capacity run."""

import json
import os
import select
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

MAX_SECONDS = 120


def compete():
    """Share one logical CPU while the parent holds its control pipe open."""
    started = time.process_time_ns()
    stop = time.monotonic() + MAX_SECONDS
    print("ready", flush=True)
    while not select.select([sys.stdin], [], [], 0)[0]:
        if time.monotonic() >= stop:
            raise RuntimeError("capacity test exceeded its contention window")
        sum(range(10_000))
    print(time.process_time_ns() - started, flush=True)


@contextmanager
def contended():
    """Change only the launching test process and its children."""
    available = os.sched_getaffinity(0)
    selected = {max(available)}
    os.sched_setaffinity(0, selected)
    try:
        with subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve())],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as worker:
            try:
                if (
                    worker.stdout.readline().strip() != "ready"
                    or os.sched_getaffinity(worker.pid) != selected
                ):
                    raise RuntimeError("CPU competitor not ready")
                start = time.monotonic_ns()
                yield
            finally:
                worker.stdin.close()
                worker.wait(timeout=5)
            elapsed = time.monotonic_ns() - start
            cpu_ns = int(worker.stdout.readline())
            if worker.returncode or cpu_ns <= 0:
                raise RuntimeError("No concurrent CPU use observed")
            print(
                json.dumps(
                    {
                        "test": "T11",
                        "shared_cpus": 1,
                        "competitor_ns": cpu_ns,
                        "elapsed_ns": elapsed,
                    }
                )
            )
    finally:
        os.sched_setaffinity(0, available)


if __name__ == "__main__":
    compete()
