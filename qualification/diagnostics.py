"""Allow only fixed categories and test source locations in failure summaries."""

import json
import subprocess
import threading
import traceback
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).resolve().parent


def summary(error):
    category = "unexpected"
    for cls, name in (
        (AssertionError, "assertion"),
        (TimeoutError, "timeout"),
        (subprocess.TimeoutExpired, "timeout"),
        (subprocess.CalledProcessError, "child_failed"),
        (OSError, "system"),
        (ValueError, "input"),
    ):
        if isinstance(error, cls):
            category = name
            break
    locations = []
    if error.__traceback__ is not None:
        for frame, line in traceback.walk_tb(error.__traceback__):
            path = Path(frame.f_code.co_filename)
            if (
                path.parent in (HERE, HERE / "suites")
                and path.suffix == ".py"
                and path.is_file()
            ):
                locations.append([path.stem, line])
    return {"failure": category, "locations": locations[-8:]}


def report(error):
    # No exception text, command arguments, locals, source lines or journals.
    print(json.dumps(summary(error)), flush=True)


@contextmanager
def watch_threads():
    """Apply the same private failure format to every guest worker."""
    previous = threading.excepthook
    failed = threading.Event()

    def background(args):
        if not failed.is_set():
            failed.set()
            report(args.exc_value)

    threading.excepthook = background
    try:
        yield
        if failed.is_set():
            raise AssertionError("background worker failed")
    finally:
        threading.excepthook = previous


def checked_main(main):
    """Stop on the first failed check without forwarding private exception text."""
    try:
        with watch_threads():
            main()
    except Exception as error:
        report(error)
        raise SystemExit(1) from error
