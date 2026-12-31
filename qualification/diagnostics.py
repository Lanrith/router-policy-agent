"""Allow only fixed categories and test source locations in failure summaries."""

import json
import subprocess
import traceback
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
            if path.parent == HERE and path.suffix == ".py" and path.is_file():
                locations.append([path.stem, line])
    return {"failure": category, "locations": locations[-8:]}


def report(error):
    # No exception text, command arguments, locals, source lines or journals.
    print(json.dumps(summary(error)), flush=True)


def checked_main(main):
    """Stop on the first failed check without forwarding private exception text."""
    try:
        main()
    except Exception as error:
        report(error)
        raise SystemExit(1) from error
