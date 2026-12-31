#!/usr/bin/env python3
"""Collect notices from verified Cargo registry archives."""

import argparse
from pathlib import Path

from cargo_inventory import inventory

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    inventory(parser.parse_args().output)
