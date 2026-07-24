"""Command-line interface for Relay Ledger maintenance operations."""

import argparse
import json
import sys

from .core import Ledger

EXIT_OK = 0
EXIT_DRIFT = 2


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="relay_ledger")
    subparsers = parser.add_subparsers(dest="command", required=True)
    reconcile = subparsers.add_parser(
        "reconcile", help="Replay the event log and report projection drift"
    )
    reconcile.add_argument("--db", required=True, help="Path to the SQLite database")
    reconcile.add_argument("--tenant", default=None, help="Limit to one tenant")
    reconcile.add_argument(
        "--repair", action="store_true", help="Fix the reported projections"
    )
    args = parser.parse_args(argv)

    ledger = Ledger(args.db)
    try:
        ledger.initialize()
        report = ledger.reconcile(tenant_id=args.tenant, repair=args.repair)
    finally:
        ledger.close()

    for item in report:
        sys.stdout.write(
            json.dumps(item, sort_keys=True, ensure_ascii=False) + "\n"
        )
    if report and not args.repair:
        return EXIT_DRIFT
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
