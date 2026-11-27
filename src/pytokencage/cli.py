"""Command line interface for pytokencage."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Iterable, Optional

from . import __version__
from .config import lint_config_bytes, neutralize_terminal_text, read_config_file_bytes
from .errors import TokenCageError
from .tokens import generate_token_details, inspect_token


def _write_stdout_line(text: str) -> None:
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def _write_stderr_line(text: str) -> None:
    sys.stderr.write(text + "\n")
    sys.stderr.flush()


def _json_line(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pytokencage",
        description="Generate, inspect and lint prefixed checksummed opaque tokens.",
    )
    parser.add_argument("--version", action="version", version="pytokencage " + __version__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    generate = subparsers.add_parser("generate", help="generate a new checksummed token")
    generate.add_argument("--prefix", required=True, help="lowercase ASCII token prefix")
    generate.add_argument("--bytes", type=int, default=32, help="requested entropy bytes, 16 through 64")
    generate.add_argument("--key-id", action="store_true", help="include a canonical key id")
    generate.add_argument("--json", action="store_true", dest="json_output", help="emit machine-readable JSON")

    inspect = subparsers.add_parser("inspect", help="inspect a token without echoing it")
    inspect.add_argument("token", help="token to inspect")
    inspect.add_argument("--prefix", help="expected token prefix")
    key_group = inspect.add_mutually_exclusive_group()
    key_group.add_argument("--key-id", action="store_true", default=None, help="require a key id")
    key_group.add_argument("--no-key-id", action="store_true", default=None, help="forbid a key id")
    inspect.add_argument("--json", action="store_true", dest="json_output", help="emit machine-readable JSON")
    inspect.add_argument("--show-prefix-only", action="store_true", help="print only the prefix for a valid token")

    lint = subparsers.add_parser("lint-config", help="safely lint a JSON configuration file")
    lint.add_argument("--config", required=True, help="path to a regular JSON file")
    lint.add_argument("--json", action="store_true", dest="json_output", help="emit machine-readable JSON")
    return parser


def run_generate(args: argparse.Namespace) -> int:
    details = generate_token_details(args.prefix, bytes=args.bytes, key_id=args.key_id)
    if args.json_output:
        _write_stdout_line(details.to_json(include_token=True))
    else:
        _write_stdout_line(details.token)
    return 0


def run_inspect(args: argparse.Namespace) -> int:
    key_id_expectation = True if args.key_id else False if args.no_key_id else None
    result = inspect_token(args.token, prefix=args.prefix, key_id=key_id_expectation)
    if args.json_output:
        output = result.to_dict()
        if args.show_prefix_only:
            output = {"valid": result.valid, "prefix": result.prefix if result.valid else None}
        _write_stdout_line(_json_line(output))
    elif args.show_prefix_only:
        if result.valid and result.prefix is not None:
            _write_stdout_line(result.prefix)
    else:
        _write_stdout_line("valid " + ("true" if result.valid else "false"))
        _write_stdout_line("code " + result.code)
        _write_stdout_line("prefix " + (result.prefix if result.prefix is not None else "none"))
        _write_stdout_line("key_id " + (result.key_id if result.key_id is not None else "none"))
        _write_stdout_line("entropy_bits " + str(result.entropy_bits))
        _write_stdout_line("redacted " + result.redacted)
    return 0 if result.valid else 1


def run_lint_config(args: argparse.Namespace) -> int:
    data = read_config_file_bytes(args.config)
    result = lint_config_bytes(data)
    if args.json_output:
        _write_stdout_line(result.to_json())
    else:
        _write_stdout_line("config valid" if result.valid else "config invalid")
        for issue in result.errors:
            _write_stdout_line(
                neutralize_terminal_text(issue.field)
                + " "
                + neutralize_terminal_text(issue.code)
                + " "
                + neutralize_terminal_text(issue.reason)
            )
        for warning in result.warnings:
            _write_stdout_line("warning " + neutralize_terminal_text(warning))
    return 0 if result.valid else 1


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "generate":
            return run_generate(args)
        if args.command == "inspect":
            return run_inspect(args)
        if args.command == "lint-config":
            return run_lint_config(args)
        parser.error("unknown command")
        return 2
    except BrokenPipeError:
        return 0
    except (TokenCageError, OSError) as exc:
        detail = neutralize_terminal_text(exc)
        _write_stderr_line("pytokencage error " + detail)
        return 2


if __name__ == "__main__":
    sys.exit(main())
