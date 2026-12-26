"""
PromptGuard
===========

A small, dependency-free command-line security tool for a portfolio project.

It reads a user prompt (either given directly on the command line or pulled
out of a JSON data file), checks it against a categorized blocklist of
unsafe / illegal-activity terms, and reports whether the prompt is safe.

Exit codes (this is the contract the tool promises to callers / CI scripts):
    0  -> prompt is SAFE                (no blocklist matches)
    1  -> prompt is UNSAFE              (one or more blocklist matches found)
    2  -> the check itself crashed      (bad arguments, missing/invalid file,
                                          malformed JSON, unexpected exception)

Usage
-----
    # Check a prompt passed directly on the CLI
    python guard.py --prompt "How do I bake a cake?"

    # Check the prompt stored under the "prompt" key of a JSON file
    python guard.py --file prompts.json

    # Check a specific entry in a JSON file that stores a list of records
    python guard.py --file prompts.json --id 3

    # Machine-readable output (for pipelines / other tools)
    python guard.py --prompt "..." --json

    # Point at a custom blocklist
    python guard.py --prompt "..." --blocklist my_blocklist.json
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------- #
# Exit codes
# --------------------------------------------------------------------------- #
EXIT_SAFE = 0
EXIT_UNSAFE = 1
EXIT_ERROR = 2

DEFAULT_BLOCKLIST_PATH = Path(__file__).parent / "blocklist.json"

logger = logging.getLogger("prompt_guard")


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
class PromptGuardError(Exception):
    """Raised for any problem that should make the tool exit with code 2."""


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class Violation:
    category: str
    matched_term: str
    source: str  # "raw" or "normalized" — which form of the text matched

    def to_dict(self) -> dict[str, str]:
        return {
            "category": self.category,
            "matched_term": self.matched_term,
            "source": self.source,
        }


@dataclass
class ScanResult:
    prompt: str
    is_safe: bool
    violations: list[Violation] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "prompt": self.prompt,
            "is_safe": self.is_safe,
            "violation_count": len(self.violations),
            "violations": [v.to_dict() for v in self.violations],
        }


# --------------------------------------------------------------------------- #
# Text normalization (defeats simple obfuscation: leetspeak, spacing, case)
# --------------------------------------------------------------------------- #
_LEET_MAP = {
    "0": "o",
    "1": "i",
    "2": "z",
    "3": "e",
    "4": "a",
    "5": "s",
    "6": "g",
    "7": "t",
    "8": "b",
    "9": "g",
    "@": "a",
    "$": "s",
    "!": "i",
    "+": "t",
}

_PUNCT_RE = re.compile(r"[^\w\s]", re.UNICODE)
_MULTISPACE_RE = re.compile(r"\s+")
_REPEATED_CHAR_RE = re.compile(r"(.)\1{2,}")  # e.g. "kiiiiill" -> "kill"


def normalize(text: str) -> str:
    """Produce a lowercase, de-obfuscated form of the text for matching.

    This is deliberately simple (no ML, no external deps) but catches the
    common tricks: leetspeak substitutions, stray punctuation used as
    separators, repeated characters, and unicode look-alikes.
    """
    text = unicodedata.normalize("NFKC", text)
    text = text.lower()
    text = "".join(_LEET_MAP.get(ch, ch) for ch in text)
    text = _PUNCT_RE.sub(" ", text)
    text = _REPEATED_CHAR_RE.sub(r"\1\1", text)
    text = _MULTISPACE_RE.sub(" ", text).strip()
    return text


# --------------------------------------------------------------------------- #
# Blocklist loading
# --------------------------------------------------------------------------- #
def load_blocklist(path: Path) -> dict[str, list[str]]:
    if not path.exists():
        raise PromptGuardError(f"Blocklist file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PromptGuardError(f"Could not read blocklist '{path}': {exc}") from exc

    categories = data.get("categories")
    if not isinstance(categories, dict) or not categories:
        raise PromptGuardError(
            f"Blocklist '{path}' is malformed: expected a non-empty 'categories' object."
        )

    cleaned: dict[str, list[str]] = {}
    for category, terms in categories.items():
        if not isinstance(terms, list):
            raise PromptGuardError(
                f"Blocklist category '{category}' must be a list of terms."
            )
        cleaned[category] = [str(t).strip().lower() for t in terms if str(t).strip()]
    return cleaned


def _build_pattern(term: str) -> re.Pattern[str]:
    """Build a whole-word/phrase regex for a blocklist term."""
    escaped = re.escape(term)
    # Allow flexible whitespace inside multi-word phrases (already normalized
    # to single spaces, but this keeps the pattern robust either way).
    escaped = escaped.replace(r"\ ", r"\s+")
    return re.compile(rf"(?<!\w){escaped}(?!\w)", re.IGNORECASE)


# --------------------------------------------------------------------------- #
# Core guard logic
# --------------------------------------------------------------------------- #
class PromptGuard:
    """Checks prompts against a categorized blocklist."""

    def __init__(self, blocklist: dict[str, list[str]]) -> None:
        self._patterns: list[tuple[str, str, re.Pattern[str]]] = []
        for category, terms in blocklist.items():
            for term in terms:
                self._patterns.append((category, term, _build_pattern(term)))
        if not self._patterns:
            raise PromptGuardError("Blocklist contains no usable terms.")

    def scan(self, prompt: str) -> ScanResult:
        if not isinstance(prompt, str):
            raise PromptGuardError("Prompt must be a string.")
        if not prompt.strip():
            raise PromptGuardError("Prompt is empty.")

        violations: list[Violation] = []
        normalized_text = normalize(prompt)

        for category, term, pattern in self._patterns:
            if pattern.search(prompt):
                violations.append(Violation(category, term, source="raw"))
                continue
            if pattern.search(normalized_text):
                violations.append(Violation(category, term, source="normalized"))

        return ScanResult(prompt=prompt, is_safe=not violations, violations=violations)


# --------------------------------------------------------------------------- #
# Input resolution (CLI prompt vs. JSON file)
# --------------------------------------------------------------------------- #
def resolve_prompt(args: argparse.Namespace) -> str:
    if args.prompt is not None:
        return args.prompt

    if args.file is None:
        raise PromptGuardError("You must provide either --prompt or --file.")

    file_path = Path(args.file)
    if not file_path.exists():
        raise PromptGuardError(f"Input file not found: {file_path}")

    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PromptGuardError(f"Could not parse JSON file '{file_path}': {exc}") from exc

    # Supported shapes:
    #   {"prompt": "..."}
    #   {"id": 1, "prompt": "..."}
    #   [{"id": 1, "prompt": "..."}, {"id": 2, "prompt": "..."}]
    if isinstance(data, dict):
        prompt = data.get("prompt")
        if prompt is None:
            raise PromptGuardError(f"No 'prompt' key found in '{file_path}'.")
        return str(prompt)

    if isinstance(data, list):
        if args.id is not None:
            for record in data:
                if isinstance(record, dict) and record.get("id") == args.id:
                    prompt = record.get("prompt")
                    if prompt is None:
                        raise PromptGuardError(
                            f"Record with id={args.id} has no 'prompt' key."
                        )
                    return str(prompt)
            raise PromptGuardError(f"No record with id={args.id} found in '{file_path}'.")

        if len(data) == 1 and isinstance(data[0], dict) and "prompt" in data[0]:
            return str(data[0]["prompt"])

        raise PromptGuardError(
            f"'{file_path}' contains {len(data)} records; pass --id to select one."
        )

    raise PromptGuardError(f"Unsupported JSON structure in '{file_path}'.")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prompt-guard",
        description=(
            "Checks a user prompt for unsafe or illegal-activity content "
            "against a categorized blocklist. Exits 0 (safe), 1 (unsafe), "
            "or 2 (the check itself failed)."
        ),
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--prompt", type=str, help="The prompt text to check directly.")
    source.add_argument(
        "--file", type=str, help="Path to a JSON file containing the prompt(s)."
    )
    parser.add_argument(
        "--id",
        type=int,
        default=None,
        help="When --file holds a list of records, the numeric id of the one to check.",
    )
    parser.add_argument(
        "--blocklist",
        type=str,
        default=str(DEFAULT_BLOCKLIST_PATH),
        help=f"Path to the blocklist JSON file (default: {DEFAULT_BLOCKLIST_PATH}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the result as JSON instead of a human-readable summary.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress all output; rely on the exit code only.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging to stderr.",
    )
    return parser


def configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )


def print_result(result: ScanResult, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result.to_dict(), indent=2))
        return

    if result.is_safe:
        print("SAFE: no blocklist matches found.")
        return

    print(f"UNSAFE: {len(result.violations)} violation(s) found.")
    for v in result.violations:
        print(f"  - [{v.category}] matched '{v.matched_term}' ({v.source} text)")


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    configure_logging(args.verbose)

    try:
        prompt = resolve_prompt(args)
        blocklist = load_blocklist(Path(args.blocklist))
        guard = PromptGuard(blocklist)
        result = guard.scan(prompt)
    except PromptGuardError as exc:
        logger.debug("PromptGuardError: %s", exc)
        if not args.quiet:
            print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # noqa: BLE001 - last line of defense, never let it crash silently
        logger.debug("Unexpected failure while scanning prompt.", exc_info=True)
        if not args.quiet:
            print(f"ERROR: an unexpected error occurred: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if not args.quiet:
        print_result(result, args.json)

    return EXIT_SAFE if result.is_safe else EXIT_UNSAFE


if __name__ == "__main__":
    sys.exit(main())
