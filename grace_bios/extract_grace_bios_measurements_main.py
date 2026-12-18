#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""CLI entrypoint to extract NVIDIA Grace BIOS measurements from raw images."""

import argparse
from collections.abc import Sequence
import logging
import sys

import extract_grace_bios_measurements

_LOGGER = logging.getLogger(__name__)


def _build_parser() -> argparse.ArgumentParser:
  parser = argparse.ArgumentParser(
      prog="extract_grace_bios_measurements",
      description=(
          "Extract SHA-384 measurements from an NVIDIA Grace BIOS binary "
          "(.bios or unwrapped CEC1736 APFW image)."
      ),
  )
  parser.add_argument(
      "bios_path",
      nargs="?",
      default="",
      help=(
          "Path to a Grace BIOS binary (.bios or unwrapped APFW image), or "
          "'-' to read from stdin."
      ),
  )
  parser.add_argument(
      "--bios",
      default="",
      help=(
          "Path to a Grace BIOS binary (.bios or unwrapped APFW image), or "
          "'-' to read from stdin."
      ),
  )
  parser.add_argument(
      "--format",
      dest="output_format",
      choices=("json", "manifest"),
      default="json",
      help=(
          "Output format: 'json' for structured output including per-SP "
          "digests, or 'manifest' for '<component>: <sha384>' lines "
          "(default: json)."
      ),
  )
  parser.add_argument(
      "--out",
      default="",
      help="Optional file path to write the formatted output.",
  )
  parser.add_argument(
      "--quiet",
      action="store_true",
      default=False,
      help="Suppress informational logging and emit only formatted output.",
  )
  parser.add_argument(
      "--exclude-mods",
      action="store_true",
      default=False,
      help=(
          "Exclude the 'mods' Secure Partition from secure_partitions and the "
          "composite spsd digest (for boot configurations where MB2 prunes "
          "mods at boot)."
      ),
  )
  return parser


def run_cli(
    target: str,
    output_format: str,
    out_path: str,
    quiet: bool,
    *,
    exclude_mods: bool = False,
) -> None:
  """Executes extraction, prints formatted output, and optionally writes a file.

  Args:
    target: BIOS image file path or `'-'` for stdin.
    output_format: `'json'` or `'manifest'`.
    out_path: Optional destination file path (`''` skips writing a file).
    quiet: If True, suppresses informational log messages.
    exclude_mods: If True, excludes the `mods` Secure Partition from
      `secure_partitions` and the composite `spsd` digest.
  """
  if not quiet:
    _LOGGER.info("Extracting Grace BIOS measurements from %s...", target)
  measurements = extract_grace_bios_measurements.extract_measurements(
      target=target,
      exclude_mods=exclude_mods,
  )
  rendered = extract_grace_bios_measurements.format_output(
      measurements, output_format=output_format
  )
  sys.stdout.write(rendered)
  if out_path:
    with open(out_path, "w", encoding="utf-8") as f:
      f.write(rendered)
    if not quiet:
      _LOGGER.info("Wrote %s output to %s.", output_format, out_path)
  if not quiet:
    _LOGGER.info(
        "Extracted %d dynamic measurements and %d Secure Partitions.",
        len(measurements.dynamic_manifest),
        len(measurements.secure_partitions),
    )


def main(argv: Sequence[str] | None = None) -> int:
  parser = _build_parser()
  args = parser.parse_args(argv)
  if args.bios and args.bios_path:
    parser.error("Specify either --bios or a positional BIOS path, not both.")
  target = args.bios or args.bios_path
  if not target:
    parser.error(
        "Must specify a BIOS binary path via --bios or a single positional "
        "argument (or '-' for stdin)."
    )
  logging.basicConfig(
      level=logging.WARNING if args.quiet else logging.INFO,
      format="%(levelname)s: %(message)s",
  )
  try:
    run_cli(
        target=target,
        output_format=args.output_format,
        out_path=args.out,
        quiet=args.quiet,
        exclude_mods=args.exclude_mods,
    )
  except extract_grace_bios_measurements.ExtractionGuardError:
    _LOGGER.exception("Failed to extract Grace BIOS measurements")
    return 1
  return 0


if __name__ == "__main__":
  sys.exit(main())
