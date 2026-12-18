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

"""Unit tests for extract_grace_bios_measurements_main CLI entrypoint."""

import io
import json
import os
import tempfile
import types
import unittest
from unittest import mock

import extract_grace_bios_measurements as egbm
import extract_grace_bios_measurements_main as egbm_main


def _make_sample_measurements(
    path: str = "/tmp/sample.bios",
) -> egbm.GraceBiosMeasurements:
  digest = "a" * 96
  detail = egbm.ComponentDetail(
      name="tos-fw.bin",
      dice_tcb_type="BL32",
      size_bytes=128,
      sha384=digest,
  )
  sp = egbm.SecurePartitionMeasurement(
      vm_name="vm1",
      debug_name="satellitemc",
      canonical_name="satellitemc",
      uuid_hex="00" * 16,
      spkg_version=1,
      image_size_bytes=64,
      image_sha384="b" * 96,
      manifest_size_bytes=32,
      manifest_sha384="c" * 96,
  )
  return egbm.GraceBiosMeasurements(
      platform="NVIDIA Grace",
      guards_passed=True,
      source=egbm.SourceInfo(
          source_type="file",
          path=path,
          size_bytes=4096,
          sha256="d" * 64,
          has_pldm_header=True,
          pldm_header_size=191,
      ),
      dynamic_manifest=types.MappingProxyType({"tos-fw.bin": digest}),
      components=types.MappingProxyType({"tos-fw.bin": detail}),
      secure_partitions=(sp,),
  )


class ExtractGraceBiosMeasurementsMainTest(unittest.TestCase):

  def test_main_writes_manifest_file_quietly(self):
    sample = _make_sample_measurements("input.bios")
    stdout_buf = io.StringIO()

    with tempfile.TemporaryDirectory() as tmp_dir:
      out_file = os.path.join(tmp_dir, "out.txt")
      with (
          mock.patch.object(
              egbm,
              "extract_measurements",
              autospec=True,
              return_value=sample,
          ) as mock_extract,
          mock.patch.object(egbm_main.sys, "stdout", stdout_buf),
          self.assertNoLogs(egbm_main._LOGGER, level="INFO"),
      ):
        rc = egbm_main.main([
            "--bios=input.bios",
            "--format=manifest",
            f"--out={out_file}",
            "--quiet",
        ])

      self.assertEqual(rc, 0)
      mock_extract.assert_called_once_with(
          target="input.bios", exclude_mods=False
      )
      with open(out_file, "r", encoding="utf-8") as f:
        written = f.read()
      self.assertEqual(stdout_buf.getvalue(), written)
      self.assertEqual(written, f"tos-fw.bin: {'a' * 96}\n")

  def test_main_positional_arg_writes_json_and_logs(self):
    sample = _make_sample_measurements("pos.bios")
    stdout_buf = io.StringIO()

    with tempfile.TemporaryDirectory() as tmp_dir:
      out_file = os.path.join(tmp_dir, "out.json")
      with (
          mock.patch.object(
              egbm,
              "extract_measurements",
              autospec=True,
              return_value=sample,
          ) as mock_extract,
          mock.patch.object(egbm_main.sys, "stdout", stdout_buf),
          self.assertLogs(egbm_main._LOGGER, level="INFO") as logs,
      ):
        rc = egbm_main.main([f"--out={out_file}", "pos.bios"])

      self.assertEqual(rc, 0)
      mock_extract.assert_called_once_with(
          target="pos.bios", exclude_mods=False
      )
      with open(out_file, "r", encoding="utf-8") as f:
        written = f.read()
      self.assertEqual(stdout_buf.getvalue(), written)
      self.assertEqual(
          json.loads(written)["dynamic_manifest"], {"tos-fw.bin": "a" * 96}
      )
      joined_logs = "\n".join(logs.output)
      self.assertIn(
          "Extracting Grace BIOS measurements from pos.bios", joined_logs
      )
      self.assertIn(f"Wrote json output to {out_file}.", joined_logs)
      self.assertIn(
          "Extracted 1 dynamic measurements and 1 Secure Partitions.",
          joined_logs,
      )

  def test_main_forwards_exclude_mods_flag(self):
    sample = _make_sample_measurements("mods.bios")
    stdout_buf = io.StringIO()

    with (
        mock.patch.object(
            egbm,
            "extract_measurements",
            autospec=True,
            return_value=sample,
        ) as mock_extract,
        mock.patch.object(egbm_main.sys, "stdout", stdout_buf),
    ):
      rc = egbm_main.main(
          ["--bios=mods.bios", "--format=manifest", "--exclude-mods", "--quiet"]
      )

    self.assertEqual(rc, 0)
    mock_extract.assert_called_once_with(target="mods.bios", exclude_mods=True)
    self.assertEqual(stdout_buf.getvalue(), f"tos-fw.bin: {'a' * 96}\n")

  def test_main_exits_nonzero_on_guard_error(self):
    with tempfile.TemporaryDirectory() as tmp_dir:
      bad_file = os.path.join(tmp_dir, "bad.bios")
      with open(bad_file, "wb") as f:
        f.write(b"bad-bios")
      with self.assertLogs(egbm_main._LOGGER, level="ERROR") as logs:
        rc = egbm_main.main([f"--bios={bad_file}", "--quiet"])
    self.assertEqual(rc, 1)
    self.assertIn(
        "Failed to extract Grace BIOS measurements", "\n".join(logs.output)
    )

  def test_main_usage_errors(self):
    cases = (
        ("missing_bios", [], "Must specify a BIOS binary"),
        ("too_many_positional", ["a.bios", "b.bios"], "unrecognized arguments"),
        (
            "both_flag_and_positional",
            ["--bios=a.bios", "b.bios"],
            "Specify either --bios or a positional BIOS path",
        ),
    )
    for name, argv, expected_stderr in cases:
      with self.subTest(name=name):
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(egbm_main.sys, "stderr", stderr_buf),
            self.assertRaises(SystemExit) as exit_ctx,
        ):
          egbm_main.main(argv)
        self.assertEqual(exit_ctx.exception.code, 2)
        self.assertIn(expected_stderr, stderr_buf.getvalue())


if __name__ == "__main__":
  unittest.main()
