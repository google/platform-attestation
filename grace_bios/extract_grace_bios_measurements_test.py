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

"""Unit tests for extract_grace_bios_measurements."""

from collections.abc import Mapping, Sequence
import dataclasses
import hashlib
import io
import json
import os
import struct
import sys
import tempfile
from typing import Any
import unittest
from unittest import mock
import uuid

import extract_grace_bios_measurements as egbm


@dataclasses.dataclass(frozen=True)
class _SyntheticSpSpec:
  vm_name: str
  debug_name: str
  uuid_bytes: bytes
  fip_uuid: str
  spkg_version: int
  image_bytes: bytes


def _align4(buf: bytearray) -> None:
  rem = len(buf) % 4
  if rem:
    buf.extend(b"\x00" * (4 - rem))


_FdtTree = tuple[str, Mapping[str, bytes], Sequence[Any]]


def _build_raw_fdt(struct_block: bytes, strings: bytes = b"") -> bytes:
  """Wraps raw FDT struct and strings blocks in a 40-byte big-endian header."""
  header_size = 40
  off_struct = header_size
  off_strings = off_struct + len(struct_block)
  total_size = off_strings + len(strings)
  header = struct.pack(
      ">10I",
      egbm.FDT_MAGIC,
      total_size,
      off_struct,
      off_strings,
      header_size,
      17,
      16,
      0,
      len(strings),
      len(struct_block),
  )
  return header + struct_block + strings


def _build_fdt(tree: _FdtTree) -> bytes:
  """Encodes a minimal valid Flattened Device Tree blob."""
  strings = bytearray()
  string_offsets: dict[str, int] = {}
  struct_block = bytearray()

  def _intern(name: str) -> int:
    if name not in string_offsets:
      string_offsets[name] = len(strings)
      strings.extend(name.encode("ascii") + b"\x00")
    return string_offsets[name]

  def _emit(node: _FdtTree) -> None:
    name, props, children = node
    struct_block.extend(struct.pack(">I", egbm.FDT_BEGIN_NODE))
    struct_block.extend(name.encode("ascii") + b"\x00")
    _align4(struct_block)
    for prop_name, prop_val in props.items():
      name_off = _intern(prop_name)
      struct_block.extend(
          struct.pack(">III", egbm.FDT_PROP, len(prop_val), name_off)
      )
      struct_block.extend(prop_val)
      _align4(struct_block)
    for child in children:
      _emit(child)
    struct_block.extend(struct.pack(">I", egbm.FDT_END_NODE))

  _emit(tree)
  struct_block.extend(struct.pack(">I", egbm.FDT_END))
  return _build_raw_fdt(bytes(struct_block), bytes(strings))


def _build_spkg(version: int, manifest: bytes, image: bytes) -> bytes:
  """Builds an ARM FF-A SPKG v1 or v2 binary."""
  pm_offset = 0x18 if version == 1 else 0x1000
  img_offset = ((pm_offset + len(manifest) + 0xFFF) // 0x1000) * 0x1000
  total_size = img_offset + len(image)
  buf = bytearray(total_size)
  buf[:4] = egbm.SPKG_MAGIC
  struct.pack_into(
      "<5I",
      buf,
      4,
      version,
      pm_offset,
      len(manifest),
      img_offset,
      len(image),
  )
  buf[pm_offset : pm_offset + len(manifest)] = manifest
  buf[img_offset : img_offset + len(image)] = image
  return bytes(buf)


def _build_fip(entries: Sequence[tuple[str, bytes]]) -> bytes:
  """Builds an ARM Trusted Firmware FIP container."""
  toc_size = (
      egbm.FIP_TOC_HEADER_SIZE + (len(entries) + 1) * egbm.FIP_TOC_ENTRY_SIZE
  )
  buf = bytearray(struct.pack("<IIQ", egbm.FIP_TOC_MAGIC, 0x12345678, 0))
  payload_offset = toc_size
  payloads = bytearray()
  for uuid_str, data in entries:
    raw_uuid = uuid.UUID(uuid_str).bytes_le
    buf.extend(raw_uuid)
    buf.extend(struct.pack("<QQQ", payload_offset, len(data), 0))
    payloads.extend(data)
    payload_offset += len(data)
  buf.extend(b"\x00" * egbm.FIP_TOC_ENTRY_SIZE)
  buf.extend(payloads)
  return bytes(buf)


def _pad_to(data: bytes, alignment: int) -> bytes:
  rem = len(data) % alignment
  if rem == 0:
    return data
  return data + b"\x00" * (alignment - rem)


def _build_single_bch(tag: str, payload: bytes) -> bytes:
  hdr = bytearray(egbm.BCH_HEADER_SIZE)
  hdr[:4] = egbm.BCH_MAGIC
  hdr[egbm.BCH_ENTRY_TABLE_OFFSET : egbm.BCH_ENTRY_TABLE_OFFSET + 4] = (
      tag.encode("ascii")
  )
  struct.pack_into("<I", hdr, egbm.BCH_ENTRY_TABLE_OFFSET + 4, len(payload))
  return _pad_to(bytes(hdr) + payload, egbm.BCH_ALIGNMENT)


def _build_sbct_bch(sub_entries: Sequence[tuple[str, bytes]]) -> bytes:
  hdr = bytearray(egbm.BCH_HEADER_SIZE)
  hdr[:4] = egbm.BCH_MAGIC
  body = bytearray()
  for idx, (tag, payload) in enumerate(sub_entries):
    entry_off = egbm.BCH_ENTRY_TABLE_OFFSET + idx * egbm.BCH_ENTRY_STRIDE
    block_offset = (egbm.BCH_HEADER_SIZE + len(body)) // egbm.SBCT_BLOCK_SIZE
    hdr[entry_off : entry_off + 4] = tag.encode("ascii")
    struct.pack_into("<I", hdr, entry_off + 4, len(payload))
    struct.pack_into("<I", hdr, entry_off + 24, block_offset)
    body.extend(_pad_to(payload, egbm.SBCT_BLOCK_SIZE))
  return _pad_to(bytes(hdr) + bytes(body), egbm.BCH_ALIGNMENT)


def _default_sp_specs() -> tuple[_SyntheticSpSpec, ...]:
  return (
      _SyntheticSpSpec(
          vm_name="vm1",
          debug_name="satellitemc",
          uuid_bytes=bytes.fromhex("a881d156a4d44fd5b1dd307ba729b560"),
          fip_uuid="a881d156-4fd5-a4d4-7b30-ddb160b529a7",
          spkg_version=1,
          image_bytes=b"satellitemc-code" * 8,
      ),
      _SyntheticSpSpec(
          vm_name="vm2",
          debug_name="standalonemm",
          uuid_bytes=bytes.fromhex("8afb129b64ca47608618c8884caa6c4a"),
          fip_uuid="8afb129b-4760-64ca-88c8-18864a6caa4c",
          spkg_version=1,
          image_bytes=b"standalonemm-code" * 8,
      ),
      _SyntheticSpSpec(
          vm_name="vm3",
          debug_name="rasfirmware",
          uuid_bytes=bytes.fromhex("3c99b242c93d11eb91012fbdec0769ff"),
          fip_uuid="3c99b242-11eb-c93d-bd2f-0191ff6907ec",
          spkg_version=1,
          image_bytes=b"rasfirmware-code" * 8,
      ),
      _SyntheticSpSpec(
          vm_name="vm4",
          debug_name="mods",
          uuid_bytes=bytes.fromhex("b9fe4b1f1edd480f862c9c11220314c9"),
          fip_uuid="b9fe4b1f-480f-1edd-119c-2c86c9140322",
          spkg_version=2,
          image_bytes=b"mods-code" * 8,
      ),
  )


def _build_tos_config(
    vm_entries: Sequence[tuple[str, Mapping[str, bytes]]],
) -> bytes:
  """Builds a minimal `tos-fw-config.bin` FDT with `/hypervisor/vm*` nodes."""
  vm_nodes = tuple((name, props, ()) for name, props in vm_entries)
  return _build_fdt(("", {}, (("hypervisor", {}, vm_nodes),)))


def _build_synthetic_bios(
    *,
    with_pldm: bool = True,
    sp_specs: Sequence[_SyntheticSpSpec] | None = None,
    reverse_secp_fip: bool = True,
    omit_bch_tag: str = "",
    omit_fip_uuid: str = "",
    corrupt_signed_bct_magic: bool = False,
    embed_nvda_inside_cpbl: bool = False,
    exclude_mods_from_expected: bool = False,
) -> tuple[bytes, dict[str, str]]:
  """Constructs a complete synthetic Grace BIOS image and expected hashes."""
  if sp_specs is None:
    sp_specs = _default_sp_specs()

  soc_fw = b"SOC_FW_PAYLOAD" * 16
  soc_fw_config = _build_fdt(("", {"compatible": b"nvidia,th500\x00"}, ()))
  tos_fw = b"TOS_FW_PAYLOAD" * 16

  vm_nodes = [
      (
          spec.vm_name,
          {
              "debug_name": spec.debug_name.encode("ascii") + b"\x00",
              "uuid": spec.uuid_bytes,
          },
          (),
      )
      for spec in sp_specs
  ]
  tos_fw_config = _build_fdt((
      "",
      {},
      (("hypervisor", {"compatible": b"hafnium,hafnium\x00"}, vm_nodes),),
  ))

  sp_manifests: dict[str, bytes] = {}
  secp_fip_items: list[tuple[str, bytes]] = []
  spsd_hasher = hashlib.sha384()
  for spec in sp_specs:
    pm = _build_fdt((
        "",
        {
            "description": spec.debug_name.encode("ascii") + b"\x00",
            "uuid": spec.uuid_bytes,
        },
        (),
    ))
    sp_manifests[spec.vm_name] = pm
    if not (exclude_mods_from_expected and spec.debug_name == "mods"):
      spsd_hasher.update(hashlib.sha384(spec.image_bytes).digest())
      spsd_hasher.update(hashlib.sha384(pm).digest())
    secp_fip_items.append(
        (spec.fip_uuid, _build_spkg(spec.spkg_version, pm, spec.image_bytes))
    )
  if reverse_secp_fip:
    secp_fip_items.reverse()

  mbct = b"MBCT_DATA" * 32
  mem0 = b"MEM0_PRIMARY" * 32
  mem1 = b"MEM1_PRIMARY" * 32
  mem_stub = b"MEM_STUB" * 32
  mb2b = b"MB2B_DATA" * 32
  bpmd = b"BPMD_PRIMARY" * 32
  bpmd_dup = b"BPMD_BACKUP" * 32
  if embed_nvda_inside_cpbl:
    # Place `NVDA` at a 4 KiB-aligned boundary inside CPBL with non-ASCII tag
    # bytes at +0x1400 to confirm BCH scanning skips embedded payload bytes.
    cpbl_buf = bytearray(0x4000)
    cpbl_buf[0x1000:0x1004] = b"NVDA"
    cpbl_buf[0x2400:0x2404] = b"\xff\xfe\xfd\xfc"
    cpbl = bytes(cpbl_buf)
  else:
    cpbl = b"UEFI_CPBL_DATA" * 64

  bl31_fip = _build_fip([
      entry
      for entry in (
          (egbm.FIP_UUID_BL31, soc_fw),
          (egbm.FIP_UUID_SOC_FW_CONFIG, soc_fw_config),
      )
      if entry[0] != omit_fip_uuid
  ])
  bl32_fip = _build_fip([
      entry
      for entry in (
          (egbm.FIP_UUID_BL32, tos_fw),
          (egbm.FIP_UUID_TOS_FW_CONFIG, tos_fw_config),
      )
      if entry[0] != omit_fip_uuid
  ])
  secp_fip = _build_fip(secp_fip_items)

  boot_chain_parts: list[bytes] = []
  single_blocks = (
      ("MBCT", mbct),
      ("MB2B", mb2b),
      ("BL31", bl31_fip),
      ("BL32", bl32_fip),
      ("SECP", secp_fip),
      ("CPBL", cpbl),
  )
  for tag, data in single_blocks:
    if tag != omit_bch_tag:
      boot_chain_parts.append(_build_single_bch(tag, data))

  mem_entries = [
      (tag, data)
      for tag, data in (
          ("MEM0", mem0),
          ("MEM1", mem1),
          ("MEM0", mem_stub),
          ("MEM1", mem_stub),
      )
      if tag != omit_bch_tag
  ]
  if mem_entries:
    boot_chain_parts.append(_build_sbct_bch(mem_entries))

  if omit_bch_tag != "BPMD":
    boot_chain_parts.append(
        _build_sbct_bch((("BPMD", bpmd), ("BPMD", bpmd_dup)))
    )

  boot_chain = b"".join(boot_chain_parts)
  unsigned_bct = b"BCTB" + b"\x11" * (egbm.SIGNED_BR_BCT_SIZE - 4)
  signed_bct_head = bytearray(egbm.SIGNED_BR_BCT_SIZE)
  signed_bct_head[
      egbm.SIGNED_BR_BCT_MAGIC_OFFSET : egbm.SIGNED_BR_BCT_MAGIC_OFFSET + 4
  ] = b"XXXX" if corrupt_signed_bct_magic else egbm.BCTB_MAGIC
  signed_bct_head[0x40:0x60] = b"SIGNED_BR_BCT_PAYLOAD_BYTES_1234"
  signed_bct_slot = bytes(signed_bct_head) + b"\xff" * 0x2000

  images = (boot_chain, unsigned_bct, signed_bct_slot)
  apfw_meta = bytearray(egbm.APFW_METADATA_SIZE)
  struct.pack_into("<H", apfw_meta, 2, egbm.APFW_METADATA_REV_2_0)
  apfw_meta[13] = len(images)
  payload = bytearray()
  for idx, img in enumerate(images):
    entry_off = egbm.APFW_IMAGE_TABLE_OFFSET + idx * egbm.APFW_IMAGE_ENTRY_SIZE
    struct.pack_into("<II", apfw_meta, entry_off, len(payload), len(img))
    payload.extend(img)

  prefix = b""
  if with_pldm:
    pldm_len = 0xBF
    pldm = bytearray(pldm_len)
    pldm[:16] = egbm.PLDM_PACKAGE_HEADER_UUID
    struct.pack_into("<H", pldm, 17, pldm_len)
    prefix = bytes(pldm)

  bpmd_raw = hashlib.sha384(bpmd).digest()
  mem0_raw = hashlib.sha384(mem0).digest()
  mem1_raw = hashlib.sha384(mem1).digest()
  expected = {
      "tos-fw.bin": hashlib.sha384(tos_fw).hexdigest(),
      "tos-fw-config.bin": hashlib.sha384(tos_fw_config).hexdigest(),
      "soc-fw.bin": hashlib.sha384(soc_fw).hexdigest(),
      "soc-fw-config.bin": hashlib.sha384(soc_fw_config).hexdigest(),
      "th500-bpmp-pg548-c00-ecc.dtb": bpmd_raw.hex(),
      "sha384_bpmd_hash": hashlib.sha384(bpmd_raw).hexdigest(),
      "mb2_th500_with_mb2_cold_boot_bct_MB2.bin": (
          hashlib.sha384(mb2b).hexdigest()
      ),
      "tegra500-membct-2skt-pg548-0200-c00-ecc_cpp_1.bct": mem0_raw.hex(),
      "sha384_mem0_hash": hashlib.sha384(mem0_raw).hexdigest(),
      "tegra500-membct-2skt-pg548-0200-c00-ecc_cpp_2.bct": mem1_raw.hex(),
      "sha384_mem1_hash": hashlib.sha384(mem1_raw).hexdigest(),
      "br_bct_BR_sect_signed.bct": (
          hashlib.sha384(bytes(signed_bct_head)).hexdigest()
      ),
      "03_MBCT_0.bin": hashlib.sha384(mbct).hexdigest(),
      "uefi_server_with_dtb.bin": hashlib.sha384(cpbl).hexdigest(),
      "spsd": spsd_hasher.hexdigest(),
  }
  for spec in sp_specs:
    if spec.debug_name in ("ftpm_optee", "optee"):
      expected["ftpm_optee.bin"] = hashlib.sha384(spec.image_bytes).hexdigest()
      expected["ftpm_optee.dtb"] = hashlib.sha384(
          sp_manifests[spec.vm_name]
      ).hexdigest()

  return prefix + bytes(apfw_meta) + bytes(payload), expected


class ExtractGraceBiosMeasurementsTest(unittest.TestCase):

  def test_locate_apfw_payload_pldm_and_unwrapped(self):
    meta = bytearray(egbm.APFW_METADATA_SIZE)
    struct.pack_into("<H", meta, 2, egbm.APFW_METADATA_REV_2_0)
    payload = b"APFW_PAYLOAD_BYTES"

    pldm = bytearray(0xBF)
    pldm[:16] = egbm.PLDM_PACKAGE_HEADER_UUID
    struct.pack_into("<H", pldm, 17, 0xBF)
    has_pldm, pldm_size, got_meta, got_payload = egbm.locate_apfw_payload(
        bytes(pldm) + bytes(meta) + payload
    )
    self.assertTrue(has_pldm)
    self.assertEqual(pldm_size, 0xBF)
    self.assertEqual(got_meta, bytes(meta))
    self.assertEqual(got_payload, payload)

    has_pldm, pldm_size, got_meta, got_payload = egbm.locate_apfw_payload(
        bytes(meta) + payload
    )
    self.assertFalse(has_pldm)
    self.assertEqual(pldm_size, 0)
    self.assertEqual(got_meta, bytes(meta))
    self.assertEqual(got_payload, payload)

  def test_parse_apfw_image_table_slices_entries(self):
    images = (b"boot-chain", b"unsigned-bct", b"signed-bct")
    meta = bytearray(egbm.APFW_METADATA_SIZE)
    meta[13] = len(images)
    payload = bytearray()
    for idx, img in enumerate(images):
      off = egbm.APFW_IMAGE_TABLE_OFFSET + idx * egbm.APFW_IMAGE_ENTRY_SIZE
      struct.pack_into("<II", meta, off, len(payload), len(img))
      payload.extend(img)

    entries = egbm.parse_apfw_image_table(bytes(meta), bytes(payload))
    self.assertEqual([e.index for e in entries], [0, 1, 2])
    self.assertEqual(
        [payload[e.offset : e.offset + e.size] for e in entries],
        list(images),
    )

  def test_parse_signed_br_bct_slices_first_8kib(self):
    head = bytearray(egbm.SIGNED_BR_BCT_SIZE)
    head[
        egbm.SIGNED_BR_BCT_MAGIC_OFFSET : egbm.SIGNED_BR_BCT_MAGIC_OFFSET + 4
    ] = egbm.BCTB_MAGIC
    head[0x40:0x48] = b"TESTBCT!"
    slot = bytes(head) + b"\xff" * 0x1000
    self.assertEqual(egbm.parse_signed_br_bct(slot), bytes(head))

  def test_parse_signed_br_bct_invalid_magic_raises(self):
    bad = bytearray(egbm.SIGNED_BR_BCT_SIZE)
    bad[
        egbm.SIGNED_BR_BCT_MAGIC_OFFSET : egbm.SIGNED_BR_BCT_MAGIC_OFFSET + 4
    ] = b"XXXX"
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "Invalid signed BR-BCT magic"
    ):
      egbm.parse_signed_br_bct(bytes(bad))

  def test_truncated_signed_bct_raises(self):
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "Truncated signed BR-BCT slot"
    ):
      egbm.parse_signed_br_bct(b"\x00" * (egbm.SIGNED_BR_BCT_SIZE - 1))

  def test_parse_bch_components_single_sbct_dedup_and_embedded_nvda(self):
    cpbl_buf = bytearray(0x4000)
    cpbl_buf[0x1000:0x1004] = b"NVDA"
    cpbl_buf[0x2400:0x2404] = b"\xff\xfe\xfd\xfc"
    boot_chain = _build_single_bch("CPBL", bytes(cpbl_buf)) + _build_sbct_bch(
        (("MEM0", b"primary-mem0"), ("MEM0", b"stub-mem0"), ("MEM1", b"mem1"))
    )
    components = egbm.parse_bch_components(boot_chain)
    self.assertEqual(set(components.keys()), {"CPBL", "MEM0", "MEM1"})
    mem0 = components["MEM0"]
    self.assertEqual(
        boot_chain[mem0.payload_offset : mem0.payload_offset + mem0.size],
        b"primary-mem0",
    )

  def test_locate_apfw_payload_errors(self):
    cases = (
        ("unrecognized_header", b"NOT_A_BIOS" * 16, "Unrecognized Grace BIOS"),
        (
            "truncated_pldm_header",
            egbm.PLDM_PACKAGE_HEADER_UUID + b"\x00",
            "Truncated PLDM header",
        ),
        (
            "pldm_size_too_small",
            egbm.PLDM_PACKAGE_HEADER_UUID + b"\x01" + struct.pack("<H", 10),
            "Invalid PLDM header size",
        ),
        (
            "truncated_apfw_metadata",
            egbm.PLDM_PACKAGE_HEADER_UUID
            + b"\x01"
            + struct.pack("<H", 32)
            + b"\x00" * 64,
            "Truncated APFW metadata header",
        ),
        (
            "unsupported_apfw_revision_after_pldm",
            egbm.PLDM_PACKAGE_HEADER_UUID
            + b"\x01"
            + struct.pack("<H", 32)
            + b"\x00" * (32 - 19)
            + struct.pack("<HH", 0, 0x0100)
            + b"\x00" * (egbm.APFW_METADATA_SIZE - 4),
            "Unsupported APFW metadata revision",
        ),
    )
    for name, raw, pattern in cases:
      with self.subTest(name=name):
        with self.assertRaisesRegex(egbm.ExtractionGuardError, pattern):
          egbm.locate_apfw_payload(raw)

  def test_parse_apfw_image_table_errors(self):
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "Invalid APFW metadata length"
    ):
      egbm.parse_apfw_image_table(b"\x00" * 16, b"\x00" * 64)

    bad_count = bytearray(egbm.APFW_METADATA_SIZE)
    bad_count[13] = 2
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "Unexpected APFW image count"
    ):
      egbm.parse_apfw_image_table(bytes(bad_count), b"\x00" * 64)

    oob_meta = bytearray(egbm.APFW_METADATA_SIZE)
    oob_meta[13] = 3
    struct.pack_into("<II", oob_meta, egbm.APFW_IMAGE_TABLE_OFFSET, 0, 128)
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "exceeds payload size"
    ):
      egbm.parse_apfw_image_table(bytes(oob_meta), b"\x00" * 64)

    zero_size_meta = bytearray(egbm.APFW_METADATA_SIZE)
    zero_size_meta[13] = 3
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "exceeds payload size"
    ):
      egbm.parse_apfw_image_table(bytes(zero_size_meta), b"\x00" * 64)

  def test_parse_bch_components_skips_empty_header(self):
    empty_hdr = bytearray(egbm.BCH_HEADER_SIZE)
    empty_hdr[:4] = egbm.BCH_MAGIC
    boot_chain = bytes(empty_hdr) + _build_single_bch("MBCT", b"payload")
    components = egbm.parse_bch_components(boot_chain)
    self.assertEqual(tuple(components.keys()), ("MBCT",))
    self.assertEqual(components["MBCT"].bch_offset, egbm.BCH_HEADER_SIZE)

  def test_parse_bch_components_stops_after_single_payload_slot(self):
    bch = bytearray(_build_single_bch("MBCT", b"payload"))
    second_slot = egbm.BCH_ENTRY_TABLE_OFFSET + egbm.BCH_ENTRY_STRIDE
    bch[second_slot : second_slot + 4] = b"\xff\xfe\xfd\xfc"
    components = egbm.parse_bch_components(bytes(bch))
    self.assertEqual(tuple(components.keys()), ("MBCT",))

  def test_parse_bch_components_errors(self):
    cases = (
        ("non_ascii_tag", b"\xff\xfe\xfd\xfc", 64, 0, "Non-ASCII BCH"),
        ("zero_payload_size", b"MBCT", 0, 0, "out-of-bounds payload"),
        ("block_offset_inside_header", b"MEM0", 64, 1, "out-of-bounds payload"),
        ("payload_past_end", b"MBCT", 0x4000, 0, "out-of-bounds payload"),
    )
    for name, tag_bytes, size, block_offset, pattern in cases:
      with self.subTest(name=name):
        hdr = bytearray(egbm.BCH_HEADER_SIZE)
        hdr[:4] = egbm.BCH_MAGIC
        hdr[egbm.BCH_ENTRY_TABLE_OFFSET : egbm.BCH_ENTRY_TABLE_OFFSET + 4] = (
            tag_bytes
        )
        struct.pack_into("<I", hdr, egbm.BCH_ENTRY_TABLE_OFFSET + 4, size)
        struct.pack_into(
            "<I", hdr, egbm.BCH_ENTRY_TABLE_OFFSET + 24, block_offset
        )
        with self.assertRaisesRegex(egbm.ExtractionGuardError, pattern):
          egbm.parse_bch_components(bytes(hdr))

  def test_parse_fip_entries_decodes_valid_toc(self):
    fip = _build_fip((
        (egbm.FIP_UUID_BL31, b"soc-fw-bytes"),
        (egbm.FIP_UUID_SOC_FW_CONFIG, b"soc-cfg-bytes"),
    ))
    entries = egbm.parse_fip_entries(fip)
    self.assertEqual(
        set(entries.keys()), {egbm.FIP_UUID_BL31, egbm.FIP_UUID_SOC_FW_CONFIG}
    )
    bl31 = entries[egbm.FIP_UUID_BL31]
    self.assertEqual(
        fip[bl31.offset : bl31.offset + bl31.size], b"soc-fw-bytes"
    )

  def test_parse_fip_entries_errors(self):
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "Truncated FIP header"
    ):
      egbm.parse_fip_entries(b"\x01\x00\x64\xaa")

    with self.assertRaisesRegex(egbm.ExtractionGuardError, "Invalid FIP magic"):
      egbm.parse_fip_entries(b"\x00" * 32)

    unterminated = struct.pack("<IIQ", egbm.FIP_TOC_MAGIC, 0, 0)
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "Unterminated FIP Table of Contents"
    ):
      egbm.parse_fip_entries(unterminated)

    dup_uuid = "11111111-1111-1111-1111-111111111111"
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "Duplicate FIP TOC entry UUID"
    ):
      egbm.parse_fip_entries(_build_fip(((dup_uuid, b"a"), (dup_uuid, b"b"))))

    oob_fip = (
        struct.pack("<IIQ", egbm.FIP_TOC_MAGIC, 0, 0)
        + uuid.UUID(dup_uuid).bytes_le
        + struct.pack("<QQQ", 0x1000, 0x2000, 0)
        + b"\x00" * egbm.FIP_TOC_ENTRY_SIZE
    )
    with self.assertRaisesRegex(egbm.ExtractionGuardError, "exceeds FIP size"):
      egbm.parse_fip_entries(oob_fip)

    toc_end = egbm.FIP_TOC_HEADER_SIZE + 2 * egbm.FIP_TOC_ENTRY_SIZE
    toc_overlap_fip = (
        struct.pack("<IIQ", egbm.FIP_TOC_MAGIC, 0, 0)
        + uuid.UUID(dup_uuid).bytes_le
        + struct.pack("<QQQ", toc_end - 1, 1, 0)
        + b"\x00" * egbm.FIP_TOC_ENTRY_SIZE
    )
    with self.assertRaisesRegex(egbm.ExtractionGuardError, "overlaps TOC end"):
      egbm.parse_fip_entries(toc_overlap_fip)

  def test_parse_fdt_nodes_decodes_nested_tree_and_properties(self):
    fdt = _build_fdt((
        "",
        {"compatible": b"nvidia,th500\x00"},
        (("hypervisor", {}, (("vm1", {"debug_name": b"mods\x00"}, ()),)),),
    ))
    nodes = egbm.parse_fdt_nodes(fdt)
    self.assertEqual(
        [node.path for node in nodes], ["/", "/hypervisor", "/hypervisor/vm1"]
    )
    self.assertEqual(nodes[0].properties["compatible"], b"nvidia,th500\x00")
    self.assertEqual(nodes[2].properties["debug_name"], b"mods\x00")

  def test_parse_fdt_nodes_skips_nop_tokens(self):
    struct_block = struct.pack(
        ">5I",
        egbm.FDT_NOP,
        egbm.FDT_BEGIN_NODE,
        0,
        egbm.FDT_END_NODE,
        egbm.FDT_END,
    )
    nodes = egbm.parse_fdt_nodes(_build_raw_fdt(struct_block))
    self.assertEqual(len(nodes), 1)
    self.assertEqual(nodes[0].path, "/")

  def test_parse_fdt_nodes_allows_same_child_name_under_different_parents(self):
    fdt = _build_fdt((
        "",
        {},
        (
            ("a", {}, (("child", {}, ()),)),
            ("b", {}, (("child", {}, ()),)),
        ),
    ))
    nodes = egbm.parse_fdt_nodes(fdt)
    self.assertEqual(
        [node.path for node in nodes],
        ["/", "/a", "/a/child", "/b", "/b/child"],
    )

  def test_parse_fdt_nodes_errors(self):
    cases = (
        ("truncated_header", b"\xd0\x0d", "Truncated FDT header"),
        ("invalid_magic", b"\x00" * 40, "Invalid FDT magic"),
        (
            "total_size_exceeds_buffer",
            struct.pack(">4I", egbm.FDT_MAGIC, 0x100, 16, 16),
            "Invalid FDT bounds",
        ),
        (
            "total_size_and_off_struct_inside_header",
            struct.pack(">4I", egbm.FDT_MAGIC, 9, 4, 16),
            "Invalid FDT bounds",
        ),
        (
            "off_struct_inside_header",
            struct.pack(">4I", egbm.FDT_MAGIC, 20, 12, 20)
            + struct.pack(">I", egbm.FDT_END),
            "Invalid FDT bounds",
        ),
        (
            "off_struct_unaligned",
            struct.pack(">4I", egbm.FDT_MAGIC, 24, 18, 24)
            + struct.pack(">2I", egbm.FDT_END, 0),
            "Invalid FDT bounds",
        ),
        (
            "off_struct_past_total_size",
            struct.pack(">4I", egbm.FDT_MAGIC, 16, 16, 16),
            "Invalid FDT bounds",
        ),
        (
            "off_strings_inside_header",
            struct.pack(">4I", egbm.FDT_MAGIC, 20, 16, 15)
            + struct.pack(">I", egbm.FDT_END),
            "Invalid FDT strings offset",
        ),
        (
            "off_strings_past_total_size",
            struct.pack(">4I", egbm.FDT_MAGIC, 20, 16, 24)
            + struct.pack(">I", egbm.FDT_END),
            "Invalid FDT strings offset",
        ),
        (
            "multiple_root_nodes",
            _build_raw_fdt(
                struct.pack(
                    ">7I",
                    egbm.FDT_BEGIN_NODE,
                    0,
                    egbm.FDT_END_NODE,
                    egbm.FDT_BEGIN_NODE,
                    0,
                    egbm.FDT_END_NODE,
                    egbm.FDT_END,
                )
            ),
            "multiple root nodes",
        ),
        (
            "non_empty_root_name",
            _build_fdt(("root", {}, ())),
            "root node must have an empty name",
        ),
        (
            "empty_child_name",
            _build_fdt(("", {}, (("", {}, ()),))),
            "Invalid FDT child node name",
        ),
        (
            "slash_in_child_name",
            _build_fdt(("", {}, (("a/b", {}, ()),))),
            "Invalid FDT child node name",
        ),
        (
            "duplicate_sibling_node_path",
            _build_fdt(("", {}, (("vm1", {}, ()), ("vm1", {}, ())))),
            "Duplicate FDT node path '/vm1'",
        ),
        (
            "duplicate_property_name",
            _build_raw_fdt(
                struct.pack(
                    ">10I",
                    egbm.FDT_BEGIN_NODE,
                    0,
                    egbm.FDT_PROP,
                    0,
                    0,
                    egbm.FDT_PROP,
                    0,
                    0,
                    egbm.FDT_END_NODE,
                    egbm.FDT_END,
                ),
                b"dup\x00",
            ),
            "Duplicate FDT property 'dup'",
        ),
        (
            "unbalanced_end_node",
            _build_raw_fdt(struct.pack(">2I", egbm.FDT_END_NODE, egbm.FDT_END)),
            "Unbalanced FDT_END_NODE",
        ),
        (
            "prop_outside_node",
            _build_raw_fdt(struct.pack(">3I", egbm.FDT_PROP, 0, 0)),
            "Malformed FDT_PROP token",
        ),
        (
            "truncated_prop_header",
            _build_raw_fdt(
                struct.pack(">4I", egbm.FDT_BEGIN_NODE, 0, egbm.FDT_PROP, 0)
            ),
            "Malformed FDT_PROP token",
        ),
        (
            "truncated_property_payload",
            _build_raw_fdt(
                struct.pack(
                    ">5I", egbm.FDT_BEGIN_NODE, 0, egbm.FDT_PROP, 128, 0
                )
            ),
            "Truncated FDT property payload",
        ),
        (
            "prop_name_offset_out_of_bounds",
            _build_raw_fdt(
                struct.pack(">5I", egbm.FDT_BEGIN_NODE, 0, egbm.FDT_PROP, 0, 0)
            ),
            "FDT property name offset out of bounds",
        ),
        (
            "unknown_token",
            _build_raw_fdt(struct.pack(">I", 0xDEADBEEF)),
            "Unknown FDT token",
        ),
        (
            "missing_fdt_end",
            _build_raw_fdt(
                struct.pack(">3I", egbm.FDT_BEGIN_NODE, 0, egbm.FDT_END_NODE)
            ),
            "Incomplete FDT structure block",
        ),
        (
            "unclosed_node_before_end",
            _build_raw_fdt(
                struct.pack(">3I", egbm.FDT_BEGIN_NODE, 0, egbm.FDT_END)
            ),
            "Incomplete FDT structure block",
        ),
        (
            "empty_fdt_structure",
            _build_raw_fdt(struct.pack(">I", egbm.FDT_END)),
            "Incomplete FDT structure block",
        ),
        (
            "empty_fdt_structure_after_nop",
            _build_raw_fdt(struct.pack(">2I", egbm.FDT_NOP, egbm.FDT_END)),
            "Incomplete FDT structure block",
        ),
        (
            "non_ascii_node_name",
            _build_raw_fdt(
                struct.pack(">I", egbm.FDT_BEGIN_NODE)
                + b"\xff\xfe\x00\x00"
                + struct.pack(">2I", egbm.FDT_END_NODE, egbm.FDT_END)
            ),
            "Non-ASCII string in FDT node",
        ),
        (
            "unterminated_node_name",
            _build_raw_fdt(struct.pack(">I", egbm.FDT_BEGIN_NODE) + b"abcd"),
            "Unterminated NULL string in FDT node",
        ),
    )
    for name, raw, pattern in cases:
      with self.subTest(name=name):
        with self.assertRaisesRegex(egbm.ExtractionGuardError, pattern):
          egbm.parse_fdt_nodes(raw)

  def test_parse_spkg_v1_and_v2(self):
    for version in (1, 2):
      with self.subTest(version=version):
        vm_uuid = b"\x22" * 16
        pm = _build_fdt(("", {"uuid": vm_uuid}, ()))
        img = b"sp-binary-image" * 4
        got_ver, got_uuid, got_img, got_pm = egbm.parse_spkg(
            _build_spkg(version, pm, img) + b"\xee"
        )
        self.assertEqual(got_ver, version)
        self.assertEqual(got_uuid, vm_uuid)
        self.assertEqual(got_img, img)
        self.assertEqual(got_pm, pm)

  def test_extract_secure_partitions_reorders_aliases_and_hashes_spsd(self):
    spec1, spec2 = _default_sp_specs()[:2]
    pm1 = _build_fdt(("", {"uuid": spec1.uuid_bytes}, ()))
    pm2 = _build_fdt(("", {"uuid": spec2.uuid_bytes}, ()))
    tos_cfg = _build_tos_config((
        ("vm1", {"debug_name": b"satellitemc\x00", "uuid": spec1.uuid_bytes}),
        ("vm2", {"debug_name": b"optee\x00", "uuid": spec2.uuid_bytes}),
    ))
    secp_fip = _build_fip((
        (spec2.fip_uuid, _build_spkg(2, pm2, spec2.image_bytes)),
        (spec1.fip_uuid, _build_spkg(1, pm1, spec1.image_bytes)),
    ))
    expected_spsd = hashlib.sha384(
        hashlib.sha384(spec1.image_bytes).digest()
        + hashlib.sha384(pm1).digest()
        + hashlib.sha384(spec2.image_bytes).digest()
        + hashlib.sha384(pm2).digest()
    ).hexdigest()

    ordered, spsd_hex = egbm.extract_secure_partitions(tos_cfg, secp_fip)
    self.assertEqual(
        [sp.canonical_name for sp in ordered], ["satellitemc", "ftpm_optee"]
    )
    self.assertEqual(spsd_hex, expected_spsd)

  def test_extract_secure_partitions_exclude_mods(self):
    spec1, _, _, mods_spec = _default_sp_specs()
    pm1 = _build_fdt(("", {"uuid": spec1.uuid_bytes}, ()))
    pm_mods = _build_fdt(("", {"uuid": mods_spec.uuid_bytes}, ()))
    tos_cfg = _build_tos_config((
        ("vm1", {"debug_name": b"satellitemc\x00", "uuid": spec1.uuid_bytes}),
        ("vm2", {"debug_name": b"mods\x00", "uuid": mods_spec.uuid_bytes}),
    ))
    secp_fip = _build_fip((
        (spec1.fip_uuid, _build_spkg(1, pm1, spec1.image_bytes)),
        (mods_spec.fip_uuid, _build_spkg(2, pm_mods, mods_spec.image_bytes)),
    ))
    expected_spsd = hashlib.sha384(
        hashlib.sha384(spec1.image_bytes).digest() + hashlib.sha384(pm1).digest()
    ).hexdigest()

    ordered, spsd_hex = egbm.extract_secure_partitions(
        tos_cfg, secp_fip, exclude_mods=True
    )
    self.assertEqual([sp.canonical_name for sp in ordered], ["satellitemc"])
    self.assertEqual(spsd_hex, expected_spsd)

  def test_extract_secure_partitions_exclude_mods_only_mods_raises(self):
    mods_spec = _default_sp_specs()[3]
    pm_mods = _build_fdt(("", {"uuid": mods_spec.uuid_bytes}, ()))
    tos_cfg = _build_tos_config((
        ("vm1", {"debug_name": b"mods\x00", "uuid": mods_spec.uuid_bytes}),
    ))
    secp_fip = _build_fip(
        ((mods_spec.fip_uuid, _build_spkg(2, pm_mods, mods_spec.image_bytes)),)
    )
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "No active Secure Partitions remain"
    ):
      egbm.extract_secure_partitions(tos_cfg, secp_fip, exclude_mods=True)

  def test_extract_hafnium_vm_order_ignores_nested_child_nodes(self):
    vm_uuid = b"\x11" * 16
    tos_cfg = _build_fdt((
        "",
        {},
        (
            (
                "hypervisor",
                {},
                (
                    (
                        "vm1",
                        {"debug_name": b"satellitemc\x00", "uuid": vm_uuid},
                        (("child", {}, ()),),
                    ),
                    ("other", {}, ()),
                ),
            ),
        ),
    ))
    self.assertEqual(
        egbm.extract_hafnium_vm_order(tos_cfg),
        (("vm1", "satellitemc", vm_uuid),),
    )

  def test_extract_hafnium_vm_order_errors(self):
    cases = (
        ("no_vm_nodes", (), "No '/hypervisor/vm\\*' Secure Partition entries"),
        (
            "invalid_uuid_length",
            (("vm1", {"debug_name": b"satellitemc\x00", "uuid": b"\x01"}),),
            "invalid UUID length 1",
        ),
        (
            "missing_debug_name",
            (("vm1", {"uuid": b"\x01" * 16}),),
            "missing a 'debug_name' property",
        ),
        (
            "non_ascii_debug_name",
            (("vm1", {"debug_name": b"\xff\x00", "uuid": b"\x01" * 16}),),
            "non-ASCII 'debug_name'",
        ),
        (
            "duplicate_uuid",
            (
                (
                    "vm1",
                    {"debug_name": b"satellitemc\x00", "uuid": b"\x01" * 16},
                ),
                ("vm2", {"debug_name": b"mods\x00", "uuid": b"\x01" * 16}),
            ),
            "Duplicate Hafnium VM UUID",
        ),
    )
    for name, vm_entries, pattern in cases:
      with self.subTest(name=name):
        with self.assertRaisesRegex(egbm.ExtractionGuardError, pattern):
          egbm.extract_hafnium_vm_order(_build_tos_config(vm_entries))

  def test_parse_spkg_errors(self):
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "Truncated SPKG header"
    ):
      egbm.parse_spkg(egbm.SPKG_MAGIC + b"\x00" * 4)

    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "Invalid SPKG magic"
    ):
      egbm.parse_spkg(b"BAD!" + b"\x00" * 32)

    bad_ver = egbm.SPKG_MAGIC + struct.pack("<5I", 99, 24, 16, 40, 16)
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "Unsupported SPKG version"
    ):
      egbm.parse_spkg(bad_ver + b"\x00" * 64)

    pm_in_hdr = egbm.SPKG_MAGIC + struct.pack("<5I", 1, 8, 16, 24, 16)
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "SPKG manifest range"
    ):
      egbm.parse_spkg(pm_in_hdr + b"\x00" * 32)

    zero_pm = egbm.SPKG_MAGIC + struct.pack("<5I", 1, 24, 0, 24, 16)
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "SPKG manifest range"
    ):
      egbm.parse_spkg(zero_pm + b"\x00" * 32)

    oob_pm = egbm.SPKG_MAGIC + struct.pack("<5I", 1, 24, 512, 24, 16)
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "SPKG manifest range"
    ):
      egbm.parse_spkg(oob_pm + b"\x00" * 32)

    img_in_hdr = egbm.SPKG_MAGIC + struct.pack("<5I", 1, 24, 16, 8, 16)
    with self.assertRaisesRegex(egbm.ExtractionGuardError, "SPKG image range"):
      egbm.parse_spkg(img_in_hdr + b"\x00" * 32)

    zero_img = egbm.SPKG_MAGIC + struct.pack("<5I", 1, 24, 16, 40, 0)
    with self.assertRaisesRegex(egbm.ExtractionGuardError, "SPKG image range"):
      egbm.parse_spkg(zero_img + b"\x00" * 32)

    oob_img = egbm.SPKG_MAGIC + struct.pack("<5I", 1, 24, 16, 40, 512)
    with self.assertRaisesRegex(egbm.ExtractionGuardError, "SPKG image range"):
      egbm.parse_spkg(oob_img + b"\x00" * 32)

    empty_fdt = _build_raw_fdt(struct.pack(">I", egbm.FDT_END))
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError,
        "Incomplete FDT structure block",
    ):
      egbm.parse_spkg(_build_spkg(1, empty_fdt, b"img"))

    bad_uuid_pm = _build_fdt(("", {"uuid": b"\x01\x02"}, ()))
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "SPKG partition manifest has invalid UUID"
    ):
      egbm.parse_spkg(_build_spkg(1, bad_uuid_pm, b"img"))

  def test_extract_secure_partitions_missing_vm_raises(self):
    spec = _default_sp_specs()[0]
    tos_cfg = _build_tos_config((
        ("vm1", {"debug_name": b"satellitemc\x00", "uuid": spec.uuid_bytes}),
    ))
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "not found in SECP FIP"
    ):
      egbm.extract_secure_partitions(tos_cfg, _build_fip(()))

  def test_extract_secure_partitions_duplicate_spkg_uuid_raises(self):
    spec = _default_sp_specs()[0]
    pm = _build_fdt(("", {"uuid": spec.uuid_bytes}, ()))
    spkg = _build_spkg(1, pm, b"img")
    dup_secp = _build_fip((
        ("11111111-1111-1111-1111-111111111111", spkg),
        ("22222222-2222-2222-2222-222222222222", spkg),
    ))
    tos_cfg = _build_tos_config((
        ("vm1", {"debug_name": b"satellitemc\x00", "uuid": spec.uuid_bytes}),
    ))
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "Duplicate SPKG manifest UUID"
    ):
      egbm.extract_secure_partitions(tos_cfg, dup_secp)

  def test_extract_secure_partitions_duplicate_canonical_name_raises(self):
    uuid_a = b"\xaa" * 16
    uuid_b = b"\xbb" * 16
    secp = _build_fip((
        (
            "11111111-1111-1111-1111-111111111111",
            _build_spkg(1, _build_fdt(("", {"uuid": uuid_a}, ())), b"img-a"),
        ),
        (
            "22222222-2222-2222-2222-222222222222",
            _build_spkg(1, _build_fdt(("", {"uuid": uuid_b}, ())), b"img-b"),
        ),
    ))
    tos_cfg = _build_tos_config((
        ("vm1", {"debug_name": b"ftpm_optee\x00", "uuid": uuid_a}),
        ("vm2", {"debug_name": b"optee\x00", "uuid": uuid_b}),
    ))
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError,
        "Duplicate Secure Partition canonical name 'ftpm_optee'",
    ):
      egbm.extract_secure_partitions(tos_cfg, secp)

  def test_extract_pldm_wrapped_four_sps_reordered_by_hafnium(self):
    bios_bytes, expected = _build_synthetic_bios(
        with_pldm=True, reverse_secp_fip=True, embed_nvda_inside_cpbl=True
    )
    result = egbm.extract_measurements_from_bytes(bios_bytes)

    self.assertEqual(result.platform, "NVIDIA Grace")
    self.assertTrue(result.guards_passed)
    self.assertTrue(result.source.has_pldm_header)
    self.assertEqual(result.source.pldm_header_size, 0xBF)
    self.assertEqual(dict(result.dynamic_manifest), expected)
    self.assertEqual(
        tuple(result.dynamic_manifest.keys()), egbm.REQUIRED_MANIFEST_KEYS
    )
    self.assertEqual(
        [sp.canonical_name for sp in result.secure_partitions],
        ["satellitemc", "standalonemm", "rasfirmware", "mods"],
    )

  def test_extract_exclude_mods_omits_mods_from_spsd_and_sp_list(self):
    bios_bytes, expected = _build_synthetic_bios(
        with_pldm=True, exclude_mods_from_expected=True
    )
    result = egbm.extract_measurements_from_bytes(bios_bytes, exclude_mods=True)

    self.assertEqual(dict(result.dynamic_manifest), expected)
    self.assertEqual(
        [sp.canonical_name for sp in result.secure_partitions],
        ["satellitemc", "standalonemm", "rasfirmware"],
    )
    self.assertEqual(result.components["spsd"].size_bytes, 3 * 96)

  def test_extract_exclude_mods_noop_when_mods_absent(self):
    three_sps = _default_sp_specs()[:3]
    bios_bytes, expected = _build_synthetic_bios(
        with_pldm=False, sp_specs=three_sps
    )
    result = egbm.extract_measurements_from_bytes(bios_bytes, exclude_mods=True)

    self.assertEqual(dict(result.dynamic_manifest), expected)
    self.assertEqual(len(result.secure_partitions), 3)

  def test_extract_unwrapped_apfw_without_mods(self):
    three_sps = _default_sp_specs()[:3]
    bios_bytes, expected = _build_synthetic_bios(
        with_pldm=False, sp_specs=three_sps
    )
    result = egbm.extract_measurements_from_bytes(bios_bytes)

    self.assertFalse(result.source.has_pldm_header)
    self.assertEqual(result.source.pldm_header_size, 0)
    self.assertEqual(dict(result.dynamic_manifest), expected)
    self.assertEqual(len(result.secure_partitions), 3)

  def test_extract_with_optional_ftpm_optee_sp(self):
    for debug_name in ("ftpm_optee", "optee"):
      with self.subTest(debug_name=debug_name):
        ftpm_spec = _SyntheticSpSpec(
            vm_name="vm5",
            debug_name=debug_name,
            uuid_bytes=bytes.fromhex("e078614852d04e6fb577781c01234567"),
            fip_uuid="e0786148-d052-6f4e-77b5-1c7867452301",
            spkg_version=1,
            image_bytes=b"ftpm-optee-code" * 8,
        )
        bios_bytes, expected = _build_synthetic_bios(
            sp_specs=(*_default_sp_specs(), ftpm_spec)
        )
        result = egbm.extract_measurements_from_bytes(bios_bytes)

        self.assertEqual(dict(result.dynamic_manifest), expected)
        self.assertIn("ftpm_optee.bin", result.dynamic_manifest)
        self.assertIn("ftpm_optee.dtb", result.dynamic_manifest)
        self.assertNotIn("satellitemc.bin", result.dynamic_manifest)
        self.assertEqual(
            result.secure_partitions[-1].canonical_name, "ftpm_optee"
        )

  def test_format_output_json_and_manifest(self):
    bios_bytes, expected = _build_synthetic_bios()
    result = egbm.extract_measurements_from_bytes(bios_bytes)

    manifest_text = egbm.format_output(result, "manifest")
    parsed_lines = dict(
        line.split(": ", 1) for line in manifest_text.strip().splitlines()
    )
    self.assertEqual(parsed_lines, expected)

    json_payload = json.loads(egbm.format_output(result, "json"))
    self.assertEqual(json_payload["dynamic_manifest"], expected)
    self.assertEqual(len(json_payload["secure_partitions"]), 4)

  def test_format_output_invalid_raises(self):
    bios_bytes, _ = _build_synthetic_bios()
    result = egbm.extract_measurements_from_bytes(bios_bytes)
    with self.assertRaisesRegex(ValueError, "Unsupported output format"):
      egbm.format_output(result, "xml")

  def test_extract_from_file_and_stdin(self):
    bios_bytes, expected = _build_synthetic_bios()
    with tempfile.TemporaryDirectory() as tmp_dir:
      tmp_bios = os.path.join(tmp_dir, "sample.bios")
      with open(tmp_bios, "wb") as f:
        f.write(bios_bytes)

      file_res = egbm.extract_measurements(tmp_bios)
      self.assertEqual(file_res.source.source_type, "file")
      self.assertEqual(dict(file_res.dynamic_manifest), expected)

    fake_stdin = mock.create_autospec(sys.stdin, instance=True)
    fake_stdin.buffer = io.BytesIO(bios_bytes)
    with mock.patch.object(egbm.sys, "stdin", fake_stdin):
      stdin_res = egbm.extract_measurements("-")
    self.assertEqual(stdin_res.source.source_type, "stdin")
    self.assertEqual(dict(stdin_res.dynamic_manifest), expected)

  def test_extract_missing_file_raises(self):
    with tempfile.TemporaryDirectory() as tmp_dir:
      missing_path = os.path.join(tmp_dir, "does_not_exist.bios")
      with self.assertRaisesRegex(
          egbm.ExtractionGuardError, "Failed to read BIOS binary"
      ):
        egbm.extract_measurements(missing_path)

  def test_missing_required_bch_component_raises(self):
    for tag in (
        "MBCT",
        "MEM0",
        "MEM1",
        "MB2B",
        "BPMD",
        "CPBL",
        "BL31",
        "BL32",
        "SECP",
    ):
      with self.subTest(tag=tag):
        bios_bytes, _ = _build_synthetic_bios(omit_bch_tag=tag)
        with self.assertRaisesRegex(
            egbm.ExtractionGuardError,
            f"Required NVDA BCH component '{tag}' missing",
        ):
          egbm.extract_measurements_from_bytes(bios_bytes)

  def test_missing_required_fip_entry_raises(self):
    cases = (
        (egbm.FIP_UUID_BL31, "soc-fw.bin"),
        (egbm.FIP_UUID_SOC_FW_CONFIG, "soc-fw-config.bin"),
        (egbm.FIP_UUID_BL32, "tos-fw.bin"),
        (egbm.FIP_UUID_TOS_FW_CONFIG, "tos-fw-config.bin"),
    )
    for fip_uuid, label in cases:
      with self.subTest(label=label):
        bios_bytes, _ = _build_synthetic_bios(omit_fip_uuid=fip_uuid)
        with self.assertRaisesRegex(
            egbm.ExtractionGuardError,
            f"Required FIP entry '{label}' \\({fip_uuid}\\) missing",
        ):
          egbm.extract_measurements_from_bytes(bios_bytes)

  def test_corrupt_signed_bct_magic_raises(self):
    bios_bytes, _ = _build_synthetic_bios(corrupt_signed_bct_magic=True)
    with self.assertRaisesRegex(
        egbm.ExtractionGuardError, "Invalid signed BR-BCT magic"
    ):
      egbm.extract_measurements_from_bytes(bios_bytes)


if __name__ == "__main__":
  unittest.main()
