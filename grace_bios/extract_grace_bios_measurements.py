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

"""Library to extract NVIDIA Grace BIOS measurements from raw firmware images.

Parses PLDM-wrapped Grace `.bios` images (or unwrapped CEC1736 APFW images) to
extract and SHA-384 hash the Grace CPU (TH500) dynamic firmware components
published in Reference Integrity Manifests (RIMs), along with the ordered
individual Secure Partition digests that form the composite `spsd` digest.
"""

from collections.abc import Mapping, Sequence
import dataclasses
import hashlib
import json
import struct
import sys
import types
from typing import Any, Self
import uuid

# Standard DMTF DSP0267 v1.0 PLDM firmware update package header identifier.
PLDM_PACKAGE_HEADER_UUID = bytes.fromhex("f018878ccb7d49439800a02f059aca02")
_PLDM_HEADER_STRUCT = struct.Struct(
    "<"
    "16s"  # package_header_identifier (UUID)
    "x"  # package_header_format_revision
    "H"  # package_header_size
)
PLDM_MIN_HEADER_SIZE = _PLDM_HEADER_STRUCT.size

# CEC1736 APFW metadata header layout (4 KiB table preceding the 3 payloads).
APFW_METADATA_SIZE = 4096
APFW_METADATA_REV_2_0 = 0x0200
APFW_EXPECTED_IMAGE_COUNT = 3
_APFW_HEADER_STRUCT = struct.Struct(
    "<"
    "2x"  # id (0x0000)
    "H"  # revision (expected 0x0200)
    "9x"  # image_offset, flash_offset_partition, reserved0
    "B"  # ap_fw_images_count
    "146x"  # reserved1..spi_flash_rgn_attr[7] before image table
)
_APFW_IMAGE_ENTRY_STRUCT = struct.Struct(
    "<"
    "I"  # payload offset
    "I"  # payload size in bytes
    "56x"  # reserved (8B) + CEC1736 SHA-384 digest (48B, unused)
)
APFW_IMAGE_TABLE_OFFSET = _APFW_HEADER_STRUCT.size
APFW_IMAGE_ENTRY_SIZE = _APFW_IMAGE_ENTRY_STRUCT.size
APFW_BOOT_CHAIN_INDEX = 0
APFW_SIGNED_BR_BCT_INDEX = 2

# Signed BootROM BCT (BR-BCT) struct size and magic offset within its 256 KiB
# flash slot (trailing bytes are erased 0xFF flash padding).
SIGNED_BR_BCT_SIZE = 0x2000
BCTB_MAGIC = b"BCTB"
SIGNED_BR_BCT_MAGIC_OFFSET = 0x10
_SIGNED_BR_BCT_MAGIC_STRUCT = struct.Struct(
    "<"
    "16x"  # leading BR-BCT header fields
    "4s"  # BCTB magic
)

# NVIDIA TH500 Binary Component Header (BCH) layout inside boot_chain.img.
BCH_MAGIC = b"NVDA"
BCH_ALIGNMENT = 0x1000
BCH_HEADER_SIZE = 0x2000
BCH_ENTRY_TABLE_OFFSET = 0x1400
BCH_ENTRY_TABLE_END = 0x1EE0
_BCH_ENTRY_STRUCT = struct.Struct(
    "<"
    "4s"  # 4-character ASCII component tag
    "I"  # payload size in bytes
    "16x"  # unused entry fields
    "I"  # SBCT block offset in 512B blocks (0 for single-payload BCH)
    "132x"  # remainder of 0xA0-byte entry stride
)
BCH_ENTRY_STRIDE = _BCH_ENTRY_STRUCT.size
SBCT_BLOCK_SIZE = 512

# ARM Trusted Firmware Firmware Image Package (FIP) layout.
FIP_TOC_MAGIC = 0xAA640001
FIP_TOC_HEADER_SIZE = 16
FIP_TOC_ENTRY_SIZE = 40
FIP_UUID_BL31 = "6d08d447-fe4c-4698-9b95-2950cbbd5a00"
FIP_UUID_SOC_FW_CONFIG = "4b817999-7603-46fb-8c8e-8d267f7859e0"
FIP_UUID_BL32 = "89e1d005-dc53-4713-8d2b-500a4b7a3e38"
FIP_UUID_TOS_FW_CONFIG = "1a7c2526-c6db-477f-8d96-c4c4b0248021"

# ARM FF-A Secure Partition Package (SPKG) header layout.
SPKG_MAGIC = b"SPKG"
SPKG_HEADER_SIZE = 24
SUPPORTED_SPKG_VERSIONS = frozenset({1, 2})

# Flattened Device Tree (FDT / .dtb) tokens per devicetree.org spec.
FDT_MAGIC = 0xD00DFEED
FDT_HEADER_SIZE = 16
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9

# Canonical manifest key order for Grace dynamic BIOS measurements.
REQUIRED_MANIFEST_KEYS = (
    "tos-fw.bin",
    "tos-fw-config.bin",
    "soc-fw.bin",
    "soc-fw-config.bin",
    "th500-bpmp-pg548-c00-ecc.dtb",
    "sha384_bpmd_hash",
    "mb2_th500_with_mb2_cold_boot_bct_MB2.bin",
    "tegra500-membct-2skt-pg548-0200-c00-ecc_cpp_1.bct",
    "sha384_mem0_hash",
    "tegra500-membct-2skt-pg548-0200-c00-ecc_cpp_2.bct",
    "sha384_mem1_hash",
    "br_bct_BR_sect_signed.bct",
    "03_MBCT_0.bin",
    "uefi_server_with_dtb.bin",
    "spsd",
)

# Maps non-canonical Hafnium `debug_name` values to canonical Secure Partition
# base names; unlisted names pass through unchanged.
_SP_DEBUG_NAME_ALIASES: Mapping[str, str] = types.MappingProxyType({
    "optee": "ftpm_optee",
})

# Optional Secure Partition emitted into `--format=manifest` when present.
_OPTIONAL_MANIFEST_SP_NAME = "ftpm_optee"

# Canonical name of the MODS Secure Partition filtered by `--exclude-mods`.
_MODS_SP_NAME = "mods"


class ExtractionGuardError(Exception):
  """A structural, bounds, or I/O guard failed during extraction."""


@dataclasses.dataclass(frozen=True)
class ApfwImageEntry:
  """Descriptor for one payload image inside a CEC1736 APFW container.

  Attributes:
    index: Zero-based slot index in the APFW metadata image table.
    offset: Byte offset relative to the start of the APFW payload region.
    size: Payload length in bytes.
  """

  index: int
  offset: int
  size: int

  @classmethod
  def from_bytes(cls, apfw_metadata: bytes, index: int) -> Self:
    """Unpacks one image descriptor from the CEC1736 APFW metadata table."""
    entry_offset = APFW_IMAGE_TABLE_OFFSET + index * APFW_IMAGE_ENTRY_SIZE
    offset, size = _APFW_IMAGE_ENTRY_STRUCT.unpack_from(
        apfw_metadata, entry_offset
    )
    return cls(index=index, offset=offset, size=size)


@dataclasses.dataclass(frozen=True)
class BchComponent:
  """Located firmware component inside `boot_chain.img`.

  Attributes:
    tag: Four-character ASCII component tag (for example `BL31` or `MEM0`).
    bch_offset: Offset of the enclosing `NVDA` BCH header in `boot_chain.img`.
    payload_offset: Start offset of the component payload in `boot_chain.img`.
    size: Component payload length in bytes.
  """

  tag: str
  bch_offset: int
  payload_offset: int
  size: int


@dataclasses.dataclass(frozen=True)
class FipEntry:
  """Entry from an ARM Trusted Firmware FIP Table of Contents.

  Attributes:
    uuid_str: Lowercase hyphenated UUID string decoded in little-endian layout.
    offset: Byte offset relative to the start of the FIP buffer.
    size: Entry payload length in bytes.
  """

  uuid_str: str
  offset: int
  size: int


@dataclasses.dataclass(frozen=True)
class FdtNode:
  """Minimal representation of a Flattened Device Tree node.

  Attributes:
    path: Slash-separated node path (for example `/hypervisor/vm1`).
    name: Node name without parent path.
    properties: Immutable mapping of property names to raw byte values.
  """

  path: str
  name: str
  properties: Mapping[str, bytes]


@dataclasses.dataclass(frozen=True)
class ComponentDetail:
  """Metadata and digest for a single extracted BIOS measurement component.

  Attributes:
    name: Manifest filename or logical measurement key.
    dice_tcb_type: Four-character DICE TCB info type (for example `BL31`).
    size_bytes: Byte length of the hashed input (48 for double-hashed entries).
    sha384: Lowercase hex SHA-384 digest.
  """

  name: str
  dice_tcb_type: str
  size_bytes: int
  sha384: str


@dataclasses.dataclass(frozen=True)
class SecurePartitionMeasurement:
  """Measurements for one ARM FF-A Secure Partition in Hafnium load order.

  Attributes:
    vm_name: Hafnium manifest node name (for example `vm1`).
    debug_name: Raw `debug_name` string from `tos-fw-config.bin`.
    canonical_name: Normalized partition base name used in RIM keys.
    uuid_hex: 32-char lowercase hex FF-A manifest UUID (4 big-endian words).
    spkg_version: SPKG header format version (`1` or `2`).
    image_size_bytes: Size in bytes of the Secure Partition binary (`img`).
    image_sha384: Lowercase hex SHA-384 digest of the partition binary.
    manifest_size_bytes: Size in bytes of the partition manifest DTB (`pm`).
    manifest_sha384: Lowercase hex SHA-384 digest of the partition manifest.
  """

  vm_name: str
  debug_name: str
  canonical_name: str
  uuid_hex: str
  spkg_version: int
  image_size_bytes: int
  image_sha384: str
  manifest_size_bytes: int
  manifest_sha384: str


@dataclasses.dataclass(frozen=True)
class SourceInfo:
  """Summary of the input BIOS image that was parsed.

  Attributes:
    source_type: Origin type (`'file'`, `'stdin'`, or `'bytes'`).
    path: Input path or synthetic label (`'<stdin>'`, `'<memory>'`).
    size_bytes: Total input image size in bytes.
    sha256: Lowercase hex SHA-256 digest of the entire input image.
    has_pldm_header: Whether a DMTF PLDM package header preceded APFW metadata.
    pldm_header_size: PLDM header size in bytes (`0` when unwrapped).
  """

  source_type: str
  path: str
  size_bytes: int
  sha256: str
  has_pldm_header: bool
  pldm_header_size: int


@dataclasses.dataclass(frozen=True)
class GraceBiosMeasurements:
  """Extracted measurements and metadata for an NVIDIA Grace BIOS image.

  Attributes:
    platform: Platform identifier (`'NVIDIA Grace'`).
    guards_passed: Always `True` when extraction completes without raising.
    source: Summary metadata for the parsed input stream.
    dynamic_manifest: Ordered mapping of manifest keys to hex SHA-384 digests
      (15 required entries plus optional `ftpm_optee.bin` / `ftpm_optee.dtb`).
    components: Per-component digest and size details keyed by manifest name.
    secure_partitions: Active Secure Partition measurements in Hafnium load
      order (`vm1..vmN`).
  """

  platform: str
  guards_passed: bool
  source: SourceInfo
  dynamic_manifest: Mapping[str, str]
  components: Mapping[str, ComponentDetail]
  secure_partitions: Sequence[SecurePartitionMeasurement]

  def to_dict(self) -> Mapping[str, Any]:
    """Returns a JSON-serializable dictionary representation."""
    return {
        "platform": self.platform,
        "guards_passed": self.guards_passed,
        "source": dataclasses.asdict(self.source),
        "dynamic_manifest": dict(self.dynamic_manifest),
        "components": {
            key: dataclasses.asdict(detail)
            for key, detail in self.components.items()
        },
        "secure_partitions": [
            dataclasses.asdict(sp) for sp in self.secure_partitions
        ],
    }

  def format_manifest(self) -> str:
    """Formats `dynamic_manifest` as `<component>: <sha384_hex>` lines."""
    lines = [
        f"{component}: {digest}"
        for component, digest in self.dynamic_manifest.items()
    ]
    return "\n".join(lines) + "\n"


def _sha384_bytes(payload: bytes) -> bytes:
  return hashlib.sha384(payload).digest()


def _sha384_hex(payload: bytes) -> str:
  return hashlib.sha384(payload).hexdigest()


def _is_printable_ascii(raw_bytes: bytes) -> bool:
  return all(0x20 <= byte < 0x7F for byte in raw_bytes)


def _read_c_string(buffer: bytes, offset: int, context: str) -> tuple[str, int]:
  """Reads a NULL-terminated ASCII string and returns `(text, null_index)`."""
  null_index = buffer.find(b"\x00", offset)
  if null_index == -1:
    raise ExtractionGuardError(
        f"Unterminated NULL string in {context} at offset 0x{offset:x}."
    )
  try:
    text = buffer[offset:null_index].decode("ascii", errors="strict")
  except UnicodeDecodeError as err:
    raise ExtractionGuardError(
        f"Non-ASCII string in {context} at offset 0x{offset:x}."
    ) from err
  return text, null_index


def locate_apfw_payload(bios_bytes: bytes) -> tuple[bool, int, bytes, bytes]:
  """Strips an optional PLDM header and splits APFW metadata from payload.

  Args:
    bios_bytes: Full contents of a `.bios` or unwrapped APFW image.

  Returns:
    Tuple `(has_pldm, pldm_header_size, apfw_metadata, payload)`.

  Raises:
    ExtractionGuardError: If the image header is unrecognized or truncated.
  """
  if bios_bytes.startswith(PLDM_PACKAGE_HEADER_UUID):
    if len(bios_bytes) < PLDM_MIN_HEADER_SIZE:
      raise ExtractionGuardError(
          f"Truncated PLDM header: got {len(bios_bytes)} bytes, "
          f"need at least {PLDM_MIN_HEADER_SIZE}."
      )
    _, pldm_header_size = _PLDM_HEADER_STRUCT.unpack_from(bios_bytes)
    if pldm_header_size < PLDM_MIN_HEADER_SIZE:
      raise ExtractionGuardError(
          f"Invalid PLDM header size {pldm_header_size}: "
          f"smaller than minimum {PLDM_MIN_HEADER_SIZE}."
      )
    has_pldm = True
  elif (
      len(bios_bytes) >= APFW_METADATA_SIZE
      and _APFW_HEADER_STRUCT.unpack_from(bios_bytes)[0]
      == APFW_METADATA_REV_2_0
  ):
    has_pldm = False
    pldm_header_size = 0
  else:
    raise ExtractionGuardError(
        "Unrecognized Grace BIOS header: expected PLDM package UUID or "
        "CEC1736 APFW metadata revision 0x0200."
    )

  meta_end = pldm_header_size + APFW_METADATA_SIZE
  if meta_end > len(bios_bytes):
    raise ExtractionGuardError(
        f"Truncated APFW metadata header: ends at 0x{meta_end:x}, "
        f"image size is 0x{len(bios_bytes):x}."
    )
  apfw_metadata = bios_bytes[pldm_header_size:meta_end]
  metadata_rev, _ = _APFW_HEADER_STRUCT.unpack_from(apfw_metadata)
  if metadata_rev != APFW_METADATA_REV_2_0:
    raise ExtractionGuardError(
        f"Unsupported APFW metadata revision 0x{metadata_rev:04x}: "
        f"expected 0x{APFW_METADATA_REV_2_0:04x}."
    )
  return has_pldm, pldm_header_size, apfw_metadata, bios_bytes[meta_end:]


def parse_apfw_image_table(
    apfw_metadata: bytes,
    payload: bytes,
) -> Sequence[ApfwImageEntry]:
  """Parses image offsets and sizes from the CEC1736 APFW descriptor table.

  Only reads each slot's `offset` and `size` so callers can slice the `.bios`
  container; CEC1736 digests stored in the table are ignored.

  Args:
    apfw_metadata: 4096-byte CEC1736 APFW metadata header.
    payload: Concatenated APFW payload bytes following the metadata header.

  Returns:
    Sequence of parsed `ApfwImageEntry` descriptors.

  Raises:
    ExtractionGuardError: If image count or slice bounds are invalid.
  """
  if len(apfw_metadata) != APFW_METADATA_SIZE:
    raise ExtractionGuardError(
        f"Invalid APFW metadata length {len(apfw_metadata)}: "
        f"expected {APFW_METADATA_SIZE}."
    )
  _, image_count = _APFW_HEADER_STRUCT.unpack_from(apfw_metadata)
  if image_count != APFW_EXPECTED_IMAGE_COUNT:
    raise ExtractionGuardError(
        f"Unexpected APFW image count {image_count}: "
        f"expected {APFW_EXPECTED_IMAGE_COUNT}."
    )

  entries: list[ApfwImageEntry] = []
  for index in range(image_count):
    entry = ApfwImageEntry.from_bytes(apfw_metadata, index)
    if entry.size == 0 or entry.offset + entry.size > len(payload):
      raise ExtractionGuardError(
          f"APFW image[{index}] range "
          f"[0x{entry.offset:x}, 0x{entry.offset + entry.size:x}) "
          f"exceeds payload size 0x{len(payload):x}."
      )
    entries.append(entry)
  return tuple(entries)


def parse_signed_br_bct(bct_region: bytes) -> bytes:
  """Validates and slices the 8 KiB signed BootROM BCT from its flash slot.

  Args:
    bct_region: Raw bytes of the signed BR-BCT APFW image slot.

  Returns:
    The 8192-byte signed BR-BCT payload.

  Raises:
    ExtractionGuardError: If the slot is truncated or lacks the `BCTB` magic.
  """
  if len(bct_region) < SIGNED_BR_BCT_SIZE:
    raise ExtractionGuardError(
        f"Truncated signed BR-BCT slot: got {len(bct_region)} bytes, "
        f"need at least {SIGNED_BR_BCT_SIZE}."
    )
  (magic,) = _SIGNED_BR_BCT_MAGIC_STRUCT.unpack_from(bct_region)
  if magic != BCTB_MAGIC:
    raise ExtractionGuardError(
        f"Invalid signed BR-BCT magic {magic!r} at offset "
        f"0x{SIGNED_BR_BCT_MAGIC_OFFSET:x}: expected {BCTB_MAGIC!r}."
    )
  return bct_region[:SIGNED_BR_BCT_SIZE]


def _extract_bch_entries(
    boot_chain: bytes, bch_offset: int
) -> Sequence[BchComponent]:
  """Decodes single-payload or multi-binary SBCT entries from one BCH header."""
  entries: list[BchComponent] = []
  sub_offset = BCH_ENTRY_TABLE_OFFSET
  while sub_offset + BCH_ENTRY_STRIDE <= BCH_ENTRY_TABLE_END:
    entry_offset = bch_offset + sub_offset
    raw_tag, size, block_offset = _BCH_ENTRY_STRUCT.unpack_from(
        boot_chain, entry_offset
    )
    if raw_tag == b"\x00\x00\x00\x00":
      break
    if not _is_printable_ascii(raw_tag):
      raise ExtractionGuardError(
          f"Non-ASCII BCH component tag {raw_tag!r} at 0x{bch_offset:x} "
          f"(+0x{sub_offset:x})."
      )
    tag = raw_tag.decode("ascii")
    rel_offset = (
        BCH_HEADER_SIZE if block_offset == 0 else block_offset * SBCT_BLOCK_SIZE
    )
    payload_offset = bch_offset + rel_offset
    if (
        rel_offset < BCH_HEADER_SIZE
        or size == 0
        or payload_offset + size > len(boot_chain)
    ):
      raise ExtractionGuardError(
          f"BCH component {tag!r} at 0x{bch_offset:x} has out-of-bounds "
          f"payload [0x{payload_offset:x}, 0x{payload_offset + size:x}) "
          f"for boot_chain size 0x{len(boot_chain):x}."
      )
    entries.append(
        BchComponent(
            tag=tag,
            bch_offset=bch_offset,
            payload_offset=payload_offset,
            size=size,
        )
    )
    if block_offset == 0:
      break
    sub_offset += BCH_ENTRY_STRIDE
  return entries


def parse_bch_components(boot_chain: bytes) -> Mapping[str, BchComponent]:
  """Scans 4 KiB-aligned `NVDA` BCH headers inside `boot_chain.img`.

  When a multi-binary SBCT container (such as `MEM0`/`MEM1` or `BPMD`) defines
  multiple slots with the same tag (for example trailing stub slots), the first
  occurrence is retained.

  Args:
    boot_chain: Raw bytes of `boot_chain.img`.

  Returns:
    Mapping from 4-character component tag to `BchComponent`.

  Raises:
    ExtractionGuardError: If a BCH header is malformed or truncated.
  """
  components: dict[str, BchComponent] = {}
  offset = 0
  while offset + BCH_HEADER_SIZE <= len(boot_chain):
    if boot_chain[offset : offset + 4] == BCH_MAGIC:
      entries = _extract_bch_entries(boot_chain, offset)
      if entries:
        for entry in entries:
          components.setdefault(entry.tag, entry)
        max_end = max(entry.payload_offset + entry.size for entry in entries)
        offset = (max_end + BCH_ALIGNMENT - 1) & ~(BCH_ALIGNMENT - 1)
        continue
    offset += BCH_ALIGNMENT
  return types.MappingProxyType(components)


def parse_fip_entries(fip_bytes: bytes) -> Mapping[str, FipEntry]:
  """Parses an ARM Trusted Firmware FIP Table of Contents.

  Args:
    fip_bytes: Raw bytes of a FIP container payload.

  Returns:
    Mapping from lowercase hyphenated UUID string to `FipEntry`.

  Raises:
    ExtractionGuardError: If the FIP magic, TOC termination, or entry bounds
      are invalid.
  """
  if len(fip_bytes) < FIP_TOC_HEADER_SIZE:
    raise ExtractionGuardError(
        f"Truncated FIP header: got {len(fip_bytes)} bytes."
    )
  (toc_magic,) = struct.unpack_from("<I", fip_bytes, 0)
  if toc_magic != FIP_TOC_MAGIC:
    raise ExtractionGuardError(
        f"Invalid FIP magic 0x{toc_magic:08x}: expected 0x{FIP_TOC_MAGIC:08x}."
    )

  entries: dict[str, FipEntry] = {}
  offset = FIP_TOC_HEADER_SIZE
  while offset + FIP_TOC_ENTRY_SIZE <= len(fip_bytes):
    raw_uuid = fip_bytes[offset : offset + 16]
    if raw_uuid == b"\x00" * 16:
      toc_end = offset + FIP_TOC_ENTRY_SIZE
      for entry in entries.values():
        if entry.offset < toc_end:
          raise ExtractionGuardError(
              f"FIP entry {entry.uuid_str} offset 0x{entry.offset:x} "
              f"overlaps TOC end 0x{toc_end:x}."
          )
      return types.MappingProxyType(entries)
    entry_offset, entry_size, _ = struct.unpack_from(
        "<QQQ", fip_bytes, offset + 16
    )
    uuid_str = str(uuid.UUID(bytes_le=raw_uuid))
    if entry_offset + entry_size > len(fip_bytes):
      raise ExtractionGuardError(
          f"FIP entry {uuid_str} range "
          f"[0x{entry_offset:x}, 0x{entry_offset + entry_size:x}) exceeds "
          f"FIP size 0x{len(fip_bytes):x}."
      )
    if uuid_str in entries:
      raise ExtractionGuardError(f"Duplicate FIP TOC entry UUID {uuid_str}.")
    entries[uuid_str] = FipEntry(
        uuid_str=uuid_str, offset=entry_offset, size=entry_size
    )
    offset += FIP_TOC_ENTRY_SIZE

  raise ExtractionGuardError("Unterminated FIP Table of Contents.")


def parse_fdt_nodes(fdt_bytes: bytes) -> Sequence[FdtNode]:
  """Parses nodes and properties from a Flattened Device Tree (`.dtb`) blob.

  Args:
    fdt_bytes: Raw bytes of an FDT blob.

  Returns:
    Sequence of `FdtNode` objects in pre-order traversal order.

  Raises:
    ExtractionGuardError: If the FDT header, tokens, or string offsets are
      malformed or truncated.
  """
  if len(fdt_bytes) < FDT_HEADER_SIZE:
    raise ExtractionGuardError(
        f"Truncated FDT header: got {len(fdt_bytes)} bytes."
    )
  magic, total_size, off_struct, off_strings = struct.unpack_from(
      ">4I", fdt_bytes, 0
  )
  if magic != FDT_MAGIC:
    raise ExtractionGuardError(
        f"Invalid FDT magic 0x{magic:08x}: expected 0x{FDT_MAGIC:08x}."
    )
  if (
      total_size > len(fdt_bytes)
      or off_struct < FDT_HEADER_SIZE
      or off_struct % 4 != 0
      or off_struct >= total_size
  ):
    raise ExtractionGuardError(
        f"Invalid FDT bounds: total_size=0x{total_size:x}, "
        f"off_struct=0x{off_struct:x}, buffer=0x{len(fdt_bytes):x}."
    )
  if off_strings < FDT_HEADER_SIZE or off_strings > total_size:
    raise ExtractionGuardError(
        f"Invalid FDT strings offset 0x{off_strings:x} for "
        f"total_size 0x{total_size:x}."
    )

  fdt = fdt_bytes[:total_size]
  nodes: list[tuple[str, str, dict[str, bytes]]] = []
  seen_paths: set[str] = set()
  stack: list[tuple[str, str, dict[str, bytes]]] = []
  pos = off_struct
  saw_end = False
  while pos + 4 <= total_size:
    (token,) = struct.unpack_from(">I", fdt, pos)
    pos += 4
    if token == FDT_BEGIN_NODE:
      name, null_idx = _read_c_string(fdt, pos, "FDT node")
      pos = (null_idx + 4) & ~3
      if not stack:
        if nodes:
          raise ExtractionGuardError("FDT contains multiple root nodes.")
        if name:
          raise ExtractionGuardError(
              f"FDT root node must have an empty name, got {name!r}."
          )
        path = "/"
      else:
        if not name or "/" in name:
          raise ExtractionGuardError(f"Invalid FDT child node name {name!r}.")
        path = f"/{name}" if stack[-1][0] == "/" else f"{stack[-1][0]}/{name}"
        if path in seen_paths:
          raise ExtractionGuardError(f"Duplicate FDT node path {path!r}.")
      seen_paths.add(path)
      record = (path, name, {})
      nodes.append(record)
      stack.append(record)
    elif token == FDT_END_NODE:
      if not stack:
        raise ExtractionGuardError("Unbalanced FDT_END_NODE token.")
      stack.pop()
    elif token == FDT_PROP:
      if not stack or pos + 8 > total_size:
        raise ExtractionGuardError("Malformed FDT_PROP token.")
      prop_len, name_offset = struct.unpack_from(">II", fdt, pos)
      pos += 8
      if pos + prop_len > total_size:
        raise ExtractionGuardError("Truncated FDT property payload.")
      prop_value = fdt[pos : pos + prop_len]
      pos = (pos + prop_len + 3) & ~3
      str_pos = off_strings + name_offset
      if str_pos >= total_size:
        raise ExtractionGuardError("FDT property name offset out of bounds.")
      prop_name, _ = _read_c_string(fdt, str_pos, "FDT property name")
      if prop_name in stack[-1][2]:
        raise ExtractionGuardError(
            f"Duplicate FDT property {prop_name!r} in node {stack[-1][0]!r}."
        )
      stack[-1][2][prop_name] = prop_value
    elif token == FDT_NOP:
      continue
    elif token == FDT_END:
      saw_end = True
      break
    else:
      raise ExtractionGuardError(f"Unknown FDT token 0x{token:x}.")

  if not saw_end or stack or not nodes:
    raise ExtractionGuardError("Incomplete FDT structure block.")
  return tuple(
      FdtNode(
          path=path, name=name, properties=types.MappingProxyType(props)
      )
      for path, name, props in nodes
  )


def extract_hafnium_vm_order(
    tos_fw_config: bytes,
) -> Sequence[tuple[str, str, bytes]]:
  """Extracts ordered Secure Partition `(vm_name, debug_name, uuid)` entries.

  Args:
    tos_fw_config: Raw FDT bytes of `tos-fw-config.bin` from the `BL32` FIP.

  Returns:
    Sequence of `(node_name, debug_name, raw_uuid_bytes)` tuples in the exact
    order declared under `/hypervisor/vm*`.

  Raises:
    ExtractionGuardError: If no `/hypervisor/vm*` nodes with 16-byte UUIDs are
      found.
  """
  vms: list[tuple[str, str, bytes]] = []
  seen_uuids: set[bytes] = set()
  for node in parse_fdt_nodes(tos_fw_config):
    if not node.path.startswith("/hypervisor/vm") or node.path.count("/") != 2:
      continue
    raw_uuid = node.properties.get("uuid", b"")
    if len(raw_uuid) != 16:
      raise ExtractionGuardError(
          f"Hafnium node {node.path} has invalid UUID length {len(raw_uuid)}: "
          "expected 16 bytes."
      )
    if raw_uuid in seen_uuids:
      raise ExtractionGuardError(
          f"Duplicate Hafnium VM UUID {raw_uuid.hex()} at {node.path}."
      )
    seen_uuids.add(raw_uuid)
    raw_debug_name = node.properties.get("debug_name", b"")
    try:
      debug_name = raw_debug_name.rstrip(b"\x00").decode(
          "ascii", errors="strict"
      )
    except UnicodeDecodeError as err:
      raise ExtractionGuardError(
          f"Hafnium node {node.path} has non-ASCII 'debug_name'."
      ) from err
    if not debug_name:
      raise ExtractionGuardError(
          f"Hafnium node {node.path} is missing a 'debug_name' property."
      )
    vms.append((node.name, debug_name, raw_uuid))
  if not vms:
    raise ExtractionGuardError(
        "No '/hypervisor/vm*' Secure Partition entries found in "
        "tos-fw-config.bin."
    )
  return tuple(vms)


def parse_spkg(spkg_bytes: bytes) -> tuple[int, bytes, bytes, bytes]:
  """Parses an ARM FF-A Secure Partition Package (`SPKG`).

  Args:
    spkg_bytes: Raw bytes of a single `SPKG` FIP entry.

  Returns:
    Tuple `(version, manifest_uuid_bytes, image_bytes, manifest_bytes)`.

  Raises:
    ExtractionGuardError: If the SPKG header, version, slice bounds, or
      manifest UUID are invalid.
  """
  if len(spkg_bytes) < SPKG_HEADER_SIZE:
    raise ExtractionGuardError(
        f"Truncated SPKG header: got {len(spkg_bytes)} bytes."
    )
  magic = spkg_bytes[:4]
  if magic != SPKG_MAGIC:
    raise ExtractionGuardError(
        f"Invalid SPKG magic {magic!r}: expected {SPKG_MAGIC!r}."
    )
  version, pm_offset, pm_size, img_offset, img_size = struct.unpack_from(
      "<5I", spkg_bytes, 4
  )
  if version not in SUPPORTED_SPKG_VERSIONS:
    raise ExtractionGuardError(
        f"Unsupported SPKG version {version}: "
        f"expected one of {sorted(SUPPORTED_SPKG_VERSIONS)}."
    )
  if (
      pm_offset < SPKG_HEADER_SIZE
      or pm_size == 0
      or pm_offset + pm_size > len(spkg_bytes)
  ):
    raise ExtractionGuardError(
        f"SPKG manifest range [0x{pm_offset:x}, 0x{pm_offset + pm_size:x}) "
        f"exceeds SPKG size 0x{len(spkg_bytes):x}."
    )
  if (
      img_offset < SPKG_HEADER_SIZE
      or img_size == 0
      or img_offset + img_size > len(spkg_bytes)
  ):
    raise ExtractionGuardError(
        f"SPKG image range [0x{img_offset:x}, 0x{img_offset + img_size:x}) "
        f"exceeds SPKG size 0x{len(spkg_bytes):x}."
    )
  manifest_bytes = spkg_bytes[pm_offset : pm_offset + pm_size]
  image_bytes = spkg_bytes[img_offset : img_offset + img_size]
  root_nodes = parse_fdt_nodes(manifest_bytes)
  raw_uuid = root_nodes[0].properties.get("uuid", b"")
  if len(raw_uuid) != 16:
    raise ExtractionGuardError(
        f"SPKG partition manifest has invalid UUID length {len(raw_uuid)}: "
        "expected 16 bytes."
    )
  return version, raw_uuid, image_bytes, manifest_bytes


def extract_secure_partitions(
    tos_fw_config: bytes,
    secp_fip: bytes,
    *,
    exclude_mods: bool = False,
) -> tuple[Sequence[SecurePartitionMeasurement], str]:
  """Extracts active Secure Partition measurements and composite `spsd` digest.

  Args:
    tos_fw_config: Raw FDT bytes of `tos-fw-config.bin`.
    secp_fip: Raw FIP bytes of the `SECP` BCH component payload.
    exclude_mods: If True, omits the `mods` Secure Partition from the returned
      list and from the composite `spsd` digest (for boot configurations where
      MB2 prunes `mods` at boot).

  Returns:
    Tuple `(ordered_measurements, spsd_sha384_hex)`.

  Raises:
    ExtractionGuardError: If SPKG entries are duplicate, any active Hafnium VM
      UUID is missing from the `SECP` FIP, or no active Secure Partitions
      remain after filtering.
  """
  fip_entries = parse_fip_entries(secp_fip)
  spkgs_by_uuid: dict[bytes, tuple[int, bytes, bytes]] = {}
  for entry in fip_entries.values():
    spkg_slice = secp_fip[entry.offset : entry.offset + entry.size]
    version, raw_uuid, image_bytes, manifest_bytes = parse_spkg(spkg_slice)
    if raw_uuid in spkgs_by_uuid:
      raise ExtractionGuardError(
          f"Duplicate SPKG manifest UUID {raw_uuid.hex()} in SECP FIP."
      )
    spkgs_by_uuid[raw_uuid] = (version, image_bytes, manifest_bytes)

  spsd_hasher = hashlib.sha384()
  ordered: list[SecurePartitionMeasurement] = []
  seen_canonical_names: set[str] = set()
  for vm_name, debug_name, raw_uuid in extract_hafnium_vm_order(tos_fw_config):
    canonical_name = _SP_DEBUG_NAME_ALIASES.get(debug_name, debug_name)
    if canonical_name in seen_canonical_names:
      raise ExtractionGuardError(
          f"Duplicate Secure Partition canonical name {canonical_name!r} "
          "in Hafnium VM manifest."
      )
    seen_canonical_names.add(canonical_name)
    if exclude_mods and canonical_name == _MODS_SP_NAME:
      continue
    spkg_tuple = spkgs_by_uuid.get(raw_uuid)
    if spkg_tuple is None:
      raise ExtractionGuardError(
          f"Hafnium VM {vm_name} ({debug_name!r}, uuid={raw_uuid.hex()}) "
          "not found in SECP FIP."
      )
    version, image_bytes, manifest_bytes = spkg_tuple
    image_digest = _sha384_bytes(image_bytes)
    manifest_digest = _sha384_bytes(manifest_bytes)
    spsd_hasher.update(image_digest)
    spsd_hasher.update(manifest_digest)
    ordered.append(
        SecurePartitionMeasurement(
            vm_name=vm_name,
            debug_name=debug_name,
            canonical_name=canonical_name,
            uuid_hex=raw_uuid.hex(),
            spkg_version=version,
            image_size_bytes=len(image_bytes),
            image_sha384=image_digest.hex(),
            manifest_size_bytes=len(manifest_bytes),
            manifest_sha384=manifest_digest.hex(),
        )
    )
  if not ordered:
    raise ExtractionGuardError(
        "No active Secure Partitions remain after filtering."
    )
  return tuple(ordered), spsd_hasher.hexdigest()


def _require_bch_payload(
    boot_chain: bytes,
    components: Mapping[str, BchComponent],
    tag: str,
) -> bytes:
  comp = components.get(tag)
  if comp is None:
    raise ExtractionGuardError(
        f"Required NVDA BCH component {tag!r} missing from boot_chain.img."
    )
  return boot_chain[comp.payload_offset : comp.payload_offset + comp.size]


def _require_fip_payload(
    fip_bytes: bytes,
    entries: Mapping[str, FipEntry],
    uuid_str: str,
    label: str,
) -> bytes:
  entry = entries.get(uuid_str)
  if entry is None:
    raise ExtractionGuardError(
        f"Required FIP entry {label!r} ({uuid_str}) missing."
    )
  return fip_bytes[entry.offset : entry.offset + entry.size]


def extract_measurements_from_bytes(
    bios_bytes: bytes,
    source_path: str = "<memory>",
    source_type: str = "bytes",
    *,
    exclude_mods: bool = False,
) -> GraceBiosMeasurements:
  """Extracts all Grace dynamic BIOS measurements from raw image bytes.

  Args:
    bios_bytes: Raw contents of a PLDM-wrapped `.bios` or unwrapped APFW image.
    source_path: Path or descriptive label recorded in `SourceInfo.path`.
    source_type: Source kind recorded in `SourceInfo.source_type`.
    exclude_mods: If True, excludes the `mods` Secure Partition from
      `secure_partitions` and the composite `spsd` digest.

  Returns:
    A `GraceBiosMeasurements` dataclass with all extracted SHA-384 digests.

  Raises:
    ExtractionGuardError: If any structural or bounds guard fails.
  """
  has_pldm, pldm_hdr_size, apfw_metadata, payload = locate_apfw_payload(
      bios_bytes
  )
  image_entries = parse_apfw_image_table(apfw_metadata, payload)

  boot_chain_entry = image_entries[APFW_BOOT_CHAIN_INDEX]
  boot_chain = payload[
      boot_chain_entry.offset : boot_chain_entry.offset + boot_chain_entry.size
  ]
  signed_bct_entry = image_entries[APFW_SIGNED_BR_BCT_INDEX]
  signed_bct_slot = payload[
      signed_bct_entry.offset : signed_bct_entry.offset + signed_bct_entry.size
  ]
  signed_bct = parse_signed_br_bct(signed_bct_slot)

  bch_components = parse_bch_components(boot_chain)
  mbct = _require_bch_payload(boot_chain, bch_components, "MBCT")
  mem0 = _require_bch_payload(boot_chain, bch_components, "MEM0")
  mem1 = _require_bch_payload(boot_chain, bch_components, "MEM1")
  mb2b = _require_bch_payload(boot_chain, bch_components, "MB2B")
  bpmd = _require_bch_payload(boot_chain, bch_components, "BPMD")
  cpbl = _require_bch_payload(boot_chain, bch_components, "CPBL")
  bl31_fip = _require_bch_payload(boot_chain, bch_components, "BL31")
  bl32_fip = _require_bch_payload(boot_chain, bch_components, "BL32")
  secp_fip = _require_bch_payload(boot_chain, bch_components, "SECP")

  bl31_entries = parse_fip_entries(bl31_fip)
  soc_fw = _require_fip_payload(
      bl31_fip, bl31_entries, FIP_UUID_BL31, "soc-fw.bin"
  )
  soc_fw_config = _require_fip_payload(
      bl31_fip, bl31_entries, FIP_UUID_SOC_FW_CONFIG, "soc-fw-config.bin"
  )

  bl32_entries = parse_fip_entries(bl32_fip)
  tos_fw = _require_fip_payload(
      bl32_fip, bl32_entries, FIP_UUID_BL32, "tos-fw.bin"
  )
  tos_fw_config = _require_fip_payload(
      bl32_fip, bl32_entries, FIP_UUID_TOS_FW_CONFIG, "tos-fw-config.bin"
  )

  secure_partitions, spsd_hex = extract_secure_partitions(
      tos_fw_config, secp_fip, exclude_mods=exclude_mods
  )

  bpmd_digest = _sha384_bytes(bpmd)
  mem0_digest = _sha384_bytes(mem0)
  mem1_digest = _sha384_bytes(mem1)

  raw_components: list[ComponentDetail] = [
      ComponentDetail("tos-fw.bin", "BL32", len(tos_fw), _sha384_hex(tos_fw)),
      ComponentDetail(
          "tos-fw-config.bin",
          "HAFD",
          len(tos_fw_config),
          _sha384_hex(tos_fw_config),
      ),
      ComponentDetail("soc-fw.bin", "BL31", len(soc_fw), _sha384_hex(soc_fw)),
      ComponentDetail(
          "soc-fw-config.bin",
          "ATFD",
          len(soc_fw_config),
          _sha384_hex(soc_fw_config),
      ),
      ComponentDetail(
          "th500-bpmp-pg548-c00-ecc.dtb", "BPMD", len(bpmd), bpmd_digest.hex()
      ),
      ComponentDetail(
          "sha384_bpmd_hash", "SBCT", len(bpmd_digest), _sha384_hex(bpmd_digest)
      ),
      ComponentDetail(
          "mb2_th500_with_mb2_cold_boot_bct_MB2.bin",
          "MB2B",
          len(mb2b),
          _sha384_hex(mb2b),
      ),
      ComponentDetail(
          "tegra500-membct-2skt-pg548-0200-c00-ecc_cpp_1.bct",
          "MEM0",
          len(mem0),
          mem0_digest.hex(),
      ),
      ComponentDetail(
          "sha384_mem0_hash", "SBCT", len(mem0_digest), _sha384_hex(mem0_digest)
      ),
      ComponentDetail(
          "tegra500-membct-2skt-pg548-0200-c00-ecc_cpp_2.bct",
          "MEM1",
          len(mem1),
          mem1_digest.hex(),
      ),
      ComponentDetail(
          "sha384_mem1_hash", "SBCT", len(mem1_digest), _sha384_hex(mem1_digest)
      ),
      ComponentDetail(
          "br_bct_BR_sect_signed.bct",
          "BCTB",
          len(signed_bct),
          _sha384_hex(signed_bct),
      ),
      ComponentDetail("03_MBCT_0.bin", "MBCT", len(mbct), _sha384_hex(mbct)),
      ComponentDetail(
          "uefi_server_with_dtb.bin", "CPBL", len(cpbl), _sha384_hex(cpbl)
      ),
      ComponentDetail("spsd", "SPSD", len(secure_partitions) * 96, spsd_hex),
  ]

  for sp in secure_partitions:
    if sp.canonical_name == _OPTIONAL_MANIFEST_SP_NAME:
      raw_components.extend((
          ComponentDetail(
              f"{_OPTIONAL_MANIFEST_SP_NAME}.bin",
              "SPSD",
              sp.image_size_bytes,
              sp.image_sha384,
          ),
          ComponentDetail(
              f"{_OPTIONAL_MANIFEST_SP_NAME}.dtb",
              "SPSD",
              sp.manifest_size_bytes,
              sp.manifest_sha384,
          ),
      ))
      break

  dynamic_manifest = types.MappingProxyType(
      {detail.name: detail.sha384 for detail in raw_components}
  )
  component_map = types.MappingProxyType(
      {detail.name: detail for detail in raw_components}
  )

  source_info = SourceInfo(
      source_type=source_type,
      path=source_path,
      size_bytes=len(bios_bytes),
      sha256=hashlib.sha256(bios_bytes).hexdigest(),
      has_pldm_header=has_pldm,
      pldm_header_size=pldm_hdr_size,
  )
  return GraceBiosMeasurements(
      platform="NVIDIA Grace",
      guards_passed=True,
      source=source_info,
      dynamic_manifest=dynamic_manifest,
      components=component_map,
      secure_partitions=secure_partitions,
  )


def extract_measurements(
    target: str,
    *,
    exclude_mods: bool = False,
) -> GraceBiosMeasurements:
  """Reads a Grace BIOS binary from `target` (or `'-'`) and extracts hashes.

  Args:
    target: File path to the BIOS image, or `'-'` to read from stdin.
    exclude_mods: If True, excludes the `mods` Secure Partition from
      `secure_partitions` and the composite `spsd` digest.

  Returns:
    Extracted `GraceBiosMeasurements`.

  Raises:
    ExtractionGuardError: If the file cannot be read or any guard fails.
  """
  if target == "-":
    bios_bytes = sys.stdin.buffer.read()
    return extract_measurements_from_bytes(
        bios_bytes,
        source_path="<stdin>",
        source_type="stdin",
        exclude_mods=exclude_mods,
    )
  try:
    with open(target, "rb") as f:
      bios_bytes = f.read()
  except OSError as err:
    raise ExtractionGuardError(
        f"Failed to read BIOS binary {target!r}: {err}"
    ) from err
  return extract_measurements_from_bytes(
      bios_bytes,
      source_path=target,
      source_type="file",
      exclude_mods=exclude_mods,
  )


def format_output(
    measurements: GraceBiosMeasurements, output_format: str
) -> str:
  """Serializes extracted measurements as `'json'` or `'manifest'` text.

  Args:
    measurements: Extracted `GraceBiosMeasurements` object.
    output_format: Either `'json'` or `'manifest'`.

  Returns:
    Formatted string ready for stdout or file output.

  Raises:
    ValueError: If `output_format` is not `'json'` or `'manifest'`.
  """
  if output_format == "json":
    return json.dumps(measurements.to_dict(), indent=2) + "\n"
  if output_format == "manifest":
    return measurements.format_manifest()
  raise ValueError(
      f"Unsupported output format {output_format!r}: "
      "expected 'json' or 'manifest'."
  )
