# NVIDIA Grace BIOS Measurement Extractor

A standalone Python 3 tool and library for extracting SHA-384 Reference
Integrity Manifest (RIM) measurements directly from an NVIDIA Grace (TH500) BIOS
firmware binary (PLDM-wrapped `.bios` or unwrapped CEC1736 APFW image).

It uses only the Python 3 standard library (Python 3.11+) and requires no
external packages.

## Usage

Extract structured JSON measurements (including per-component sizes, DICE TCB
info types, and ordered ARM FF-A Secure Partition digests):

```bash
python3 extract_grace_bios_measurements_main.py --bios /path/to/bios.bin
```

You can also pass the BIOS image as a positional argument or read from stdin
with `-`:

```bash
python3 extract_grace_bios_measurements_main.py /path/to/bios.bin --quiet
cat /path/to/bios.bin | python3 extract_grace_bios_measurements_main.py - --quiet
```

Emit plain `<component>: <sha384>` manifest lines and optionally save to a file:

```bash
python3 extract_grace_bios_measurements_main.py \
  --bios /path/to/bios.bin \
  --format manifest \
  --out dynamic_manifest.txt
```

### Excluding the `mods` Secure Partition (`--exclude-mods`)

Some Grace BIOS configurations keep the `mods` Secure Partition packaged inside
the `SECP` FIP and listed in `tos-fw-config.bin`, while instructing MB2 to prune
`mods` at boot (for example when MODS is disabled in the BCT). In those
configurations, the runtime `spsd` composite digest covers only the active
Secure Partitions loaded by Hafnium.

Pass `--exclude-mods` to omit `mods` from `secure_partitions` and from the
composite `spsd` digest calculation:

```bash
python3 extract_grace_bios_measurements_main.py \
  --bios /path/to/bios.bin \
  --exclude-mods \
  --quiet
```

## Extracted Measurements

The tool parses the PLDM header (when present), CEC1736 APFW metadata table,
signed BootROM BCT (`BCTB`), 4 KiB-aligned `NVDA` Binary Component Headers
(BCH/SBCT), ARM Trusted Firmware FIP containers, Flattened Device Trees (FDT),
and ARM FF-A Secure Partition Packages (SPKG v1/v2) to produce 15 required
SHA-384 digests:

| Manifest Key | DICE TCB Type | Description |
| :--- | :--- | :--- |
| `tos-fw.bin` | `BL32` | Hafnium Secure Partition Manager (`BL32` FIP) |
| `tos-fw-config.bin` | `HAFD` | Hafnium configuration FDT (`BL32` FIP) |
| `soc-fw.bin` | `BL31` | ARM Trusted Firmware EL3 runtime (`BL31` FIP) |
| `soc-fw-config.bin` | `ATFD` | BL31 configuration FDT (`BL31` FIP) |
| `th500-bpmp-pg548-c00-ecc.dtb` | `BPMD` | BPMP device tree (first `BPMD` SBCT slot) |
| `sha384_bpmd_hash` | `SBCT` | `SHA-384(raw SHA-384 digest of BPMD)` |
| `mb2_th500_with_mb2_cold_boot_bct_MB2.bin` | `MB2B` | MB2 cold-boot bootloader |
| `tegra500-membct-2skt-pg548-0200-c00-ecc_cpp_1.bct` | `MEM0` | Socket 0 memory BCT (first `MEM0` SBCT slot) |
| `sha384_mem0_hash` | `SBCT` | `SHA-384(raw SHA-384 digest of MEM0)` |
| `tegra500-membct-2skt-pg548-0200-c00-ecc_cpp_2.bct` | `MEM1` | Socket 1 memory BCT (first `MEM1` SBCT slot) |
| `sha384_mem1_hash` | `SBCT` | `SHA-384(raw SHA-384 digest of MEM1)` |
| `br_bct_BR_sect_signed.bct` | `BCTB` | 8 KiB signed BootROM BCT |
| `03_MBCT_0.bin` | `MBCT` | MB1 BCT |
| `uefi_server_with_dtb.bin` | `CPBL` | UEFI firmware image |
| `spsd` | `SPSD` | `SHA-384(concat(SHA-384(img_i) \|\| SHA-384(pm_i)))` in Hafnium `/hypervisor/vm*` order |

When an optional `ftpm_optee` (or `optee` alias) Secure Partition is present,
`ftpm_optee.bin` and `ftpm_optee.dtb` are also emitted in `dynamic_manifest` and
`components`.

## Running Unit Tests

```bash
python3 -m unittest discover -s . -p '*_test.py' -v
```
