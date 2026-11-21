// Package titanheader provides shared parsed structures, offsets, and descriptor scanning for Titan libraries.
package titanheader

import (
	"encoding/binary"
	"fmt"
	"io"
)

// TitanHeaderMagic is the magic number identifying a Titan Region Descriptor.
const TitanHeaderMagic = 0x5f444e455641485f

// SignedHeaderSize is the exact size of the SignedHeader struct in bytes.
const SignedHeaderSize = 1024

// Titan SignedHeader magic values.
// Note: we jump from Titan V1 to V3, skipping V2 (0xfffffffe), as V2 never made it into
// production datacenters.
const (
	TitanV1Magic = 0xffffffff
	TitanV3Magic = 0xfffffffd
)

// SignedHeader Byte Offsets:
const (
	MagicFieldOffset           = 0
	TagFieldOffset             = 392
	ImageSizeFieldOffset       = 808
	MajorFieldOffset           = 864
	Config1FieldOffset         = 888
	RWProductFamilyFieldOffset = 992
)

// SignedHeader field constants used for Bundle V1/V2 format detection.
const (
	// SignedHeaderPadding is the XOR mask applied to certain SignedHeader fields such as rw_product_family_.
	SignedHeaderPadding = 0x33333333
	// Config1AliasKeyMixRWHash is the SignedHeader.config1 bit enabling Bundle V2 single-hash attestation.
	Config1AliasKeyMixRWHash = 1 << 15
	// TitanV3HSMProductFamily is the rw_product_family_ value for Titan V3 HSM images, which remain on Bundle V1.
	TitanV3HSMProductFamily = 30
)

// TitanRegionDescriptor maps the layout of the update bundle components.
type TitanRegionDescriptor struct {
	DescriptorMagic    uint64
	DescriptorVersion  uint8
	DeliveryMechanism  uint8
	Flags              uint16
	BootloaderAOffset  uint32
	BootloaderASize    uint32
	BootloaderBOffset  uint32
	BootloaderBSize    uint32
	AppFirmwareAOffset uint32
	AppFirmwareASize   uint32
	AppFirmwareBOffset uint32
	AppFirmwareBSize   uint32
	DataRegionOffset   uint32
	DataRegionSize     uint32
}

// ScanHeader scans the file stream to locate where the TitanRegionDescriptor begins.
// It checks offset 0 first, then offset 12 (to handle nested SPI file structures).
func ScanHeader(r io.ReadSeeker) (int64, error) {
	var magic uint64

	// 1. Check offset 0.
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return 0, fmt.Errorf("ScanHeader failed to seek to 0: %w", err)
	}
	if err := binary.Read(r, binary.LittleEndian, &magic); err == nil {
		if magic == TitanHeaderMagic {
			return 0, nil
		}
	}

	// 2. Check offset 12.
	if _, err := r.Seek(12, io.SeekStart); err != nil {
		return 0, fmt.Errorf("ScanHeader failed to seek to 12: %w", err)
	}
	if err := binary.Read(r, binary.LittleEndian, &magic); err == nil {
		if magic == TitanHeaderMagic {
			return 12, nil
		}
	}

	return 0, fmt.Errorf("no valid TitanRegionDescriptor found")
}

func rwRequestsBundleV2(r io.ReadSeeker, rwOffset int64) (bool, error) {
	if _, err := r.Seek(rwOffset, io.SeekStart); err != nil {
		return false, fmt.Errorf("seeking to SignedHeader at offset %d: %w", rwOffset, err)
	}
	var header [SignedHeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return false, fmt.Errorf("reading SignedHeader at offset %d: %w", rwOffset, err)
	}
	magic := binary.LittleEndian.Uint32(header[MagicFieldOffset : MagicFieldOffset+4])
	if magic != TitanV1Magic && magic != TitanV3Magic {
		return false, fmt.Errorf("invalid SignedHeader magic 0x%x", magic)
	}
	config1 := binary.LittleEndian.Uint32(header[Config1FieldOffset : Config1FieldOffset+4])
	rawFamily := binary.LittleEndian.Uint32(header[RWProductFamilyFieldOffset : RWProductFamilyFieldOffset+4])
	family := rawFamily ^ SignedHeaderPadding
	return (config1&Config1AliasKeyMixRWHash) != 0 && family != TitanV3HSMProductFamily, nil
}

// IsBundleV2 reports whether the Titan update bundle in r uses the Bundle V2 single-hash format.
func IsBundleV2(r io.ReadSeeker) (bool, error) {
	offset, err := ScanHeader(r)
	if err != nil {
		return false, fmt.Errorf("scanning Titan bundle header: %w", err)
	}
	if _, err := r.Seek(offset, io.SeekStart); err != nil {
		return false, fmt.Errorf("seeking to Titan region descriptor: %w", err)
	}
	var desc TitanRegionDescriptor
	if err := binary.Read(r, binary.LittleEndian, &desc); err != nil {
		return false, fmt.Errorf("reading Titan region descriptor: %w", err)
	}
	if desc.DescriptorMagic != TitanHeaderMagic {
		return false, fmt.Errorf("unexpected descriptor magic 0x%x", desc.DescriptorMagic)
	}
	isV2A, err := rwRequestsBundleV2(r, offset+int64(desc.AppFirmwareAOffset))
	if err != nil {
		return false, fmt.Errorf("checking RW_A header: %w", err)
	}
	isV2B, err := rwRequestsBundleV2(r, offset+int64(desc.AppFirmwareBOffset))
	if err != nil {
		return false, fmt.Errorf("checking RW_B header: %w", err)
	}
	if isV2A != isV2B {
		return false, fmt.Errorf("mismatched Bundle V2 mode between RW_A (%v) and RW_B (%v)", isV2A, isV2B)
	}
	return isV2A, nil
}
