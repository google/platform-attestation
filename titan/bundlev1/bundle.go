// Package bundlev1 provides access to Bundle Version 1 update bundle structures and logic.
package bundlev1

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"

	"github.com/google/platform-attestation/titan/titanheader"
)

// Titan SignedHeader magic values.
// Note: we jump from Titan V1 to V3, skipping V2 (0xfffffffe), as V2 never made it into
// production datacenters.
const (
	TitanV1Magic = 0xffffffff
	TitanV3Magic = 0xfffffffd
)

// TitanImageMetadata holds the digests and shared version of a parsed Version 1 update bundle.
type TitanImageMetadata struct {
	DigestA []byte
	DigestB []byte
	Major   uint32
}

// HashSingleFirmware parses a firmware image stream, validates its SignedHeader, and returns its digest and version.
func HashSingleFirmware(r io.Reader) ([]byte, uint32, error) {
	var header [titanheader.SignedHeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, 0, fmt.Errorf("HashSingleFirmware failed to read SignedHeader: %w", err)
	}

	magic := binary.LittleEndian.Uint32(header[titanheader.MagicFieldOffset : titanheader.MagicFieldOffset+4])
	// Accept Titan V1 or Titan V3 SignedHeader magic values.
	if magic != TitanV1Magic && magic != TitanV3Magic {
		return nil, 0, fmt.Errorf("HashSingleFirmware failed: invalid SignedHeader magic 0x%x", magic)
	}

	major := binary.LittleEndian.Uint32(header[titanheader.MajorFieldOffset : titanheader.MajorFieldOffset+4])
	sum := sha256.Sum256(header[:])

	return sum[:], major, nil
}

// HashBundle parses a full Version 1 update bundle stream and returns the header hashes.
func HashBundle(r io.ReadSeeker) (*TitanImageMetadata, error) {
	offset, err := titanheader.ScanHeader(r)
	if err != nil {
		return nil, fmt.Errorf("HashBundle failed: %w", err)
	}

	if _, err := r.Seek(offset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("HashBundle failed to seek to descriptor: %w", err)
	}

	var desc titanheader.TitanRegionDescriptor
	if err := binary.Read(r, binary.LittleEndian, &desc); err != nil {
		return nil, fmt.Errorf("HashBundle failed to read RegionDescriptor: %w", err)
	}

	if desc.DescriptorMagic != titanheader.TitanHeaderMagic {
		return nil, fmt.Errorf("HashBundle failed: unexpected descriptor magic 0x%x", desc.DescriptorMagic)
	}

	// Seek App Firmware A and hash it.
	firmwareAOffset := offset + int64(desc.AppFirmwareAOffset)
	if _, err := r.Seek(firmwareAOffset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("HashBundle failed to seek to App Firmware A: %w", err)
	}
	digestA, majorA, err := HashSingleFirmware(r)
	if err != nil {
		return nil, fmt.Errorf("HashBundle: image A failed: %w", err)
	}

	// Seek App Firmware B and hash it.
	firmwareBOffset := offset + int64(desc.AppFirmwareBOffset)
	if _, err := r.Seek(firmwareBOffset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("HashBundle failed to seek to App Firmware B: %w", err)
	}
	digestB, majorB, err := HashSingleFirmware(r)
	if err != nil {
		return nil, fmt.Errorf("HashBundle: image B failed: %w", err)
	}

	if majorA != majorB {
		return nil, fmt.Errorf("HashBundle failed: firmware image A major version (%d) does not match image B major version (%d)", majorA, majorB)
	}

	return &TitanImageMetadata{
		DigestA: digestA,
		DigestB: digestB,
		Major:   majorA,
	}, nil
}

// HashBundleFromFile parses a full Version 1 update bundle file path and returns the parsed metadata.
func HashBundleFromFile(path string) (*TitanImageMetadata, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("HashBundleFromFile failed to open file: %w", err)
	}
	defer f.Close()

	return HashBundle(f)
}
