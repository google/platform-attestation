// Package bundlev2 provides access to Bundle Version 2 update bundle structures and logic.
package bundlev2

import (
	"bytes"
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

// UnsignedMetadataConstants:
const (
	AlignmentSize              = 2048
	UnsignedMetadataMagic      = 0x54535441 // "ATST" in little-endian
	UnsignedMetadataWordLength = 16         // combined length of target hashes in 32-bit words (64 / 4)
)

// UnsignedMetadata represents the trailing ATST TLV record containing image hashes.
type UnsignedMetadata struct {
	Tag        uint32
	WordLength uint16
	Reserved   uint8
	Flags      uint8
	RWAHash    [32]byte
	RWBHash    [32]byte
}

// TitanImageMetadataV2 holds the unified digest and version of a parsed Bundle Version 2 update bundle.
type TitanImageMetadataV2 struct {
	Digest []byte
	Major  uint32
}

// HashSingleFirmwareV2 parses a Titan firmware stream, validates its metadata, and returns its digest and version.
func HashSingleFirmwareV2(r io.ReadSeeker, copyStart int64) ([]byte, uint32, error) {
	streamSize, err := r.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to determine stream size: %w", err)
	}
	if copyStart < 0 {
		return nil, 0, fmt.Errorf("invalid negative firmware copy offset %d", copyStart)
	}

	if _, err := r.Seek(copyStart, io.SeekStart); err != nil {
		return nil, 0, fmt.Errorf("failed to seek to SignedHeader: %w", err)
	}

	var header [titanheader.SignedHeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, 0, fmt.Errorf("failed to read SignedHeader: %w", err)
	}

	magic, err := readUint32(header[titanheader.MagicFieldOffset : titanheader.MagicFieldOffset+4])
	if err != nil {
		return nil, 0, err
	}
	// Accept Titan V1 or Titan V3 SignedHeader magic values.
	if magic != TitanV1Magic && magic != TitanV3Magic {
		return nil, 0, fmt.Errorf("invalid SignedHeader magic 0x%x", magic)
	}

	imageSize, err := readUint32(header[titanheader.ImageSizeFieldOffset : titanheader.ImageSizeFieldOffset+4])
	if err != nil {
		return nil, 0, err
	}
	if imageSize < titanheader.SignedHeaderSize {
		return nil, 0, fmt.Errorf("invalid SignedHeader image size %d: smaller than SignedHeader size %d", imageSize, titanheader.SignedHeaderSize)
	}
	if int64(imageSize) > streamSize-copyStart {
		return nil, 0, fmt.Errorf("invalid SignedHeader image size %d: exceeds remaining stream size %d", imageSize, streamSize-copyStart)
	}
	major, err := readUint32(header[titanheader.MajorFieldOffset : titanheader.MajorFieldOffset+4])
	if err != nil {
		return nil, 0, err
	}

	// Stream signed program body starting at tag field (offset 392) to imageSize.
	bodySize := int64(imageSize) - titanheader.TagFieldOffset
	if _, err := r.Seek(copyStart+titanheader.TagFieldOffset, io.SeekStart); err != nil {
		return nil, 0, fmt.Errorf("failed to seek to program body start: %w", err)
	}

	hasher := sha256.New()
	if _, err := io.CopyN(hasher, r, bodySize); err != nil {
		return nil, 0, fmt.Errorf("failed to read program body: %w", err)
	}
	calculatedHash := hasher.Sum(nil)

	// The UnsignedMetadata trailer lies at the next 2KB flash boundary (alignUp).
	alignedStart := alignUp(int64(imageSize), AlignmentSize)
	if _, err := r.Seek(copyStart+alignedStart, io.SeekStart); err != nil {
		return nil, 0, fmt.Errorf("failed to seek to unsigned metadata: %w", err)
	}

	var metadata UnsignedMetadata
	if err := binary.Read(r, binary.LittleEndian, &metadata); err != nil {
		return nil, 0, fmt.Errorf("failed to read UnsignedMetadata: %w", err)
	}

	// Validate the metadata header signature and length logic
	if metadata.Tag != UnsignedMetadataMagic {
		return nil, 0, fmt.Errorf("unexpected metadata magic 0x%x", metadata.Tag)
	}
	if metadata.WordLength != UnsignedMetadataWordLength {
		return nil, 0, fmt.Errorf("unexpected metadata structural length %d", metadata.WordLength)
	}
	if metadata.Reserved != 0 || metadata.Flags != 0 {
		return nil, 0, fmt.Errorf("unexpected metadata reserved (0x%x) or flags (0x%x)", metadata.Reserved, metadata.Flags)
	}

	// Verify calculatedHash matches either metadata.RWAHash or metadata.RWBHash (cross-copy attestation)
	matchA := bytes.Equal(calculatedHash, metadata.RWAHash[:])
	matchB := bytes.Equal(calculatedHash, metadata.RWBHash[:])
	if !matchA && !matchB {
		return nil, 0, fmt.Errorf("cryptographic verification failed: calculated hash %x does not match metadata RWAHash (%x) nor RWBHash (%x)", calculatedHash, metadata.RWAHash, metadata.RWBHash)
	}

	return calculatedHash, major, nil
}

// HashBundleV2 parses a Bundle Version 2 update bundle and returns its unified digest and version.
func HashBundleV2(r io.ReadSeeker) (*TitanImageMetadataV2, error) {
	offset, err := titanheader.ScanHeader(r)
	if err != nil {
		return nil, fmt.Errorf("HashBundleV2 failed: %w", err)
	}

	if _, err := r.Seek(offset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("HashBundleV2 failed to seek to descriptor: %w", err)
	}

	var desc titanheader.TitanRegionDescriptor
	if err := binary.Read(r, binary.LittleEndian, &desc); err != nil {
		return nil, fmt.Errorf("HashBundleV2 failed to read RegionDescriptor: %w", err)
	}

	if desc.DescriptorMagic != titanheader.TitanHeaderMagic {
		return nil, fmt.Errorf("HashBundleV2 failed: unexpected descriptor magic 0x%x", desc.DescriptorMagic)
	}

	// 1. Image A measurement and verification
	firmwareAOffset := offset + int64(desc.AppFirmwareAOffset)
	digestA, majorA, err := HashSingleFirmwareV2(r, firmwareAOffset)
	if err != nil {
		return nil, fmt.Errorf("HashBundleV2: image A failed: %w", err)
	}

	// 2. Image B measurement and verification
	firmwareBOffset := offset + int64(desc.AppFirmwareBOffset)
	digestB, majorB, err := HashSingleFirmwareV2(r, firmwareBOffset)
	if err != nil {
		return nil, fmt.Errorf("HashBundleV2: image B failed: %w", err)
	}

	// 3. Verify version symmetry across slots
	if majorA != majorB {
		return nil, fmt.Errorf("HashBundleV2 failed: firmware image A major version (%d) does not match image B major version (%d)", majorA, majorB)
	}

	// 4. Concatenate the two copy hashes and calculate the unified digest
	var concat [64]byte
	copy(concat[0:32], digestA)
	copy(concat[32:64], digestB)
	combined := sha256.Sum256(concat[:])

	return &TitanImageMetadataV2{
		Digest: combined[:],
		Major:  majorA,
	}, nil
}

// HashBundleV2FromFile parses an isolated Bundle Version 2 update bundle file path and returns its unified digest and version.
func HashBundleV2FromFile(path string) (*TitanImageMetadataV2, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("HashBundleV2FromFile failed to open file: %w", err)
	}
	defer f.Close()

	return HashBundleV2(f)
}

// alignUp rounds val up to the next multiple of align.
func alignUp(val int64, align int64) int64 {
	return (val + align - 1) & ^(align - 1)
}

// readUint32 decodes a uint32 from a slice, enforcing an exact length of 4 bytes to catch slice mutations.
func readUint32(b []byte) (uint32, error) {
	if len(b) != 4 {
		return 0, fmt.Errorf("invalid slice length %d for uint32 decode", len(b))
	}
	return binary.LittleEndian.Uint32(b), nil
}
