package bundlev1

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/platform-attestation/titan/titanheader"
)

// =============================================================================
// 1. Mock Bundle & Image Helpers
// =============================================================================

// createMockBundle creates mock Version 1 update bundle bytes with a TitanRegionDescriptor and two firmware headers.
// In real world scenarios, both images belong to the same chip generation (same magic),
// but Slot A and Slot B can have different version numbers (majorA != majorB) during rolling slot updates.
func createMockBundle(t *testing.T, descriptorOffset int64, magic uint32, majorA, majorB uint32) []byte {
	t.Helper()

	const appAOffset = 64
	const appBOffset = 1200

	desc := titanheader.TitanRegionDescriptor{
		DescriptorMagic:    titanheader.TitanHeaderMagic,
		DescriptorVersion:  1,
		AppFirmwareAOffset: appAOffset,
		AppFirmwareASize:   titanheader.SignedHeaderSize,
		AppFirmwareBOffset: appBOffset,
		AppFirmwareBSize:   titanheader.SignedHeaderSize,
	}

	var descBuf bytes.Buffer
	if err := binary.Write(&descBuf, binary.LittleEndian, &desc); err != nil {
		t.Fatalf("createMockBundle: failed to serialize descriptor: %v", err)
	}
	descBytes := descBuf.Bytes()

	// Prepare SignedHeader for image a (1024 bytes).
	hdrA := make([]byte, titanheader.SignedHeaderSize)
	binary.LittleEndian.PutUint32(hdrA[titanheader.MagicFieldOffset:titanheader.MagicFieldOffset+4], magic)
	binary.LittleEndian.PutUint32(hdrA[titanheader.MajorFieldOffset:titanheader.MajorFieldOffset+4], majorA)

	// Prepare SignedHeader for image b (1024 bytes).
	hdrB := make([]byte, titanheader.SignedHeaderSize)
	binary.LittleEndian.PutUint32(hdrB[titanheader.MagicFieldOffset:titanheader.MagicFieldOffset+4], magic)
	binary.LittleEndian.PutUint32(hdrB[titanheader.MajorFieldOffset:titanheader.MajorFieldOffset+4], majorB)

	totalSize := descriptorOffset + int64(len(descBytes)) + int64(desc.AppFirmwareBOffset) + titanheader.SignedHeaderSize
	bundle := make([]byte, totalSize)

	copy(bundle[descriptorOffset:], descBytes)
	copy(bundle[descriptorOffset+int64(desc.AppFirmwareAOffset):], hdrA)
	copy(bundle[descriptorOffset+int64(desc.AppFirmwareBOffset):], hdrB)

	return bundle
}

// =============================================================================
// 2. Bundle Version 1 Attestation Tests
// =============================================================================

// TestHashBundle_Success verifies that HashBundle successfully parses a clean, valid Version 1 update bundle with either Titan V1 or Titan V3 magic.
func TestHashBundle_Success(t *testing.T) {
	for _, tc := range []struct {
		name  string
		magic uint32
	}{
		{"TitanV1", TitanV1Magic},
		{"TitanV3", TitanV3Magic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const major = 123
			bundleBytes := createMockBundle(t, 0, tc.magic, major, major)
			reader := bytes.NewReader(bundleBytes)

			res, err := HashBundle(reader)
			if err != nil {
				t.Fatalf("HashBundle failed unexpectedly: %v", err)
			}

			// Verify image A and B match their identical inputs.
			if res.Major != major {
				t.Errorf("HashBundle returned wrong major: got %d, want %d", res.Major, major)
			}

			// Validate hash digest accuracy for image a
			hdrA := make([]byte, titanheader.SignedHeaderSize)
			binary.LittleEndian.PutUint32(hdrA[titanheader.MagicFieldOffset:titanheader.MagicFieldOffset+4], tc.magic)
			binary.LittleEndian.PutUint32(hdrA[titanheader.MajorFieldOffset:titanheader.MajorFieldOffset+4], major)
			expectedA := sha256.Sum256(hdrA)

			if !bytes.Equal(res.DigestA, expectedA[:]) {
				t.Errorf("HashBundle image A returned wrong digest:\ngot:  %x\nwant: %x", res.DigestA, expectedA)
			}

			// Validate hash digest accuracy for image b
			hdrB := make([]byte, titanheader.SignedHeaderSize)
			binary.LittleEndian.PutUint32(hdrB[titanheader.MagicFieldOffset:titanheader.MagicFieldOffset+4], tc.magic)
			binary.LittleEndian.PutUint32(hdrB[titanheader.MajorFieldOffset:titanheader.MajorFieldOffset+4], major)
			expectedB := sha256.Sum256(hdrB)

			if !bytes.Equal(res.DigestB, expectedB[:]) {
				t.Errorf("HashBundle image B returned wrong digest:\ngot:  %x\nwant: %x", res.DigestB, expectedB)
			}
		})
	}
}

// TestHashBundle_Offset12Prefix verifies scanning logic finds the bundle offset at 12 under both Titan V1 and Titan V3.
func TestHashBundle_Offset12Prefix(t *testing.T) {
	for _, tc := range []struct {
		name  string
		magic uint32
	}{
		{"TitanV1", TitanV1Magic},
		{"TitanV3", TitanV3Magic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const major = 555
			const targetOffset = 12
			bundleBytes := createMockBundle(t, targetOffset, tc.magic, major, major)
			reader := bytes.NewReader(bundleBytes)

			res, err := HashBundle(reader)
			if err != nil {
				t.Fatalf("HashBundle failed to scan when prefixed at 12: %v", err)
			}

			if res.Major != major {
				t.Errorf("HashBundle: wrong image A major version loaded from offset 12: got %d, want %d", res.Major, major)
			}
		})
	}
}

// TestHashSingleFirmware_Success parses a standalone Titan V1 or Titan V3 firmware copy header directly.
func TestHashSingleFirmware_Success(t *testing.T) {
	for _, tc := range []struct {
		name  string
		magic uint32
	}{
		{"TitanV1", TitanV1Magic},
		{"TitanV3", TitanV3Magic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const major = 123
			hdr := make([]byte, titanheader.SignedHeaderSize)
			binary.LittleEndian.PutUint32(hdr[titanheader.MagicFieldOffset:titanheader.MagicFieldOffset+4], tc.magic)
			binary.LittleEndian.PutUint32(hdr[titanheader.MajorFieldOffset:titanheader.MajorFieldOffset+4], major)
			expected := sha256.Sum256(hdr)

			reader := bytes.NewReader(hdr)
			digest, majorVer, err := HashSingleFirmware(reader)
			if err != nil {
				t.Fatalf("HashSingleFirmware failed unexpectedly: %v", err)
			}

			if majorVer != major {
				t.Errorf("HashSingleFirmware returned wrong major: got %d, want %d", majorVer, major)
			}
			if !bytes.Equal(digest, expected[:]) {
				t.Errorf("HashSingleFirmware returned wrong digest: got %x, want %x", digest, expected)
			}
		})
	}
}

// TestHashBundleFromFile_Success verifies path based extraction works under both Titan V1 and Titan V3.
func TestHashBundleFromFile_Success(t *testing.T) {
	for _, tc := range []struct {
		name  string
		magic uint32
	}{
		{"TitanV1", TitanV1Magic},
		{"TitanV3", TitanV3Magic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const major = 10
			bundleBytes := createMockBundle(t, 0, tc.magic, major, major)

			tmpDir := t.TempDir()
			path := filepath.Join(tmpDir, "bundle.bin")
			if err := os.WriteFile(path, bundleBytes, 0644); err != nil {
				t.Fatalf("Failed to write mock data to file: %v", err)
			}

			res, err := HashBundleFromFile(path)
			if err != nil {
				t.Fatalf("HashBundleFromFile failed: %v", err)
			}

			if res.Major != major {
				t.Errorf("HashBundleFromFile: wrong image A major version: got %d, want %d", res.Major, major)
			}
		})
	}
}

// TestHashBundle_InvalidMagic verifies that corrupt descriptors return expected errors instead of crashing.
func TestHashBundle_InvalidMagic(t *testing.T) {
	const badMagic = 0xBAAAAAAAAAD
	bundleBytes := createMockBundle(t, 0, 0xffffffff, 1, 1)
	binary.LittleEndian.PutUint64(bundleBytes[0:8], badMagic)

	reader := bytes.NewReader(bundleBytes)
	_, err := HashBundle(reader)
	if err == nil {
		t.Fatal("HashBundle succeeded, want error for corrupt magic")
	}
}

// TestHashSingleFirmware_InvalidMagic verifies bad header magic error returns.
func TestHashSingleFirmware_InvalidMagic(t *testing.T) {
	const badMagic = 0x12345678
	hdr := make([]byte, titanheader.SignedHeaderSize)
	binary.LittleEndian.PutUint32(hdr[titanheader.MagicFieldOffset:titanheader.MagicFieldOffset+4], badMagic)

	reader := bytes.NewReader(hdr)
	_, _, err := HashSingleFirmware(reader)
	if err == nil {
		t.Fatal("HashSingleFirmware succeeded, want error for corrupt magic")
	}
}
