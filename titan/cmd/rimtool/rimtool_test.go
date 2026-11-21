package rimtool

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/platform-attestation/titan/bundlev2"
	"github.com/google/platform-attestation/titan/descriptor"
	"github.com/google/platform-attestation/titan/titanheader"
)

// =============================================================================
// 1. Symmetrical Mock Data Builders
// =============================================================================

type mockBundleV1Opts struct {
	descriptorOffset int64
	magic            uint32
	majorA           uint32
	majorB           uint32
}

type mockBundleV1 struct {
	bundle  []byte
	digestA []byte
	digestB []byte
}

// createMockBundleV1 generates a valid in-memory V1 bundle stream with no V2 trailers.
func createMockBundleV1(t *testing.T, opts mockBundleV1Opts) mockBundleV1 {
	t.Helper()

	const (
		appAOffset  = 64
		appBOffset  = 1200
		markerIndex = 500
		markerA     = 0xAA
		markerB     = 0xBB
	)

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
		t.Fatalf("createMockBundleV1 failed to serialize descriptor: %v", err)
	}
	descBytes := descBuf.Bytes()

	hdrA := make([]byte, titanheader.SignedHeaderSize)
	binary.LittleEndian.PutUint32(hdrA[titanheader.MagicFieldOffset:titanheader.MagicFieldOffset+4], opts.magic)
	binary.LittleEndian.PutUint32(hdrA[titanheader.MajorFieldOffset:titanheader.MajorFieldOffset+4], opts.majorA)
	binary.LittleEndian.PutUint32(hdrA[titanheader.RWProductFamilyFieldOffset:titanheader.RWProductFamilyFieldOffset+4], titanheader.SignedHeaderPadding)
	hdrA[markerIndex] = markerA
	digestA := sha256.Sum256(hdrA)

	hdrB := make([]byte, titanheader.SignedHeaderSize)
	binary.LittleEndian.PutUint32(hdrB[titanheader.MagicFieldOffset:titanheader.MagicFieldOffset+4], opts.magic)
	binary.LittleEndian.PutUint32(hdrB[titanheader.MajorFieldOffset:titanheader.MajorFieldOffset+4], opts.majorB)
	binary.LittleEndian.PutUint32(hdrB[titanheader.RWProductFamilyFieldOffset:titanheader.RWProductFamilyFieldOffset+4], titanheader.SignedHeaderPadding)
	hdrB[markerIndex] = markerB
	digestB := sha256.Sum256(hdrB)

	totalSize := opts.descriptorOffset + int64(desc.AppFirmwareBOffset) + titanheader.SignedHeaderSize
	bundle := make([]byte, totalSize)
	copy(bundle[opts.descriptorOffset:], descBytes)
	copy(bundle[opts.descriptorOffset+int64(desc.AppFirmwareAOffset):], hdrA)
	copy(bundle[opts.descriptorOffset+int64(desc.AppFirmwareBOffset):], hdrB)

	return mockBundleV1{
		bundle:  bundle,
		digestA: digestA[:],
		digestB: digestB[:],
	}
}

type mockBundleV2Opts struct {
	descriptorOffset int64
	magic            uint32
	major            uint32
	config1A         uint32
	config1B         uint32
	familyA          uint32
	familyB          uint32
	corruptMetadata  bool
}

type mockBundleV2 struct {
	bundle    []byte
	v1DigestA []byte
	v1DigestB []byte
	v2Digest  []byte
}

// createMockBundleV2 generates an in-memory Titan bundle stream with V2 trailer pages.
func createMockBundleV2(t *testing.T, opts mockBundleV2Opts) mockBundleV2 {
	t.Helper()

	const testAlignedImageSize uint32 = 2048
	const (
		markerIndex = 500
		markerA     = 0xAA
		markerB     = 0xBB
	)

	desc := titanheader.TitanRegionDescriptor{
		DescriptorMagic:    titanheader.TitanHeaderMagic,
		DescriptorVersion:  1,
		AppFirmwareAOffset: 64,
		AppFirmwareASize:   testAlignedImageSize + 2048,
		AppFirmwareBOffset: 12000,
		AppFirmwareBSize:   testAlignedImageSize + 2048,
	}

	var descBuf bytes.Buffer
	if err := binary.Write(&descBuf, binary.LittleEndian, &desc); err != nil {
		t.Fatalf("createMockBundleV2 failed: %v", err)
	}
	descBytes := descBuf.Bytes()

	// Image A
	fwA := make([]byte, testAlignedImageSize)
	binary.LittleEndian.PutUint32(fwA[titanheader.MagicFieldOffset:titanheader.MagicFieldOffset+4], opts.magic)
	binary.LittleEndian.PutUint32(fwA[titanheader.ImageSizeFieldOffset:titanheader.ImageSizeFieldOffset+4], testAlignedImageSize)
	binary.LittleEndian.PutUint32(fwA[titanheader.MajorFieldOffset:titanheader.MajorFieldOffset+4], opts.major)
	binary.LittleEndian.PutUint32(fwA[titanheader.Config1FieldOffset:titanheader.Config1FieldOffset+4], opts.config1A)
	binary.LittleEndian.PutUint32(fwA[titanheader.RWProductFamilyFieldOffset:titanheader.RWProductFamilyFieldOffset+4], opts.familyA^titanheader.SignedHeaderPadding)
	fwA[markerIndex] = markerA
	v1HashA := sha256.Sum256(fwA[:titanheader.SignedHeaderSize])
	hashA := sha256.Sum256(fwA[titanheader.TagFieldOffset:])

	// Image B
	fwB := make([]byte, testAlignedImageSize)
	binary.LittleEndian.PutUint32(fwB[titanheader.MagicFieldOffset:titanheader.MagicFieldOffset+4], opts.magic)
	binary.LittleEndian.PutUint32(fwB[titanheader.ImageSizeFieldOffset:titanheader.ImageSizeFieldOffset+4], testAlignedImageSize)
	binary.LittleEndian.PutUint32(fwB[titanheader.MajorFieldOffset:titanheader.MajorFieldOffset+4], opts.major)
	binary.LittleEndian.PutUint32(fwB[titanheader.Config1FieldOffset:titanheader.Config1FieldOffset+4], opts.config1B)
	binary.LittleEndian.PutUint32(fwB[titanheader.RWProductFamilyFieldOffset:titanheader.RWProductFamilyFieldOffset+4], opts.familyB^titanheader.SignedHeaderPadding)
	fwB[markerIndex] = markerB
	v1HashB := sha256.Sum256(fwB[:titanheader.SignedHeaderSize])
	hashB := sha256.Sum256(fwB[titanheader.TagFieldOffset:])

	var metadata bundlev2.UnsignedMetadata
	metadata.Tag = bundlev2.UnsignedMetadataMagic // "ATST"
	metadata.WordLength = bundlev2.UnsignedMetadataWordLength
	if opts.corruptMetadata {
		metadata.RWAHash = [32]byte{0x11, 0x22}
		metadata.RWBHash = [32]byte{0x33, 0x44}
	} else {
		metadata.RWAHash = hashA
		metadata.RWBHash = hashB
	}

	var metaBuf bytes.Buffer
	if err := binary.Write(&metaBuf, binary.LittleEndian, &metadata); err != nil {
		t.Fatalf("createMockBundleV2 serialize failed: %v", err)
	}
	metaBytes := metaBuf.Bytes()

	trailerPage := make([]byte, 2048)
	copy(trailerPage[0:], metaBytes)

	totalSize := opts.descriptorOffset + int64(len(descBytes)) + int64(desc.AppFirmwareBOffset) + int64(desc.AppFirmwareBSize)
	bundle := make([]byte, totalSize)

	copy(bundle[opts.descriptorOffset:], descBytes)
	copy(bundle[opts.descriptorOffset+int64(desc.AppFirmwareAOffset):], fwA)
	copy(bundle[opts.descriptorOffset+int64(desc.AppFirmwareAOffset)+int64(testAlignedImageSize):], trailerPage)
	copy(bundle[opts.descriptorOffset+int64(desc.AppFirmwareBOffset):], fwB)
	copy(bundle[opts.descriptorOffset+int64(desc.AppFirmwareBOffset)+int64(testAlignedImageSize):], trailerPage)

	var concat [64]byte
	copy(concat[0:32], hashA[:])
	copy(concat[32:64], hashB[:])
	combined := sha256.Sum256(concat[:])

	return mockBundleV2{
		bundle:    bundle,
		v1DigestA: v1HashA[:],
		v1DigestB: v1HashB[:],
		v2Digest:  combined[:],
	}
}

// createMockDescriptor generates a valid BIOS/BMC descriptor structure.
func createMockDescriptor(t *testing.T) []byte {
	t.Helper()

	const alignmentOffset = 65536

	dp := descriptor.DescriptorParts{
		Descriptor: descriptor.ImageDescriptor{
			DescriptorMagic:    descriptor.DescriptorMagicLE,
			DescriptorMajor:    1,
			DescriptorMinor:    0,
			DescriptorOffset:   alignmentOffset,
			HashType:           descriptor.HashTypeSHA2_256,
			VerificationScheme: descriptor.VerificationSchemeSHA256,
			RegionCount:        1,
		},
		Regions: []descriptor.ImageRegion{
			{
				RegionOffset: 0,
				RegionSize:   1024,
			},
		},
	}
	copy(dp.Regions[0].RegionName[:], "test_region")

	var err error
	dp.Hash, err = descriptor.NewDescriptorHash(descriptor.HashTypeSHA2_256)
	if err != nil {
		t.Fatalf("createMockDescriptor: NewDescriptorHash failed: %v", err)
	}
	dp.Signature, err = descriptor.NewSignatureDigest(descriptor.VerificationSchemeSHA256)
	if err != nil {
		t.Fatalf("createMockDescriptor: NewSignatureDigest failed: %v", err)
	}

	size, err := dp.Descriptor.CalculateSize()
	if err != nil {
		t.Fatalf("createMockDescriptor: CalculateSize failed: %v", err)
	}
	dp.Descriptor.DescriptorAreaSize = uint32(size)

	var b bytes.Buffer
	b.Write(make([]byte, alignmentOffset)) // Pre-pad with 64KB of zeroes
	if _, err := dp.WriteDescriptorParts(&b); err != nil {
		t.Fatalf("Failed to build test descriptor: %v", err)
	}

	return b.Bytes()
}

// =============================================================================
// 2. Hermetic Unit Tests
// =============================================================================

// TestRunApp_TitanV2_Success checks CLI sniffing and formatting on a Titan V2 bundle.
func TestRunApp_TitanV2_Success(t *testing.T) {
	for _, tc := range []struct {
		name             string
		descriptorOffset int64
		magic            uint32
	}{
		{name: "TitanV1", magic: titanheader.TitanV1Magic},
		{name: "TitanV3", magic: titanheader.TitanV3Magic},
		{name: "Offset12Prefix", descriptorOffset: 12, magic: titanheader.TitanV3Magic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const major = 123
			mock := createMockBundleV2(t, mockBundleV2Opts{
				descriptorOffset: tc.descriptorOffset,
				magic:            tc.magic,
				major:            major,
				config1A:         titanheader.Config1AliasKeyMixRWHash,
				config1B:         titanheader.Config1AliasKeyMixRWHash,
			})

			path := filepath.Join(t.TempDir(), "titan_v2.bin")
			if err := os.WriteFile(path, mock.bundle, 0644); err != nil {
				t.Fatalf("Failed to write V2 mock file: %v", err)
			}

			var stdout, stderr bytes.Buffer
			args := []string{"rimtool", "generate-hash", "--path=" + path}

			if err := RunApp(args, &stdout, &stderr); err != nil {
				t.Fatalf("RunApp(%v) failed unexpectedly: %v | stderr: %s", args, err, stderr.String())
			}

			outStr := stdout.String()
			wantLines := []string{
				"Type:    Titan V2 Bundle",
				"Version: 123",
				"Digest:  " + hex.EncodeToString(mock.v2Digest),
			}
			for _, want := range wantLines {
				if !strings.Contains(outStr, want) {
					t.Errorf("RunApp(%v) stdout = %q, want substring %q", args, outStr, want)
				}
			}
		})
	}
}

// TestRunApp_TitanV1_Success checks CLI sniffing and dual-digest formatting on a Titan V1 bundle.
func TestRunApp_TitanV1_Success(t *testing.T) {
	for _, tc := range []struct {
		name             string
		descriptorOffset int64
		magic            uint32
	}{
		{name: "TitanV1", magic: titanheader.TitanV1Magic},
		{name: "TitanV3", magic: titanheader.TitanV3Magic},
		{name: "Offset12Prefix", descriptorOffset: 12, magic: titanheader.TitanV3Magic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const major = 123
			mock := createMockBundleV1(t, mockBundleV1Opts{
				descriptorOffset: tc.descriptorOffset,
				magic:            tc.magic,
				majorA:           major,
				majorB:           major,
			})

			path := filepath.Join(t.TempDir(), "titan_v1.bin")
			if err := os.WriteFile(path, mock.bundle, 0644); err != nil {
				t.Fatalf("Failed to write V1 mock file: %v", err)
			}

			var stdout, stderr bytes.Buffer
			args := []string{"rimtool", "generate-hash", "--path=" + path}

			if err := RunApp(args, &stdout, &stderr); err != nil {
				t.Fatalf("RunApp(%v) failed unexpectedly: %v | stderr: %s", args, err, stderr.String())
			}

			outStr := stdout.String()
			wantLines := []string{
				"Type:     Titan V1 Bundle",
				"Version:  123",
				"Digest A: " + hex.EncodeToString(mock.digestA),
				"Digest B: " + hex.EncodeToString(mock.digestB),
			}
			for _, want := range wantLines {
				if !strings.Contains(outStr, want) {
					t.Errorf("RunApp(%v) stdout = %q, want substring %q", args, outStr, want)
				}
			}
		})
	}
}

// TestRunApp_TitanV1_HSMExclusion verifies that HSM product family images route to Titan V1
// even when config1 bit 15 is set.
func TestRunApp_TitanV1_HSMExclusion(t *testing.T) {
	const major = 456
	mock := createMockBundleV2(t, mockBundleV2Opts{
		magic:    titanheader.TitanV3Magic,
		major:    major,
		config1A: titanheader.Config1AliasKeyMixRWHash,
		config1B: titanheader.Config1AliasKeyMixRWHash,
		familyA:  titanheader.TitanV3HSMProductFamily,
		familyB:  titanheader.TitanV3HSMProductFamily,
	})

	path := filepath.Join(t.TempDir(), "titan_hsm.bin")
	if err := os.WriteFile(path, mock.bundle, 0644); err != nil {
		t.Fatalf("Failed to write HSM mock file: %v", err)
	}

	var stdout, stderr bytes.Buffer
	args := []string{"rimtool", "generate-hash", "--path=" + path}

	if err := RunApp(args, &stdout, &stderr); err != nil {
		t.Fatalf("RunApp(%v) failed unexpectedly: %v | stderr: %s", args, err, stderr.String())
	}

	outStr := stdout.String()
	wantLines := []string{
		"Type:     Titan V1 Bundle",
		"Version:  456",
		"Digest A: " + hex.EncodeToString(mock.v1DigestA),
		"Digest B: " + hex.EncodeToString(mock.v1DigestB),
	}
	for _, want := range wantLines {
		if !strings.Contains(outStr, want) {
			t.Errorf("RunApp(%v) stdout = %q, want substring %q", args, outStr, want)
		}
	}
}

// TestRunApp_Descriptor_Success checks CLI sniffing and formatting on a BIOS/BMC descriptor.
func TestRunApp_Descriptor_Success(t *testing.T) {
	descBytes := createMockDescriptor(t)

	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "descriptor.bin")
	if err := os.WriteFile(path, descBytes, 0644); err != nil {
		t.Fatalf("Failed to write descriptor mock file: %v", err)
	}

	var stdout, stderr bytes.Buffer
	args := []string{"rimtool", "generate-hash", "--path=" + path}

	if err := RunApp(args, &stdout, &stderr); err != nil {
		t.Fatalf("RunApp failed unexpectedly: %v | stderr: %s", err, stderr.String())
	}

	outStr := stdout.String()
	if !strings.Contains(outStr, "Image Descriptor") {
		t.Errorf("Unexpected stdout: got %q, want substring 'Image Descriptor'", outStr)
	}
	if !strings.Contains(outStr, "Hash:    SHA2_256") {
		t.Errorf("Unexpected stdout: got %q, want substring 'Hash:    SHA2_256'", outStr)
	}
}

// TestRunApp_GenerateHashErrors checks error handling for corrupt, mismatched, truncated, and unrecognized inputs.
func TestRunApp_GenerateHashErrors(t *testing.T) {
	validV1 := createMockBundleV1(t, mockBundleV1Opts{
		magic:  titanheader.TitanV3Magic,
		majorA: 123,
		majorB: 123,
	}).bundle

	for _, tc := range []struct {
		name    string
		data    []byte
		wantErr string
	}{
		{
			name: "TitanV2_CorruptTrailer",
			data: createMockBundleV2(t, mockBundleV2Opts{
				magic:           titanheader.TitanV3Magic,
				major:           123,
				config1A:        titanheader.Config1AliasKeyMixRWHash,
				config1B:        titanheader.Config1AliasKeyMixRWHash,
				corruptMetadata: true,
			}).bundle,
			wantErr: "failed to hash Titan V2 bundle",
		},
		{
			name: "TitanV1_VersionMismatch",
			data: createMockBundleV1(t, mockBundleV1Opts{
				magic:  titanheader.TitanV3Magic,
				majorA: 100,
				majorB: 200,
			}).bundle,
			wantErr: "failed to hash Titan V1 bundle",
		},
		{
			name: "Titan_Config1Mismatch",
			data: createMockBundleV2(t, mockBundleV2Opts{
				magic:    titanheader.TitanV3Magic,
				major:    123,
				config1A: titanheader.Config1AliasKeyMixRWHash,
				config1B: 0,
			}).bundle,
			wantErr: "mismatched Bundle V2 mode",
		},
		{
			name: "Titan_InvalidHeaderMagic",
			data: createMockBundleV1(t, mockBundleV1Opts{
				magic:  0x12345678,
				majorA: 123,
				majorB: 123,
			}).bundle,
			wantErr: "failed to determine Titan bundle version",
		},
		{
			name:    "Titan_TruncatedBundle",
			data:    validV1[:128],
			wantErr: "failed to determine Titan bundle version",
		},
		{
			name:    "UnrecognizedFormat",
			data:    []byte("not a valid firmware image"),
			wantErr: "failed both Titan and BIOS/BMC audits",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "input.bin")
			if err := os.WriteFile(path, tc.data, 0644); err != nil {
				t.Fatalf("Failed to write test file: %v", err)
			}

			var stdout, stderr bytes.Buffer
			args := []string{"rimtool", "generate-hash", "--path=" + path}

			err := RunApp(args, &stdout, &stderr)
			if err == nil {
				t.Fatalf("RunApp(%v) succeeded, want error containing %q; stdout: %s", args, tc.wantErr, stdout.String())
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("RunApp(%v) error = %q, want substring %q", args, err.Error(), tc.wantErr)
			}
		})
	}
}

// TestRunApp_MissingSubcommand checks error status when no subcommand is provided.
func TestRunApp_MissingSubcommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	args := []string{"rimtool"}

	err := RunApp(args, &stdout, &stderr)
	if err == nil {
		t.Fatal("RunApp succeeded, want error for missing subcommand")
	}
	if !strings.Contains(stderr.String(), "Usage: rimtool <command>") {
		t.Errorf("RunApp(%v) stderr = %q, want usage instructions", args, stderr.String())
	}
}

// TestRunApp_MissingPath checks error status when path is omitted.
func TestRunApp_MissingPath(t *testing.T) {
	var stdout, stderr bytes.Buffer
	args := []string{"rimtool", "generate-hash"}

	err := RunApp(args, &stdout, &stderr)
	if err == nil {
		t.Fatal("RunApp succeeded, want error for missing --path flag")
	}
	if !strings.Contains(stderr.String(), "Path to the target firmware binary") {
		t.Errorf("RunApp() stderr = %q, want flag usage instructions", stderr.String())
	}
}

// TestRunApp_InvalidFile checks file load failure outcomes.
func TestRunApp_InvalidFile(t *testing.T) {
	var stdout, stderr bytes.Buffer
	args := []string{"rimtool", "generate-hash", "--path=non_existent.bin"}

	err := RunApp(args, &stdout, &stderr)
	if err == nil {
		t.Fatal("RunApp succeeded, want error for invalid path")
	}

	errStr := err.Error()
	if !strings.Contains(errStr, "no such file or directory") {
		t.Errorf("Unexpected error logs: got %q, want substring 'no such file or directory'", errStr)
	}
}

// TestRunApp_UnknownCommand checks CLI routing rejection.
func TestRunApp_UnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	args := []string{"rimtool", "invalid-subcommand"}

	err := RunApp(args, &stdout, &stderr)
	if err == nil {
		t.Fatal("RunApp succeeded, want error for invalid subcommand")
	}
	if !strings.Contains(stderr.String(), "Usage: rimtool <command>") {
		t.Errorf("RunApp() stderr = %q, want subcommand help instructions", stderr.String())
	}
}
