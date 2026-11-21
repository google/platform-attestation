package titanheader

import (
	"bytes"
	"encoding/binary"
	"testing"
)

type mockBundleOpts struct {
	descriptorOffset int64
	magicA           uint32
	magicB           uint32
	config1A         uint32
	config1B         uint32
	familyA          uint32
	familyB          uint32
}

func createMockHeaderBundle(t *testing.T, opts mockBundleOpts) []byte {
	t.Helper()

	const (
		appAOffset uint32 = 64
		appBOffset uint32 = 1200
	)

	desc := TitanRegionDescriptor{
		DescriptorMagic:    TitanHeaderMagic,
		DescriptorVersion:  1,
		AppFirmwareAOffset: appAOffset,
		AppFirmwareASize:   SignedHeaderSize,
		AppFirmwareBOffset: appBOffset,
		AppFirmwareBSize:   SignedHeaderSize,
	}

	var descBuf bytes.Buffer
	if err := binary.Write(&descBuf, binary.LittleEndian, &desc); err != nil {
		t.Fatalf("binary.Write(desc) failed: %v", err)
	}

	hdrA := make([]byte, SignedHeaderSize)
	binary.LittleEndian.PutUint32(hdrA[MagicFieldOffset:MagicFieldOffset+4], opts.magicA)
	binary.LittleEndian.PutUint32(hdrA[Config1FieldOffset:Config1FieldOffset+4], opts.config1A)
	binary.LittleEndian.PutUint32(hdrA[RWProductFamilyFieldOffset:RWProductFamilyFieldOffset+4], opts.familyA^SignedHeaderPadding)

	hdrB := make([]byte, SignedHeaderSize)
	binary.LittleEndian.PutUint32(hdrB[MagicFieldOffset:MagicFieldOffset+4], opts.magicB)
	binary.LittleEndian.PutUint32(hdrB[Config1FieldOffset:Config1FieldOffset+4], opts.config1B)
	binary.LittleEndian.PutUint32(hdrB[RWProductFamilyFieldOffset:RWProductFamilyFieldOffset+4], opts.familyB^SignedHeaderPadding)

	totalSize := opts.descriptorOffset + int64(appBOffset) + SignedHeaderSize
	bundle := make([]byte, totalSize)
	copy(bundle[opts.descriptorOffset:], descBuf.Bytes())
	copy(bundle[opts.descriptorOffset+int64(appAOffset):], hdrA)
	copy(bundle[opts.descriptorOffset+int64(appBOffset):], hdrB)
	return bundle
}

func TestScanHeader(t *testing.T) {
	offset0 := make([]byte, 32)
	binary.LittleEndian.PutUint64(offset0[0:8], TitanHeaderMagic)

	offset12 := make([]byte, 32)
	binary.LittleEndian.PutUint64(offset12[12:20], TitanHeaderMagic)

	for _, tc := range []struct {
		name       string
		data       []byte
		wantOffset int64
		wantErr    bool
	}{
		{
			name:       "Offset0",
			data:       offset0,
			wantOffset: 0,
		},
		{
			name:       "Offset12",
			data:       offset12,
			wantOffset: 12,
		},
		{
			name:    "InvalidMagic",
			data:    make([]byte, 32),
			wantErr: true,
		},
		{
			name:    "Truncated",
			data:    []byte{0x01, 0x02, 0x03},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ScanHeader(bytes.NewReader(tc.data))
			if tc.wantErr {
				if err == nil {
					t.Errorf("ScanHeader() = %d, nil; want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ScanHeader() unexpected error: %v", err)
			}
			if got != tc.wantOffset {
				t.Errorf("ScanHeader() = %d, want %d", got, tc.wantOffset)
			}
		})
	}
}

func TestIsBundleV2(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts mockBundleOpts
		want bool
	}{
		{
			name: "V1_TitanV1Magic_Bit15Unset",
			opts: mockBundleOpts{
				magicA:   TitanV1Magic,
				magicB:   TitanV1Magic,
				config1A: 1 << 14,
				config1B: 1 << 14,
			},
			want: false,
		},
		{
			name: "V1_TitanV3Magic_Bit15Unset",
			opts: mockBundleOpts{
				magicA:   TitanV3Magic,
				magicB:   TitanV3Magic,
				config1A: 1 << 14,
				config1B: 1 << 14,
			},
			want: false,
		},
		{
			name: "V2_TitanV1Magic_Bit15Set",
			opts: mockBundleOpts{
				magicA:   TitanV1Magic,
				magicB:   TitanV1Magic,
				config1A: (1 << 14) | Config1AliasKeyMixRWHash,
				config1B: (1 << 14) | Config1AliasKeyMixRWHash,
			},
			want: true,
		},
		{
			name: "V2_TitanV3Magic_Bit15Set",
			opts: mockBundleOpts{
				magicA:   TitanV3Magic,
				magicB:   TitanV3Magic,
				config1A: (1 << 14) | Config1AliasKeyMixRWHash,
				config1B: (1 << 14) | Config1AliasKeyMixRWHash,
			},
			want: true,
		},
		{
			name: "V1_Offset12Prefix",
			opts: mockBundleOpts{
				descriptorOffset: 12,
				magicA:           TitanV3Magic,
				magicB:           TitanV3Magic,
			},
			want: false,
		},
		{
			name: "V2_Offset12Prefix",
			opts: mockBundleOpts{
				descriptorOffset: 12,
				magicA:           TitanV3Magic,
				magicB:           TitanV3Magic,
				config1A:         Config1AliasKeyMixRWHash,
				config1B:         Config1AliasKeyMixRWHash,
			},
			want: true,
		},
		{
			name: "V1_HSMProductFamilyExclusion",
			opts: mockBundleOpts{
				magicA:   TitanV3Magic,
				magicB:   TitanV3Magic,
				config1A: (1 << 14) | Config1AliasKeyMixRWHash,
				config1B: (1 << 14) | Config1AliasKeyMixRWHash,
				familyA:  TitanV3HSMProductFamily,
				familyB:  TitanV3HSMProductFamily,
			},
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle := createMockHeaderBundle(t, tc.opts)
			got, err := IsBundleV2(bytes.NewReader(bundle))
			if err != nil {
				t.Fatalf("IsBundleV2() unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("IsBundleV2() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIsBundleV2_Errors(t *testing.T) {
	validV2 := createMockHeaderBundle(t, mockBundleOpts{
		magicA:   TitanV3Magic,
		magicB:   TitanV3Magic,
		config1A: Config1AliasKeyMixRWHash,
		config1B: Config1AliasKeyMixRWHash,
	})

	for _, tc := range []struct {
		name   string
		bundle []byte
	}{
		{
			name:   "InvalidDescriptor",
			bundle: []byte("not a valid titan bundle"),
		},
		{
			name: "InvalidRWAMagic",
			bundle: createMockHeaderBundle(t, mockBundleOpts{
				magicA:   0x12345678,
				magicB:   TitanV3Magic,
				config1A: Config1AliasKeyMixRWHash,
				config1B: Config1AliasKeyMixRWHash,
			}),
		},
		{
			name: "InvalidRWBMagic",
			bundle: createMockHeaderBundle(t, mockBundleOpts{
				magicA:   TitanV3Magic,
				magicB:   0x12345678,
				config1A: Config1AliasKeyMixRWHash,
				config1B: Config1AliasKeyMixRWHash,
			}),
		},
		{
			name:   "TruncatedRWA",
			bundle: validV2[:128],
		},
		{
			name:   "TruncatedRWB",
			bundle: validV2[:1300],
		},
		{
			name: "MismatchedConfig1BetweenSlots",
			bundle: createMockHeaderBundle(t, mockBundleOpts{
				magicA:   TitanV3Magic,
				magicB:   TitanV3Magic,
				config1A: Config1AliasKeyMixRWHash,
				config1B: 0,
			}),
		},
		{
			name: "MismatchedProductFamilyBetweenSlots",
			bundle: createMockHeaderBundle(t, mockBundleOpts{
				magicA:   TitanV3Magic,
				magicB:   TitanV3Magic,
				config1A: Config1AliasKeyMixRWHash,
				config1B: Config1AliasKeyMixRWHash,
				familyA:  TitanV3HSMProductFamily,
				familyB:  0,
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := IsBundleV2(bytes.NewReader(tc.bundle)); err == nil {
				t.Errorf("IsBundleV2() = %v, nil; want error", got)
			}
		})
	}
}
