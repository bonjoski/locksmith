//go:build darwin

package locksmith

import (
	"debug/macho"
	"encoding/binary"
	"io"
	"os"
	"runtime"
	"strings"
)

const (
	lcCodeSignature           = 0x1d
	csMagicEmbeddedSignature  = 0xfade0cc0
	csMagicCodeDirectory      = 0xfade0c02
	csMagicEmbeddedEntitle    = 0xfade7171
	csSlotCodeDirectory       = 0
	csSlotEntitlements        = 5
	csAdhocFlag               = 0x0002
	maxCodeSignatureBlobBytes = 16 << 20
)

// BinarySignatureInfo summarizes read-only Mach-O code signature and entitlement state.
type BinarySignatureInfo struct {
	Inspected               bool
	Codesigned              bool
	AdHoc                   bool
	HasKeychainEntitlements bool
	EntitlementsFound       bool
	Detail                  string
}

// InspectExecutableSignature inspects the running Mach-O binary's embedded LC_CODE_SIGNATURE
// blob purely in-process (read-only, zero subprocesses, zero Touch ID prompts).
func InspectExecutableSignature(exePath string) BinarySignatureInfo {
	if strings.TrimSpace(exePath) == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return BinarySignatureInfo{Detail: "unable to resolve executable path"}
		}
	}

	f, err := os.Open(exePath) // #nosec G304 -- inspects self executable or caller-supplied binary path read-only
	if err != nil {
		return BinarySignatureInfo{Detail: "unable to open executable"}
	}
	defer func() { _ = f.Close() }()

	mf, sliceOffset, err := openMachOForCurrentArch(f)
	if err != nil {
		return BinarySignatureInfo{Detail: "not a readable Mach-O executable"}
	}
	defer func() { _ = mf.Close() }()

	dataOff, dataSize, ok := findCodeSignatureCommand(mf)
	if !ok || dataSize == 0 || dataSize > maxCodeSignatureBlobBytes {
		return BinarySignatureInfo{
			Inspected:  true,
			Codesigned: false,
			Detail:     "Mach-O executable has no embedded LC_CODE_SIGNATURE",
		}
	}

	blob := make([]byte, dataSize)
	if _, err := f.ReadAt(blob, sliceOffset+int64(dataOff)); err != nil && err != io.EOF {
		return BinarySignatureInfo{
			Inspected: true,
			Detail:    "failed to read LC_CODE_SIGNATURE blob",
		}
	}

	return parseSuperBlob(blob)
}

func openMachOForCurrentArch(r io.ReaderAt) (*macho.File, int64, error) {
	if mf, err := macho.NewFile(r); err == nil {
		return mf, 0, nil
	}
	ff, err := macho.NewFatFile(r)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = ff.Close() }()

	wantCPU := macho.CpuArm64
	if runtime.GOARCH == "amd64" {
		wantCPU = macho.CpuAmd64
	}
	for _, arch := range ff.Arches {
		if arch.Cpu == wantCPU {
			mf, err := macho.NewFile(io.NewSectionReader(r, int64(arch.Offset), int64(arch.Size)))
			return mf, int64(arch.Offset), err
		}
	}
	if len(ff.Arches) > 0 {
		arch := ff.Arches[0]
		mf, err := macho.NewFile(io.NewSectionReader(r, int64(arch.Offset), int64(arch.Size)))
		return mf, int64(arch.Offset), err
	}
	return nil, 0, io.ErrUnexpectedEOF
}

func findCodeSignatureCommand(mf *macho.File) (dataOff uint32, dataSize uint32, ok bool) {
	for _, load := range mf.Loads {
		raw := load.Raw()
		if len(raw) < 16 {
			continue
		}
		cmd := mf.ByteOrder.Uint32(raw[0:4])
		if cmd == lcCodeSignature {
			return mf.ByteOrder.Uint32(raw[8:12]), mf.ByteOrder.Uint32(raw[12:16]), true
		}
	}
	return 0, 0, false
}

func applySuperBlobSlot(info *BinarySignatureInfo, blob []byte, slotType uint32, slotOff int) {
	if slotOff < 0 || slotOff+8 > len(blob) {
		return
	}
	slotMagic := binary.BigEndian.Uint32(blob[slotOff : slotOff+4])
	slotLen := int(binary.BigEndian.Uint32(blob[slotOff+4 : slotOff+8]))
	if slotLen < 8 || slotOff+slotLen > len(blob) {
		return
	}
	switch slotType {
	case csSlotCodeDirectory:
		if slotMagic == csMagicCodeDirectory {
			info.Codesigned = true
			if slotOff+16 <= len(blob) {
				info.AdHoc = (binary.BigEndian.Uint32(blob[slotOff+12:slotOff+16]) & csAdhocFlag) != 0
			}
		}
	case csSlotEntitlements:
		if slotMagic == csMagicEmbeddedEntitle {
			info.EntitlementsFound = true
			plist := string(blob[slotOff+8 : slotOff+slotLen])
			if strings.Contains(plist, "keychain-access-groups") || strings.Contains(plist, "com.apple.security.keychain") {
				info.HasKeychainEntitlements = true
			}
		}
	}
}

func describeSignatureInfo(info BinarySignatureInfo) string {
	if !info.Codesigned {
		return "Mach-O binary is unsigned"
	}
	if info.HasKeychainEntitlements {
		return "Mach-O binary is codesigned with keychain-access-groups entitlement"
	}
	if info.AdHoc {
		return "Mach-O binary is ad-hoc signed without keychain-access-groups entitlement"
	}
	return "Mach-O binary is codesigned without keychain-access-groups entitlement"
}

func parseSuperBlob(blob []byte) BinarySignatureInfo {
	info := BinarySignatureInfo{Inspected: true}
	if len(blob) < 12 {
		info.Detail = "truncated code signature SuperBlob"
		return info
	}
	if binary.BigEndian.Uint32(blob[0:4]) != csMagicEmbeddedSignature {
		info.Detail = "unexpected code signature SuperBlob magic"
		return info
	}
	count := binary.BigEndian.Uint32(blob[8:12])
	if count > 64 {
		count = 64
	}
	for i := uint32(0); i < count; i++ {
		idxOff := 12 + int(i)*8
		if idxOff+8 > len(blob) {
			break
		}
		slotType := binary.BigEndian.Uint32(blob[idxOff : idxOff+4])
		slotOff := int(binary.BigEndian.Uint32(blob[idxOff+4 : idxOff+8]))
		applySuperBlobSlot(&info, blob, slotType, slotOff)
	}
	info.Detail = describeSignatureInfo(info)
	return info
}
