package locksmith

import (
	"runtime"
	"strings"

	kitbuildinfo "github.com/bonjoski/kit/buildinfo"
)

const Version = "3.7.0"

// Build provenance metadata injected at release build time via -ldflags,
// falling back to Go build info (VCS revision / time) when unset.
var (
	Commit    = "unknown"
	BuildDate = "unknown"
)

// VersionInfo is the structured provenance payload emitted by `locksmith version --json`.
type VersionInfo struct {
	Version    string `json:"version"`
	Commit     string `json:"commit"`
	BuildDate  string `json:"build_date"`
	GoVersion  string `json:"go_version"`
	Codesigned bool   `json:"codesigned"`
}

// GetVersionInfo returns version and build provenance metadata without triggering biometrics.
func GetVersionInfo(overrideVersion string) VersionInfo {
	ver := strings.TrimSpace(overrideVersion)
	if ver == "" {
		ver = Version
	}
	c := Commit
	if c == "unknown" {
		c = ""
	}
	d := BuildDate
	if d == "unknown" {
		d = ""
	}
	info := kitbuildinfo.Resolve("locksmith", ver, c, d)
	commit := info.Commit
	if commit == "" || commit == "none" {
		commit = "unknown"
	}
	buildDate := info.Date
	if buildDate == "" {
		buildDate = "unknown"
	}

	sigInfo := InspectExecutableSignature("")
	return VersionInfo{
		Version:    info.Version,
		Commit:     commit,
		BuildDate:  buildDate,
		GoVersion:  runtime.Version(),
		Codesigned: sigInfo.Codesigned && sigInfo.ValidSignature,
	}
}
