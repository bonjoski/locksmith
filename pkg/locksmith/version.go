package locksmith

import (
	"runtime"
	"runtime/debug"
	"strings"
)

const Version = "3.6.3"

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
	commit := Commit
	buildDate := BuildDate

	if bi, ok := debug.ReadBuildInfo(); ok && bi != nil {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				if (commit == "" || commit == "unknown") && s.Value != "" {
					commit = s.Value
				}
			case "vcs.time":
				if (buildDate == "" || buildDate == "unknown") && s.Value != "" {
					buildDate = s.Value
				}
			}
		}
	}

	sigInfo := InspectExecutableSignature("")
	return VersionInfo{
		Version:    ver,
		Commit:     commit,
		BuildDate:  buildDate,
		GoVersion:  runtime.Version(),
		Codesigned: sigInfo.Codesigned && sigInfo.ValidSignature,
	}
}
