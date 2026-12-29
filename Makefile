# Project variables
BINARY_NAME=locksmith
BUILD_DIR=bin
PROD_SIGN_ID="Developer ID Application: Benjamin Skolmoski"
# Auto-detect available signing identity, fallback to ad-hoc signing (-) if none found
DETECTED_SIGN_ID=$(shell security find-identity -v -p codesigning 2>/dev/null | grep -q $(PROD_SIGN_ID) && echo $(PROD_SIGN_ID) || (security find-identity -v -p codesigning 2>/dev/null | grep -E "Apple Development|Mac Developer" | head -n 1 | cut -d '"' -f 2 | xargs echo || echo "-"))
SIGN_ID?=$(DETECTED_SIGN_ID)
IDENTIFIER="io.github.bonjoski.locksmith"
GPG_KEY_ID=7BB5B44244E586B0
VERSION=$(shell grep "Version =" pkg/locksmith/version.go | cut -d '"' -f 2)

# Path configuration
GOPATH ?= $(HOME)/go
GOBIN ?= $(GOPATH)/bin
export PATH := $(GOBIN):$(PATH)

# Tool versions
GOLANGCI_LINT_VERSION=v2.16.0
GOVULNCHECK_VERSION=v1.1.4
GOSEC_VERSION=v2.22.11
GITLEAKS_VERSION=v8.24.2

# Go version compatibility check
GO_VERSION=$(shell go version | awk '{print $$3}' | sed 's/go//')
GO_MAJOR_MINOR=$(shell echo $(GO_VERSION) | cut -d. -f1-2)
RECOMMENDED_GO_VERSION=1.26

.PHONY: all build build-enclave-darwin build-enclave-darwin-all sign clean test lint govulncheck govulncheck-ci gosec gitleaks check fmt tidy vet help updates release-tag open-pr verify-actions-shas check-sandboxed test-sandboxed build-sandboxed argus-scan

# Default target
all: build sign

build-enclave-darwin: ## Compile CryptoKit Secure Enclave static bridge for current Go macOS target architecture
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		mkdir -p pkg/native/build; \
		GO_ARCH=$$(go env GOARCH); \
		if [ "$$GO_ARCH" = "arm64" ]; then \
			if [ ! -f pkg/native/build/liblocksmith_enclave_arm64.a ] || [ pkg/native/enclave_darwin.swift -nt pkg/native/build/liblocksmith_enclave_arm64.a ]; then \
				swiftc -S -parse-as-library -target arm64-apple-macos13.0 pkg/native/enclave_darwin.swift -o pkg/native/build/enclave_arm64.s && \
				clang -c -target arm64-apple-macos13.0 pkg/native/build/enclave_arm64.s -o pkg/native/build/enclave_arm64.o && \
				rm -f pkg/native/build/liblocksmith_enclave_arm64.a pkg/native/build/enclave_arm64.s && \
				ar rcs pkg/native/build/liblocksmith_enclave_arm64.a pkg/native/build/enclave_arm64.o && \
				rm -f pkg/native/build/enclave_arm64.o; \
			fi; \
		else \
			if [ ! -f pkg/native/build/liblocksmith_enclave_amd64.a ] || [ pkg/native/enclave_darwin.swift -nt pkg/native/build/liblocksmith_enclave_amd64.a ]; then \
				swiftc -S -parse-as-library -target x86_64-apple-macos13.0 pkg/native/enclave_darwin.swift -o pkg/native/build/enclave_amd64.s && \
				clang -c -target x86_64-apple-macos13.0 pkg/native/build/enclave_amd64.s -o pkg/native/build/enclave_amd64.o && \
				rm -f pkg/native/build/liblocksmith_enclave_amd64.a pkg/native/build/enclave_amd64.s && \
				ar rcs pkg/native/build/liblocksmith_enclave_amd64.a pkg/native/build/enclave_amd64.o && \
				rm -f pkg/native/build/enclave_amd64.o; \
			fi; \
		fi; \
	fi

build-enclave-darwin-all: ## Compile CryptoKit Secure Enclave static bridge for arm64 and amd64
	@mkdir -p pkg/native/build
	@swiftc -S -parse-as-library -target arm64-apple-macos13.0 pkg/native/enclave_darwin.swift -o pkg/native/build/enclave_arm64.s
	@clang -c -target arm64-apple-macos13.0 pkg/native/build/enclave_arm64.s -o pkg/native/build/enclave_arm64.o
	@rm -f pkg/native/build/liblocksmith_enclave_arm64.a pkg/native/build/enclave_arm64.s
	@ar rcs pkg/native/build/liblocksmith_enclave_arm64.a pkg/native/build/enclave_arm64.o
	@rm -f pkg/native/build/enclave_arm64.o
	@swiftc -S -parse-as-library -target x86_64-apple-macos13.0 pkg/native/enclave_darwin.swift -o pkg/native/build/enclave_amd64.s
	@clang -c -target x86_64-apple-macos13.0 pkg/native/build/enclave_amd64.s -o pkg/native/build/enclave_amd64.o
	@rm -f pkg/native/build/liblocksmith_enclave_amd64.a pkg/native/build/enclave_amd64.s
	@ar rcs pkg/native/build/liblocksmith_enclave_amd64.a pkg/native/build/enclave_amd64.o
	@rm -f pkg/native/build/enclave_amd64.o

## Build targets
build: build-enclave-darwin ## Compile the binary
	@echo "Building $(BINARY_NAME) v$(VERSION)..."
	@mkdir -p $(BUILD_DIR)
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		go build -tags "locksmith_admin locksmith_enclave" -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/locksmith && \
		go build -tags "locksmith_admin locksmith_enclave" -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/git-credential-locksmith ./cmd/git-credential-locksmith; \
	else \
		go build -tags locksmith_admin -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/locksmith && \
		go build -tags locksmith_admin -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/git-credential-locksmith ./cmd/git-credential-locksmith; \
	fi

sign: build ## Sign the binary with developer identity and hardened runtime
	@echo "Signing $(BINARY_NAME) with $(SIGN_ID)..."
	@codesign --force --options runtime --identifier $(IDENTIFIER) --sign "$(SIGN_ID)" $(BUILD_DIR)/$(BINARY_NAME)
	@codesign --force --options runtime --identifier $(IDENTIFIER).credential --sign "$(SIGN_ID)" $(BUILD_DIR)/git-credential-locksmith
	@codesign -dvvv $(BUILD_DIR)/$(BINARY_NAME)
	@codesign -dvvv $(BUILD_DIR)/git-credential-locksmith

release: build-enclave-darwin-all ## Build release binaries for multiple architectures
	@echo "Building release binaries for $(BINARY_NAME) v$(VERSION)..."
	@mkdir -p $(BUILD_DIR)
	@echo "Building for darwin/arm64..."
	@CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -tags "locksmith_admin locksmith_enclave" -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 ./cmd/locksmith
	@CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -tags "locksmith_admin locksmith_enclave" -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/git-credential-locksmith-darwin-arm64 ./cmd/git-credential-locksmith
	@CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -tags "locksmith_admin locksmith_enclave" -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/summon-locksmith-darwin-arm64 ./cmd/summon-locksmith
	@echo "Building for darwin/amd64..."
	@CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -tags "locksmith_admin locksmith_enclave" -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 ./cmd/locksmith
	@CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -tags "locksmith_admin locksmith_enclave" -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/git-credential-locksmith-darwin-amd64 ./cmd/git-credential-locksmith
	@CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -tags "locksmith_admin locksmith_enclave" -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/summon-locksmith-darwin-amd64 ./cmd/summon-locksmith
	@echo "Building for windows/amd64..."
	@cd cmd/locksmith && \
		go run github.com/tc-hib/go-winres@latest init > /dev/null && \
		cp ../../assets/icon.png winres/icon.png && \
		sips -z 256 256 winres/icon.png > /dev/null && \
		go run github.com/tc-hib/go-winres@latest make > /dev/null
	@CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags locksmith_admin -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/$(BINARY_NAME)-windows-amd64.exe ./cmd/locksmith
	@CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags locksmith_admin -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/git-credential-locksmith-windows-amd64.exe ./cmd/git-credential-locksmith
	@echo "Building for windows/arm64..."
	@CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -tags locksmith_admin -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/$(BINARY_NAME)-windows-arm64.exe ./cmd/locksmith
	@CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -tags locksmith_admin -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/git-credential-locksmith-windows-arm64.exe ./cmd/git-credential-locksmith
	@rm -rf cmd/locksmith/winres cmd/locksmith/rsrc_*.syso
	@echo "Building for linux/amd64..."
	@CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags locksmith_admin -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 ./cmd/locksmith
	@CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags locksmith_admin -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/git-credential-locksmith-linux-amd64 ./cmd/git-credential-locksmith
	@echo "Building for linux/arm64..."
	@CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags locksmith_admin -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm64 ./cmd/locksmith
	@CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags locksmith_admin -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/git-credential-locksmith-linux-arm64 ./cmd/git-credential-locksmith
	@echo "Building Cockpit desktop binaries..."
	@cd desktop && npm run build
	@if rustup target list --installed 2>/dev/null | grep -q "aarch64-apple-darwin"; then \
		cd desktop/src-tauri && cargo build --release --target aarch64-apple-darwin && \
		cp target/aarch64-apple-darwin/release/locksmith-desktop ../../$(BUILD_DIR)/locksmith-cockpit-darwin-arm64; \
	elif [ "$$(uname -m)" = "arm64" ]; then \
		cd desktop/src-tauri && cargo build --release && \
		cp target/release/locksmith-desktop ../../$(BUILD_DIR)/locksmith-cockpit-darwin-arm64; \
	fi
	@if rustup target list --installed 2>/dev/null | grep -q "x86_64-apple-darwin"; then \
		cd desktop/src-tauri && cargo build --release --target x86_64-apple-darwin && \
		cp target/x86_64-apple-darwin/release/locksmith-desktop ../../$(BUILD_DIR)/locksmith-cockpit-darwin-amd64; \
	elif [ "$$(uname -m)" = "x86_64" ]; then \
		cd desktop/src-tauri && cargo build --release && \
		cp target/release/locksmith-desktop ../../$(BUILD_DIR)/locksmith-cockpit-darwin-amd64; \
	fi
	@echo "Signing macOS binaries..."
	@codesign --force --options runtime --identifier $(IDENTIFIER) --sign "$(SIGN_ID)" $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64
	@codesign --force --options runtime --identifier $(IDENTIFIER) --sign "$(SIGN_ID)" $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64
	@codesign --force --options runtime --identifier $(IDENTIFIER).credential --sign "$(SIGN_ID)" $(BUILD_DIR)/git-credential-locksmith-darwin-arm64
	@codesign --force --options runtime --identifier $(IDENTIFIER).credential --sign "$(SIGN_ID)" $(BUILD_DIR)/git-credential-locksmith-darwin-amd64
	@codesign --force --options runtime --identifier $(IDENTIFIER).summon --sign "$(SIGN_ID)" $(BUILD_DIR)/summon-locksmith-darwin-arm64
	@codesign --force --options runtime --identifier $(IDENTIFIER).summon --sign "$(SIGN_ID)" $(BUILD_DIR)/summon-locksmith-darwin-amd64
	@if [ -f $(BUILD_DIR)/locksmith-cockpit-darwin-arm64 ]; then \
		codesign --force --options runtime --identifier $(IDENTIFIER).cockpit --sign "$(SIGN_ID)" $(BUILD_DIR)/locksmith-cockpit-darwin-arm64; \
	fi
	@if [ -f $(BUILD_DIR)/locksmith-cockpit-darwin-amd64 ]; then \
		codesign --force --options runtime --identifier $(IDENTIFIER).cockpit --sign "$(SIGN_ID)" $(BUILD_DIR)/locksmith-cockpit-darwin-amd64; \
	fi
	@echo "Packaging macOS App Bundles..."
	@./scripts/platform/macos/package_macos.sh assets/icon.png $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 $(BUILD_DIR)/Locksmith-darwin-arm64.app $(VERSION)
	@./scripts/platform/macos/package_macos.sh assets/icon.png $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 $(BUILD_DIR)/Locksmith-darwin-amd64.app $(VERSION)
	@./scripts/platform/macos/package_macos.sh assets/icon.png $(BUILD_DIR)/git-credential-locksmith-darwin-arm64 $(BUILD_DIR)/GitCredentialLocksmith-darwin-arm64.app $(VERSION)
	@./scripts/platform/macos/package_macos.sh assets/icon.png $(BUILD_DIR)/git-credential-locksmith-darwin-amd64 $(BUILD_DIR)/GitCredentialLocksmith-darwin-amd64.app $(VERSION)
	@./scripts/platform/macos/package_macos.sh assets/icon.png $(BUILD_DIR)/summon-locksmith-darwin-arm64 $(BUILD_DIR)/Summon-darwin-arm64.app $(VERSION)
	@./scripts/platform/macos/package_macos.sh assets/icon.png $(BUILD_DIR)/summon-locksmith-darwin-amd64 $(BUILD_DIR)/Summon-darwin-amd64.app $(VERSION)
	@if [ -f $(BUILD_DIR)/locksmith-cockpit-darwin-arm64 ]; then \
		./scripts/platform/macos/package_macos.sh assets/icon.png $(BUILD_DIR)/locksmith-cockpit-darwin-arm64 $(BUILD_DIR)/LocksmithCockpit-darwin-arm64.app $(VERSION) "Locksmith Cockpit"; \
	fi
	@if [ -f $(BUILD_DIR)/locksmith-cockpit-darwin-amd64 ]; then \
		./scripts/platform/macos/package_macos.sh assets/icon.png $(BUILD_DIR)/locksmith-cockpit-darwin-amd64 $(BUILD_DIR)/LocksmithCockpit-darwin-amd64.app $(VERSION) "Locksmith Cockpit"; \
	fi
	@echo "Signing .app bundles..."
	@codesign --force --deep --options runtime --identifier $(IDENTIFIER) --sign "$(SIGN_ID)" $(BUILD_DIR)/Locksmith-darwin-arm64.app
	@codesign --force --deep --options runtime --identifier $(IDENTIFIER) --sign "$(SIGN_ID)" $(BUILD_DIR)/Locksmith-darwin-amd64.app
	@codesign --force --deep --options runtime --identifier $(IDENTIFIER).credential --sign "$(SIGN_ID)" $(BUILD_DIR)/GitCredentialLocksmith-darwin-arm64.app
	@codesign --force --deep --options runtime --identifier $(IDENTIFIER).credential --sign "$(SIGN_ID)" $(BUILD_DIR)/GitCredentialLocksmith-darwin-amd64.app
	@codesign --force --deep --options runtime --identifier $(IDENTIFIER).summon --sign "$(SIGN_ID)" $(BUILD_DIR)/Summon-darwin-arm64.app
	@codesign --force --deep --options runtime --identifier $(IDENTIFIER).summon --sign "$(SIGN_ID)" $(BUILD_DIR)/Summon-darwin-amd64.app
	@if [ -d $(BUILD_DIR)/LocksmithCockpit-darwin-arm64.app ]; then \
		codesign --force --deep --options runtime --identifier $(IDENTIFIER).cockpit --sign "$(SIGN_ID)" $(BUILD_DIR)/LocksmithCockpit-darwin-arm64.app; \
	fi
	@if [ -d $(BUILD_DIR)/LocksmithCockpit-darwin-amd64.app ]; then \
		codesign --force --deep --options runtime --identifier $(IDENTIFIER).cockpit --sign "$(SIGN_ID)" $(BUILD_DIR)/LocksmithCockpit-darwin-amd64.app; \
	fi
	@echo "Packaging release apps into zips..."
	@cd $(BUILD_DIR) && zip -q -r Locksmith-darwin-arm64.zip Locksmith-darwin-arm64.app
	@cd $(BUILD_DIR) && zip -q -r Locksmith-darwin-amd64.zip Locksmith-darwin-amd64.app
	@cd $(BUILD_DIR) && zip -q -r GitCredentialLocksmith-darwin-arm64.zip GitCredentialLocksmith-darwin-arm64.app
	@cd $(BUILD_DIR) && zip -q -r GitCredentialLocksmith-darwin-amd64.zip GitCredentialLocksmith-darwin-amd64.app
	@cd $(BUILD_DIR) && zip -q -r Summon-darwin-arm64.zip Summon-darwin-arm64.app
	@cd $(BUILD_DIR) && zip -q -r Summon-darwin-amd64.zip Summon-darwin-amd64.app
	@if [ -d $(BUILD_DIR)/LocksmithCockpit-darwin-arm64.app ]; then \
		cd $(BUILD_DIR) && zip -q -r LocksmithCockpit-darwin-arm64.zip LocksmithCockpit-darwin-arm64.app; \
	fi
	@if [ -d $(BUILD_DIR)/LocksmithCockpit-darwin-amd64.app ]; then \
		cd $(BUILD_DIR) && zip -q -r LocksmithCockpit-darwin-amd64.zip LocksmithCockpit-darwin-amd64.app; \
	fi
	@echo "Creating checksums..."
	@cd $(BUILD_DIR) && shasum -a 256 $(BINARY_NAME)-darwin-arm64 > checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 $(BINARY_NAME)-darwin-amd64 >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 git-credential-locksmith-darwin-arm64 >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 git-credential-locksmith-darwin-amd64 >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 summon-locksmith-darwin-arm64 >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 summon-locksmith-darwin-amd64 >> checksums.txt
	@if [ -f $(BUILD_DIR)/locksmith-cockpit-darwin-arm64 ]; then \
		cd $(BUILD_DIR) && shasum -a 256 locksmith-cockpit-darwin-arm64 >> checksums.txt && shasum -a 256 LocksmithCockpit-darwin-arm64.zip >> checksums.txt; \
	fi
	@if [ -f $(BUILD_DIR)/locksmith-cockpit-darwin-amd64 ]; then \
		cd $(BUILD_DIR) && shasum -a 256 locksmith-cockpit-darwin-amd64 >> checksums.txt && shasum -a 256 LocksmithCockpit-darwin-amd64.zip >> checksums.txt; \
	fi
	@cd $(BUILD_DIR) && shasum -a 256 Locksmith-darwin-arm64.zip >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 Locksmith-darwin-amd64.zip >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 GitCredentialLocksmith-darwin-arm64.zip >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 GitCredentialLocksmith-darwin-amd64.zip >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 Summon-darwin-arm64.zip >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 Summon-darwin-amd64.zip >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 $(BINARY_NAME)-windows-amd64.exe >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 $(BINARY_NAME)-windows-arm64.exe >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 git-credential-locksmith-windows-amd64.exe >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 git-credential-locksmith-windows-arm64.exe >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 $(BINARY_NAME)-linux-amd64 >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 $(BINARY_NAME)-linux-arm64 >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 git-credential-locksmith-linux-amd64 >> checksums.txt
	@cd $(BUILD_DIR) && shasum -a 256 git-credential-locksmith-linux-arm64 >> checksums.txt
	@make gpg-sign
	@echo "Release binaries and .app zips built in $(BUILD_DIR)/"

release-tag: ## Create and push a signed release tag (usage: make release-tag TAG=v1.2.3)
	@if [ -z "$(TAG)" ]; then \
		echo "TAG is required (example: make release-tag TAG=v$(VERSION))"; \
		exit 1; \
	fi
	@if ! echo "$(TAG)" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$$'; then \
		echo "TAG must follow SemVer with a v prefix (example: v1.2.3 or v1.2.3-rc.1)"; \
		exit 1; \
	fi
	@if git rev-parse -q --verify "refs/tags/$(TAG)" >/dev/null; then \
		echo "Tag $(TAG) already exists locally"; \
		exit 1; \
	fi
	@if git ls-remote --tags origin "refs/tags/$(TAG)" | grep -q .; then \
		echo "Tag $(TAG) already exists on origin"; \
		exit 1; \
	fi
	@git tag -s "$(TAG)" -m "Release $(TAG)"
	@git push origin "$(TAG)"
	@echo "Created and pushed signed tag $(TAG)"

open-pr: ## Push current branch and open a PR to main (usage: make open-pr [TITLE="..."] [BODY="..."])
	@BRANCH=$$(git rev-parse --abbrev-ref HEAD); \
	if [ "$$BRANCH" = "main" ]; then \
		echo "Refusing to open a PR from main. Create a feature branch first."; \
		exit 1; \
	fi; \
	git push -u origin "$$BRANCH"; \
	if [ -n "$(TITLE)" ]; then \
		if [ -n "$(BODY)" ]; then \
			gh pr create --base main --head "$$BRANCH" --title "$(TITLE)" --body "$(BODY)"; \
		else \
			gh pr create --base main --head "$$BRANCH" --title "$(TITLE)" --fill; \
		fi; \
	else \
		gh pr create --base main --head "$$BRANCH" --fill; \
	fi

notarize: ## Notarize macOS ZIP artifacts
	@echo "Notarizing arm64..."
	@ARM64_ID=$$(xcrun notarytool submit $(BUILD_DIR)/Locksmith-darwin-arm64.zip \
		--keychain-profile "notarytool-profile" --output-format json | jq -r '.id'); \
	echo "arm64 submission ID: $$ARM64_ID"; \
	xcrun notarytool wait $$ARM64_ID --keychain-profile "notarytool-profile" --timeout 30m || \
	{ echo "--- Apple notarization log (arm64) ---"; \
	  xcrun notarytool log $$ARM64_ID --keychain-profile "notarytool-profile"; \
	  exit 1; }
	@SUMMON_ARM64_ID=$$(xcrun notarytool submit $(BUILD_DIR)/Summon-darwin-arm64.zip \
		--keychain-profile "notarytool-profile" --output-format json | jq -r '.id'); \
	echo "summon arm64 submission ID: $$SUMMON_ARM64_ID"; \
	xcrun notarytool wait $$SUMMON_ARM64_ID --keychain-profile "notarytool-profile" --timeout 30m || \
	{ echo "--- Apple notarization log (summon arm64) ---"; \
	  xcrun notarytool log $$SUMMON_ARM64_ID --keychain-profile "notarytool-profile"; \
	  exit 1; }
	@echo "Notarizing amd64..."
	@AMD64_ID=$$(xcrun notarytool submit $(BUILD_DIR)/Locksmith-darwin-amd64.zip \
		--keychain-profile "notarytool-profile" --output-format json | jq -r '.id'); \
	echo "amd64 submission ID: $$AMD64_ID"; \
	xcrun notarytool wait $$AMD64_ID --keychain-profile "notarytool-profile" --timeout 30m || \
	{ echo "--- Apple notarization log (amd64) ---"; \
	  xcrun notarytool log $$AMD64_ID --keychain-profile "notarytool-profile"; \
	  exit 1; }
	@SUMMON_AMD64_ID=$$(xcrun notarytool submit $(BUILD_DIR)/Summon-darwin-amd64.zip \
		--keychain-profile "notarytool-profile" --output-format json | jq -r '.id'); \
	echo "summon amd64 submission ID: $$SUMMON_AMD64_ID"; \
	xcrun notarytool wait $$SUMMON_AMD64_ID --keychain-profile "notarytool-profile" --timeout 30m || \
	{ echo "--- Apple notarization log (summon amd64) ---"; \
	  xcrun notarytool log $$SUMMON_AMD64_ID --keychain-profile "notarytool-profile"; \
	  exit 1; }
	@if [ -f $(BUILD_DIR)/LocksmithCockpit-darwin-arm64.zip ]; then \
		echo "Notarizing cockpit arm64..."; \
		COCKPIT_ARM64_ID=$$(xcrun notarytool submit $(BUILD_DIR)/LocksmithCockpit-darwin-arm64.zip \
			--keychain-profile "notarytool-profile" --output-format json | jq -r '.id'); \
		echo "cockpit arm64 submission ID: $$COCKPIT_ARM64_ID"; \
		xcrun notarytool wait $$COCKPIT_ARM64_ID --keychain-profile "notarytool-profile" --timeout 30m || \
		{ echo "--- Apple notarization log (cockpit arm64) ---"; \
		  xcrun notarytool log $$COCKPIT_ARM64_ID --keychain-profile "notarytool-profile"; \
		  exit 1; }; \
	fi
	@if [ -f $(BUILD_DIR)/LocksmithCockpit-darwin-amd64.zip ]; then \
		echo "Notarizing cockpit amd64..."; \
		COCKPIT_AMD64_ID=$$(xcrun notarytool submit $(BUILD_DIR)/LocksmithCockpit-darwin-amd64.zip \
			--keychain-profile "notarytool-profile" --output-format json | jq -r '.id'); \
		echo "cockpit amd64 submission ID: $$COCKPIT_AMD64_ID"; \
		xcrun notarytool wait $$COCKPIT_AMD64_ID --keychain-profile "notarytool-profile" --timeout 30m || \
		{ echo "--- Apple notarization log (cockpit amd64) ---"; \
		  xcrun notarytool log $$COCKPIT_AMD64_ID --keychain-profile "notarytool-profile"; \
		  exit 1; }; \
	fi

staple: ## Staple notarization tickets to .app bundles
	@echo "Stapling notarization tickets..."
	@xcrun stapler staple $(BUILD_DIR)/Locksmith-darwin-arm64.app
	@xcrun stapler staple $(BUILD_DIR)/Locksmith-darwin-amd64.app
	@xcrun stapler staple $(BUILD_DIR)/Summon-darwin-arm64.app
	@xcrun stapler staple $(BUILD_DIR)/Summon-darwin-amd64.app
	@if [ -d $(BUILD_DIR)/LocksmithCockpit-darwin-arm64.app ]; then \
		xcrun stapler staple $(BUILD_DIR)/LocksmithCockpit-darwin-arm64.app; \
	fi
	@if [ -d $(BUILD_DIR)/LocksmithCockpit-darwin-amd64.app ]; then \
		xcrun stapler staple $(BUILD_DIR)/LocksmithCockpit-darwin-amd64.app; \
	fi
	@echo "✓ Stapling complete. Re-packaging into ZIPs..."
	@rm -f $(BUILD_DIR)/Locksmith-darwin-arm64.zip
	@rm -f $(BUILD_DIR)/Locksmith-darwin-amd64.zip
	@rm -f $(BUILD_DIR)/Summon-darwin-arm64.zip
	@rm -f $(BUILD_DIR)/Summon-darwin-amd64.zip
	@rm -f $(BUILD_DIR)/LocksmithCockpit-darwin-arm64.zip
	@rm -f $(BUILD_DIR)/LocksmithCockpit-darwin-amd64.zip
	@cd $(BUILD_DIR) && zip -q -r Locksmith-darwin-arm64.zip Locksmith-darwin-arm64.app
	@cd $(BUILD_DIR) && zip -q -r Locksmith-darwin-amd64.zip Locksmith-darwin-amd64.app
	@cd $(BUILD_DIR) && zip -q -r Summon-darwin-arm64.zip Summon-darwin-arm64.app
	@cd $(BUILD_DIR) && zip -q -r Summon-darwin-amd64.zip Summon-darwin-amd64.app
	@if [ -d $(BUILD_DIR)/LocksmithCockpit-darwin-arm64.app ]; then \
		cd $(BUILD_DIR) && zip -q -r LocksmithCockpit-darwin-arm64.zip LocksmithCockpit-darwin-arm64.app; \
	fi
	@if [ -d $(BUILD_DIR)/LocksmithCockpit-darwin-amd64.app ]; then \
		cd $(BUILD_DIR) && zip -q -r LocksmithCockpit-darwin-amd64.zip LocksmithCockpit-darwin-amd64.app; \
	fi

gpg-sign: ## Sign all release artifacts with GPG
	@echo "Signing release artifacts with GPG (Key: $(GPG_KEY_ID))..."
	@for file in $(BUILD_DIR)/$(BINARY_NAME)-* $(BUILD_DIR)/summon-locksmith-darwin-* $(BUILD_DIR)/git-credential-locksmith-*; do \
		if [ -f "$$file" ]; then \
			case "$$file" in \
				*.asc) continue ;; \
				*) gpg --batch --yes --no-tty --pinentry-mode loopback --detach-sign --armor --local-user $(GPG_KEY_ID) "$$file" ;; \
			esac; \
		fi; \
	done
	@gpg --batch --yes --no-tty --pinentry-mode loopback --detach-sign --armor --local-user $(GPG_KEY_ID) $(BUILD_DIR)/checksums.txt
	@echo "✓ GPG signatures created (.asc files)"

## Summon provider
build-summon: ## Build Summon provider binary
	@echo "Building summon-locksmith provider..."
	@mkdir -p $(BUILD_DIR)
	@go build -tags locksmith_admin -ldflags "-X main.version=$(VERSION)" -o $(BUILD_DIR)/summon-locksmith ./cmd/summon-locksmith

install-summon: build-summon ## Install Summon provider
	@echo "Installing Summon provider..."
	@mkdir -p /usr/local/lib/summon
	@cp $(BUILD_DIR)/summon-locksmith /usr/local/lib/summon/locksmith
	@chmod +x /usr/local/lib/summon/locksmith
	@echo "✓ Summon provider installed at /usr/local/lib/summon/locksmith"

uninstall-summon: ## Uninstall Summon provider
	@echo "Uninstalling Summon provider..."
	@rm -f /usr/local/lib/summon/locksmith
	@echo "✓ Summon provider uninstalled"

## Sandboxed targets (Airlock zero-trust sandbox)
check-sandboxed: ## Run all quality and security checks inside Airlock sandbox
	@echo "Running sandboxed quality checks with Airlock..."
	@airlock run -- make check

test-sandboxed: ## Run unit tests inside Airlock sandbox
	@echo "Running sandboxed tests with Airlock..."
	@airlock run -- make test

build-sandboxed: ## Compile binaries inside Airlock sandbox
	@echo "Running sandboxed build with Airlock..."
	@airlock run -- make build

## Verification targets
verify-actions-shas: ## Verify that pinned GitHub Actions commit SHAs exist on GitHub
	@echo "Running GitHub Actions commit SHA validation..."
	@bash ./scripts/security/verify-workflow-actions.sh

check: fmt tidy verify-deps argus-scan vet lint govulncheck-ci gosec gitleaks semgrep complexity entropy verify-actions-shas ## Run all quality and security checks

argus-scan: ## Scan dependencies for hallucinated or slopsquatted packages using Argus
	@echo "Checking/Installing Argus..."
	@GOBIN="$(GOBIN)" bash ./scripts/dev/install-argus.sh
	@echo "Running Argus dependency provenance scan..."
	@if [ -x "$(GOBIN)/argus" ]; then \
		"$(GOBIN)/argus" scan --threshold 60 go.sum; \
	elif command -v argus >/dev/null 2>&1; then \
		argus scan --threshold 60 go.sum; \
	else \
		go run github.com/bonjoski/argus/cmd/argus@v0.8.2 scan --threshold 60 go.sum; \
	fi

test: ## Run unit tests
	@echo "Running tests..."
	@go test -tags "locksmith_admin test_native" -coverprofile=coverage.out ./...
	@total=$$(go tool cover -func=coverage.out | grep total: | awk '{print $$3}' | sed 's/%//');    if [ $$(echo "$$total < 70" | bc -l) -eq 1 ]; then \
        echo "❌ Coverage $$total% < 70% – failing build"; exit 1; \
    else \
        echo "✅ Coverage $$total% >= 70%"; \
    fi

test-manual: build ## Run manual biometric regression tests (macOS only)
	@echo "Running manual biometric tests..."
	@go test -v -tags manual_test ./cmd/locksmith/cmd

fmt: ## Format Go code
	@echo "Formatting code..."
	@go fmt ./...

tidy: ## Tidy Go modules
	@echo "Tidying modules..."
	@go mod tidy

verify-deps: ## Verify dependencies and check for vulnerabilities
	@echo "Verifying module checksums..."
	@go mod verify
	@echo "Checking for vulnerable dependencies..."
	@go list -m all | xargs -n1 go list -json 2>/dev/null | jq -r 'select(.Vulnerable != null) | .Path' || echo "No vulnerable dependencies found"

vet: ## Run go vet
	@echo "Vetting code..."
	@go vet -tags locksmith_admin ./...

# Tool checks and installation
define install_if_missing
	@if [ ! -f $(GOBIN)/$(1) ] && ! command -v $(1) >/dev/null 2>&1; then \
		echo "Installing $(1)..."; \
		GOBIN="$(GOBIN)" $(2); \
	fi
endef

lint: ## Run golangci-lint (installs if missing)
	@if [ ! -f $(GOBIN)/golangci-lint ]; then \
		echo "Installing golangci-lint with Go 1.27 export format support..."; \
		mkdir -p $(GOBIN); \
		TMP_GCL=$$(mktemp -d); \
		(cd "$$TMP_GCL" && go mod init gcl-build >/dev/null 2>&1 && \
		 go get github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) >/dev/null 2>&1 && \
		 go get golang.org/x/tools@latest >/dev/null 2>&1 && \
		 go build -o $(GOBIN)/golangci-lint github.com/golangci/golangci-lint/v2/cmd/golangci-lint); \
		rm -rf "$$TMP_GCL"; \
	fi
	@echo "Running golangci-lint..."
	@if [ -x "$(GOBIN)/golangci-lint" ]; then "$(GOBIN)/golangci-lint" run --build-tags locksmith_admin; else golangci-lint run --build-tags locksmith_admin; fi

govulncheck: ## Run govulncheck (installs if missing)
	$(call install_if_missing,govulncheck,go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION))
	@echo "Running govulncheck..."
	@if [ -x "$(GOBIN)/govulncheck" ]; then "$(GOBIN)/govulncheck" -tags locksmith_admin ./...; else govulncheck -tags locksmith_admin ./...; fi

govulncheck-ci: ## Run govulncheck with CI policy guard
	$(call install_if_missing,govulncheck,go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION))
	@echo "Running govulncheck CI guard..."
	@GOVULNCHECK_BIN="$$(if [ -x "$(GOBIN)/govulncheck" ]; then echo "$(GOBIN)/govulncheck"; else which govulncheck; fi)" bash ./scripts/security/govulncheck-guard.sh

gosec: ## Run gosec (installs if missing)
	$(call install_if_missing,gosec,go install github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION))
	@echo "Running gosec..."
	@if [ -x "$(GOBIN)/gosec" ]; then "$(GOBIN)/gosec" -tags locksmith_admin -severity high -exclude=G115 ./...; else gosec -tags locksmith_admin -severity high -exclude=G115 ./...; fi

gitleaks: ## Run Gitleaks secret scanning
	$(call install_if_missing,gitleaks,go install github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION))
	@echo "Running Gitleaks..."
	@if [ -x "$(GOBIN)/gitleaks" ]; then "$(GOBIN)/gitleaks" git --redact --exit-code 1 . && echo "No secrets found."; else gitleaks git --redact --exit-code 1 . && echo "No secrets found."; fi

trufflehog: gitleaks ## Backward-compatible alias for legacy hooks

semgrep: ## Run semgrep (installs if missing)
	@if ! command -v semgrep > /dev/null; then \
		echo "Installing semgrep..."; \
		brew install semgrep; \
	fi
	@echo "Running semgrep..."
	@semgrep scan --config auto --error --quiet && echo "No issues found."

complexity: ## Run cyclomatic complexity check
	@echo "Checking code complexity..."
	@$(GOBIN)/gocyclo -over 15 .

entropy: ## Run entropy check for secrets
	@echo "Checking for high-entropy strings..."
	@go run scripts/dev/entropy-checker/main.go 3 $$(grep -rhE "[a-zA-Z0-9+/]{20,}" . --exclude-dir=.git --exclude=go.sum --exclude="*.md" --exclude="*_test.go" || true) || true

install-tools: ## Manually install all required tools
	@echo "Checking/Installing tools..."
	$(call install_if_missing,golangci-lint,curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/master/install.sh | sh -s -- -b $(GOBIN))
	$(call install_if_missing,govulncheck,go install golang.org/x/vuln/cmd/govulncheck@latest)
	$(call install_if_missing,gosec,go install github.com/securego/gosec/v2/cmd/gosec@latest)
	$(call install_if_missing,gitleaks,go install github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION))
	@if ! command -v semgrep > /dev/null; then brew install semgrep; fi

## Desktop Cockpit targets
cockpit: ## Build and run Locksmith Cockpit desktop app
	@echo "Launching Locksmith Cockpit..."
	@cd desktop && npm run build
	@cd desktop/src-tauri && cargo run

cockpit-dev: ## Run Cockpit in development mode with live hot-reloading
	@echo "Starting Locksmith Cockpit in dev mode..."
	@cd desktop && npm run tauri dev

cockpit-build: ## Build Cockpit frontend and native release binary
	@echo "Building Locksmith Cockpit..."
	@cd desktop && npm run build
	@cd desktop/src-tauri && cargo build --release

cockpit-test: ## Run Cockpit unit tests and UI validation suite
	@echo "Running Cockpit test suite..."
	@cd desktop/src-tauri && cargo test
	@cd desktop && node validate_ui.mjs

## Utility targets
clean: ## Remove build artifacts
	@echo "Cleaning up..."
	@rm -f $(BINARY_NAME)
	@rm -f summon-locksmith
	@rm -rf $(BUILD_DIR)
	@rm -rf pkg/native/build

updates: ## Check for Go module updates
	@go list -u -m all

help: ## Show this help message
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'
