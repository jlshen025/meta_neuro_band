# SwiftPM writes to ~/Library and ~/.swiftpm by default; keep everything in .build instead.
export CLANG_MODULE_CACHE_PATH := $(CURDIR)/.build/clang_cache
FLAGS := --cache-path .build/cache --config-path .build/config --security-path .build/security

# A stable identity lets macOS remember the Bluetooth and Keychain permissions across rebuilds; "-" is ad-hoc.
SIGN ?= $(or $(shell security find-identity -v -p codesigning | awk '/Apple Development/ {print $$2; exit}'),-)
CONTENTS := .build/Collector.app/Contents

.PHONY: build test app
build:
	swift build $(FLAGS)
	codesign --force --sign "$(SIGN)" --identifier local.meta-emg.bandctl .build/debug/bandctl

# The recording tests read back with the project's .venv (create it with `uv sync`).
test:
	swift test $(FLAGS)

# The collection app. Recordings go to the project's recordings/.
app:
	@! pgrep -qf "$(CURDIR)/$(CONTENTS)/MacOS/Collector" || { echo "Quit the running Collector first"; exit 1; }
	swift build $(FLAGS) -c release --product Collector
	mkdir -p $(CONTENTS)/MacOS
	cp "$$(swift build $(FLAGS) -c release --show-bin-path)/Collector" $(CONTENTS)/MacOS/
	cp sources/collector/Info.plist $(CONTENTS)/
	plutil -insert RecordingsDirectory -string "$(abspath ../recordings)" $(CONTENTS)/Info.plist
	codesign --force --sign "$(SIGN)" .build/Collector.app
