.DEFAULT_GOAL := all
PYTHON ?= python3
.PHONY: all host-tools test clean

all: host-tools

# Cross-compile the Windows launcher and runner using MinGW.
# On Windows, use tools/provision_windows_builder.ps1 or CMake with MSVC.
host-tools:
	bash tools/build_host_tools.sh

test:
	$(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v

clean:
	$(RM) build/mender-startup.exe build/mender-startup-ia32.exe build/mender-runner.exe build/mender-build-runner.exe
	$(RM) build/mender-postmortem.exe build/mender-postmortem-ia32.exe
	$(RM) build/*.obj build/*.pdb build/*.lib build/*.exp
