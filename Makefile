# KerbReaper — see README.md for details.
.PHONY: install binary deb clean help

help:
	@echo "Targets: install, binary, deb, clean"

install:
	pip install .

binary:
	./build.sh

deb:
	./build-deb.sh

clean:
	rm -rf build dist *.spec __pycache__ src/*.egg-info src/kerbreaper/__pycache__
	find . -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
