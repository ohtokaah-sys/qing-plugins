.PHONY: test syntax scan all

test:
	python3 tools/run_tests.py

syntax:
	python3 -m compileall -q packages

scan:
	python3 tools/privacy_scan.py

all: syntax scan test
