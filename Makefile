.PHONY: test syntax scan ci quality all

test:
	python3 tools/run_tests.py

syntax:
	python3 -m compileall -q packages

scan:
	python3 tools/privacy_scan.py

ci:
	python3 tools/ci_checks.py

quality:
	python3 tools/quality_checks.py --root . --baseline tools/quality_baseline.json --thresholds tools/quality_thresholds.json --assert-debt
	python3 tools/threshold_audit.py --file tools/quality_thresholds.json --root .

all: syntax scan test
