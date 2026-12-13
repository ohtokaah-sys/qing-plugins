.PHONY: test syntax scan ci quality all baseline

test:  ## 回归层：legacy 脚本 + 9 包合成夹具契约
	python3 tools/run_tests.py
	python3 tests/pkg/test_package_contracts.py
	python3 tools/run_pkg_tests.py

baseline:  ## 生成 docs/TEST_BASELINE.md（本机 HOME 与空白 HOME 各跑一次 make test，数字由命令产出）
	python3 tools/gen_baseline.py

syntax:
	python3 -m compileall -q packages

scan:
	python3 tools/privacy_scan.py

ci:
	python3 tools/ci_checks.py
	python3 tools/gen_baseline.py --check   # 基线数字必须等于实测；漂移就红，禁止手改

conformance:  ## 两包统一 Guard 协议一致性（10 条合成命令，spec: docs/ARCH-guard-protocol.md）
	python3 tools/conformance_guard.py

pkgtest:  ## 9 个包的包级合成冒烟测试（stdlib-only）
	python3 tools/run_pkg_tests.py

golden:  ## golden 矩阵：9 个包逐条回归（全合成输入，冻结行为）
	@fail=0; for p in $$(ls tools/golden | grep -v api_manifest | grep -v '\.json$$'); do \
	  printf '%-26s ' $$p; \
	  python3 tests/golden/run_matrix.py $$p || fail=1; \
	done; exit $$fail

quality:
	python3 tools/quality_checks.py --root . --baseline tools/quality_baseline.json --thresholds tools/quality_thresholds.json --assert-debt
	python3 tools/threshold_audit.py --file tools/quality_thresholds.json --root .

all: syntax scan test
