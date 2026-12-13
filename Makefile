.PHONY: test syntax scan ci quality all baseline conformance pkgtest golden evidence

test:  ## 回归层：三段（legacy 脚本 / 9 包合成夹具契约 / 包级冒烟）各自独立执行——任一段红都不阻断后两段，最后按汇总 RC 退出
	@rc1=0; rc2=0; rc3=0; \
	echo "== [1/3] legacy 脚本回归：python3 tools/run_tests.py =="; \
	python3 tools/run_tests.py || rc1=$$?; \
	echo "== [2/3] 9 包合成夹具契约：python3 tests/pkg/test_package_contracts.py =="; \
	python3 tests/pkg/test_package_contracts.py || rc2=$$?; \
	echo "== [3/3] 包级冒烟：python3 tools/run_pkg_tests.py =="; \
	python3 tools/run_pkg_tests.py || rc3=$$?; \
	echo "== 跑过什么：[1]legacy 回归 [2]9 包契约 [3]包级冒烟 （三段均已执行，未被前一段短路）"; \
	echo "SUMMARY make-test segments=3 rc1_legacy=$$rc1 rc2_contracts=$$rc2 rc3_pkg_tests=$$rc3"; \
	if [ "$$rc1" -ne 0 ] || [ "$$rc2" -ne 0 ] || [ "$$rc3" -ne 0 ]; then \
		echo "SUMMARY make-test FAIL（按汇总 RC 退出；未通过的段看上面 rc）"; exit 1; \
	fi; \
	echo "SUMMARY make-test PASS（三段全部 rc=0）"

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

golden:  ## golden 矩阵：9 个包逐条回归（单入口 tools/run_golden_all.py；全 SKIP / 空清单 / 清单被删 直接红）
	python3 tools/run_golden_all.py

evidence:  ## 一条命令验全部证据：四个目标 RC + 退化输入三分类 + 隐私/git 元数据 + 基线一致性
	python3 tools/evidence.py

quality:
	python3 tools/quality_checks.py --root . --baseline tools/quality_baseline.json --thresholds tools/quality_thresholds.json --assert-debt
	python3 tools/threshold_audit.py --file tools/quality_thresholds.json --root .

all: syntax scan test
