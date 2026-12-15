# 运行时依赖（缺任一 → 相关 target 必须显式报缺且 RC!=0，不许静默降级）：
#   make ≥3.81、python3 ≥3.10、git（基线/元数据检查读 git）、
#   PyYAML（l0-safety-guard 读 rules.yaml；缺它 golden 会走内置兜底规则，
#   表现为「用例静默不命中」，所以 deps-check 把它当硬依赖）
.PHONY: test syntax scan ci quality all baseline baseline-check conformance pkgtest golden evidence deps-check ci-degenerate adopt

deps-check:  ## 显式声明并校验运行时依赖（裸环境必须红在这里，而不是跑到 15/18）
	@missing=""; \
	command -v make >/dev/null 2>&1 || missing="$$missing make"; \
	command -v python3 >/dev/null 2>&1 || missing="$$missing python3"; \
	command -v git >/dev/null 2>&1 || missing="$$missing git"; \
	if [ -n "$$missing" ]; then echo "FAIL 缺依赖:$$missing（make evidence 需要 make/python3/git）"; exit 1; fi; \
	if ! python3 -c "import importlib.util as u,sys; sys.exit(0 if u.find_spec('yaml') else 3)"; then \
		echo "FAIL 缺依赖 PyYAML：golden 里 l0-safety-guard 的规则文件是 YAML，缺它会回落到内置兜底规则，用例静默不命中。"; \
		echo "  ⇒ python3 -m pip install pyyaml（CI 见 .github/workflows/ci.yml 的 evidence job）"; \
		exit 1; \
	fi; \
	echo "DEPS ok | $$(python3 -V 2>&1) | make $$(make -v | sed -n 1p | awk '{print $$3}') | $$(git --version) | PyYAML $$(python3 -c 'import yaml;print(yaml.__version__)')"

test:  ## 回归层：三段（legacy 脚本 / 9 包合成夹具契约 / 包级冒烟）各自独立执行——任一段红都不阻断后两段，最后按汇总 RC 退出
	@rc1=0; rc2=0; rc3=0; rc4=0; \
	echo "== [1/4] legacy 脚本回归：python3 tools/run_tests.py =="; \
	python3 tools/run_tests.py || rc1=$$?; \
	echo "== [2/4] 9 包合成夹具契约：python3 tests/pkg/test_package_contracts.py =="; \
	python3 tests/pkg/test_package_contracts.py || rc2=$$?; \
	echo "== [3/4] 包级冒烟：python3 tools/run_pkg_tests.py =="; \
	python3 tools/run_pkg_tests.py || rc3=$$?; \
	echo "== [4/4] 隐私规则正负矩阵：python3 tools/privacy_scan.py --selftest =="; \
	python3 tools/privacy_scan.py --selftest || rc4=$$?; \
	echo "== 跑过什么：[1]legacy 回归 [2]9 包契约 [3]包级冒烟 [4]隐私规则自检（四段均已执行，未被前一段短路）"; \
	echo "SUMMARY make-test segments=4 rc1_legacy=$$rc1 rc2_contracts=$$rc2 rc3_pkg_tests=$$rc3 rc4_privacy=$$rc4"; \
	if [ "$$rc1" -ne 0 ] || [ "$$rc2" -ne 0 ] || [ "$$rc3" -ne 0 ] || [ "$$rc4" -ne 0 ]; then \
		echo "SUMMARY make-test FAIL（按汇总 RC 退出；未通过的段看上面 rc）"; exit 1; \
	fi; \
	echo "SUMMARY make-test PASS（四段全部 rc=0）"

baseline:  ## 重录 docs/TEST_BASELINE.md（本机 HOME 与空白 HOME 各跑一次 make test）→ 紧接一次 --check
	@echo "注：GNU make 会把 --check 当未知选项静默丢弃（不进 MAKECMDGOALS）。本目标 = 重录 + 紧接一次校验；只想校验、不写文件请用 make baseline-check。"
	python3 tools/gen_baseline.py
	python3 tools/gen_baseline.py --check

baseline-check:  ## 只校验已提交的数字与实测是否一致（不写文件；漂移即红）
	python3 tools/gen_baseline.py --check

syntax:
	python3 -m compileall -q packages

scan:
	python3 tools/privacy_scan.py

# ci = 四步：ci_checks.py（检查项自检）→ gen_baseline.py --check（两口径逐列比对）
#      → 退化态夹具（必须红）→ adopt（别人拿到仓的最短路径，正常绿 + 退化红）。
# pass= 数字只在各步回显与 docs/TEST_BASELINE.md 里，本文件不手抄；README 的 14/14 只对应第一步。
ci:
	python3 tools/ci_checks.py
	python3 tools/gen_baseline.py --check   # 基线数字必须等于实测；漂移就红，禁止手改
	python3 tests/ci/test_ci_checks_degenerate.py   # 退化态夹具：删一项/半跑/空清单/全SKIP/少一个清单 必须红
	bash scripts/adopt_smoke.sh

adopt:  ## 别人拿到仓的最短路径：最小子集在空目录跑通 + 退化必须红（也挂在 ci 里）
	bash scripts/adopt_smoke.sh

ci-degenerate:  ## 只跑退化态夹具（删一项检查 / 只跑一半 / 空清单 / 全 SKIP）
	python3 tests/ci/test_ci_checks_degenerate.py

conformance:  ## 两包统一 Guard 协议一致性（10 条合成命令，spec: docs/ARCH-guard-protocol.md）
	python3 tools/conformance_guard.py

pkgtest:  ## 9 个包的包级合成冒烟测试（stdlib-only）
	python3 tools/run_pkg_tests.py

golden:  ## golden 矩阵：9 个包逐条回归（单入口 tools/run_golden_all.py；全 SKIP / 空清单 / 清单被删 直接红）
	python3 tools/run_golden_all.py

evidence: deps-check  ## 一条命令验全部证据：四个目标 RC + 退化输入三分类 + 隐私/git 元数据 + 基线一致性（先校验依赖）
	python3 tools/evidence.py

quality:
	python3 tools/quality_checks.py --root . --baseline tools/quality_baseline.json --thresholds tools/quality_thresholds.json --assert-debt
	python3 tools/threshold_audit.py --file tools/quality_thresholds.json --root .

all: syntax scan test
