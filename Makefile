# 运行时依赖（缺任一 → 相关 target 必须显式报缺且 RC!=0，不许静默降级）：
#   make ≥3.81、python3 ≥3.10、git（基线/元数据检查读 git）、
#   PyYAML（l0-safety-guard 读 rules.yaml；缺它 golden 会走内置兜底规则，
#   表现为「用例静默不命中」，所以 deps-check 把它当硬依赖）
.PHONY: test syntax scan ci quality all baseline baseline-check conformance pkgtest golden evidence deps-check ci-degenerate adopt ledger third-party-matrix release-facts release-facts-check

ledger:  ## 台账三处一致校验（明细 52 行 / 汇总表 / 口径行），不一致即 RC!=0
	python3 tools/check_ledger.py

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

test:  ## 回归层：四段（legacy 脚本 / 9 包合成夹具契约 / 包级冒烟 / 隐私规则自检）各自独立执行——任一段红都不阻断其余段，最后按汇总 RC 退出。四段的实现只在 tools/ci_test_segments.py（本目标只是转发：Windows 无 make 时跑同一个脚本，判据不分叉）
	python3 tools/ci_test_segments.py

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

# ci = 单入口 tools/ci_entry.py（步骤/顺序见 ci_entry.STEPS，--list 可列；2027-01-02 实测 21 步）。
#     每个检查项只产生 pass/fail/skip/unverified；rc：有 fail→1，否则有 unverified→2，否则 0。
# pass= 数字只在各步回显里，本文件不手抄；README 的 15/15 只对应第一步 ci_checks（且需受保护锚）。
ci:
	python3 tools/ci_entry.py               # 单入口（Windows 无 make 时直接跑这条）

adopt:  ## 别人拿到仓的最短路径：最小子集在空目录跑通 + 退化必须红（也挂在 ci 里）
	python3 scripts/adopt_smoke.py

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
	python3 -I -B tools/quality_checks.py --root . --baseline tools/quality_baseline.json --thresholds tools/quality_thresholds.json --assert-debt
	python3 tools/threshold_audit.py --file tools/quality_thresholds.json --root .

# 迭代17-B5：默认超时单源 = tools/gate/timeouts.py::THIRD_PARTY_MATRIX_TIMEOUT_S（本文件不写字面量）
THIRD_PARTY_MATRIX_TIMEOUT_S = $(shell python3 -c "import sys; sys.path.insert(0,'tools'); from gate.timeouts import THIRD_PARTY_MATRIX_TIMEOUT_S as T; print(T)")
TIMEOUT ?= $(THIRD_PARTY_MATRIX_TIMEOUT_S)

third-party-matrix:  ## R16-B6 第三方矩阵：生成最小第三方仓并跑 gate selftests（默认临时目录；WORKDIR=dir TIMEOUT=<timeouts.py 单源> 可覆盖）
	python3 tools/gen_third_party_matrix.py --timeout $(TIMEOUT) $${WORKDIR:+--workdir "$$WORKDIR" --clean}

all: syntax scan test

release-facts:  ## 生成/刷新单一机读 release-facts.json（数字从仓库现算，不手抄；相对路径按仓库根解析）
	python3 tools/release_facts.py --write release-facts.json

release-facts-check:  ## 只校验 release-facts.json 与仓库实测一致（不写文件；缺失/漂移即 RC!=0）
	python3 tools/release_facts.py --check
