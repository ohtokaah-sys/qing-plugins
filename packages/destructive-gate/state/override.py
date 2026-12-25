"""随机码 override（发码/验码/落盘/内存镜像；自 __init__.py 按符号名无损搬移）。"""
import contextlib
import hashlib
import json
import os
import secrets
import time
from datetime import datetime
from pathlib import Path

from .._platform_lock import try_lock_fd, unlock_fd
from ..rules.patterns import (
    OVERRIDE_CODE_LEN,
    OVERRIDE_LOG,
    OVERRIDE_MAX_ATTEMPTS,
    OVERRIDE_TTL_SECONDS,
    _hermes_root,
    _pending_override,
    logger,
)
from .backup import _cmd_hash

# ---- 以下为自 __init__.py 逐字节搬移的原文（不含任何改写）----

# ── D7（2026-11-12 / t_7a2279ef）：确认码**落盘** + 一次性消费 ──
# 病灶：pending 只存在进程内字典 `_pending_override` ⇒ ① gateway 发码、CLI 消费（或反过来）
#       永远「无效随机码」；② 网关重启后手头没用的码全废；③「一次性」只有内存旁证，
#       跨进程/跨重启后同一码可反复用（探针实测：重启后旧码仍有效，且能用第二次）。
# 现在盘是唯一真相：state/override_pending.json（600，键 = sha256(pepper|code)，**不存明文码**；
# pepper 单独存 state/override_pepper 600）＋ flock 互斥；内存字典退化为镜像。
# 为什么 pepper 而不是裸 sha256(code)：6 位 16 进制只有 16.7M 空间，裸哈希拿到文件即可穷举。
OVERRIDE_STORE = Path(_hermes_root()) / 'state' / 'override_pending.json'


OVERRIDE_PEPPER = Path(_hermes_root()) / 'state' / 'override_pepper'


_EPHEMERAL_PEPPER = secrets.token_hex(32).encode()


_OVERRIDE_LOCK_TIMEOUT = 5.0


def _override_pepper() -> bytes:
    """读（或首次生成）本机 pepper。取不到只能降级用进程内一次性 pepper（旧码失效，出声）。"""
    try:
        raw = OVERRIDE_PEPPER.read_text(encoding='utf-8').strip()
        if len(raw) >= 32:
            return raw.encode()
    except FileNotFoundError:
        pass
    except OSError as e:
        logger.warning("destructive-gate: pepper 读失败（%s）⇒ 用进程内临时 pepper", e)
        return _EPHEMERAL_PEPPER
    pepper = secrets.token_hex(32)
    try:
        OVERRIDE_PEPPER.parent.mkdir(parents=True, exist_ok=True)
        tmp = f"{OVERRIDE_PEPPER}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            fh.write(pepper)
        os.replace(tmp, OVERRIDE_PEPPER)
    except OSError as e:
        logger.warning("destructive-gate: pepper 写失败（%s）⇒ 用进程内临时 pepper", e)
        return _EPHEMERAL_PEPPER
    return pepper.encode()


def _code_key(code: str) -> str:
    return hashlib.sha256(_override_pepper() + b'|' + code.encode()).hexdigest()


@contextlib.contextmanager
def _override_store_lock():
    """gateway 与 CLI 是两个进程 ⇒ 读改写必须文件锁，否则并发时丢码/写坏库。

    MEMORY 零散陷阱：并发写共享状态要用 flock，靠临时文件名不解决问题。
    锁拿不到（>5s）不静默也不阻断：记 warning 后无锁继续——失败方向是「码无效」，
    fail-closed 不会放行任何危险操作。
    """
    lock_path = f"{OVERRIDE_STORE}.lock"
    try:
        OVERRIDE_STORE.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    except OSError as e:
        logger.warning("destructive-gate: 确认码库锁打不开（%s）⇒ 无锁继续", e)
        yield
        return
    deadline = time.time() + _OVERRIDE_LOCK_TIMEOUT
    got = False
    try:
        while time.time() < deadline:
            # 抢锁走薄模块（Linux=flock / Windows=msvcrt）；抢不到是「别人占着」的正常信号，重试到 deadline。
            if try_lock_fd(fd):
                got = True
                break
            time.sleep(0.05)
        if not got:
            logger.warning("destructive-gate: 确认码库锁 %.0fs 未取到 ⇒ 无锁继续",
                           _OVERRIDE_LOCK_TIMEOUT)
        yield
    finally:
        if got:
            with contextlib.suppress(OSError):
                unlock_fd(fd)
        os.close(fd)


def _override_read() -> dict:
    """读库 ⇒ {'version':2,'codes':{key:entry}}。读不出/结构坏 ⇒ 空库（旧码全失效，fail-closed）。"""
    try:
        with open(OVERRIDE_STORE, encoding='utf-8') as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {'version': 2, 'codes': {}}
    except (OSError, ValueError) as e:
        logger.warning("destructive-gate: 确认码库读不出（%s: %s）⇒ 按空库处理",
                       type(e).__name__, e)
        return {'version': 2, 'codes': {}}
    if not isinstance(data, dict) or not isinstance(data.get('codes'), dict):
        logger.warning("destructive-gate: 确认码库结构异常 ⇒ 按空库处理")
        return {'version': 2, 'codes': {}}
    return data


def _override_write(data: dict) -> bool:
    """原子写（唯一临时名 + os.replace）+ 600。失败出声返回 False，调用方不得假装已落盘。"""
    try:
        OVERRIDE_STORE.parent.mkdir(parents=True, exist_ok=True)
        tmp = f"{OVERRIDE_STORE}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, ensure_ascii=False)
        os.replace(tmp, OVERRIDE_STORE)
        return True
    except OSError as e:
        logger.error("destructive-gate: 确认码库写失败（%s）⇒ 本次码只在内存有效", e)
        return False


def _gen_override_code(command: str) -> str:
    """生成 6 位随机码，绑定命令哈希，**落盘**记录待确认状态（D7）。"""
    code = ''.join(secrets.choice('0123456789ABCDEF') for _ in range(OVERRIDE_CODE_LEN))
    entry = {
        'cmd_hash': _cmd_hash(command),
        'expires_at': time.time() + OVERRIDE_TTL_SECONDS,
        'attempts': 0,
        'cmd_preview': command[:80],
        'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    }
    _pending_override[code] = entry        # 内存镜像；盘是真相
    with _override_store_lock():
        data = _override_read()
        for k in list(data['codes']):
            try:                            # 顺手清过期，避免库无限增长
                if float(data['codes'][k].get('expires_at', 0)) < time.time():
                    data['codes'].pop(k, None)
            except (AttributeError, TypeError, ValueError):
                data['codes'].pop(k, None)
        data['codes'][_code_key(code)] = entry
        _override_write(data)
    return code


def _sanitize_log_field(text: str, limit: int = 120) -> str:
    """v8: 单行化——本日志按行解析，字段内换行必须转义。

    2026-09-22 实测根因：原 `cmd={command[:120]}` 只截长度、不处理换行 ⇒ 多行命令
    （如 `# @checkpoint:` 开头的多行脚本）被写成「1 条记录 + N 行裸续行」，
    risk_audit.sh 按物理行计数因此虚高 75%（读数 70 / 真值 40）。
    此处把 CR/LF 转义成字面量「反斜杠 n」、TAB 转成「反斜杠 t」，再截断到 limit——
    内容不丢（原文可逆读），且维持不变式「一条 override 记录 = 物理一行」。
    注意：若原文本身含字面量「反斜杠 n」，转义后与原换行不可区分（可接受的已知损失）。
    """
    if not isinstance(text, str):
        text = str(text)
    flat = (text.replace('\r\n', '\n').replace('\r', '\n')
                .replace('\n', '\\n').replace('\t', '\\t'))
    return flat[:limit]


def _log_override(code: str, command: str, session_id: str = '') -> bool:
    """override 留痕（append-only 日志，仅追加）。

    不变式：**一条 override 记录 = 物理一行**（下游 risk_audit.sh 按行计数、
    按日期锚匹配）。任何写入字段都必须先过 `_sanitize_log_field`。
    """
    try:
        OVERRIDE_LOG.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        # 2026-12-06 修（审计协作方）：加 src= 来源标记。起因：fixtures/c2_dirwide_live_backup_verify.py
        #   每次全量跑会故意造 2 条 override（rsync --delete + rm -rf $FOO/x），一天刷 12 行，
        #   让人以为有野写入方，白查了半天。夹具/探针置 HERMES_RISK_OVERRIDE_TAG=<来源> 即可被
        #   `grep -v 'src=fixture:'` 秒筛掉。空值不写该字段 ⇒ 与历史行格式兼容（下游按行计数不受影响）。
        _src = os.environ.get('HERMES_RISK_OVERRIDE_TAG', '').strip()
        _src_field = f"src={_sanitize_log_field(_src, 40)} | " if _src else ''
        with open(OVERRIDE_LOG, 'a', encoding='utf-8') as f:
            f.write(f"{ts} | code={code} | cmd_sha256={_cmd_hash(command)} | "
                    f"{_src_field}"
                    f"session={_sanitize_log_field(session_id, 64)} | "
                    f"cmd={_sanitize_log_field(command, 120)}\n")
        return True
    except OSError as e:
        logger.error("destructive-gate: override log write failed: %s", e)
        return False


def _verify_override(code: str, command: str) -> tuple[bool, str]:
    """校验随机码：绑定命令哈希 + 10 分钟过期 + 5 次错误作废 + **一次性消费**（D7）。

    判据顺序与旧版一致（过期 → 绑定 → 次数 → 消费），只是真相从内存字典换成
    `state/override_pending.json`（跨进程/跨重启可见）。所有「删码」动作同步落盘，
    否则重启后同一码又能用一次 —— 那正是探针拍到的 D7③。
    """
    code = code.strip()
    with _override_store_lock():
        data = _override_read()
        key = _code_key(code)
        entry = data['codes'].get(key)
        if entry is None and code in _pending_override:   # 内存镜像回填（本进程刚发的码）
            entry = _pending_override[code]
            data['codes'][key] = entry
        if not entry:
            _msg = _bump_invalid_code_attempts(data, command)
            if _msg:
                return False, _msg
            return False, "❌ 无效随机码（或已过期）——请重新请求确认码"
        if time.time() > float(entry.get('expires_at', 0)):
            data['codes'].pop(key, None)
            _pending_override.pop(code, None)
            _override_write(data)
            return False, "❌ 随机码已过期（10 分钟）——请重新请求确认码"
        if entry.get('cmd_hash') != _cmd_hash(command):
            return False, "❌ 随机码绑定的是另一条命令——跨命令复用无效"
        if int(entry.get('attempts', 0)) >= OVERRIDE_MAX_ATTEMPTS:
            data['codes'].pop(key, None)
            _pending_override.pop(code, None)
            _override_write(data)
            return False, "❌ 尝试次数超限（5 次）——已作废，请重新请求确认码"
        # 成功：**盘上删掉**（另进程/重启后同码即失效）＋ 内存镜像同步删
        data['codes'].pop(key, None)
        _pending_override.pop(code, None)
        _override_write(data)
    return True, "✅ 已确认"


def _peek_override(code: str, command: str) -> bool:
    """只校验不消费：IND-001 判定「是否已有绑定本命令的有效确认码」（2026-12-24 消账）。

    原缺陷：scan._shell_expand_stage 见到 `@confirm:XXXXXX` 任意六位就跳过 IND-001，
    既不验码也不验绑定。此处只读校验（不删码、不记 attempts）；真正消费与留痕仍由
    _soft_confirm_gate 的 _verify_override 负责。
    """
    code = (code or "").strip()
    with _override_store_lock():
        data = _override_read()
        entry = data['codes'].get(_code_key(code)) or _pending_override.get(code)
        if not entry:
            return False
        try:
            return (time.time() <= float(entry.get('expires_at', 0))
                    and entry.get('cmd_hash') == _cmd_hash(command)
                    and int(entry.get('attempts', 0)) < OVERRIDE_MAX_ATTEMPTS)
        except (TypeError, ValueError):
            return False


def _bump_invalid_code_attempts(data: dict, command: str):
    """无效码 → 计入**同命令**未过期条目的尝试次数（防暴力枚举）；超限即作废并回文案。"""
    for e in data['codes'].values():
        if e.get('cmd_hash') == _cmd_hash(command) and time.time() < float(e.get('expires_at', 0)):
            e['attempts'] = int(e.get('attempts', 0)) + 1
            if e['attempts'] >= OVERRIDE_MAX_ATTEMPTS:
                for k2 in [k for k, v in data['codes'].items()
                           if v.get('cmd_hash') == e['cmd_hash']]:
                    data['codes'].pop(k2, None)
                _drop_memory_mirror(e['cmd_hash'])
                _override_write(data)
                return "❌ 尝试次数超限（5 次）——已作废，请重新请求确认码"
            _override_write(data)
            break
    return None


def _drop_memory_mirror(cmd_hash: str) -> None:
    """按命令哈希清内存镜像（盘上已作废时保持两侧一致）。"""
    for c in [c for c, v in _pending_override.items() if v.get('cmd_hash') == cmd_hash]:
        _pending_override.pop(c, None)
