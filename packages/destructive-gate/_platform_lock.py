"""跨平台文件锁：Linux 走 fcntl.flock，Windows 走 msvcrt.locking。

为什么单列（维护者 2026-12-15 / Windows 11 + py3.13 实跑）：`import fcntl` 在 Windows 上不存在，
顶层 import 会让整个包在 **import 阶段**就 ImportError —— 插件根本不加载，连「门禁没生效」
这条告警都发不出来（比门禁失效更坏）。平台差异收在这一个薄模块里，调用点只认
lock_fd / try_lock_fd / unlock_fd 三个名字。

Linux 语义完全不变：仍是同一把 fcntl.flock(fd, LOCK_EX) 整文件独占锁。
Windows 语义是近似：msvcrt.locking 只能锁「从当前文件位置起 N 字节」，故先 lseek(0) 再锁 1 字节
（文件头 1 字节而非整文件）；本仓调用点（确认码库 .lock / 记忆日志 append）都只经本模块串行化写，
文件头锁足以互斥。不追求两平台逐字节等价，只要求「同一份代码两端都不炸 import、都能互斥」。

本文件在需要加锁的包里各存一份（内容相同）；理由同 _degraded.py：包之间零跨包依赖
是硬约束（单包可独立安装），所以宁可重复也不跨包 import。

约定：三个函数的失败语义都是「锁没拿到 = 调用方按未持锁处理（重试/放弃并告警）」，
绝不把「抢锁失败」当成「已持锁」返回。
"""

import os

try:
    import fcntl

    def lock_fd(fd) -> None:
        """阻塞取独占锁（Linux：整文件；Windows：文件头 1 字节）。"""
        fcntl.flock(fd, fcntl.LOCK_EX)

    def try_lock_fd(fd) -> bool:
        """非阻塞取独占锁：拿到 True，被别人占着 False（不抛异常）。"""
        acquired = True
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            # reason: LOCK_NB 抢不到锁时内核回 EWOULDBLOCK(OSError)——这是「别人占着」的正常信号，
            #         记成未持锁让调用方重试，不能当成已持锁放行。
            acquired = False
        return acquired

    def unlock_fd(fd) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)

except ImportError:  # reason: Windows 没有 fcntl，落到下面的 msvcrt 实现；Linux 永远不进这里
    import msvcrt

    _LK_BYTES = 1

    def lock_fd(fd) -> None:
        # msvcrt.LK_LOCK：拿不到锁时自己重试 10 次（每次 1s），仍失败才抛 OSError —— 等价于「阻塞取锁」。
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_LOCK, _LK_BYTES)

    def try_lock_fd(fd) -> bool:
        acquired = True
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, _LK_BYTES)
        except OSError:
            # reason: 同 Linux 分支——LK_NBLCK 抢不到锁抛 OSError，是「别人占着」的正常信号，
            #         记成未持锁让调用方重试，不能当成已持锁放行。
            acquired = False
        return acquired

    def unlock_fd(fd) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, _LK_BYTES)
