"""system_prompt_stability 路径与状态常量。"""
import os

_HERMES_HOME = os.environ.get("HERMES_HOME", os.path.expanduser("~/.hermes"))
_STATE_DIR = os.path.join(_HERMES_HOME, "state", "system_prompt_stability")
_EVENTS_LOG = os.path.join(_HERMES_HOME, "state", "cache_break_events.log")


def _event_log_path() -> str:
    return _EVENTS_LOG


def _baseline_path(session_id: str) -> str:
    return os.path.join(_STATE_DIR, f"{session_id}.json")
