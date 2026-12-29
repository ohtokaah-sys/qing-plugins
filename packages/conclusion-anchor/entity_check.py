"""专名/实体冲突判定（2026-12-13 从 __init__ 拆出，判定顺序与日志不变）。"""
import re

from .core import _load_entity_whitelist, _word_match, logger

_ENTITY_CATS = ("model_names", "service_names", "person_names", "project_names")

_ASSERTION_PRE = (r'(?:是|为|等于|默认[用走]?|应该[用走]?|必须[用走]?'
                  r'|走|用|切[换到]?|改成了?|改成?了?|用的?是|改叫|也有|也走|换成)')


def _claim_entities(whitelist: dict, claim_text: str) -> set:
    """收集 claim 里出现的所有已知专名（含别名，按词边界匹配）。"""
    aliases_map = whitelist.get("aliases", {})
    found = set()
    for category in _ENTITY_CATS:
        for entity in whitelist.get(category, []):
            if _word_match(entity, claim_text):
                found.add(entity)
            if any(_word_match(a, claim_text) for a in aliases_map.get(entity, [])):
                found.add(entity)
    return found


def _names_of(entity: str, aliases_map: dict) -> set:
    """实体本体 + 它的所有别名。"""
    return {entity} | set(aliases_map.get(entity, []))


def _has_assertion(names: set, text: str) -> bool:
    """claim 里是否把该实体当成断言对象（前置/后置断言词）。"""
    pats = (_ASSERTION_PRE + r'\s*[\'"]?\s*{entity}',
            r'{entity}\s*(?:是|为|作为|被用作|被选为|也有|也走|换成)')
    return any(re.search(p.format(entity=re.escape(n)), text) for p in pats for n in names)


def _memory_has_other_conflict(whitelist: dict, aliases_map: dict, entity: str, memory_text: str):
    """MEMORY 里没有 entity，但同类别有别的实体 ⇒ 返回那个实体名（用于日志），否则 None。"""
    for category in _ENTITY_CATS:
        cat_entities = set(whitelist.get(category, []))
        if entity not in cat_entities:
            continue
        for other in cat_entities - {entity}:
            if any(_word_match(n, memory_text) for n in _names_of(other, aliases_map)):
                logger.info(
                    f"conclusion-anchor: P1 entity conflict: "
                    f"claim='{entity}' vs memory='{other}' [{category}]"
                )
                return other
        return None
    return None


def _entity_check(claim_text: str, memory_text: str) -> bool:
    """检查 claim 中的专有名词是否与 MEMORY 记录冲突（v7：词边界匹配）。

    Returns: True = 发现硬证据冲突（可用于升级 HARD）
    2026-12-13 拆解：原 73 行/嵌套 6/CCN 16 → 四个小辅助 + 12 行主循环，判定与日志不变。
    """
    whitelist = _load_entity_whitelist()
    if not whitelist:
        return False
    aliases_map = whitelist.get("aliases", {})
    entities = _claim_entities(whitelist, claim_text)
    if not entities:
        return False
    for entity in entities:
        if len(entity) <= 1:
            continue
        names = _names_of(entity, aliases_map)
        if not _has_assertion(names, claim_text):
            continue
        if any(_word_match(n, memory_text) for n in names):
            continue
        if _memory_has_other_conflict(whitelist, aliases_map, entity, memory_text):
            return True
    return False
