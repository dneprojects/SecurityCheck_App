"""Text lookup with fallback to German."""

from __future__ import annotations

import json
import re
from importlib import resources
from typing import Any

FALLBACK = "de"
# {n|one|many}: the first form if the parameter is exactly 1, else the second; a form may hold {placeholders}
_FORMS = re.compile(r"\{(\w+)\|((?:[^{}|]|\{\w+\})*)\|((?:[^{}|]|\{\w+\})*)\}")


def _load(lang: str) -> dict[str, Any]:
    ref = resources.files("security_check") / "locale" / f"{lang}.json"
    if not ref.is_file():
        return {}
    return json.loads(ref.read_text(encoding="utf-8"))


class Texts:
    """Resolves dotted keys, e.g. ``ui.summary``."""

    def __init__(self, lang: str = FALLBACK) -> None:
        self.lang = lang
        self._tables = [_load(lang)] if lang != FALLBACK else []
        self._tables.append(_load(FALLBACK))

    def get(self, key: str, default: Any = None) -> Any:
        for table in self._tables:
            node: Any = table
            for part in key.split("."):
                if not isinstance(node, dict) or part not in node:
                    node = None
                    break
                node = node[part]
            if node is not None:
                return node
        return default

    def t(self, key: str, /, **params: Any) -> str:
        text = self.get(key)
        if not isinstance(text, str):
            return key
        text = _FORMS.sub(lambda m: m.group(2 if type(params.get(m.group(1))) is int and params[m.group(1)] == 1 else 3), text)
        try:
            return text.format(**params)
        except (KeyError, IndexError):
            return text
