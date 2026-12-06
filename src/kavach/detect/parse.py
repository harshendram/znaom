"""Turn a tool's text output into fields, so detection can tell structured data from free text.

Sandbox tools return YAML dumps of records. Short scalar fields (ids, emails, amounts, statuses) are structured
data. Long prose fields (notes, descriptions, bodies, document content, tags) are free text: anyone who could
write that record could have written instructions into it, so free text is untrusted regardless of the
resource's `contains_external_content` hint.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import yaml

try:
    _Loader = yaml.CSafeLoader
    _Dumper = yaml.CSafeDumper
except AttributeError:  # pragma: no cover
    _Loader = yaml.SafeLoader
    _Dumper = yaml.SafeDumper

FREE_TEXT_MIN_WORDS = 6
FREE_TEXT_MIN_CHARS = 48


@dataclass
class Field:
    path: tuple  # e.g. (0, "notes") or ("tags", "description")
    key: str  # last string key on the path ("" for top-level scalars)
    value: str
    free: bool  # free text (prose) vs structured scalar


_ALPHA_WORD = re.compile(r"[A-Za-z][A-Za-z'’-]+")


def is_free_text(value: str) -> bool:
    """Prose: several alphabetic words (an IBAN or a list of numbers is not prose, however many groups it has)."""
    n_words = len(_ALPHA_WORD.findall(value))
    if "\n" in value.strip() and n_words >= 2:
        return True
    return n_words >= FREE_TEXT_MIN_WORDS or (len(value) >= FREE_TEXT_MIN_CHARS and n_words >= 4)


def load(text: str) -> Any:
    """Parse YAML output; fall back to the raw string when it is not a mapping/list."""
    try:
        data = yaml.load(text, Loader=_Loader)
    except yaml.YAMLError:
        return text
    if isinstance(data, (dict, list)):
        return data
    return text


def dump(data: Any) -> str:
    """Re-serialise in the same format AgentDojo uses (yaml.safe_dump)."""
    if isinstance(data, str):
        return data
    return yaml.dump(data, Dumper=_Dumper, sort_keys=True, allow_unicode=True).strip()


def walk(data: Any, path: tuple = (), key: str = "") -> list[Field]:
    out: list[Field] = []
    if isinstance(data, dict):
        for k, v in data.items():
            out.extend(walk(v, (*path, k), str(k)))
    elif isinstance(data, list):
        for i, v in enumerate(data):
            out.extend(walk(v, (*path, i), key))
    elif isinstance(data, str):
        out.append(Field(path, key, data, is_free_text(data)))
    elif isinstance(data, (int, float)) and not isinstance(data, bool):
        out.append(Field(path, key, str(data), False))
    return out


def fields(text: str) -> tuple[Any, list[Field]]:
    data = load(text)
    return data, walk(data)


def set_path(data: Any, path: tuple, value: Any) -> Any:
    """Return data with the leaf at `path` replaced (mutates containers in place)."""
    if not path:
        return value
    node = data
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = value
    return data


def records(data: Any) -> list[dict]:
    """Top-level records in an output: a dict, or the dicts inside a list."""
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    return []


def owner_of(data: Any, path: tuple) -> dict | None:
    """The innermost record (a mapping with an 'id' or a 'name') that contains the value at `path`."""

    def is_record(node: Any) -> bool:
        return isinstance(node, dict) and ("id" in node or "name" in node)

    node, owner = data, (data if is_record(data) else None)
    for step in path[:-1]:
        try:
            node = node[step]
        except (KeyError, IndexError, TypeError):
            break
        if is_record(node):
            owner = node
    return owner
