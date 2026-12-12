"""Load the 4.x -> WCS field map and check it against a WCS fields.csv."""

import csv
from dataclasses import dataclass, field
from importlib.resources import files
from pathlib import Path

import yaml

CONFIDENCES = {"candidate", "ambiguous", "none"}


@dataclass
class FieldMapping:
    """One entry of data/field_map.yaml."""

    wazuh4_field: str
    wcs_field: str | None
    confidence: str
    reason: str
    source: str
    alternatives: list[str] = field(default_factory=list)
    user_provided: bool = False  # from the user's --field-map file, not from the bundled map

    def wcs_names(self) -> list[str]:
        """Every WCS field this entry points to (the field itself, or the alternatives)."""
        return ([self.wcs_field] if self.wcs_field else []) + self.alternatives


def load_field_map(path: str | Path | None = None) -> dict[str, FieldMapping]:
    """Load the field map (the bundled one by default). Raises ValueError on a bad entry."""
    text = Path(path).read_text(encoding="utf-8") if path else (
        files("siem_rules_upgrade") / "data" / "field_map.yaml"
    ).read_text(encoding="utf-8")
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as err:
        raise ValueError(f"field map {path}: not valid YAML ({err})") from None
    if not isinstance(data, dict):
        raise ValueError(f"field map {path}: must be a mapping of 4.x field names to entries")
    return {str(name): _to_mapping(str(name), entry) for name, entry in data.items()}


def merge_user_map(official: dict[str, FieldMapping], user: dict[str, FieldMapping],
                   prefer_user: bool = False) -> tuple[dict[str, FieldMapping], dict[str, str]]:
    """Add the user's rows (marked user_provided) to the official map.

    A field that both map to different WCS fields is a conflict. The official row stays, unless
    prefer_user. Returns (merged map, {4.x field: conflict text for the report}). Raises ValueError
    for a row the converter would ignore ('integration').
    """
    if "integration" in user:  # convert.py translates it through data/product_map.yaml instead
        raise ValueError("--field-map cannot map 'integration'; it is translated through "
                         "data/product_map.yaml, not the field map")
    merged, conflicts = dict(official), {}
    for name, row in user.items():
        row.user_provided = True
        ours = official.get(name)
        if ours and ours.wcs_names() == row.wcs_names() and ours.confidence == row.confidence:
            continue  # same mapping: nothing to override, keep the official row and its source
        if ours:
            used = ("yours (--prefer-user-map)" if prefer_user
                    else "the official row (pass --prefer-user-map to use yours)")
            conflicts[name] = (f"field map conflict for '{name}': your --field-map says "
                               f"{_targets(row)}, the official row says {_targets(ours)}; used {used}")
            if not prefer_user:
                continue
        merged[name] = row
    return merged, conflicts


def _targets(m: FieldMapping) -> str:
    """The WCS field(s) of a row in words, for conflict messages."""
    return " or ".join(m.wcs_names()) or "no WCS field"


def _to_mapping(name: str, entry: dict) -> FieldMapping:
    """Build and check one FieldMapping, so the YAML cannot say something inconsistent."""
    try:
        mapping = FieldMapping(
            wazuh4_field=name,
            wcs_field=entry["wcs_field"],
            confidence=entry["confidence"],
            reason=entry["reason"],
            source=entry["source"],
            alternatives=list(entry.get("alternatives") or []),
        )
    except (KeyError, TypeError) as err:
        raise ValueError(f"field_map entry {name!r}: missing or bad key {err}") from None
    problem = _consistency_problem(mapping)
    if problem:
        raise ValueError(f"field_map entry {name!r}: {problem}")
    return mapping


def _consistency_problem(m: FieldMapping) -> str | None:
    """Return why an entry is inconsistent, or None if it is fine."""
    if m.confidence not in CONFIDENCES:
        return f"confidence must be one of {sorted(CONFIDENCES)}"
    if m.confidence == "candidate" and (not m.wcs_field or m.alternatives):
        return "candidate needs wcs_field and no alternatives"
    if m.confidence == "ambiguous" and (m.wcs_field or len(m.alternatives) < 2):
        return "ambiguous needs wcs_field: null and at least 2 alternatives"
    if m.confidence == "none" and (m.wcs_field or m.alternatives):
        return "none needs wcs_field: null and no alternatives"
    if not m.source.startswith("https://"):
        return "source must be an https URL"
    return None


def load_wcs_fields(path: str | Path) -> set[str]:
    """Read the 'Field' column of a WCS fields.csv (from wazuh-indexer-plugins)."""
    with open(path, encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if "Field" not in (reader.fieldnames or []):
            raise ValueError(f"{path}: no 'Field' column; is this a WCS fields.csv?")
        return {row["Field"] for row in reader}


def missing_wcs_fields(mappings: dict[str, FieldMapping], wcs_fields: set[str]) -> list[str]:
    """Every 'wazuh4_field -> wcs_field' pair whose WCS field is not in wcs_fields."""
    return [
        f"{m.wazuh4_field} -> {name}"
        for m in mappings.values()
        for name in m.wcs_names()
        if name not in wcs_fields
    ]
