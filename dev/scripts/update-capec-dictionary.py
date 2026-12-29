#!/usr/bin/env python3
# This file is part of Dependency-Track.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.
"""Regenerates the bundled CAPEC dictionary from MITRE's STIX export.

Usage: python3 dev/scripts/update-capec-dictionary.py
"""
import html
import json
import pathlib
import re
import urllib.request

SOURCE_URL = "https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json"
TARGET = pathlib.Path(__file__).resolve().parents[2] / (
    "apiserver/src/main/resources/org/dependencytrack/attackpath/capec.json"
)
MAX_TEXT = 600


def text(value):
    value = html.unescape(re.sub(r"<[^>]+>", " ", value or ""))
    value = " ".join(value.split())
    return value if len(value) <= MAX_TEXT else value[: MAX_TEXT - 3] + "..."


def external_ids(obj, source):
    return [ref["external_id"] for ref in obj.get("external_references", []) if ref["source_name"] == source]


def main():
    with urllib.request.urlopen(SOURCE_URL, timeout=60) as response:
        objects = json.load(response)["objects"]
    by_id = {obj["id"]: obj for obj in objects}
    mitigations = {}
    for rel in objects:
        if rel["type"] == "relationship" and rel.get("relationship_type") == "mitigates":
            action = by_id.get(rel["source_ref"])
            if action:
                mitigations.setdefault(rel["target_ref"], []).append(text(action.get("description")))

    patterns = []
    for obj in objects:
        if obj["type"] != "attack-pattern" or obj.get("revoked") or obj.get("x_capec_status") == "Deprecated":
            continue
        cwes = sorted({int(cwe.removeprefix("CWE-")) for cwe in external_ids(obj, "cwe")})
        if not cwes:
            continue
        capec_id = int(external_ids(obj, "capec")[0].removeprefix("CAPEC-"))
        patterns.append({
            "id": capec_id,
            "name": obj["name"],
            "description": text(obj.get("description")),
            "likelihood": obj.get("x_capec_likelihood_of_attack"),
            "severity": obj.get("x_capec_typical_severity"),
            "cwes": cwes,
            "attackTechniques": sorted(set(external_ids(obj, "ATTACK"))),
            "prerequisites": [text(p) for p in obj.get("x_capec_prerequisites", [])][:5],
            "mitigations": sorted(set(mitigations.get(obj["id"], [])))[:5],
        })

    statement = next(o["definition"]["statement"] for o in objects if o["type"] == "marking-definition")
    TARGET.parent.mkdir(parents=True, exist_ok=True)
    TARGET.write_text(json.dumps(
        {"attribution": statement, "source": SOURCE_URL, "patterns": sorted(patterns, key=lambda p: p["id"])},
        indent=1) + "\n")
    print(f"Wrote {len(patterns)} patterns to {TARGET}")


if __name__ == "__main__":
    main()
