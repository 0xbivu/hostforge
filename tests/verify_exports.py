"""Exercise synthetic advisory assessment and verify the portable export formats."""

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET

import jsonschema

if not __debug__:
    raise RuntimeError("Run the acceptance checks with Python assertions enabled")

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "docs/schemas/v1"
EXAMPLES = ROOT / "docs/examples"
SARIF_LEVELS = {
    "medium": "warning", "high": "error", "informational": "note", "low": "warning", "critical": "error",
}
SEVERITIES = tuple(SARIF_LEVELS)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def validate(name, instance):
    schema = read_json(SCHEMAS / f"{name}.schema.json")
    jsonschema.Draft202012Validator(schema).validate(instance)


def fixture(root, size):
    scope = read_json(EXAMPLES / "scope.json")
    inventory = read_json(EXAMPLES / "inventory.json")
    snapshot = read_json(EXAMPLES / "advisories.json")
    now = int(time.time())
    scope.update(
        profile="deep",
        checks=["packages.vendor-advisories"],
        permissions=["advisory_inputs"],
    )
    scope["budget"]["max_input_bytes"] = 2 * 1024 * 1024
    seed_package = inventory["packages"][0]
    seed_advisory = snapshot["advisories"][0]
    inventory.update(collected_at=now, packages=[])
    snapshot.update(issued_at=now, expires_at=now + 86400, advisories=[])
    for index in range(size):
        identity = dict(seed_package["identity"], package=f"fixture-{index}")
        inventory["packages"].append(dict(seed_package, identity=identity))
        severity = SEVERITIES[index % len(SEVERITIES)]
        snapshot["advisories"].append(dict(seed_advisory, identity=identity, severity=severity))
    for name, value in [("scope", scope), ("inventory", inventory), ("advisories", snapshot)]:
        validate(name, value)
        (root / f"{name}.json").write_text(json.dumps(value), encoding="utf-8")
    pin = hashlib.sha256((root / "advisories.json").read_bytes()).hexdigest()
    return [
        "--inventory", root / "inventory.json",
        "--advisories", root / "advisories.json", "--advisory-sha256", pin,
    ]


def verify_manifest(bundle):
    manifest = read_json(bundle / "manifest.json")
    files = {}
    for path in bundle.rglob("*"):
        assert not path.is_symlink()
        if path.is_file() and path != bundle / "manifest.json":
            data = path.read_bytes()
            files[path.relative_to(bundle).as_posix()] = {
                "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            }
    assert manifest["files"] == files, "Manifest differs from the exported file set or contents"


def verify_sarif(sarif, schema, findings):
    jsonschema.Draft4Validator(read_json(schema)).validate(sarif)
    run, = sarif["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "HostForge"
    assert {rule["id"] for rule in driver["rules"]} == {f["check_id"] for f in findings}
    for result, finding in zip(run["results"], findings, strict=True):
        assert result["partialFingerprints"]["hostforgeFinding/v1"] == finding["id"]
        assert result["ruleId"] == finding["check_id"]
        assert result["level"] == SARIF_LEVELS[finding["severity"]]
        assert result["message"]["text"] == finding["observation"]
        for key, field in [
            ("classification", "classification"), ("confidence", "confidence"),
            ("validationStatus", "validation_status"), ("evidenceRefs", "evidence_refs"),
            ("affectedComponent", "affected_component"), ("remediation", "remediation"),
        ]:
            assert result["properties"][key] == finding[field], key


def verify_ai(ai, findings):
    assert set(ai) == {"schema_version", "handling", "findings"}
    assert "untrusted" in ai["handling"]
    raw_ai = json.dumps(ai)
    for marker in ("fixture-", "example.invalid", "deb12u1", "HF-DEMO-001", "example-local-system"):
        assert marker not in raw_ai
    safe = {"classification", "validation_status", "severity", "confidence", "evidence_refs"}
    for redacted, finding in zip(ai["findings"], findings, strict=True):
        assert set(redacted) == safe | {"remediation", "limitations"}
        assert all(redacted[key] == finding[key] for key in safe)
        assert redacted["remediation"] and redacted["limitations"]


def verify_graph(graph, graphml, findings, evidence_ids):
    root = ET.parse(graphml)
    namespace = {"g": "http://graphml.graphdrawing.org/xmlns"}
    nodes = {node["id"]: node for node in graph["nodes"]}
    assert len(nodes) == len(graph["nodes"])
    for node, xml in zip(graph["nodes"], root.findall(".//g:node", namespace), strict=True):
        assert xml.attrib["id"] == node["id"]
        for field in ("label", "kind"):
            assert xml.find(f"g:data[@key='{field}']", namespace).text == node[field]
    xml_edges = root.findall(".//g:edge", namespace)
    assert len(xml_edges) == len(graph["edges"])
    support = []
    for edge, xml_edge in zip(graph["edges"], xml_edges):
        assert xml_edge.attrib == {"source": edge["source"], "target": edge["target"]}
        source, target = nodes[edge["source"]], nodes[edge["target"]]
        assert edge["evidence_refs"] and set(edge["evidence_refs"]) <= evidence_ids
        if edge["relationship"] == "supported_by":
            assert (source["kind"], target["kind"]) == ("finding", "evidence")
            assert edge["evidence_refs"] == [target["label"]]
            assert edge["basis"] == "inferred_association"
            support.append((source["label"], target["label"]))
        assert xml_edge.find("g:data[@key='basis']", namespace).text == edge["basis"]
        assert xml_edge.find("g:data[@key='relationship']", namespace).text == edge["relationship"]
        assert (xml_edge.find("g:data[@key='evidence_refs']", namespace).text or "") == ",".join(edge["evidence_refs"])
    assert sorted(support) == sorted((f["id"], ref) for f in findings for ref in f["evidence_refs"])


def verify(bundle, sarif_schema, size):
    verify_manifest(bundle)
    documents = {}
    for name in [
        "manifest", "system", "coverage", "findings", "exposure-graph", "validation-results",
        "ai-context",
    ]:
        documents[name] = read_json(bundle / f"{name}.json")
        validate(name, documents[name])
    evidence = read_json(bundle / "evidence/observations.json")
    validate("observations", evidence)
    findings = documents["findings"]
    validate("report", {
        "system": documents["system"], "coverage": documents["coverage"],
        "findings": findings, "evidence": evidence, "validation_results": documents["validation-results"],
    })
    observations = {entry["id"]: entry["observation"] for entry in evidence}
    assert len(observations) == len(evidence) == size + 1
    assert len({f["id"] for f in findings}) == len(findings) == size
    expected = {f"fixture-debian:12:amd64:fixture-{i}": SEVERITIES[i % len(SEVERITIES)] for i in range(size)}
    assert {f["affected_component"]: f["severity"] for f in findings} == expected
    for finding in findings:
        assert finding["classification"] == "potential_known_vulnerability"
        assert finding["validation_status"] == "advisory_correlated"
        assert finding["confidence"] == "medium"
        snapshot, package = (observations[ref] for ref in finding["evidence_refs"])
        assert snapshot["kind"] == "advisory_snapshot"
        assert package["kind"] == "package_assessment" and package["patch_state"] == "affected"
        assert package["component"] == finding["affected_component"]
        assert package["advisory_id"] == finding["advisory_id"]
    verify_ai(documents["ai-context"], findings)
    verify_graph(documents["exposure-graph"], bundle / "exposure-graph.graphml", findings, observations.keys())
    verify_sarif(read_json(bundle / "results.sarif"), sarif_schema, findings)
    summary = set((bundle / "summary.md").read_text(encoding="utf-8").splitlines())
    assert f"Findings: {size}" in summary
    for check in documents["coverage"]:
        assert f"| `{check['check_id']}` | {check['status']} |" in summary
    for finding in findings:
        labels = " / ".join(finding[key] for key in ("classification", "severity", "confidence"))
        assert f"- `{finding['id']}` — {labels}" in summary
    lines = [json.loads(line) for line in (bundle / "findings.jsonl").read_text(encoding="utf-8").splitlines()]
    for line in lines:
        validate("finding", line)
    assert lines == findings
    exported = csv.DictReader(io.StringIO((bundle / "findings.csv").read_text(encoding="utf-8")))
    for row, finding in zip(exported, findings, strict=True):
        assert row == {
            key: "|".join(value) if isinstance(value, list) else str(value)
            for key, value in finding.items() if key not in {"platform", "mitigations"}
        }


def verify_readers(binary, bundle, root, inputs):
    def read(*args):
        return json.loads(subprocess.check_output([binary, *args], timeout=60))

    subprocess.run([binary, "validate", bundle], check=True, stdout=subprocess.DEVNULL, timeout=60)
    findings = read_json(bundle / "findings.json")
    assert read("findings", bundle, "--json") == findings
    assert read("graph", bundle) == read_json(bundle / "exposure-graph.json")
    assert read("export", bundle, "--format", "ai-context") == read_json(bundle / "ai-context.json")
    expected = [{"finding_id": key, "change": "still_observed"} for key in sorted(f["id"] for f in findings)]
    assert read("compare", bundle, bundle) == expected

    system = read_json(bundle / "system.json")
    retest = root / "retest.json"
    retest.write_text(json.dumps(dict(system["scope"], profile="retest")), encoding="utf-8")
    output = root / "retested"
    command = ["retest", bundle, "--scope", retest, *inputs, "--output", output]
    if read("doctor", "--json")["platform"] == system["platform"]:
        assert read(*command) == expected
        assert read("compare", bundle, output) == expected
    else:
        result = subprocess.run([binary, *command], capture_output=True, timeout=60)
        assert result.returncode == 1 and b"same local asset and platform" in result.stderr
        assert not result.stdout and not output.exists()
    verify_scope_rejection(binary, bundle, root, retest)


def verify_scope_rejection(binary, bundle, root, retest):
    altered = root / "altered"
    shutil.copytree(bundle, altered)
    system = read_json(bundle / "system.json")
    manifest = read_json(bundle / "manifest.json")
    scope = system["scope"]
    output = root / "denied-output"
    for change in ({"permissions": []}, {"profile": "quick"}, {"budget": dict(scope["budget"], max_input_bytes=0)}):
        data = (json.dumps(dict(system, scope=scope | change), indent=2) + "\n").encode()
        (altered / "system.json").write_bytes(data)
        manifest["files"]["system.json"] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        (altered / "manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode())
        verify_manifest(altered)
        for args in (
            ["validate", altered], ["findings", altered, "--json"], ["graph", altered],
            ["export", altered, "--format", "ai-context"], ["compare", altered, bundle],
            ["retest", altered, "--scope", retest, "--output", output],
        ):
            result = subprocess.run([binary, *args], capture_output=True, timeout=30)
            assert result.returncode == 1 and b"scope" in result.stderr, (change, args, result.stderr)
            assert not result.stdout and not output.exists(), (change, args)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("hostforge", type=Path)
    parser.add_argument("sarif_schema", type=Path)
    parser.add_argument("--reader", type=Path, help="second trusted CLI to check bundle compatibility")
    parser.add_argument("--records", type=int, default=1)
    parser.add_argument("--runs", type=int, default=1)
    args = parser.parse_args()
    if args.records < 1 or args.runs < 1:
        parser.error("records and runs must be positive")
    for schema in SCHEMAS.glob("*.json"):
        jsonschema.Draft202012Validator.check_schema(read_json(schema))
    assessment_ms, validation_ms = [], []
    with tempfile.TemporaryDirectory(prefix="hostforge-check-") as directory:
        root = Path(directory)
        inputs = fixture(root, args.records)
        command = ["assess", "--scope", root / "scope.json", *inputs]
        # Wait on the stderr pipe so POSIX timeout polling does not round the benchmark up.
        options = dict(check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60)
        for index in range(args.runs):
            bundle = root / f"bundle-{index}"
            start = time.perf_counter()
            subprocess.run([args.hostforge, *command, "--output", bundle], **options)
            validated = time.perf_counter()
            subprocess.run([args.hostforge, "validate", bundle], **options)
            finished = time.perf_counter()
            assessment_ms.append((validated - start) * 1000)
            validation_ms.append((finished - validated) * 1000)
        verify(bundle, args.sarif_schema, args.records)
        size = sum(path.stat().st_size for path in bundle.rglob("*") if path.is_file())
        verify_readers(args.reader or args.hostforge, bundle, root, inputs)
    print(f"Findings {args.records}, runs {args.runs}, bundle bytes {size}")
    print(f"Assessment and export median {statistics.median(assessment_ms):.2f} ms "
          f"(min {min(assessment_ms):.2f}, max {max(assessment_ms):.2f})")
    print(f"Bundle validation median {statistics.median(validation_ms):.2f} ms "
          f"(min {min(validation_ms):.2f}, max {max(validation_ms):.2f})")
    print("Verified manifest, schemas, AI context, Markdown, JSONL, CSV, OASIS SARIF and graph evidence.")
    print("All six bundle readers rejected conflicting permissions, profiles and byte budgets.")


if __name__ == "__main__":
    main()
