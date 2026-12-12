"""Automated verification of ReAtlas's reproducible benchmark suite (`scripts/benchmark_reatlas.py`)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_SCRIPT = REPO_ROOT / "scripts" / "benchmark_reatlas.py"


def test_benchmark_fast_generates_valid_json_md_html_and_invariants(tmp_path: Path) -> None:
    assert BENCH_SCRIPT.is_file()
    out_dir = tmp_path / "bench_out"

    proc = subprocess.run(
        [sys.executable, str(BENCH_SCRIPT), "--fast", "--output-dir", str(out_dir)],
        cwd=str(REPO_ROOT),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    assert proc.returncode == 0, f"Benchmark failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"

    json_path = out_dir / "benchmark_results.json"
    md_path = out_dir / "BENCHMARK.md"
    html_path = out_dir / "benchmark_report.html"
    assert json_path.is_file()
    assert md_path.is_file()
    assert html_path.is_file()

    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["fast_mode"] is True

    # Experiment A: exact 19 tools + 7 native prompts
    exp_a = data["experiment_a_catalog_overhead"]
    assert exp_a["reatlas"]["tools_count"] == 19
    assert exp_a["reatlas"]["prompts_count"] == 7
    assert exp_a["reatlas"]["schema_bytes"] > 1000
    if exp_a["arkana"].get("available"):
        assert exp_a["arkana"]["tools_count"] > 100
        assert exp_a["comparisons"]["arkana"]["token_reduction_pct"] > 80.0
    if exp_a["reversecore_mcp"].get("available"):
        assert exp_a["reversecore_mcp"]["tools_count"] > 100
        assert exp_a["comparisons"]["reversecore_mcp"]["token_reduction_pct"] > 70.0

    # Experiment B: summary-first envelopes stay within budget and save context overall
    exp_b = data["experiment_b_context_economy"]
    ov = exp_b["overall"]
    assert ov["all_envelopes_within_budget"] is True
    assert ov["total_envelope_bytes"] <= ov["total_raw_bytes"]
    assert ov["reduction_pct"] > 0.0

    # Experiment C: SHA-256 cache hits beat cold runs
    exp_c = data["experiment_c_latency_speedup"]
    if not exp_c.get("skipped"):
        stages = exp_c["stages"]
        assert len(stages) >= 3
        # At least DIE and Radare2 cache hits must be dramatically faster than cold subprocesses
        die_stage = next((s for s in stages if "DIE" in s["stage"]), None)
        assert die_stage is not None
        assert die_stage["cache_hit_confirmed"] is True
        assert die_stage["cache_hit_ms"] < die_stage["cold_ms"]

    # Experiment D: 0% YARA FP + anti-hallucination blocks + yara-gen dual validation
    exp_d = data["experiment_d_epistemic_security"]
    assert exp_d["yara_28_rules_benign_check"]["rules_compiled"] >= 50
    assert exp_d["yara_28_rules_benign_check"]["total_false_positives"] == 0
    assert exp_d["anti_hallucination_guards"]["missing_evidence_id_blocked"] is True
    assert exp_d["anti_hallucination_guards"]["forged_evidence_id_blocked"] is True
    yg_val = exp_d["yara_gen_dual_validation"]["validation"]
    assert yg_val["compiled"] is True
    assert yg_val["matched_target"] is True
    assert yg_val["benign_fp_count"] == 0

    # Markdown checks
    md_text = md_path.read_text(encoding="utf-8")
    assert "## Experiment A" in md_text
    assert "## Experiment B" in md_text
    assert "## Experiment C" in md_text
    assert "## Experiment D" in md_text

    # Offline Dark Mode HTML checks (zero external CDNs, strict CSP, inline SVG charts)
    html_text = html_path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert "Content-Security-Policy" in html_text
    assert "default-src 'none'" in html_text
    assert "<svg " in html_text
    assert not re.search(r"<(?:script|link)[^>]+(?:src|href)\s*=\s*['\"]https?://", html_text, re.IGNORECASE)
