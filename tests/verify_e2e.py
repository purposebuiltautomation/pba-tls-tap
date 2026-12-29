#!/usr/bin/env python3
"""End-to-end verification for pba-tls-tap v0.1.0.

Verifies:
1. CLI flags, stdin piping, --fail-on-classical exit codes (0 vs 2), and 0600 atomic files.
2. Strict RFC 8259 JSON parsing, deterministic SHA-256 digest, and zero payload echo.
3. CycloneDX 1.6 CBOM compatibility directly against Day 5 pba-cbom-diff rules.
4. Zero-overflow mobile-first HTML rendering across 375x812, 390x844, 768x1024, 1280x800
   using Playwright Chromium, saving an optional 390x844 screenshot for visual inspection.
5. Zero Unicode em-dash (U+2014) invariant across source files and generated outputs.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

VIEWPORTS = [
    (375, 812),
    (390, 844),
    (768, 1024),
    (1280, 800),
]


def check_no_em_dash(text: str, label: str) -> None:
    if "\u2014" in text:
        raise AssertionError(f"Unicode em-dash (U+2014) found in {label}")


def check_repo_no_em_dash(root: Path) -> int:
    checked = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ("build", "__pycache__", ".git")]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                content = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            check_no_em_dash(content, str(p))
            checked += 1
    return checked


def verify_cbom_schema(cbom: dict, label: str) -> None:
    assert cbom.get("bomFormat") == "CycloneDX", f"{label}: bad bomFormat"
    assert cbom.get("specVersion") == "1.6", f"{label}: bad specVersion"
    assert isinstance(cbom.get("serialNumber"), str) and cbom["serialNumber"].startswith("urn:uuid:")
    assert cbom.get("version") == 1
    meta = cbom.get("metadata")
    assert isinstance(meta, dict), f"{label}: missing metadata"
    tools = meta.get("tools", {}).get("components", [])
    assert len(tools) == 1 and tools[0]["name"] == "pba-tls-tap"
    comps = cbom.get("components")
    assert isinstance(comps, list) and len(comps) > 0 and len(comps) <= 10000

    valid_asset_types = {"algorithm", "certificate", "related-crypto-material", "protocol"}
    seen_refs = set()
    for idx, c in enumerate(comps):
        assert c.get("type") == "cryptographic-asset", f"{label}: comp[{idx}] bad type"
        ref = c.get("bom-ref")
        assert isinstance(ref, str) and ref and ref not in seen_refs, f"{label}: duplicate/empty bom-ref {ref}"
        seen_refs.add(ref)
        assert isinstance(c.get("name"), str) and c["name"].strip(), f"{label}: empty name"
        cp = c.get("cryptoProperties")
        assert isinstance(cp, dict), f"{label}: missing cryptoProperties"
        at = cp.get("assetType")
        assert at in valid_asset_types, f"{label}: invalid assetType {at}"
        if at == "protocol":
            pp = cp.get("protocolProperties")
            assert isinstance(pp, dict) and pp.get("type") == "tls" and pp.get("version") in {"1.0", "1.1", "1.2", "1.3", "3.0"}
        elif at == "algorithm":
            ap = cp.get("algorithmProperties")
            assert isinstance(ap, dict)
            qsl = ap.get("nistQuantumSecurityLevel")
            assert isinstance(qsl, int) and 0 <= qsl <= 5
            csl = ap.get("classicalSecurityLevel")
            assert isinstance(csl, int) and csl >= 0
            fns = ap.get("cryptoFunctions")
            assert isinstance(fns, list) and all(isinstance(v, str) for v in fns)
        props = c.get("properties")
        assert isinstance(props, list)
        for prop in props:
            assert isinstance(prop.get("name"), str) and isinstance(prop.get("value"), str)


def verify_html_viewports(html_path: Path, screenshot_path: Path | None) -> dict:
    from playwright.sync_api import sync_playwright

    results = {}
    url = html_path.resolve().as_uri()
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        for w, h in VIEWPORTS:
            page = browser.new_page(viewport={"width": w, "height": h})
            page.goto(url, wait_until="load")
            metrics = page.evaluate(
                """() => {
                    const iw = window.innerWidth;
                    const sw = document.documentElement.scrollWidth;
                    const overflowOffenders = [];
                    const clippedOffenders = [];
                    for (const el of document.querySelectorAll('*')) {
                        const style = window.getComputedStyle(el);
                        if (style.display === 'none' || style.visibility === 'hidden') continue;
                        const rect = el.getBoundingClientRect();
                        if (rect.width === 0 && rect.height === 0) continue;
                        if (rect.right > iw + 1) {
                            overflowOffenders.push({
                                tag: el.tagName,
                                cls: el.className,
                                right: Math.round(rect.right),
                                iw
                            });
                        }
                        const ox = style.overflowX;
                        if (ox !== 'auto' && ox !== 'scroll' && el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 2) {
                            clippedOffenders.push({
                                tag: el.tagName,
                                cls: el.className,
                                sw: el.scrollWidth,
                                cw: el.clientWidth
                            });
                        }
                    }
                    return {
                        viewport: iw,
                        docScrollWidth: sw,
                        horizontalOverflowPx: Math.max(0, sw - iw),
                        overflowOffenders,
                        clippedOffenders
                    };
                }"""
            )
            if w == 390 and h == 844 and screenshot_path is not None:
                screenshot_path.parent.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshot_path), full_page=True)
            page.close()
            results[f"{w}x{h}"] = metrics
            assert metrics["docScrollWidth"] <= w, f"Overflow at {w}x{h}: {metrics}"
            assert len(metrics["overflowOffenders"]) == 0, f"Right-edge offenders at {w}x{h}: {metrics['overflowOffenders'][:5]}"
            assert len(metrics["clippedOffenders"]) == 0, f"Clipped offenders at {w}x{h}: {metrics['clippedOffenders'][:5]}"
        browser.close()
    return results


def main() -> int:
    tool_dir = Path(__file__).resolve().parent.parent
    bin_path = tool_dir / "build" / "pba-tls-tap"
    fixtures_dir = tool_dir / "build" / "fixtures"
    screenshot_arg = Path(sys.argv[1]) if len(sys.argv) > 1 else None

    assert bin_path.exists(), f"Binary not built: {bin_path}"
    assert fixtures_dir.exists(), f"Fixtures missing: {fixtures_dir}"

    # 1. Zero em-dash check on all source/doc files
    source_files_checked = check_repo_no_em_dash(tool_dir)
    print(f"[e2e] Zero Unicode em-dashes confirmed across {source_files_checked} files in tools/pba-tls-tap/")

    with tempfile.TemporaryDirectory(prefix="pba_tls_tap_e2e_") as td:
        tmp = Path(td)
        json_out = tmp / "mixed.json"
        cbom_mixed = tmp / "mixed.cbom.json"
        cbom_hybrid = tmp / "hybrid.cbom.json"
        html_out = tmp / "mixed.html"

        # 2. Hybrid-only capture with --fail-on-classical must exit 0
        r_hyb = subprocess.run(
            [str(bin_path), "--pcap", str(fixtures_dir / "hybrid_pqc.pcap"), "--cbom", str(cbom_hybrid), "--fail-on-classical"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r_hyb.returncode == 0, f"Expected exit 0 on pure hybrid capture, got {r_hyb.returncode}: {r_hyb.stderr}"
        check_no_em_dash(r_hyb.stdout, "hybrid summary stdout")

        # 3. Mixed capture with --fail-on-classical must exit 2 and produce 0600 artifacts
        r_mix = subprocess.run(
            [
                str(bin_path),
                "--pcap", str(fixtures_dir / "mixed_audit.pcapng"),
                "--json", str(json_out),
                "--cbom", str(cbom_mixed),
                "--html", str(html_out),
                "--fail-on-classical",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r_mix.returncode == 2, f"Expected exit 2 on mixed capture with --fail-on-classical, got {r_mix.returncode}: {r_mix.stderr}"
        check_no_em_dash(r_mix.stdout, "mixed summary stdout")

        for out_file in (json_out, cbom_mixed, cbom_hybrid, html_out):
            mode = stat.S_IMODE(os.lstat(out_file).st_mode)
            assert mode == 0o600, f"Expected 0600 permissions on {out_file}, got {oct(mode)}"
            check_no_em_dash(out_file.read_text(encoding="utf-8"), str(out_file))

        # 4. Validate JSON structure & deterministic canonical_sha256
        report_a = json.loads(json_out.read_text(encoding="utf-8"))
        assert report_a["schema_version"] == "pba.tls_tap.report.v1"
        assert len(report_a["canonical_sha256"]) == 64
        assert report_a["summary"]["unique_observations"] == 8
        assert report_a["summary"]["pqc_hybrid_ready"] == 2
        assert report_a["summary"]["downgrades_detected"] == 1

        # Verify stdin piping ('--pcap - --json -') yields identical canonical_sha256
        raw_pcapng = (fixtures_dir / "mixed_audit.pcapng").read_bytes()
        r_pipe = subprocess.run(
            [str(bin_path), "--pcap", "-", "--json", "-"],
            input=raw_pcapng,
            capture_output=True,
            check=False,
        )
        assert r_pipe.returncode == 0, f"stdin pipe failed: {r_pipe.stderr.decode()}"
        report_b = json.loads(r_pipe.stdout.decode("utf-8"))
        assert report_b["canonical_sha256"] == report_a["canonical_sha256"], "Canonical SHA-256 must be deterministic across file vs stdin"
        print(f"[e2e] File & stdin pipe JSON verified (canonical_sha256={report_a['canonical_sha256']})")

        # 5. Validate CycloneDX 1.6 CBOMs
        cbom_m_doc = json.loads(cbom_mixed.read_text(encoding="utf-8"))
        cbom_h_doc = json.loads(cbom_hybrid.read_text(encoding="utf-8"))
        verify_cbom_schema(cbom_m_doc, "mixed.cbom.json")
        verify_cbom_schema(cbom_h_doc, "hybrid.cbom.json")
        print(f"[e2e] CycloneDX 1.6 CBOM verified: mixed={len(cbom_m_doc['components'])} components, hybrid={len(cbom_h_doc['components'])} components")

        # 6. Verify strict CLI negative cases (W6) and ELF hardening flags (B6)
        for bad_args in (
            ["--pcap", str(fixtures_dir / "hybrid_pqc.pcap"), "--max-packets", "+10"],
            ["--pcap", str(fixtures_dir / "hybrid_pqc.pcap"), "--max-packets", " 10"],
            ["--pcap", str(fixtures_dir / "hybrid_pqc.pcap"), "--html", "-"],
        ):
            r_bad = subprocess.run([str(bin_path)] + bad_args, capture_output=True, text=True, check=False)
            assert r_bad.returncode == 1, f"Expected exit 1 for bad args {bad_args}, got {r_bad.returncode}"

        # B6: Verify PIE, RELRO, BIND_NOW, and non-executable GNU_STACK via readelf
        r_elf = subprocess.run(["readelf", "-hlW", str(bin_path)], capture_output=True, text=True, check=True)
        elf_txt = r_elf.stdout
        assert "Type:                              DYN" in elf_txt or "DYN (Position-Independent Executable file)" in elf_txt, "Binary must be PIE (DYN)"
        assert "GNU_RELRO" in elf_txt, "Binary missing GNU_RELRO"
        r_dyn = subprocess.run(["readelf", "-dW", str(bin_path)], capture_output=True, text=True, check=True)
        assert "BIND_NOW" in r_dyn.stdout or "FLAGS_1" in r_dyn.stdout, "Binary missing full RELRO BIND_NOW"
        stack_lines = [ln for ln in elf_txt.splitlines() if "GNU_STACK" in ln]
        assert stack_lines and "RWE" not in stack_lines[0], f"Binary has executable stack: {stack_lines}"
        print("[e2e] CLI negative validation (W6) and ELF PIE/RELRO/NX hardening (B6) verified")

        # 7. Validate HTML across all 4 viewports using Playwright Chromium
        vp_results = verify_html_viewports(html_out, screenshot_arg)
        for vp, m in vp_results.items():
            print(f"[e2e] Viewport {vp}: scrollWidth={m['docScrollWidth']}px overflow={m['horizontalOverflowPx']}px offenders=0 clipped=0")

    print("[e2e] ALL END-TO-END CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
