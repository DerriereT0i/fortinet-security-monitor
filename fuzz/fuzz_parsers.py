"""Atheris fuzz target for the text parsers that read data from remote feeds or settings.

Run (Linux, Python 3.12+):
    pip install --require-hashes -r requirements/fuzz.txt
    python fuzz/fuzz_parsers.py -max_total_time=60
"""

import os
import sys

import atheris

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

with atheris.instrument_imports():
    import monitor


def TestOneInput(data: bytes) -> None:  # noqa: N802 (name required by Atheris)
    fdp = atheris.FuzzedDataProvider(data)
    range_text = fdp.ConsumeUnicodeNoSurrogates(256)
    version = fdp.ConsumeUnicodeNoSurrogates(64)
    rest = fdp.ConsumeUnicodeNoSurrogates(1024)

    # Advisory version ranges (FortiGuard CSAF) compared with an installed version.
    rng = monitor.parse_csaf_range(range_text)
    if rng is not None:
        assert isinstance(monitor.in_range(version, rng), bool)

    # INSTALLED_VERSIONS setting: only ConfigError is an accepted failure.
    try:
        installed = monitor.parse_installed_versions(rest)
    except monitor.ConfigError:
        installed = {}
    for value in installed.values():
        monitor.in_range(value, {"start_incl": version})

    # Advisory text cleanup.
    assert isinstance(monitor._html_to_text(rest), str)

    # Ubiquiti bulletins: HTML -> text -> issue blocks, and single affected / mitigation lines.
    text = monitor.unifi_text(rest)
    assert isinstance(text, str)
    for block in monitor.parse_unifi_bulletin(text) + monitor.parse_unifi_bulletin(rest):
        for _label, _models, unifi_rng in block["affected"]:
            assert isinstance(monitor.in_range(version, unifi_rng), bool)
    affected = monitor.parse_unifi_affected(range_text)
    if affected is not None:
        assert isinstance(monitor.in_range(version, affected[2]), bool)
    mitigation = monitor.parse_unifi_mitigation(range_text)
    assert mitigation is None or isinstance(mitigation[2], str)

    # Synology advisories: product names, the 'Affected Products' table of a page, and the resulting ranges.
    product, branch = monitor.parse_synology_product(range_text)
    assert isinstance(product, str) and isinstance(branch, str)
    vuln = monitor.vuln_from_synology("Synology-SA-99:99", range_text, "https://example.invalid", rest, "2099-01-01",
                                      rest)
    assert 0.0 <= vuln.score <= 10.0
    for _product, synology_rng in vuln.affected:
        assert isinstance(monitor.in_range(version, synology_rng), bool)

    # Palo Alto Networks advisories: version rows and the cells of the affected and fixed columns.
    product, branch = monitor.parse_paloalto_row(range_text)
    assert isinstance(product, str) and isinstance(branch, str)
    for _platform, tokens, upcoming in monitor.parse_paloalto_cell(rest):
        assert isinstance(tokens, list) and isinstance(upcoming, bool)
    pan = monitor.vuln_from_paloalto({"ID": "CVE-2099-0001", "date": "2099-01-01", "baseScore": 5.0,
                                      "title": range_text, "version": [range_text, version],
                                      "affected": [rest, range_text], "fixed": [range_text, rest],
                                      "problem": [{"value": rest}]})
    if pan is not None:
        assert 0.0 <= pan.score <= 10.0
        for _product, pan_rng in pan.affected:
            assert isinstance(monitor.in_range(version, pan_rng), bool)

    # Stormshield advisory pages: products table, product sections, version and solution lines.
    assert isinstance(monitor.stormshield_not_affected(rest), bool)
    storm = monitor.vuln_from_stormshield("STORM-2099-001", range_text, "https://example.invalid", "2099-01-01", rest)
    assert 0.0 <= storm.score <= 10.0
    for _product, storm_rng in storm.affected + (monitor.parse_stormshield_versions([range_text], "sns") or []):
        assert isinstance(monitor.in_range(version, storm_rng), bool)

    # Cisco: 'First Fixed Release' tables, CSAF product trees, release spellings.
    for _label, _branch, fixed in monitor.parse_cisco_fixed_releases(rest):
        assert len(fixed) <= 60
    cisco = monitor.vuln_from_cisco("cisco-sa-x", range_text, rest, version, "2099-01-01", {
        "document": {"notes": [{"title": "Fixed Software", "text": rest}]},
        "product_tree": {"branches": [{"category": "product_family", "name": range_text, "branches": [
            {"category": "service_pack", "name": version, "product": {"product_id": "P1"}}]}]},
        "vulnerabilities": [{"product_status": {"known_affected": ["P1"]}}]})
    for _product, cisco_rng in cisco.affected:
        assert isinstance(monitor.in_range(rest[:64], cisco_rng), bool)

    # Cohesity advisories (Markdown), and their version lines.
    cohesity = monitor.vuln_from_cohesity("COH-2099-0001", rest, "2099-01-01")
    assert 0.0 <= cohesity.score <= 10.0
    for _product, coh_rng in cohesity.affected + [("x", r) for r in monitor.parse_cohesity_ranges(range_text)]:
        assert isinstance(monitor.in_range(version, coh_rng), bool)

    # QNAP advisory pages (affected products tables).
    qnap = monitor.vuln_from_qnap({"bulletin_id": "QSA-99-01", "summary": rest, "title": range_text}, rest)
    assert 0.0 <= qnap.score <= 10.0
    for _product, qnap_rng in qnap.affected:
        assert isinstance(monitor.in_range(version, qnap_rng), bool)

    # Sophos advisory pages (products table).
    sophos = monitor.vuln_from_sophos("sophos-sa-20990101-x", range_text, rest, "2099-01-01", rest)
    for _product, sophos_rng in sophos.affected:
        assert isinstance(monitor.in_range(version, sophos_rng), bool)

    # MikroTik advisories (fixed releases written in words).
    mikrotik = monitor.vuln_from_mikrotik("cve-2099-0001", range_text, rest, "2099-01-01")
    for _product, mikrotik_rng in mikrotik.affected:
        assert isinstance(monitor.in_range(version, mikrotik_rng), bool)
    assert isinstance(monitor.advice(mikrotik, {"routeros": version}), str)

    # Vendors read from their CVE records: version spellings of Citrix, Check Point and Zyxel, split bounds, titles.
    hooks = [monitor.citrix_cve5_range("NetScaler ADC", {"start_incl": range_text, "end_excl": version}),
             monitor.checkpoint_cve5_range("x", {"exact": range_text}), monitor.zyxel_cve5_range("x", {"exact": rest}),
             monitor.vmware_cve5_range("x", {"start_incl": range_text, "end_excl": rest[:80]}),
             monitor.vmware_cve5_range("x", {"exact": range_text})]
    for _product, cna_rng in monitor.split_upper_bounds([("x", r) for r in hooks] + [("x", {"end_excl": version})]):
        assert isinstance(monitor.in_range(rest[:64], cna_rng), bool)
    assert isinstance(monitor.cna_title(monitor.Vuln(id="x", description=rest, advisory=(range_text, ""))), str)
    for key in ("citrix", "checkpoint", "zyxel", "watchguard", "vmware", "veeam"):
        record = {"cveMetadata": {"cveId": "CVE-2099-0001"}, "containers": {"cna": {
            "title": range_text, "affected": [{"vendor": range_text, "product": rest[:80], "versions": [
                {"status": "affected", "version": range_text, "lessThan": version},
                {"status": "affected", "version": rest[:60]}]}]}}}
        for _product, rec_rng in monitor.vuln_from_cve5(record, monitor.VENDORS_REGISTRY[key]).affected:
            assert isinstance(monitor.in_range(version, rec_rng), bool)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
