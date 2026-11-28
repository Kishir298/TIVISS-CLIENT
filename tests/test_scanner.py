from __future__ import annotations

from tiviss_client.scanner import (
    ClamAVScanner,
    NullScanner,
    ScanOutcome,
    ScanResult,
    scan_and_classify,
)


class FixedScanner:
    name = "fixture"

    def __init__(self, outcome, signature=""):
        self.outcome = outcome
        self.signature = signature

    def scan(self, path):
        return ScanResult(outcome=self.outcome, scanner=self.name, signature=self.signature)


class BrokenScanner:
    name = "broken"

    def scan(self, path):
        raise RuntimeError("boom")


def test_null_scanner_is_not_scanned_never_clean(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"data")
    result = NullScanner().scan(path)
    assert result.outcome is ScanOutcome.NOT_SCANNED
    assert result.is_clean is False
    assert scan_and_classify(None, path).outcome is ScanOutcome.NOT_SCANNED


def test_all_four_outcomes_are_distinct(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"data")
    clean = scan_and_classify(FixedScanner(ScanOutcome.CLEAN), path)
    detected = scan_and_classify(
        FixedScanner(ScanOutcome.DETECTED, "Eicar-Test-Signature"), path
    )
    error = scan_and_classify(FixedScanner(ScanOutcome.ERROR), path)
    not_scanned = scan_and_classify(NullScanner(), path)
    assert {clean.outcome, detected.outcome, error.outcome, not_scanned.outcome} == {
        ScanOutcome.CLEAN,
        ScanOutcome.DETECTED,
        ScanOutcome.ERROR,
        ScanOutcome.NOT_SCANNED,
    }
    assert detected.signature == "Eicar-Test-Signature"


def test_broken_scanner_is_error_not_clean(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"data")
    result = scan_and_classify(BrokenScanner(), path)
    assert result.outcome is ScanOutcome.ERROR
    assert result.is_clean is False


def test_invalid_scanner_result_is_error(tmp_path):
    class Bad:
        name = "bad"

        def scan(self, path):
            return "CLEAN"

    path = tmp_path / "f.bin"
    path.write_bytes(b"data")
    assert scan_and_classify(Bad(), path).outcome is ScanOutcome.ERROR


def test_unreachable_clamd_is_error(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"data")
    scanner = ClamAVScanner(host="127.0.0.1", port=1, timeout=0.2)
    result = scanner.scan(path)
    assert result.outcome is ScanOutcome.ERROR
    assert result.is_clean is False


def test_clamd_reply_classification():
    scanner = ClamAVScanner()
    assert scanner._classify(b"stream: OK").outcome is ScanOutcome.CLEAN
    detected = scanner._classify(b"stream: Eicar-Test-Signature FOUND")
    assert detected.outcome is ScanOutcome.DETECTED
    assert detected.signature == "Eicar-Test-Signature"
    assert scanner._classify(b"something odd").outcome is ScanOutcome.ERROR
