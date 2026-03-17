"""Unit tests for .msg format support."""

from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from emltriage.core.models import AnalysisMode
from emltriage.core.parser import (
    InvalidMsgFileError,
    MessageParseError,
    detect_email_format,
    parse_email_file,
)


def test_detect_email_format_eml(tmp_path: Path):
    eml_path = tmp_path / "sample.eml"
    eml_path.write_bytes(
        b"From: sender@example.com\nTo: rcpt@example.com\nSubject: Test\n\nBody"
    )

    assert detect_email_format(eml_path) == "eml"


def test_detect_email_format_msg_signature(tmp_path: Path):
    msg_path = tmp_path / "sample.bin"
    msg_path.write_bytes(bytes.fromhex("D0CF11E0A1B11AE1") + b"payload")

    assert detect_email_format(msg_path) == "msg"


def test_parse_msg_invalid_signature_raises_controlled_error(tmp_path: Path):
    msg_path = tmp_path / "bad.msg"
    msg_path.write_bytes(b"not-a-valid-msg")

    with pytest.raises(InvalidMsgFileError):
        parse_email_file(
            file_path=msg_path,
            output_dir=tmp_path / "out",
            mode=AnalysisMode.TRIAGE,
        )


def test_parse_msg_full_pipeline_with_stub_parser(tmp_path: Path, monkeypatch):
    class FakeMsOxMessage:
        def __init__(self, path: str):
            self.path = path

        def get_properties(self):
            return {
                "subject": "MSG Subject",
                "from": "sender@example.com",
                "to": "recipient@example.com",
                "Body": "Body with URL http://example.com",
            }

        def save_email_file(self, path: str):
            content = (
                "From: sender@example.com\n"
                "To: recipient@example.com\n"
                "Subject: Stub Converted\n"
                "Date: Tue, 05 Mar 2026 10:00:00 +0000\n"
                "\n"
                "Body with URL http://example.com"
            )
            Path(path).write_text(content, encoding="utf-8")
            return path

    monkeypatch.setitem(sys.modules, "msg_parser", SimpleNamespace(MsOxMessage=FakeMsOxMessage))

    msg_path = tmp_path / "good.msg"
    msg_path.write_bytes(bytes.fromhex("D0CF11E0A1B11AE1") + b"fake-msg-content")

    artifacts = parse_email_file(
        file_path=msg_path,
        output_dir=tmp_path / "out",
        mode=AnalysisMode.TRIAGE,
    )

    assert artifacts.metadata.input_format == "msg"
    assert artifacts.metadata.transport_headers_available is False
    assert len(artifacts.bodies) >= 1
    assert any(ioc.value == "example.com" for ioc in artifacts.iocs)


def test_parse_msg_missing_dependency_raises_controlled_error(tmp_path: Path, monkeypatch):
    monkeypatch.delitem(sys.modules, "msg_parser", raising=False)

    real_import = __import__

    def fake_import(name, *args, **kwargs):
        if name == "msg_parser":
            raise ImportError("missing")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", fake_import)

    msg_path = tmp_path / "missing-lib.msg"
    msg_path.write_bytes(bytes.fromhex("D0CF11E0A1B11AE1") + b"payload")

    with pytest.raises(MessageParseError):
        parse_email_file(
            file_path=msg_path,
            output_dir=tmp_path / "out",
            mode=AnalysisMode.TRIAGE,
        )
