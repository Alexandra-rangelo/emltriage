"""Normalized email message model shared across input formats."""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class NormalizedAttachment:
    """Normalized attachment payload."""

    filename: str
    content_type: str
    size: int
    data: bytes


@dataclass
class NormalizedMessage:
    """Normalized message shape independent from source format (.eml/.msg)."""

    source_format: str
    subject: Optional[str] = None
    from_: Optional[str] = None
    to: Optional[str] = None
    cc: Optional[str] = None
    bcc: Optional[str] = None
    reply_to: Optional[str] = None
    sender: Optional[str] = None
    return_path: Optional[str] = None
    date: Optional[str] = None
    message_id: Optional[str] = None
    headers: list[tuple[str, str]] = field(default_factory=list)
    transport_headers_available: bool = False
    text_body: Optional[str] = None
    html_body: Optional[str] = None
    snippet: Optional[str] = None
    attachments: list[NormalizedAttachment] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
