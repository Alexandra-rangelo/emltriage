"""Main email parser orchestrator for .eml and .msg inputs."""

import hashlib
import uuid
from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Optional

from emltriage.core.analysis.impersonation import detect_impersonation
from emltriage.core.analysis.risk import calculate_risk_score
from emltriage.core.extract.attachments import extract_attachments
from emltriage.core.extract.auth import extract_authentication_results
from emltriage.core.extract.bodies import extract_bodies
from emltriage.core.extract.headers import extract_headers, get_all_header_values
from emltriage.core.extract.iocs import extract_all_iocs
from emltriage.core.extract.received import parse_received_headers
from emltriage.core.extract.urls import extract_all_urls
from emltriage.core.models import AnalysisMode, Artifacts, CaseMetadata, IOCsExtracted, IOCType
from emltriage.core.normalized_message import NormalizedMessage
from emltriage.utils.logging import get_logger

logger = get_logger(__name__)

_MSG_OLE2_SIGNATURE = bytes.fromhex("D0CF11E0A1B11AE1")
_SUPPORTED_FORMATS = {"eml", "msg"}
_TRANSPORT_HEADERS = {
    "received",
    "authentication-results",
    "received-spf",
    "dkim-signature",
    "arc-seal",
    "arc-message-signature",
    "arc-authentication-results",
}


class MessageParseError(RuntimeError):
    """Generic parse error for mail inputs."""


class InvalidMsgFileError(MessageParseError):
    """Invalid/corrupted MSG file error."""


class UnsupportedEmailFormatError(MessageParseError):
    """Unsupported email format error."""


def parse_email_file(
    file_path: Path,
    output_dir: Path,
    mode: AnalysisMode = AnalysisMode.TRIAGE,
    offline: bool = True,
    redact: bool = False,
    perform_dns_lookup: bool = False,
    brand_config_path: Optional[Path] = None,
    impersonation_algorithm: str = "weighted",
    excluded_brands: Optional[list[str]] = None,
    skip_impersonation: bool = False,
) -> Artifacts:
    """Parse an email file (.eml/.msg) and extract all artifacts."""
    logger.info(f"Parsing email file: {file_path}")

    raw_bytes = file_path.read_bytes()
    input_hash = hashlib.sha256(raw_bytes).hexdigest()
    run_id = str(uuid.uuid4())

    detected_format = detect_email_format(file_path, raw_bytes=raw_bytes)
    msg, normalized = _parse_to_email_message(file_path, raw_bytes=raw_bytes, fmt=detected_format)

    attachments_dir = output_dir / "attachments"
    attachments_dir.mkdir(parents=True, exist_ok=True)

    metadata = CaseMetadata(
        run_id=run_id,
        timestamp=datetime.now(timezone.utc),
        input_filename=file_path.name,
        input_format=detected_format,
        input_hash_sha256=input_hash,
        input_size=len(raw_bytes),
        transport_headers_available=normalized.transport_headers_available,
        parsing_warnings=normalized.warnings,
        analysis_mode=mode,
        offline_mode=offline,
        redact_mode=redact,
    )

    headers = extract_headers(msg)
    bodies = extract_bodies(msg, output_dir=output_dir)
    urls = extract_all_urls(bodies)

    perform_deep = mode == AnalysisMode.DEEP
    attachments = extract_attachments(msg, output_dir=attachments_dir, perform_deep_analysis=perform_deep)

    received_headers = get_all_header_values(headers, "Received")
    routing = parse_received_headers(received_headers)

    auth_email_bytes = raw_bytes if detected_format == "eml" else None
    authentication = extract_authentication_results(
        headers,
        perform_dkim_verify=not offline and perform_deep,
        perform_dns_lookup=perform_dns_lookup and not offline,
        raw_email_bytes=auth_email_bytes,
    )

    iocs = extract_all_iocs(headers, bodies, urls, attachments)

    artifacts = Artifacts(
        metadata=metadata,
        headers=headers,
        routing=routing,
        authentication=authentication,
        bodies=bodies,
        attachments=attachments,
        urls=urls,
        iocs=iocs,
        impersonation=[],
        risk=None,
    )

    if not skip_impersonation:
        logger.debug("Detecting brand/domain impersonation")
        impersonation_findings = detect_impersonation(
            artifacts=artifacts,
            brand_config_path=brand_config_path,
            algorithm=impersonation_algorithm,
            excluded_brands=excluded_brands,
        )
        artifacts.impersonation = impersonation_findings
        logger.info(f"Impersonation detection: {len(impersonation_findings)} findings")

    logger.debug("Calculating risk score")
    artifacts.risk = calculate_risk_score(artifacts)

    logger.info(
        "Parsing complete: "
        f"{len(headers)} headers, {len(bodies)} bodies, {len(attachments)} attachments, "
        f"{len(urls)} URLs, {len(iocs)} IOCs"
    )

    return artifacts


def parse_eml_file(
    file_path: Path,
    output_dir: Path,
    mode: AnalysisMode = AnalysisMode.TRIAGE,
    offline: bool = True,
    redact: bool = False,
    perform_dns_lookup: bool = False,
    brand_config_path: Optional[Path] = None,
    impersonation_algorithm: str = "weighted",
    excluded_brands: Optional[list[str]] = None,
    skip_impersonation: bool = False,
) -> Artifacts:
    """Backward-compatible wrapper that now supports .eml and .msg."""
    return parse_email_file(
        file_path=file_path,
        output_dir=output_dir,
        mode=mode,
        offline=offline,
        redact=redact,
        perform_dns_lookup=perform_dns_lookup,
        brand_config_path=brand_config_path,
        impersonation_algorithm=impersonation_algorithm,
        excluded_brands=excluded_brands,
        skip_impersonation=skip_impersonation,
    )


def detect_email_format(file_path: Path, raw_bytes: Optional[bytes] = None) -> str:
    """Detect input format using signature-first strategy with extension fallback."""
    data = raw_bytes if raw_bytes is not None else file_path.read_bytes()
    suffix = file_path.suffix.lower().lstrip(".")

    if data.startswith(_MSG_OLE2_SIGNATURE):
        return "msg"

    # RFC822-like signal for .eml content.
    if b"\nFrom:" in data or b"\nSubject:" in data or b"\nDate:" in data:
        return "eml"

    if suffix in _SUPPORTED_FORMATS:
        return suffix

    raise UnsupportedEmailFormatError(
        "Formato no soportado. Solo se admiten archivos .eml y .msg"
    )


def _parse_to_email_message(file_path: Path, raw_bytes: bytes, fmt: str) -> tuple[EmailMessage, NormalizedMessage]:
    if fmt == "eml":
        msg = parse_email_bytes(raw_bytes)
        normalized = _normalize_from_email_message(msg, source_format="eml")
        return msg, normalized

    if fmt == "msg":
        return _parse_msg_to_email_message(file_path)

    raise UnsupportedEmailFormatError(f"Unsupported detected format: {fmt}")


def _parse_msg_to_email_message(file_path: Path) -> tuple[EmailMessage, NormalizedMessage]:
    """Parse MSG using msg-parser and compose a compatible EmailMessage."""
    try:
        from msg_parser import MsOxMessage
    except Exception as exc:
        raise MessageParseError(
            "No fue posible procesar .msg porque falta la dependencia msg-parser"
        ) from exc

    if not file_path.read_bytes().startswith(_MSG_OLE2_SIGNATURE):
        raise InvalidMsgFileError(
            "El archivo cargado no corresponde a un mensaje Outlook valido"
        )

    try:
        msg_obj = MsOxMessage(str(file_path))
    except Exception as exc:
        raise InvalidMsgFileError(
            "El archivo .msg no pudo procesarse porque esta corrupto o incompleto"
        ) from exc

    properties = _safe_msg_properties(msg_obj)

    try:
        parsed = _compose_email_from_msg_object(msg_obj, properties)
    except Exception as exc:
        raise InvalidMsgFileError("No fue posible extraer el contenido del archivo .msg") from exc

    normalized = _normalize_from_email_message(parsed, source_format="msg")
    normalized.subject = normalized.subject or _pick_property(properties, "subject")
    normalized.from_ = normalized.from_ or _pick_property(properties, "from", "sender")
    normalized.to = normalized.to or _pick_property(properties, "to", "recipients")
    normalized.cc = normalized.cc or _pick_property(properties, "cc")
    normalized.bcc = normalized.bcc or _pick_property(properties, "bcc")
    normalized.reply_to = normalized.reply_to or _pick_property(properties, "reply_to", "reply-to")
    normalized.sender = normalized.sender or _pick_property(properties, "sender")
    normalized.return_path = normalized.return_path or _pick_property(properties, "return_path", "return-path")
    normalized.date = normalized.date or _pick_property(properties, "date", "sent_date")
    normalized.message_id = normalized.message_id or _pick_property(properties, "message_id", "message-id")

    if not normalized.text_body and not normalized.html_body:
        body = _pick_property(properties, "body", "text_body")
        if body:
            normalized.text_body = body
            normalized.warnings.append("MSG parsed without full MIME body structure; using extracted body text.")

    if not normalized.transport_headers_available:
        normalized.warnings.append(
            "No transport/internet headers found in MSG; authentication and routing may be partial."
        )

    return parsed, normalized


def _compose_email_from_msg_object(msg_obj: object, properties: dict) -> EmailMessage:
    """Compose an EmailMessage from msg-parser object without temp files."""
    msg = EmailMessage(policy=policy.default)

    raw_header = getattr(msg_obj, "header", None)
    if raw_header is not None:
        try:
            for name, value in raw_header.items():
                if value:
                    try:
                        msg[name] = str(value)
                    except Exception:
                        continue
        except Exception:
            pass

    _set_header_if_missing(msg, "Subject", _pick_property(properties, "Subject") or getattr(msg_obj, "subject", None))
    _set_header_if_missing(msg, "From", _pick_property(properties, "SenderRepresentingSmtpAddress", "From") or getattr(msg_obj, "sender", None))
    _set_header_if_missing(msg, "To", _pick_property(properties, "DisplayTo", "To") or getattr(msg_obj, "to", None))
    _set_header_if_missing(msg, "Cc", _pick_property(properties, "DisplayCc", "CC") or getattr(msg_obj, "cc", None))
    _set_header_if_missing(msg, "Bcc", _pick_property(properties, "DisplayBcc", "BCC") or getattr(msg_obj, "bcc", None))
    _set_header_if_missing(msg, "Reply-To", _pick_property(properties, "ReplyRecipientNames", "Reply-To") or getattr(msg_obj, "reply_to", None))
    _set_header_if_missing(msg, "Date", _pick_property(properties, "DeliverTime", "Date") or getattr(msg_obj, "sent_date", None))
    _set_header_if_missing(msg, "Message-ID", _pick_property(properties, "InternetMessageId") or getattr(msg_obj, "message_id", None))

    body = getattr(msg_obj, "body", None) or _pick_property(properties, "Body", "Html")
    body_str = _to_text(body)
    is_html = "<html" in body_str.lower() if body_str else False

    if body_str:
        if is_html:
            msg.set_content("No disponible")
            msg.add_alternative(body_str, subtype="html")
        else:
            msg.set_content(body_str)
    else:
        msg.set_content("No disponible")

    for attachment in getattr(msg_obj, "attachments", []) or []:
        data = getattr(attachment, "data", None)
        if data is None:
            continue

        try:
            if isinstance(data, str):
                data = data.encode("utf-8", errors="replace")
            elif not isinstance(data, bytes):
                data = bytes(data)
        except Exception:
            continue

        mime_tag = getattr(attachment, "AttachMimeTag", None) or "application/octet-stream"
        maintype, subtype = _split_mime(mime_tag)
        filename = (
            getattr(attachment, "Filename", None)
            or getattr(attachment, "AttachLongFilename", None)
            or getattr(attachment, "AttachFilename", None)
            or "attachment.bin"
        )
        try:
            msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
        except Exception:
            continue

    return msg


def _set_header_if_missing(msg: EmailMessage, name: str, value: Optional[str]) -> None:
    if value and name not in msg:
        try:
            msg[name] = str(value)
        except Exception:
            return


def _to_text(value: object) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip()
        return text if text else None
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace").strip()
        return text if text else None
    text = str(value).strip()
    return text if text else None


def _split_mime(mime_tag: str) -> tuple[str, str]:
    if "/" not in mime_tag:
        return "application", "octet-stream"
    maintype, subtype = mime_tag.split("/", 1)
    maintype = maintype.strip().lower() or "application"
    subtype = subtype.strip().lower() or "octet-stream"
    return maintype, subtype


def _safe_msg_properties(msg_obj: Any) -> dict:
    try:
        props = msg_obj.get_properties()
        if isinstance(props, dict):
            return props
    except Exception:
        return {}
    return {}


def _pick_property(properties: dict, *keys: str) -> Optional[str]:
    for key in keys:
        if key in properties and properties[key] is not None:
            val = properties[key]
            return str(val).strip() if str(val).strip() else None
    return None


def _normalize_from_email_message(msg: EmailMessage, source_format: str) -> NormalizedMessage:
    headers = [(name, str(value)) for name, value in msg.items()]
    normalized = NormalizedMessage(
        source_format=source_format,
        subject=msg.get("Subject"),
        from_=msg.get("From"),
        to=msg.get("To"),
        cc=msg.get("Cc"),
        bcc=msg.get("Bcc"),
        reply_to=msg.get("Reply-To"),
        sender=msg.get("Sender"),
        return_path=msg.get("Return-Path"),
        date=msg.get("Date"),
        message_id=msg.get("Message-ID"),
        headers=headers,
        transport_headers_available=any(name.lower() in _TRANSPORT_HEADERS for name, _ in headers),
    )

    text_body, html_body = _extract_message_bodies(msg)
    normalized.text_body = text_body
    normalized.html_body = html_body

    if text_body:
        normalized.snippet = text_body.strip()[:280]
    elif html_body:
        normalized.snippet = html_body.strip()[:280]

    return normalized


def _extract_message_bodies(msg: EmailMessage) -> tuple[Optional[str], Optional[str]]:
    text_body = None
    html_body = None

    for part in msg.walk():
        content_type = part.get_content_type()
        disposition = part.get_content_disposition() or ""
        if disposition.startswith("attachment"):
            continue

        payload = part.get_payload(decode=True)
        if payload is None:
            continue

        charset = part.get_content_charset() or "utf-8"
        try:
            decoded = payload.decode(charset, errors="replace") if isinstance(payload, bytes) else str(payload)
        except Exception:
            decoded = payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else str(payload)

        if content_type == "text/plain" and not text_body:
            text_body = decoded
        elif content_type == "text/html" and not html_body:
            html_body = decoded

    return text_body, html_body


def parse_email_bytes(raw_bytes: bytes) -> EmailMessage:
    """Parse RFC822 bytes into an EmailMessage."""
    from email.parser import BytesParser

    parser = BytesParser(policy=policy.default)
    return parser.parsebytes(raw_bytes)


def create_iocs_json(artifacts: Artifacts, filter_infrastructure: bool = True) -> IOCsExtracted:
    """Create IOCs JSON from artifacts with infrastructure filtering."""
    from emltriage.core.ioc_filter import create_filtered_iocs_json as filter_iocs

    all_domains = [ioc for ioc in artifacts.iocs if ioc.type == IOCType.DOMAIN]
    all_ips = [ioc for ioc in artifacts.iocs if ioc.type in (IOCType.IP, IOCType.IPV4, IOCType.IPV6)]
    emails = [ioc for ioc in artifacts.iocs if ioc.type == IOCType.EMAIL]
    urls_list = [ioc for ioc in artifacts.iocs if ioc.type == IOCType.URL]
    hashes = [
        ioc
        for ioc in artifacts.iocs
        if ioc.type in (IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256)
    ]
    filenames = [ioc for ioc in artifacts.iocs if ioc.type == IOCType.FILENAME]
    message_ids = [ioc for ioc in artifacts.iocs if ioc.type == IOCType.MESSAGE_ID]

    infrastructure = []

    if filter_infrastructure:
        domains, infra_domains = filter_iocs(all_domains, filter_private_ips=False)
        infrastructure.extend(infra_domains)

        ips, infra_ips = filter_iocs(all_ips, filter_private_ips=True)
        infrastructure.extend(infra_ips)
    else:
        domains = all_domains
        ips = all_ips

    return IOCsExtracted(
        run_id=artifacts.metadata.run_id,
        domains=domains,
        ips=ips,
        emails=emails,
        urls=urls_list,
        hashes=hashes,
        filenames=filenames,
        message_ids=message_ids,
        infrastructure=infrastructure,
    )
