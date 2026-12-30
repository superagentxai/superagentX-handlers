import asyncio
import logging
import os
import re
import ssl
import uuid
from datetime import datetime, timezone
from typing import Any

from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

from ._common import error, from_json, json_object, mask

logger = logging.getLogger(__name__)

MAX_MESSAGE = 1_000_000
MLLP_START, MLLP_END = b"\x0b", b"\x1c\x0d"
DEFAULT_VERSION = "2.5.1"
_SEGMENT_ID = re.compile(r"^[A-Z][A-Z0-9]{2}$")
_EVENT = re.compile(r"^[A-Z]{3}\^[A-Z0-9]{3}$")

# Segments each message type needs (after MSH), by trigger family. Extra segments are allowed.
REQUIRED_SEGMENTS: dict[str, tuple[str, ...]] = {
    "ADT": ("EVN", "PID"),
    "ORM": ("PID", "ORC"),
    "OML": ("PID", "ORC"),
    "ORU": ("PID", "OBR", "OBX"),
    "SIU": ("SCH",),
    "MDM": ("EVN", "PID", "TXA"),
    "DFT": ("EVN", "PID", "FT1"),
    "VXU": ("PID", "RXA"),
    "ACK": ("MSA",),
}
ADT_NEEDS_PV1 = {"A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A11", "A12", "A13"}
# PID fields that identify a person: masked by parse unless redact=False.
PID_PHI = {5: "name", 6: "mother's maiden name", 7: "birth date", 9: "alias", 11: "address", 13: "home phone",
           14: "work phone", 19: "SSN", 20: "driver's licence"}


def _split_segments(message: str) -> list[str]:
    return [s for s in re.split(r"\r\n|\r|\n", message.strip()) if s.strip()]


def _encoding(msh: str) -> tuple[str, str, str, str, str]:
    """(field, component, repetition, escape, subcomponent) separators from MSH-1 and MSH-2."""
    field = msh[3]
    chars = msh[4:8].split(field)[0] if len(msh) > 4 else "^~\\&"
    chars = (chars + "^~\\&"[len(chars):])[:4]
    return field, chars[0], chars[1], chars[2], chars[3]


def _parse(message: str) -> tuple[dict | None, dict | None]:
    if not isinstance(message, str) or not message.strip():
        return None, error(400, "message is empty.")
    if len(message) > MAX_MESSAGE:
        return None, error(400, "message is larger than 1 MB.")
    message = message.strip().strip("\x0b\x1c")
    segments = _split_segments(message)
    if not segments or not segments[0].startswith("MSH") or len(segments[0]) < 8:
        return None, error(400, "An HL7 v2 message starts with an MSH segment.")
    fs, cs, rs, _, ss = _encoding(segments[0])
    out = []
    for raw in segments:
        name = raw[:3]
        parts = raw.split(fs)
        # MSH-1 is the field separator itself, so MSH fields are numbered one higher than their split index.
        fields = [fs] + parts[1:] if name == "MSH" else parts[1:]
        out.append({"segment": name, "fields": {
            str(i): _field(value, cs, rs, ss) if not (name == "MSH" and i in (1, 2)) else value
            for i, value in enumerate(fields, start=1) if value != ""
        }})
    msh = out[0]["fields"]
    msg_type = msh.get("9")
    type_text = _text(msg_type)
    return {
        "type": type_text,
        "controlId": _text(msh.get("10")),
        "version": _text(msh.get("12")),
        "sendingApplication": _text(msh.get("3")),
        "receivingApplication": _text(msh.get("5")),
        "timestamp": _text(msh.get("7")),
        "segments": out,
    }, None


def _field(value: str, cs: str, rs: str, ss: str) -> Any:
    reps = value.split(rs)
    parsed = []
    for rep in reps:
        comps = rep.split(cs)
        comps = [c.split(ss) if ss in c else c for c in comps]
        parsed.append(comps[0] if len(comps) == 1 else comps)
    return parsed[0] if len(parsed) == 1 else parsed


def _text(value: Any) -> str | None:
    """First repetition, components joined with ^ (e.g. 'ADT^A01')."""
    if value is None:
        return None
    if isinstance(value, list):
        if value and isinstance(value[0], list):
            value = value[0]
        return "^".join(_text(v) or "" for v in value).rstrip("^")
    return str(value)


def _redact(parsed: dict) -> dict:
    for seg in parsed["segments"]:
        name, fields = seg["segment"], seg["fields"]
        for num in list(fields):
            n = int(num)
            if name == "PID" and n == 3:
                fields[num] = _mask_ids(fields[num])
            elif (name == "PID" and n in PID_PHI) or (name in ("NK1", "GT1", "IN1") and n != 1):
                fields[num] = "[redacted]"
    return parsed


def _mask_ids(value: Any) -> Any:
    reps = value if isinstance(value, list) and value and isinstance(value[0], list) else [value]
    out = []
    for rep in reps:
        if isinstance(rep, list):
            out.append([mask(rep[0])] + rep[1:])
        else:
            out.append(mask(rep))
    return out[0] if len(out) == 1 else out


def _validate(message: str, profile: str | None) -> dict:
    parsed, problem = _parse(message)
    if problem:
        return {"valid": False, "errors": [problem["error"]["message"]], "warnings": []}
    errors: list[str] = []
    warnings: list[str] = []
    msh = parsed["segments"][0]["fields"]
    for num, label in (("9", "message type"), ("10", "control id"), ("11", "processing id"), ("12", "version")):
        if not msh.get(num):
            errors.append(f"MSH-{num} ({label}) is required.")
    names = [s["segment"] for s in parsed["segments"]]
    for i, name in enumerate(names):
        if not _SEGMENT_ID.match(name):
            errors.append(f"Segment {i + 1} has an invalid id {name!r}.")
    if names.count("MSH") > 1:
        errors.append("MSH appears more than once.")
    msg_type = parsed["type"] or ""
    family, _, event = msg_type.partition("^")
    event = event.split("^")[0]
    if profile and profile.upper() != family:
        errors.append(f"Message type {family or '?'} does not match the expected profile {profile.upper()}.")
    needed = list(REQUIRED_SEGMENTS.get(family, ()))
    if family == "ADT" and event in ADT_NEEDS_PV1:
        needed.append("PV1")
    if family and family not in REQUIRED_SEGMENTS:
        warnings.append(f"No segment rules for message type {family}; only MSH was checked.")
    for seg in needed:
        if seg not in names:
            errors.append(f"{family}^{event} needs a {seg} segment.")
    for seg in parsed["segments"]:
        f = seg["fields"]
        if seg["segment"] == "PID" and not f.get("3"):
            errors.append("PID-3 (patient identifier list) is required.")
        if seg["segment"] == "OBX":
            if not f.get("3"):
                errors.append("OBX-3 (observation identifier) is required.")
            if not f.get("11"):
                errors.append("OBX-11 (result status) is required.")
        if seg["segment"] == "OBR" and not f.get("4"):
            errors.append("OBR-4 (universal service identifier) is required.")
    if parsed["version"] and not re.match(r"^2\.[1-9](\.\d)?$", parsed["version"]):
        warnings.append(f"MSH-12 version {parsed['version']} is not an HL7 v2 version.")
    return {"valid": not errors, "type": msg_type or None, "errors": errors, "warnings": warnings}


class HL7v2Handler(BaseHandler):
    """
    HL7v2Handler — HL7 v2.x messages (ADT, ORM, ORU, SIU, MDM, DFT, VXU) for interface work.

        - parse:          split a message into segments and fields; patient identity fields are masked by default.
        - validate:       check MSH, the segments each message type needs, and key required fields.
        - build_message:  build a message with a generated MSH (control id, time stamp, version).
        - send:           send a message over MLLP to one of the configured interface destinations and read the ACK
                          (EXTERNAL SUBMIT; only after an interface analyst approves it).

    Destinations are configured, never taken from the model: send(destination="lab") goes to the host and port
    configured for "lab". TLS is used when the destination is configured with tls=True.
    """

    def __init__(
            self,
            *,
            destinations: dict[str, dict] | str | None = None,
            sending_application: str | None = None,
            sending_facility: str | None = None,
            version: str | None = None,
            timeout: float = 15.0,
            **kwargs
    ):
        """
        Args:
            destinations: {"lab": {"host": "engine.local", "port": 6661, "tls": True, "receiving_application": "LIS",
                "receiving_facility": "MAIN"}}, or the same as JSON text. When omitted, env HL7_MLLP_HOST / HL7_MLLP_PORT / HL7_MLLP_TLS define
                one destination named "default".
            sending_application: MSH-3 for built messages. Env HL7_SENDING_APPLICATION, default "SUPERAGENTX".
            sending_facility: MSH-4. Env HL7_SENDING_FACILITY.
            version: MSH-12 for built messages. Default "2.5.1".
            timeout: seconds to wait for the connection and the ACK.
        """
        super().__init__(**kwargs)
        destinations = json_object(destinations, "destinations")
        if destinations is None and os.getenv("HL7_MLLP_HOST"):
            destinations = {"default": {"host": os.getenv("HL7_MLLP_HOST"), "port": int(os.getenv("HL7_MLLP_PORT", "2575")),
                                        "tls": os.getenv("HL7_MLLP_TLS", "true").lower() == "true"}}
        self.destinations = destinations or {}
        if not all(isinstance(d, dict) for d in self.destinations.values()):
            raise ValueError("Each entry in destinations must be a JSON object.")
        self.sending_application = sending_application or os.getenv("HL7_SENDING_APPLICATION") or "SUPERAGENTX"
        self.sending_facility = sending_facility or os.getenv("HL7_SENDING_FACILITY") or ""
        self.version = version or DEFAULT_VERSION
        self.timeout = float(timeout or 15)  # a cleared number field arrives as 0

    def __repr__(self) -> str:
        return f"HL7v2Handler(destinations={sorted(self.destinations)!r})"

    @tool
    async def parse(self, message: str, redact: bool = True) -> dict:
        """
        Parse an HL7 v2 message into named segments and numbered fields (MSH-9 is fields["9"] of MSH). Read-only.

        Args:
            message: the message text; segments separated by carriage returns or new lines.
            redact: mask patient identity fields (PID names, birth date, address, phones, SSN; NK1, GT1, IN1;
                PID-3 identifiers keep their last 4 characters). Default True.

        Returns:
            {"type": "ADT^A01", "controlId", "version", "sendingApplication", "receivingApplication", "timestamp",
            "segments": [{"segment": "PID", "fields": {"3": ..., ...}}]} or {"error": {...}}.
        """
        parsed, problem = _parse(message)
        if problem:
            return problem
        return _redact(parsed) if redact else parsed

    @tool
    async def validate(self, message: str, profile: str | None = None) -> dict:
        """
        Validate an HL7 v2 message. Read-only.

        Args:
            message: the message text.
            profile: the expected message family, e.g. "ADT", "ORU" (optional).

        Returns:
            {"valid": bool, "type": "ORU^R01", "errors": [...], "warnings": [...]}.
        """
        return _validate(message, profile)

    @tool
    async def build_message(self, message_type: str, segments: list[dict], destination: str | None = None,
                            processing_id: str = "P") -> dict:
        """
        Build an HL7 v2 message. MSH is generated: separators, sending application and facility, receiving
        application and facility (from the destination, if given), time stamp, a new control id and the version.
        Does not send anything.

        Args:
            message_type: MSH-9 as "TYPE^EVENT", e.g. "ADT^A08", "ORU^R01", "MDM^T02".
            segments: the segments after MSH, in order: [{"segment": "PID", "fields": {"3": "12345^^^MRN", "5": "DOE^JANE"}}].
                Field values are strings with ^ between components and ~ between repetitions.
            destination: a configured destination name, for MSH-5 and MSH-6.
            processing_id: MSH-11: P (production), T (training) or D (debugging). Default P.

        Returns:
            {"message": "MSH|^~\\&|...", "controlId": "...", "validation": {...}} or {"error": {...}}.
        """
        if not _EVENT.match(str(message_type or "")):
            return error(400, "message_type must look like ADT^A08.")
        if processing_id not in ("P", "T", "D"):
            return error(400, "processing_id must be P, T or D.")
        dest = self.destinations.get(destination or "", {}) if destination else {}
        if destination and not dest:
            return error(400, f"Unknown destination {destination!r}.")
        try:
            segments = from_json(segments, "segments")
        except ValueError as ex:
            return error(400, str(ex))
        if not isinstance(segments, list) or not segments:
            return error(400, "segments must be a non-empty list.")
        control_id = uuid.uuid4().hex[:20].upper()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        family, event = message_type.split("^")
        msh = ["MSH", "^~\\&", self.sending_application, self.sending_facility,
               str(dest.get("receiving_application", "")), str(dest.get("receiving_facility", "")),
               stamp, "", f"{family}^{event}^{family}_{event}", control_id, processing_id, self.version]
        lines = ["|".join(msh)]
        for seg in segments:
            name = (seg or {}).get("segment") if isinstance(seg, dict) else None
            fields = (seg or {}).get("fields") if isinstance(seg, dict) else None
            if not _SEGMENT_ID.match(str(name or "")) or name == "MSH" or not isinstance(fields, dict):
                return error(400, "Each segment needs a 3-character id (not MSH) and a fields object.")
            try:
                numbers = {int(k): str(v) for k, v in fields.items()}
            except (TypeError, ValueError):
                return error(400, f"{name} field numbers must be integers.")
            if any(n < 1 or n > 999 for n in numbers) or any(("\r" in v or "\n" in v or "|" in v) for v in numbers.values()):
                return error(400, f"{name} fields must be numbered 1-999 and contain no line breaks or |.")
            top = max(numbers) if numbers else 0
            lines.append("|".join([name] + [numbers.get(i, "") for i in range(1, top + 1)]))
        message = "\r".join(lines)
        return {"message": message, "controlId": control_id, "validation": _validate(message, family)}

    @tool
    async def send(self, message: str, destination: str = "default") -> dict:
        """
        Send an HL7 v2 message over MLLP to a configured destination and read the acknowledgement.
        EXTERNAL SUBMIT: only after an interface analyst approves the message. Invalid messages are not sent.

        Args:
            message: the message text (validated before sending).
            destination: a configured destination name (default "default").

        Returns:
            {"sent": True, "ack": "AA" | "AE" | "AR" | "CA" | "CE" | "CR", "controlId", "text"} or {"error": {...}}.
        """
        dest = self.destinations.get(destination)
        if not dest or not dest.get("host") or not dest.get("port"):
            return error(400, f"Destination {destination!r} is not configured.")
        check = _validate(message, None)
        if not check["valid"]:
            return error(400, "The message is not valid HL7 v2: " + "; ".join(check["errors"][:5]))
        payload = MLLP_START + message.strip().replace("\n", "\r").encode("utf-8") + MLLP_END
        context = ssl.create_default_context() if dest.get("tls", True) else None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(dest["host"], int(dest["port"]), ssl=context), timeout=self.timeout)
            try:
                writer.write(payload)
                await writer.drain()
                raw = await asyncio.wait_for(reader.readuntil(MLLP_END), timeout=self.timeout)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        except Exception as ex:
            logger.error("HL7 send to %s failed: %s", destination, type(ex).__name__)
            return error(503, f"Could not deliver the message to {destination}: {type(ex).__name__}")
        ack, problem = _parse(raw.strip(MLLP_START + MLLP_END).decode("utf-8", errors="replace"))
        if problem:
            return error(502, "The destination's acknowledgement could not be read.")
        msa = next((s["fields"] for s in ack["segments"] if s["segment"] == "MSA"), {})
        code = _text(msa.get("1"))
        return {"sent": True, "ack": code, "controlId": _text(msa.get("2")), "text": _text(msa.get("3")),
                "accepted": code in ("AA", "CA")}
