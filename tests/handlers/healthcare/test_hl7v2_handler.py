import asyncio
from unittest.mock import patch

import pytest

from superagentx_handlers.healthcare import HL7v2Handler

'''
  Run Pytest (no network needed; send talks to a local MLLP listener the test starts):

    pytest --log-cli-level=INFO tests/handlers/healthcare/test_hl7v2_handler.py
'''

ADT = ("MSH|^~\\&|EHR|HOSP|LIS|LAB|20261223101500||ADT^A01^ADT_A01|MSG0001|P|2.5.1\r"
       "EVN|A01|20261223101500\r"
       "PID|1||MRN0012345^^^HOSP^MR||DOE^JANE^Q||19800402|F|||1 MAIN ST^^OTTAWA^ON^K2P1L4||5551234567\r"
       "PV1|1|I|4W^401^1")


async def test_parse_masks_patient_identity():
    out = await HL7v2Handler().parse(ADT)
    assert out["type"] == "ADT^A01^ADT_A01" and out["controlId"] == "MSG0001" and out["version"] == "2.5.1"
    pid = next(s for s in out["segments"] if s["segment"] == "PID")["fields"]
    assert pid["3"][0] == "***2345" and pid["5"] == "[redacted]" and pid["7"] == "[redacted]"
    assert "DOE" not in str(out) and "5551234567" not in str(out)
    assert next(s for s in out["segments"] if s["segment"] == "PV1")["fields"]["3"] == ["4W", "401", "1"]
    raw = await HL7v2Handler().parse(ADT, redact=False)
    assert next(s for s in raw["segments"] if s["segment"] == "PID")["fields"]["5"] == ["DOE", "JANE", "Q"]


async def test_validate_reports_missing_segments_and_fields():
    oru = "MSH|^~\\&|LIS|LAB|EHR|HOSP|20261223||ORU^R01|M2|P|2.5.1\rPID|1||123\rOBR|1||||"
    out = await HL7v2Handler().validate(oru)
    assert out["valid"] is False
    assert "ORU^R01 needs a OBX segment." in out["errors"] and "OBR-4 (universal service identifier) is required." in out["errors"]
    assert (await HL7v2Handler().validate(ADT, profile="ADT"))["valid"] is True


async def test_build_message_generates_msh_and_validates():
    h = HL7v2Handler(destinations={"lab": {"host": "x", "port": 1, "receiving_application": "LIS", "receiving_facility": "LAB"}})
    out = await h.build_message("ADT^A08", [{"segment": "EVN", "fields": {"1": "A08"}},
                                            {"segment": "PID", "fields": {"3": "123^^^HOSP^MR", "5": "DOE^JANE"}},
                                            {"segment": "PV1", "fields": {"2": "I"}}], destination="lab")
    msh = out["message"].split("\r")[0].split("|")
    assert msh[0] == "MSH" and msh[4] == "LIS" and msh[5] == "LAB" and msh[8] == "ADT^A08^ADT_A08"
    assert msh[9] == out["controlId"] and out["validation"]["valid"] is True
    assert (await h.build_message("ADT^A08", [{"segment": "PID", "fields": {"5": "A|B"}}]))["error"]["status"] == 400


async def test_send_delivers_over_mllp_and_reads_the_ack():
    received = []

    async def listener(reader, writer):
        data = await reader.readuntil(b"\x1c\x0d")
        received.append(data)
        ack = "MSH|^~\\&|LIS|LAB|EHR|HOSP|20261223||ACK^A01|A1|P|2.5.1\rMSA|AA|MSG0001|Accepted"
        writer.write(b"\x0b" + ack.encode() + b"\x1c\x0d")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(listener, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        h = HL7v2Handler(destinations={"lab": {"host": "127.0.0.1", "port": port, "tls": False}})
        out = await h.send(ADT, destination="lab")
    assert out == {"sent": True, "ack": "AA", "controlId": "MSG0001", "text": "Accepted", "accepted": True}
    assert received[0].startswith(b"\x0bMSH|") and b"PID|1||MRN0012345" in received[0]
    assert (await h.send(ADT, destination="elsewhere"))["error"]["status"] == 400
    assert (await h.send("MSH|^~\\&|A|B|C|D|2026||ORU^R01|1|P|2.5.1", destination="lab"))["error"]["status"] == 400


async def test_ide_json_text_settings_and_inputs():
    text = '{"lab": {"host": "x", "port": 1, "receiving_application": "LIS"}}'
    h = HL7v2Handler(destinations=text, timeout=0)
    assert h.timeout == 15
    out = await h.build_message("ADT^A08", '[{"segment": "PV1", "fields": {"2": "I"}}]', destination="lab")
    assert "|LIS|" in out["message"] and "PV1||I" in out["message"]
    assert (await h.build_message("ADT^A08", "[oops"))["error"]["status"] == 400
    with patch.dict("os.environ", {"HL7_MLLP_HOST": "engine.local"}):
        assert HL7v2Handler(destinations="").destinations["default"]["host"] == "engine.local"
    for bad in ("{secret", "[1]", '{"lab": "x"}'):
        with pytest.raises(ValueError) as ex:
            HL7v2Handler(destinations=bad)
        assert "secret" not in str(ex.value)
