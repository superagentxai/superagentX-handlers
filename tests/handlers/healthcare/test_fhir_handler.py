import base64
from unittest.mock import AsyncMock, patch

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from superagentx_handlers.healthcare import FHIRHandler

'''
  Run Pytest (no network or credentials needed; the FHIR server is mocked):

    pytest --log-cli-level=INFO tests/handlers/healthcare/test_fhir_handler.py
'''

BASE = "https://fhir.example.org/r4"
PATIENT = {"resourceType": "Patient", "id": "p1", "gender": "female", "birthDate": "1980-04-02",
           "name": [{"family": "Doe", "given": ["Jane"]}], "telecom": [{"value": "555-123-4567"}],
           "address": [{"line": ["1 Main St"]}], "identifier": [{"system": "urn:mrn", "value": "MRN0012345"}],
           "text": {"div": "<div>Jane Doe</div>"}}
MOD = "superagentx_handlers.healthcare.fhir.http_json"


def handler() -> FHIRHandler:
    return FHIRHandler(base_url=BASE, access_token="test-token")


async def test_search_minimises_patients_and_sends_params():
    bundle = {"resourceType": "Bundle", "total": 1, "entry": [{"resource": PATIENT, "search": {"mode": "match"}}],
              "link": [{"relation": "next", "url": f"{BASE}/Patient?page=2"}]}
    with patch(MOD, AsyncMock(return_value=(bundle, None))) as call:
        out = await handler().search("Patient", {"identifier": "urn:mrn|MRN0012345"}, count=500)
    p = out["resources"][0]
    assert p == {"resourceType": "Patient", "id": "p1", "active": None, "gender": "female", "birthYear": "1980",
                 "deceased": False, "identifier": [{"system": "urn:mrn", "type": None, "value": "***2345"}]}
    assert out["hasMore"] is True and "Doe" not in str(out)
    args = call.call_args
    assert args.args == ("GET", f"{BASE}/Patient")
    assert ("_count", "100") in args.kwargs["params"]
    assert args.kwargs["headers"]["Authorization"] == "Bearer test-token"
    assert (await handler().search("Claim"))["error"]["status"] == 400


async def test_read_drops_narrative_and_document_bytes():
    doc = {"resourceType": "DocumentReference", "id": "d1", "text": {"div": "x"},
           "content": [{"attachment": {"contentType": "text/plain", "data": "SGVsbG8=", "title": "Note"}}]}
    with patch(MOD, AsyncMock(return_value=(doc, None))):
        out = await handler().read("DocumentReference", "d1")
    assert out["resource"] == {"resourceType": "DocumentReference", "id": "d1",
                               "content": [{"attachment": {"contentType": "text/plain", "title": "Note"}}]}
    assert (await handler().read("Patient", "../Patient"))["error"]["status"] == 400


async def test_create_document_reference_files_a_preliminary_draft():
    with patch(MOD, AsyncMock(return_value=({"id": "d9", "status": "current", "docStatus": "preliminary"}, None))) as call:
        out = await handler().create_document_reference("p1", "11506-3", "Progress note text", encounter_id="e1")
    assert out == {"id": "d9", "status": "current", "docStatus": "preliminary"}
    sent = call.call_args.kwargs["json"]
    assert sent["docStatus"] == "preliminary" and sent["subject"] == {"reference": "Patient/p1"}
    assert base64.b64decode(sent["content"][0]["attachment"]["data"]).decode() == "Progress note text"
    assert sent["context"]["encounter"] == [{"reference": "Encounter/e1"}]
    assert (await handler().create_document_reference("p1", "progress", "x"))["error"]["status"] == 400


async def test_create_task_requests_work_for_a_role():
    with patch(MOD, AsyncMock(return_value=({"id": "t1", "status": "requested"}, None))) as call:
        out = await handler().create_task("Chase unsigned discharge summary", patient_id="p1",
                                          owner_role="HIM coder", due="2026-12-24", priority="urgent")
    assert out == {"id": "t1", "status": "requested"}
    sent = call.call_args.kwargs["json"]
    assert sent["intent"] == "order" and sent["performerType"] == [{"text": "HIM coder"}]
    assert sent["restriction"] == {"period": {"end": "2026-12-24"}}
    assert (await handler().create_task("x", priority="now"))["error"]["status"] == 400


async def test_smart_backend_services_signs_a_jwt_assertion():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    h = FHIRHandler(base_url=BASE, token_url="https://auth.example.org/token", client_id="client-1",
                    private_key=pem, key_id="kid-1", scope="system/Patient.read")
    calls = AsyncMock(side_effect=[({"access_token": "at-1", "expires_in": 300}, None),
                                   ({"resourceType": "Patient", "id": "p1"}, None)])
    with patch(MOD, calls):
        await h.read("Patient", "p1")
    form = calls.call_args_list[0].kwargs["data"]
    assert form["grant_type"] == "client_credentials" and form["scope"] == "system/Patient.read"
    claims = jwt.decode(form["client_assertion"], key.public_key(), algorithms=["RS384"],
                        audience="https://auth.example.org/token")
    assert claims["iss"] == claims["sub"] == "client-1"
    assert jwt.get_unverified_header(form["client_assertion"])["kid"] == "kid-1"
    assert calls.call_args_list[1].kwargs["headers"]["Authorization"] == "Bearer at-1"
