import json
from unittest.mock import AsyncMock, patch

from superagentx_handlers.healthcare import X12Handler

'''
  Run Pytest (no network needed; the clearinghouse is mocked):

    pytest --log-cli-level=INFO tests/handlers/healthcare/test_x12_handler.py
'''

MOD = "superagentx_handlers.healthcare.x12.http_json"
ISA = "ISA*00*          *00*          *ZZ*PAYER          *ZZ*SUBMITTER      *261223*1015*^*00501*000000001*0*P*:~"


def handler() -> X12Handler:
    return X12Handler(clearinghouse_url="https://ch.example.org/x12", api_key="k", sender_id="SUBMITTER",
                      receiver_id="PAYER", provider_npi="1234567893", provider_name="Main Clinic",
                      provider_tax_id="123456789",
                      provider_address={"line": "1 Main St", "city": "Albany", "state": "NY", "zip": "12207"})


def sent(call) -> str:
    return call.call_args.kwargs["data"].decode()


async def test_eligibility_sends_a_270_and_reads_the_271():
    reply = ISA + "ST*271*0001*005010X279A1~EB*1*IND*30**PPO~EB*C*IND*30***23*500~ SE*4*0001~"
    with patch(MOD, AsyncMock(return_value=(reply, None))) as call:
        out = await handler().eligibility("W123456789", "60054", "Acme Health", "Doe", "Jane", "1980-04-02", "2026-12-23")
    x12 = sent(call)
    assert x12.startswith("ISA*00*") and "ST*270*0001*005010X279A1~" in x12 and "NM1*IL*1*DOE*JANE****MI*W123456789~" in x12
    assert x12.split("~")[0].__len__() == 105  # fixed-width ISA without its terminator
    assert out["active"] is True and out["memberId"] == "***6789"
    assert out["benefits"][1] == {"code": "C", "coverageLevel": "IND", "serviceTypes": ["30"], "timePeriod": "23",
                                  "amount": 500.0, "percent": None, "inNetwork": None}
    assert (await handler().eligibility("W1*~", "1", "A", "B", "C", "1980-01-01", "2026-12-23"))["error"]["status"] == 400


async def test_claim_status_sends_a_276_and_reads_the_277():
    reply = ISA + "ST*277*0001*005010X212~REF*1K*PAYERCLM9~STC*F1:65:PR*20261220**150*120~SE*4*0001~"
    with patch(MOD, AsyncMock(return_value=(reply, None))) as call:
        out = await handler().claim_status("60054", "Acme Health", "W123456789", "Doe", "Jane", "PCN123",
                                           "2026-12-01", total_charge="150.00")
    assert "ST*276*" in sent(call) and "REF*EJ*PCN123~" in sent(call) and "DTP*472*RD8*20261201-20261201~" in sent(call)
    assert out["payerClaimId"] == "PAYERCLM9"
    assert out["statuses"] == [{"category": "F1", "status": "65", "entity": "PR", "date": "20261220",
                                "charge": 150.0, "paid": 120.0}]


async def test_prior_auth_request_sends_a_278_and_reads_the_decision():
    reply = ISA + "ST*278*0001*005010X217~HCR*A1*AUTH778~SE*3*0001~"
    with patch(MOD, AsyncMock(return_value=(reply, None))) as call:
        out = await handler().prior_auth_request("60054", "Acme Health", "W123456789", "Doe", "Jane", "1980-04-02",
                                                 "2", ["M1711"], ["27447"], "2027-01-15")
    assert "HI*ABK:M1711~" in sent(call) and "SV1*HC:27447~" in sent(call) and "UM*HS*I*2~" in sent(call)
    assert out == {"decision": "certified", "actionCode": "A1", "authorizationNumber": "AUTH778", "rejections": []}


async def test_submit_claim_sends_an_837p_and_reads_the_999():
    claim = {"claimId": "PCN123", "totalCharge": "150.00", "placeOfService": "11", "diagnosisCodes": ["E119"],
             "payer": {"id": "60054", "name": "Acme Health"},
             "subscriber": {"memberId": "W123456789", "lastName": "Doe", "firstName": "Jane", "birthDate": "1980-04-02",
                            "gender": "F", "address": {"line": "2 Elm St", "city": "Albany", "state": "NY", "zip": "12208"}},
             "lines": [{"procedure": "99213", "modifiers": ["25"], "charge": "150.00", "units": "1", "date": "2026-12-20"}]}
    reply = ISA + "ST*999*0001*005010X231A1~AK1*HC*1*005010X222A1~AK9*A*1*1*1~SE*4*0001~"
    with patch(MOD, AsyncMock(return_value=(reply, None))) as call:
        out = await handler().submit_claim(claim)
    x12 = sent(call)
    assert "CLM*PCN123*150.00***11:B:1*Y*A*Y*Y~" in x12 and "SV1*HC:99213:25*150.00*UN*1***1~" in x12
    se = next(s for s in x12.split("~") if s.startswith("SE*"))
    st_to_se = x12.split("ST*837")[1].split("SE*")[0].count("~") + 1
    assert se == f"SE*{st_to_se}*0001"
    assert out["submitted"] is True and out["accepted"] is True and out["acknowledgement"] == "A"
    assert (await handler().submit_claim({"claimId": "X"}))["error"]["status"] == 400
    # the workflow IDE passes JSON fields as text
    h = handler()
    h = X12Handler(clearinghouse_url=h.clearinghouse_url, api_key="k", sender_id=h.sender_id, receiver_id=h.receiver_id,
                   provider_npi=h.provider_npi, provider_name=h.provider_name, provider_tax_id=h.provider_tax_id,
                   provider_address=json.dumps(h.provider_address))
    with patch(MOD, AsyncMock(return_value=(reply, None))) as call:
        assert (await h.submit_claim(json.dumps(claim)))["accepted"] is True
    assert "N3*1 MAIN ST~" in sent(call).upper()
    assert (await h.submit_claim("{oops"))["error"]["status"] == 400


async def test_parse_remit_reads_payments_adjustments_and_denials():
    remit = (ISA + "ST*835*0001~BPR*I*120*C*ACH*CCP*01*999999999*DA*123456*1999999999**01*888888888*DA*654321*20261222~"
             "TRN*1*EFT12345*1999999999~CLP*PCN123*1*150*120*10*12*PAYERCLM9~CAS*CO*45*20~"
             "SVC*HC:99213:25*150*120~CAS*PR*3*10~CLP*PCN124*4*80*0*0*12*PAYERCLM10~CAS*CO*50*80~SE*9*0001~")
    out = await handler().parse_remit(remit)
    assert out["payment"] == {"amount": 120.0, "method": "ACH", "date": "20261222", "checkOrEft": "EFT12345"}
    first, second = out["claims"]
    assert first["status"] == "processed as primary" and first["adjustments"] == [{"group": "CO", "reason": "45", "amount": 20.0}]
    assert first["lines"][0]["procedure"] == "99213:25" and first["lines"][0]["adjustments"][0]["reason"] == "3"
    assert second["status"] == "denied" and second["adjustments"][0]["reason"] == "50"
    assert (await handler().parse_remit(ISA + "ST*270*0001~"))["error"]["status"] == 400
