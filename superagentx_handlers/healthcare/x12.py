import logging
import os
import random
import re
from datetime import datetime, timezone
from typing import Any

from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

from ._common import check_base_url, error, from_json, http_json, json_object, mask

logger = logging.getLogger(__name__)

MAX_X12 = 2_000_000
_SAFE = re.compile(r"^[A-Za-z0-9 .,/#&'()\-]{0,80}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CODE = re.compile(r"^[A-Za-z0-9.]{1,15}$")
_AMOUNT = re.compile(r"^\d{1,9}(\.\d{1,2})?$")
IMPLEMENTATIONS = {"270": "005010X279A1", "276": "005010X212", "278": "005010X217", "837": "005010X222A1"}
FUNCTIONAL_IDS = {"270": "HS", "276": "HR", "278": "HI", "837": "HC"}
ACTIVE_EB = {"1", "2", "3", "4", "5"}
INACTIVE_EB = {"6", "7", "8"}
HCR_ACTIONS = {"A1": "certified", "A2": "certified in part", "A3": "not certified", "A4": "pended",
               "A6": "modified", "CT": "contact payer", "NA": "no action required"}
CLP_STATUS = {"1": "processed as primary", "2": "processed as secondary", "3": "processed as tertiary",
              "4": "denied", "19": "processed as primary, forwarded", "22": "reversal of previous payment"}


class X12Error(ValueError):
    pass


def _v(value: Any, name: str, required: bool = True, pattern: re.Pattern = _SAFE) -> str:
    """A value that is safe inside an X12 element: no separators, bounded length."""
    s = "" if value is None else str(value).strip()
    if not s:
        if required:
            raise X12Error(f"{name} is required.")
        return ""
    if not pattern.match(s):
        raise X12Error(f"{name} has characters or a length X12 does not allow.")
    return s.upper() if pattern is _SAFE else s


def _d8(value: Any, name: str) -> str:
    s = str(value or "").strip()
    if not _DATE.match(s):
        raise X12Error(f"{name} must be a date like 2026-12-23.")
    return s.replace("-", "")


def _tokens(x12: str) -> list[list[str]]:
    """Segments as element lists, using the separators declared in ISA (or * : ~ without one)."""
    text = x12.strip().replace("\r", "").replace("\n", "") if "~" in x12 else x12.strip()
    if text.startswith("ISA") and len(text) >= 106:
        element, component, terminator = text[3], text[104], text[105]
    else:
        element, component, terminator = "*", ":", "~"
    segments = [s.strip() for s in text.split(terminator) if s.strip()]
    out = []
    for seg in segments:
        els = seg.split(element)
        out.append([e.split(component) if component in e and els[0] != "ISA" else e for e in els])
    return out


def _el(seg: list, i: int, comp: int | None = None) -> str:
    if i >= len(seg):
        return ""
    v = seg[i]
    if isinstance(v, list):
        return v[comp or 0] if (comp or 0) < len(v) else ""
    return v if comp in (None, 0) else ""


def _amount(s: str) -> float | None:
    try:
        return float(s)
    except (TypeError, ValueError):
        return None


class X12Handler(BaseHandler):
    """
    X12Handler — payer transactions (HIPAA X12 5010) through a clearinghouse.

        - eligibility:        coverage and benefits for a member (270 -> 271). Read-only.
        - claim_status:       status of submitted claims (276 -> 277). Read-only.
        - prior_auth_request: request a prior authorization (278) (EXTERNAL SUBMIT; only after approval).
        - submit_claim:       submit a professional claim (837P) (EXTERNAL SUBMIT; only after the billing lead approves).
        - parse_remit:        read an 835 remittance into payments, adjustments and denial reasons. Read-only, offline.

    Transport: the X12 text is POSTed (Content-Type application/edi-x12, bearer API key) to the configured
    clearinghouse endpoint, which returns the X12 response. Results leave out patient names; member ids keep their
    last 4 characters. Provider and submitter identity come from configuration, never from the model.
    """

    def __init__(
            self,
            *,
            clearinghouse_url: str | None = None,
            api_key: str | None = None,
            sender_id: str | None = None,
            receiver_id: str | None = None,
            provider_npi: str | None = None,
            provider_name: str | None = None,
            provider_tax_id: str | None = None,
            provider_address: dict | str | None = None,
            usage: str = "P",
            **kwargs
    ):
        """
        Args:
            clearinghouse_url: the clearinghouse's X12 endpoint. Env X12_CLEARINGHOUSE_URL.
            api_key: bearer API key. Env X12_API_KEY.
            sender_id / receiver_id: ISA06 / ISA08 interchange ids. Env X12_SENDER_ID / X12_RECEIVER_ID.
            provider_npi / provider_name / provider_tax_id: the billing or requesting provider. Env X12_PROVIDER_NPI,
                X12_PROVIDER_NAME, X12_PROVIDER_TAX_ID.
            provider_address: {"line": ..., "city": ..., "state": "NY", "zip": "10001"} for 837P, or the same as JSON text.
            usage: ISA15, "P" production or "T" test. Default "P".
        """
        super().__init__(**kwargs)
        self.clearinghouse_url = clearinghouse_url or os.getenv("X12_CLEARINGHOUSE_URL") or None
        self._api_key = api_key or os.getenv("X12_API_KEY") or None
        self.sender_id = sender_id or os.getenv("X12_SENDER_ID") or ""
        self.receiver_id = receiver_id or os.getenv("X12_RECEIVER_ID") or ""
        self.provider_npi = provider_npi or os.getenv("X12_PROVIDER_NPI") or ""
        self.provider_name = provider_name or os.getenv("X12_PROVIDER_NAME") or ""
        self.provider_tax_id = provider_tax_id or os.getenv("X12_PROVIDER_TAX_ID") or ""
        self.provider_address = json_object(provider_address, "provider_address") or {}
        self.usage = "T" if usage == "T" else "P"

    def __repr__(self) -> str:
        return f"X12Handler(clearinghouse_url={self.clearinghouse_url!r}, usage={self.usage!r})"

    # ----- building -----

    def _envelope(self, kind: str, body: list[str]) -> tuple[str, str]:
        now = datetime.now(timezone.utc)
        control = f"{random.randint(1, 999_999_999):09d}"
        sender = _v(self.sender_id, "sender_id")
        receiver = _v(self.receiver_id, "receiver_id")
        impl = IMPLEMENTATIONS[kind]
        segs = [
            f"ISA*00*{'':10}*00*{'':10}*ZZ*{sender:<15}*ZZ*{receiver:<15}*{now:%y%m%d}*{now:%H%M}*^*00501*{control}*0*{self.usage}*:",
            f"GS*{FUNCTIONAL_IDS[kind]}*{sender}*{receiver}*{now:%Y%m%d}*{now:%H%M}*{int(control)}*X*{impl}",
            f"ST*{kind}*0001*{impl}",
            *body,
        ]
        count = len(body) + 2  # ST through SE
        segs += [f"SE*{count}*0001", f"GE*1*{int(control)}", f"IEA*1*{control}"]
        return "~".join(segs) + "~", control

    def _provider(self) -> tuple[str, str]:
        return _v(self.provider_name, "provider_name"), _v(self.provider_npi, "provider_npi", pattern=re.compile(r"^\d{10}$"))

    async def _exchange(self, x12: str) -> tuple[list[list[str]] | None, dict | None]:
        url, problem = check_base_url(self.clearinghouse_url, "X12 clearinghouse_url")
        if problem:
            return None, problem
        if not self._api_key:
            return None, error(400, "X12 api_key is not configured.")
        headers = {"Authorization": f"Bearer {self._api_key}", "Content-Type": "application/edi-x12",
                   "Accept": "application/edi-x12, application/json"}
        body, problem = await http_json("POST", url, headers=headers, data=x12.encode("utf-8"),
                                        service="clearinghouse", timeout=60)
        if problem:
            return None, problem
        if isinstance(body, dict):
            body = body.get("x12") or body.get("payload") or ""
        if not isinstance(body, str) or "ST*" not in body and not body.startswith("ISA"):
            return None, error(502, "The clearinghouse did not return an X12 response.")
        return _tokens(body), None

    @staticmethod
    def _rejections(segs: list[list[str]]) -> list[str]:
        return [f"AAA {_el(s, 3)}" for s in segs if s[0] == "AAA" and _el(s, 1) == "N"]

    # ----- tools -----

    @tool
    async def eligibility(self, member_id: str, payer_id: str, payer_name: str, member_last_name: str,
                          member_first_name: str, member_birth_date: str, service_date: str,
                          service_type: str = "30") -> dict:
        """
        Check coverage and benefits for a member (X12 270, answered by a 271). Read-only.

        Args:
            member_id: the member id on the insurance card.
            payer_id / payer_name: the payer's id at the clearinghouse and its name.
            member_last_name / member_first_name / member_birth_date (YYYY-MM-DD): as on the card.
            service_date: YYYY-MM-DD.
            service_type: X12 service type code, default "30" (health benefit plan coverage).

        Returns:
            {"active": bool | None, "memberId": "***1234", "benefits": [{code, serviceTypes, coverageLevel,
            timePeriod, amount, percent, inNetwork, message}], "rejections": [...]} or {"error": {...}}.
        """
        try:
            name, npi = self._provider()
            trace = f"{random.randint(1, 10**9)}"
            body = [
                f"BHT*0022*13*{trace}*{datetime.now(timezone.utc):%Y%m%d*%H%M}",
                "HL*1**20*1", f"NM1*PR*2*{_v(payer_name, 'payer_name')}*****PI*{_v(payer_id, 'payer_id')}",
                "HL*2*1*21*1", f"NM1*1P*2*{name}*****XX*{npi}",
                "HL*3*2*22*0", f"TRN*1*{trace}*9{npi}",
                f"NM1*IL*1*{_v(member_last_name, 'member_last_name')}*{_v(member_first_name, 'member_first_name')}****MI*{_v(member_id, 'member_id')}",
                f"DMG*D8*{_d8(member_birth_date, 'member_birth_date')}",
                f"DTP*291*D8*{_d8(service_date, 'service_date')}",
                f"EQ*{_v(service_type, 'service_type', pattern=_CODE)}",
            ]
            x12, _ = self._envelope("270", body)
        except X12Error as ex:
            return error(400, str(ex))
        segs, problem = await self._exchange(x12)
        if problem:
            return problem
        benefits = [{
            "code": _el(s, 1), "coverageLevel": _el(s, 2), "serviceTypes": _el(s, 3).split("^") if _el(s, 3) else [],
            "timePeriod": _el(s, 6), "amount": _amount(_el(s, 7)), "percent": _amount(_el(s, 8)),
            "inNetwork": {"Y": True, "N": False}.get(_el(s, 12)),
        } for s in segs if s[0] == "EB"]
        codes = {b["code"] for b in benefits}
        active = True if codes & ACTIVE_EB else False if codes & INACTIVE_EB else None
        return {"active": active, "memberId": mask(member_id), "benefits": benefits,
                "rejections": self._rejections(segs)}

    @tool
    async def claim_status(self, payer_id: str, payer_name: str, member_id: str, member_last_name: str,
                           member_first_name: str, claim_id: str, service_from: str, service_to: str | None = None,
                           total_charge: str | None = None) -> dict:
        """
        Check the status of a submitted claim (X12 276, answered by a 277). Read-only.

        Args:
            payer_id / payer_name: the payer.
            member_id / member_last_name / member_first_name: the subscriber.
            claim_id: your claim id (patient control number, CLM01).
            service_from / service_to: service dates, YYYY-MM-DD.
            total_charge: the billed amount, e.g. "150.00" (helps the payer match the claim).

        Returns:
            {"claimId", "statuses": [{"category", "status", "entity", "date", "charge", "paid"}],
            "payerClaimId", "rejections"} or {"error": {...}}.
        """
        try:
            name, npi = self._provider()
            start = _d8(service_from, "service_from")
            end = _d8(service_to, "service_to") if service_to else start
            trace = f"{random.randint(1, 10**9)}"
            body = [
                f"BHT*0010*13*{trace}*{datetime.now(timezone.utc):%Y%m%d*%H%M}",
                "HL*1**20*1", f"NM1*PR*2*{_v(payer_name, 'payer_name')}*****PI*{_v(payer_id, 'payer_id')}",
                "HL*2*1*21*1", f"NM1*41*2*{name}*****46*{npi}",
                "HL*3*2*19*1", f"NM1*1P*2*{name}*****XX*{npi}",
                "HL*4*3*22*0",
                f"NM1*IL*1*{_v(member_last_name, 'member_last_name')}*{_v(member_first_name, 'member_first_name')}****MI*{_v(member_id, 'member_id')}",
                f"TRN*1*{trace}", f"REF*EJ*{_v(claim_id, 'claim_id')}",
            ]
            if total_charge:
                body.append(f"AMT*T3*{_v(total_charge, 'total_charge', pattern=_AMOUNT)}")
            body.append(f"DTP*472*RD8*{start}-{end}")
            x12, _ = self._envelope("276", body)
        except X12Error as ex:
            return error(400, str(ex))
        segs, problem = await self._exchange(x12)
        if problem:
            return problem
        statuses = [{
            "category": _el(s, 1, 0), "status": _el(s, 1, 1), "entity": _el(s, 1, 2),
            "date": _el(s, 2), "charge": _amount(_el(s, 4)), "paid": _amount(_el(s, 5)),
        } for s in segs if s[0] == "STC"]
        payer_claim = next((_el(s, 2) for s in segs if s[0] == "REF" and _el(s, 1) == "1K"), None)
        return {"claimId": claim_id, "statuses": statuses, "payerClaimId": payer_claim,
                "rejections": self._rejections(segs)}

    @tool
    async def prior_auth_request(self, payer_id: str, payer_name: str, member_id: str, member_last_name: str,
                                 member_first_name: str, member_birth_date: str, service_type: str,
                                 diagnosis_codes: list[str], procedure_codes: list[str], service_date: str) -> dict:
        """
        Request a prior authorization (X12 278). EXTERNAL SUBMIT: only after authorization staff approve it.

        Args:
            payer_id / payer_name: the utilisation management organisation (payer).
            member_id / member_last_name / member_first_name / member_birth_date: the subscriber.
            service_type: X12 service type code, e.g. "2" (surgical), "73" (diagnostic medical).
            diagnosis_codes: ICD-10-CM codes without dots, e.g. ["M1711"] (1-12).
            procedure_codes: CPT or HCPCS codes, e.g. ["27447"] (1-10).
            service_date: the planned date, YYYY-MM-DD.

        Returns:
            {"decision": "certified" | "pended" | ..., "actionCode", "authorizationNumber", "rejections"} or {"error": {...}}.
        """
        try:
            name, npi = self._provider()
            dx = [_v(c, "diagnosis_codes", pattern=_CODE) for c in (diagnosis_codes or [])][:12]
            px = [_v(c, "procedure_codes", pattern=_CODE) for c in (procedure_codes or [])][:10]
            if not dx or not px:
                raise X12Error("diagnosis_codes and procedure_codes need at least one code each.")
            trace = f"{random.randint(1, 10**9)}"
            body = [
                f"BHT*0007*13*{trace}*{datetime.now(timezone.utc):%Y%m%d*%H%M}",
                "HL*1**20*1", f"NM1*X3*2*{_v(payer_name, 'payer_name')}*****PI*{_v(payer_id, 'payer_id')}",
                "HL*2*1*21*1", f"NM1*1P*2*{name}*****XX*{npi}",
                "HL*3*2*22*1",
                f"NM1*IL*1*{_v(member_last_name, 'member_last_name')}*{_v(member_first_name, 'member_first_name')}****MI*{_v(member_id, 'member_id')}",
                f"DMG*D8*{_d8(member_birth_date, 'member_birth_date')}",
                "HL*4*3*EV*0", f"TRN*1*{trace}*9{npi}",
                f"UM*HS*I*{_v(service_type, 'service_type', pattern=_CODE)}",
                f"DTP*472*D8*{_d8(service_date, 'service_date')}",
                "HI*" + "*".join(("ABK" if i == 0 else "ABF") + ":" + c for i, c in enumerate(dx)),
            ]
            body += [f"SV1*HC:{c}" for c in px]
            x12, _ = self._envelope("278", body)
        except X12Error as ex:
            return error(400, str(ex))
        segs, problem = await self._exchange(x12)
        if problem:
            return problem
        hcr = next((s for s in segs if s[0] == "HCR"), None)
        action = _el(hcr, 1) if hcr else None
        auth = (_el(hcr, 2) if hcr else "") or next((_el(s, 2) for s in segs if s[0] == "REF" and _el(s, 1) == "BB"), "")
        return {"decision": HCR_ACTIONS.get(action or "", action), "actionCode": action,
                "authorizationNumber": auth or None, "rejections": self._rejections(segs)}

    @tool
    async def submit_claim(self, claim: dict) -> dict:
        """
        Submit a professional claim (X12 837P). EXTERNAL SUBMIT: only after the billing lead approves the claim.

        Args:
            claim: {"claimId": "PCN123", "totalCharge": "150.00", "placeOfService": "11",
                "diagnosisCodes": ["E119"], "payer": {"id": "...", "name": "..."},
                "subscriber": {"memberId", "lastName", "firstName", "birthDate": "YYYY-MM-DD", "gender": "F|M|U",
                               "address": {"line", "city", "state", "zip"}},
                "lines": [{"procedure": "99213", "modifiers": ["25"], "charge": "150.00", "units": "1",
                           "date": "YYYY-MM-DD", "diagnosisPointers": [1]}]}

        Returns:
            {"submitted": True, "interchange": "000000123", "accepted": bool | None, "acknowledgement": "A|E|R|P",
            "errors": [...]} or {"error": {...}}.
        """
        try:
            claim = from_json(claim, "claim")
            c = claim if isinstance(claim, dict) else {}
            name, npi = self._provider()
            tax = _v(self.provider_tax_id, "provider_tax_id", pattern=re.compile(r"^\d{9}$"))
            addr = self.provider_address or {}
            payer = c.get("payer") or {}
            sub = c.get("subscriber") or {}
            sa = sub.get("address") or {}
            dx = [_v(x, "diagnosisCodes", pattern=_CODE) for x in (c.get("diagnosisCodes") or [])][:12]
            lines = c.get("lines") or []
            if not dx or not lines or len(lines) > 50:
                raise X12Error("claim needs diagnosisCodes and 1-50 lines.")
            gender = _v(sub.get("gender") or "U", "subscriber.gender", pattern=re.compile(r"^[FMU]$"))
            trace = f"{random.randint(1, 10**9)}"
            body = [
                f"BHT*0019*00*{trace}*{datetime.now(timezone.utc):%Y%m%d*%H%M}*CH",
                f"NM1*41*2*{name}*****46*{_v(self.sender_id, 'sender_id')}", f"PER*IC*{name}",
                f"NM1*40*2*{_v(payer.get('name'), 'payer.name')}*****46*{_v(self.receiver_id, 'receiver_id')}",
                "HL*1**20*1", f"NM1*85*2*{name}*****XX*{npi}",
                f"N3*{_v(addr.get('line'), 'provider_address.line')}",
                f"N4*{_v(addr.get('city'), 'provider_address.city')}*{_v(addr.get('state'), 'provider_address.state')}*{_v(addr.get('zip'), 'provider_address.zip')}",
                f"REF*EI*{tax}",
                "HL*2*1*22*0", "SBR*P*18*******CI",
                f"NM1*IL*1*{_v(sub.get('lastName'), 'subscriber.lastName')}*{_v(sub.get('firstName'), 'subscriber.firstName')}****MI*{_v(sub.get('memberId'), 'subscriber.memberId')}",
                f"N3*{_v(sa.get('line'), 'subscriber.address.line')}",
                f"N4*{_v(sa.get('city'), 'subscriber.address.city')}*{_v(sa.get('state'), 'subscriber.address.state')}*{_v(sa.get('zip'), 'subscriber.address.zip')}",
                f"DMG*D8*{_d8(sub.get('birthDate'), 'subscriber.birthDate')}*{gender}",
                f"NM1*PR*2*{_v(payer.get('name'), 'payer.name')}*****PI*{_v(payer.get('id'), 'payer.id')}",
                f"CLM*{_v(c.get('claimId'), 'claimId')}*{_v(c.get('totalCharge'), 'totalCharge', pattern=_AMOUNT)}***"
                f"{_v(c.get('placeOfService') or '11', 'placeOfService', pattern=re.compile(r'^\d{2}$'))}:B:1*Y*A*Y*Y",
                "HI*" + "*".join(("ABK" if i == 0 else "ABF") + ":" + x for i, x in enumerate(dx)),
            ]
            for n, line in enumerate(lines, start=1):
                mods = [_v(m, "modifiers", pattern=re.compile(r"^[A-Z0-9]{2}$")) for m in (line.get("modifiers") or [])][:4]
                proc = ":".join(["HC", _v(line.get("procedure"), "procedure", pattern=_CODE)] + mods)
                pointers = ":".join(str(int(p)) for p in (line.get("diagnosisPointers") or [1])[:4])
                body += [f"LX*{n}",
                         f"SV1*{proc}*{_v(line.get('charge'), 'charge', pattern=_AMOUNT)}*UN*"
                         f"{_v(line.get('units') or '1', 'units', pattern=_AMOUNT)}***{pointers}",
                         f"DTP*472*D8*{_d8(line.get('date'), 'date')}"]
            x12, control = self._envelope("837", body)
        except (X12Error, ValueError, TypeError) as ex:
            return error(400, str(ex))
        segs, problem = await self._exchange(x12)
        if problem:
            return problem
        ak9 = next((s for s in segs if s[0] == "AK9"), None)
        code = _el(ak9, 1) if ak9 else None
        errors = [f"{_el(s, 1)} at segment {_el(s, 2)}: {_el(s, 4)}" for s in segs if s[0] == "IK3"]
        return {"submitted": True, "interchange": control, "accepted": {"A": True, "E": True, "R": False,
                "P": None}.get(code or "", None), "acknowledgement": code, "errors": errors}

    @tool
    async def parse_remit(self, remittance: str) -> dict:
        """
        Read an X12 835 remittance. Read-only, offline (nothing is sent anywhere).

        Args:
            remittance: the 835 text.

        Returns:
            {"payment": {"amount", "method", "date", "checkOrEft"}, "claims": [{"claimId", "status", "charge",
            "paid", "patientResponsibility", "payerClaimId", "adjustments": [{"group", "reason", "amount"}],
            "lines": [{"procedure", "charge", "paid", "adjustments"}]}]} or {"error": {...}}.
        """
        if not isinstance(remittance, str) or not remittance.strip() or len(remittance) > MAX_X12:
            return error(400, "remittance must be 835 text of at most 2 MB.")
        segs = _tokens(remittance)
        if not any(s[0] == "ST" and _el(s, 1) == "835" for s in segs):
            return error(400, "This is not an 835 remittance (no ST*835).")
        bpr = next((s for s in segs if s[0] == "BPR"), [])
        trn = next((s for s in segs if s[0] == "TRN"), [])
        claims: list[dict] = []
        current: dict | None = None
        line: dict | None = None
        for s in segs:
            if s[0] == "CLP":
                current = {"claimId": _el(s, 1), "status": CLP_STATUS.get(_el(s, 2), _el(s, 2)),
                           "charge": _amount(_el(s, 3)), "paid": _amount(_el(s, 4)),
                           "patientResponsibility": _amount(_el(s, 5)), "payerClaimId": _el(s, 7) or None,
                           "adjustments": [], "lines": []}
                claims.append(current)
                line = None
            elif s[0] == "SVC" and current is not None:
                line = {"procedure": ":".join(x for x in (s[1] if isinstance(s[1], list) else [s[1]])[1:] if x),
                        "charge": _amount(_el(s, 2)), "paid": _amount(_el(s, 3)), "adjustments": []}
                current["lines"].append(line)
            elif s[0] == "CAS" and current is not None:
                target = line["adjustments"] if line is not None else current["adjustments"]
                group = _el(s, 1)
                for i in range(2, min(len(s), 20), 3):  # up to 6 reason/amount/quantity triples
                    if _el(s, i):
                        target.append({"group": group, "reason": _el(s, i), "amount": _amount(_el(s, i + 1))})
        return {"payment": {"amount": _amount(_el(bpr, 2)), "method": _el(bpr, 4) or None,
                            "date": _el(bpr, 16) or None, "checkOrEft": _el(trn, 2) or None},
                "claims": claims}
