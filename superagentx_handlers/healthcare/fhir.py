import base64
import logging
import os
import re
import time
import uuid
from typing import Any

from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

from ._common import check_base_url, clamp, error, http_json, mask

logger = logging.getLogger(__name__)

READ_TYPES = frozenset({
    "Patient", "Encounter", "Observation", "Condition", "AllergyIntolerance", "MedicationRequest",
    "MedicationAdministration", "MedicationStatement", "Immunization", "Procedure", "DiagnosticReport",
    "ServiceRequest", "DocumentReference", "CarePlan", "CareTeam", "Appointment", "Coverage", "Task",
    "AuditEvent", "Practitioner", "PractitionerRole", "Location", "Organization", "Device",
})
_ID = re.compile(r"^[A-Za-z0-9\-.]{1,64}$")
_PARAM = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-.:]{0,63}$")
_LOINC = re.compile(r"^[0-9]{1,7}-[0-9]$")
BLOCKED_PARAMS = frozenset({"_format", "_pretty"})
MAX_COUNT = 100
MAX_NOTE = 100_000
TASK_PRIORITIES = ("routine", "urgent", "asap", "stat")


def _patient_summary(r: dict) -> dict:
    """Minimum necessary: no names, contact details or addresses; identifiers keep their last 4 characters."""
    birth = str(r.get("birthDate") or "")
    return {
        "resourceType": "Patient",
        "id": r.get("id"),
        "active": r.get("active"),
        "gender": r.get("gender"),
        "birthYear": birth[:4] or None,
        "deceased": bool(r.get("deceasedBoolean") or r.get("deceasedDateTime")),
        "identifier": [
            {"system": i.get("system"), "type": ((i.get("type") or {}).get("text")), "value": mask(i.get("value"))}
            for i in (r.get("identifier") or []) if isinstance(i, dict)
        ],
    }


def _summary(r: Any) -> Any:
    """Resources come back without narrative HTML and server metadata; Patient is reduced to the minimum."""
    if not isinstance(r, dict):
        return r
    if r.get("resourceType") == "Patient":
        return _patient_summary(r)
    out = {k: v for k, v in r.items() if k not in ("text", "meta", "contained")}
    for c in out.get("content") or []:  # DocumentReference: no inline document bytes
        if isinstance(c, dict) and isinstance(c.get("attachment"), dict):
            c["attachment"] = {k: v for k, v in c["attachment"].items() if k != "data"}
    return out


class FHIRHandler(BaseHandler):
    """
    FHIRHandler — reads and drafts in an EHR through its FHIR R4 API (Epic, Oracle Health, MEDITECH, athenahealth
    and any other FHIR R4 server; the vendor is just the base URL and credentials).

    Patient data is minimised: Patient resources come back without names, contact details or addresses, with
    identifiers masked to their last 4 characters; narrative HTML and inline document bytes are removed.

        - search:                    search a resource type (Patient, Encounter, Observation, ...). Read-only.
        - read:                      read one resource by type and id. Read-only.
        - create_document_reference: file a draft note as a preliminary DocumentReference
                                     (CHANGES DATA; only after a clinician signs it off).
        - create_task:               create a worklist Task for a role or team (CHANGES DATA; only after approval).

    Authentication, in order: a ready access token; SMART on FHIR backend services (client id + private key,
    signed JWT assertion, RS384); or OAuth client credentials (client id + secret).
    """

    def __init__(
            self,
            *,
            base_url: str | None = None,
            access_token: str | None = None,
            token_url: str | None = None,
            client_id: str | None = None,
            client_secret: str | None = None,
            private_key: str | None = None,
            key_id: str | None = None,
            scope: str | None = None,
            **kwargs
    ):
        """
        Args:
            base_url: the FHIR R4 base URL. Defaults to env FHIR_BASE_URL.
            access_token: a ready bearer token. Defaults to env FHIR_ACCESS_TOKEN.
            token_url: the OAuth token endpoint (backend services or client credentials). Env FHIR_TOKEN_URL.
            client_id: the registered client id. Env FHIR_CLIENT_ID.
            client_secret: for client credentials. Env FHIR_CLIENT_SECRET.
            private_key: PEM RSA private key for SMART backend services. Env FHIR_PRIVATE_KEY.
            key_id: the key id ("kid") registered with the EHR. Env FHIR_KEY_ID.
            scope: requested scopes. Env FHIR_SCOPE, default "system/*.read".
        """
        super().__init__(**kwargs)
        self.base_url = base_url or os.getenv("FHIR_BASE_URL") or None
        self._access_token = access_token or os.getenv("FHIR_ACCESS_TOKEN") or None
        self.token_url = token_url or os.getenv("FHIR_TOKEN_URL") or None
        self.client_id = client_id or os.getenv("FHIR_CLIENT_ID") or None
        self._client_secret = client_secret or os.getenv("FHIR_CLIENT_SECRET") or None
        self._private_key = private_key or os.getenv("FHIR_PRIVATE_KEY") or None
        self.key_id = key_id or os.getenv("FHIR_KEY_ID") or None
        self.scope = scope or os.getenv("FHIR_SCOPE") or "system/*.read"
        self._token_expires = float("inf") if self._access_token else 0.0

    def __repr__(self) -> str:
        return f"FHIRHandler(base_url={self.base_url!r}, client_id={self.client_id!r})"

    async def _token(self) -> tuple[str | None, dict | None]:
        if self._access_token and time.time() < self._token_expires - 60:
            return self._access_token, None
        if not (self.token_url and self.client_id and (self._private_key or self._client_secret)):
            return None, error(400, "FHIR is not authorised: set access_token, or token_url and client_id with "
                                    "private_key (SMART backend services) or client_secret.")
        token_url, problem = check_base_url(self.token_url, "FHIR token_url")
        if problem:
            return None, problem
        form = {"grant_type": "client_credentials", "scope": self.scope}
        headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
        if self._private_key:
            try:
                import jwt  # PyJWT
            except ImportError:
                return None, error(500, "SMART backend services needs the PyJWT package (pip install pyjwt[crypto]).")
            now = int(time.time())
            claims = {"iss": self.client_id, "sub": self.client_id, "aud": token_url, "exp": now + 300,
                      "jti": uuid.uuid4().hex}
            try:
                assertion = jwt.encode(claims, self._private_key, algorithm="RS384",
                                       headers={"kid": self.key_id} if self.key_id else None)
            except Exception as ex:
                return None, error(400, f"The FHIR private key could not sign the assertion: {type(ex).__name__}")
            form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            form["client_assertion"] = assertion
        else:
            basic = base64.b64encode(f"{self.client_id}:{self._client_secret}".encode()).decode()
            headers["Authorization"] = f"Basic {basic}"
        body, problem = await http_json("POST", token_url, headers=headers, data=form, service="FHIR token endpoint")
        if problem:
            return None, problem
        if not isinstance(body, dict) or not body.get("access_token"):
            return None, error(502, "The FHIR token endpoint returned no access token.")
        self._access_token = body["access_token"]
        self._token_expires = time.time() + clamp(body.get("expires_in"), 300, 60, 86_400)
        return self._access_token, None

    async def _call(self, method: str, path: str, *, params: dict | None = None,
                    json: dict | None = None) -> tuple[Any, dict | None]:
        base, problem = check_base_url(self.base_url, "FHIR base_url")
        if problem:
            return None, problem
        token, problem = await self._token()
        if problem:
            return None, problem
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/fhir+json"}
        if json is not None:
            headers["Content-Type"] = "application/fhir+json"
            headers["Prefer"] = "return=representation"
        return await http_json(method, f"{base}/{path}", headers=headers, params=params, json=json, service="FHIR")

    @staticmethod
    def _check_type(resource_type: Any) -> dict | None:
        if resource_type not in READ_TYPES:
            return error(400, f"resource_type must be one of: {', '.join(sorted(READ_TYPES))}.")
        return None

    @tool
    async def search(self, resource_type: str, params: dict | None = None, count: int = 20) -> dict:
        """
        Search one FHIR resource type. Read-only.

        Args:
            resource_type: e.g. "Patient", "Encounter", "Observation", "MedicationRequest", "DocumentReference".
            params: FHIR search parameters, e.g. {"patient": "123", "category": "vital-signs", "date": "ge2026-12-01"}.
                Values are strings or lists of strings (a list means repeat the parameter).
            count: results per call, 1-100 (default 20). Further pages are not fetched.

        Returns:
            {"total": n | None, "resources": [...], "hasMore": bool} or {"error": {"status", "message"}}.
        """
        bad = self._check_type(resource_type)
        if bad:
            return bad
        query: dict[str, Any] = {}
        for key, value in (params or {}).items():
            if not _PARAM.match(str(key)) or key in BLOCKED_PARAMS:
                return error(400, f"Search parameter {key!r} is not allowed.")
            values = value if isinstance(value, list) else [value]
            if not values or any(not isinstance(v, (str, int, float)) or len(str(v)) > 200 for v in values):
                return error(400, f"Search parameter {key!r} needs short text values.")
            query[key] = [str(v) for v in values] if isinstance(value, list) else str(value)
        query["_count"] = str(clamp(count, 20, 1, MAX_COUNT))
        body, problem = await self._call("GET", resource_type, params=_flatten(query))
        if problem:
            return problem
        if not isinstance(body, dict) or body.get("resourceType") != "Bundle":
            return error(502, "The FHIR server did not return a search Bundle.")
        resources = [_summary(e.get("resource")) for e in (body.get("entry") or [])
                     if isinstance(e, dict) and (e.get("search") or {}).get("mode", "match") == "match"]
        has_more = any(isinstance(l, dict) and l.get("relation") == "next" for l in body.get("link") or [])
        return {"total": body.get("total"), "resources": resources, "hasMore": has_more}

    @tool
    async def read(self, resource_type: str, resource_id: str) -> dict:
        """
        Read one FHIR resource. Read-only.

        Args:
            resource_type: e.g. "Patient", "Encounter", "DocumentReference".
            resource_id: the resource's logical id.

        Returns:
            {"resource": {...}} or {"error": {"status", "message"}}.
        """
        bad = self._check_type(resource_type)
        if bad:
            return bad
        if not _ID.match(str(resource_id or "")):
            return error(400, "resource_id is not a valid FHIR id.")
        body, problem = await self._call("GET", f"{resource_type}/{resource_id}")
        if problem:
            return problem
        return {"resource": _summary(body)}

    @tool
    async def create_document_reference(self, patient_id: str, document_type: str, text: str,
                                        encounter_id: str | None = None, title: str | None = None) -> dict:
        """
        File a draft note to the chart as a preliminary DocumentReference (docStatus "preliminary").
        CHANGES DATA: call only after a clinician with the required role has reviewed and signed off the text.

        Args:
            patient_id: the Patient id.
            document_type: the LOINC code of the note type, e.g. "11506-3" (progress note), "18842-5" (discharge
                summary), "34746-8" (nursing note).
            text: the plain-text note (at most 100,000 characters).
            encounter_id: the Encounter id, if the note belongs to a visit.
            title: a short title.

        Returns:
            {"id": "...", "status": "...", "docStatus": "preliminary"} or {"error": {...}}.
        """
        if not _ID.match(str(patient_id or "")) or (encounter_id and not _ID.match(str(encounter_id))):
            return error(400, "patient_id and encounter_id must be valid FHIR ids.")
        if not _LOINC.match(str(document_type or "")):
            return error(400, "document_type must be a LOINC code such as 11506-3.")
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_NOTE:
            return error(400, "text must be 1 to 100,000 characters.")
        resource = {
            "resourceType": "DocumentReference",
            "status": "current",
            "docStatus": "preliminary",
            "type": {"coding": [{"system": "http://loinc.org", "code": document_type}]},
            "subject": {"reference": f"Patient/{patient_id}"},
            "content": [{"attachment": {
                "contentType": "text/plain; charset=utf-8",
                "data": base64.b64encode(text.encode("utf-8")).decode("ascii"),
                "title": (title or "Draft note")[:200],
            }}],
        }
        if encounter_id:
            resource["context"] = {"encounter": [{"reference": f"Encounter/{encounter_id}"}]}
        body, problem = await self._call("POST", "DocumentReference", json=resource)
        if problem:
            return problem
        body = body if isinstance(body, dict) else {}
        return {"id": body.get("id"), "status": body.get("status", "current"),
                "docStatus": body.get("docStatus", "preliminary")}

    @tool
    async def create_task(self, description: str, patient_id: str | None = None, owner_role: str | None = None,
                          due: str | None = None, priority: str = "routine") -> dict:
        """
        Create a worklist Task (status "requested") for a role or team. CHANGES DATA: only after staff approve it.

        Args:
            description: what needs doing (at most 1,000 characters).
            patient_id: the Patient the task is about, if any.
            owner_role: the role or team that should do it, e.g. "Charge nurse", "HIM coder".
            due: ISO date or date-time by which it is due.
            priority: routine, urgent, asap or stat (default routine).

        Returns:
            {"id": "...", "status": "requested"} or {"error": {...}}.
        """
        if not isinstance(description, str) or not description.strip() or len(description) > 1000:
            return error(400, "description must be 1 to 1,000 characters.")
        if patient_id and not _ID.match(str(patient_id)):
            return error(400, "patient_id is not a valid FHIR id.")
        if priority not in TASK_PRIORITIES:
            return error(400, f"priority must be one of {', '.join(TASK_PRIORITIES)}.")
        if due and not re.match(r"^\d{4}-\d{2}-\d{2}(T[0-9:.+\-Z]{5,})?$", str(due)):
            return error(400, "due must be an ISO date or date-time.")
        task: dict[str, Any] = {"resourceType": "Task", "status": "requested", "intent": "order",
                                "priority": priority, "description": description.strip()}
        if patient_id:
            task["for"] = {"reference": f"Patient/{patient_id}"}
        if owner_role:
            task["performerType"] = [{"text": str(owner_role)[:100]}]
        if due:
            task["restriction"] = {"period": {"end": due}}
        body, problem = await self._call("POST", "Task", json=task)
        if problem:
            return problem
        body = body if isinstance(body, dict) else {}
        return {"id": body.get("id"), "status": body.get("status", "requested")}


def _flatten(query: dict) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for k, v in query.items():
        out.extend((k, x) for x in (v if isinstance(v, list) else [v]))
    return out
