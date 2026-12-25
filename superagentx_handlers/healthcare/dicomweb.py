import base64
import logging
import os
import re
from typing import Any

from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

from ._common import check_base_url, clamp, error, http_json, mask

logger = logging.getLogger(__name__)

_UID = re.compile(r"^[0-9]+(\.[0-9]+){1,63}$")
_MODALITY = re.compile(r"^[A-Z]{2,3}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ID = re.compile(r"^[A-Za-z0-9\-_.]{1,64}$")
MAX_LIMIT = 100

# DICOM tags returned (metadata only; patient name, birth date and address are never requested or returned).
T = {
    "study_uid": "0020000D", "study_date": "00080020", "study_time": "00080030", "accession": "00080050",
    "modalities": "00080061", "study_description": "00081030", "series_count": "00201206",
    "instance_count": "00201208", "patient_id": "00100020", "series_uid": "0020000E", "modality": "00080060",
    "series_number": "00200011", "series_description": "0008103E", "body_part": "00180015",
    "series_instances": "00201209", "series_date": "00080021", "referring": "00080090",
}
STUDY_FIELDS = ",".join(T[k] for k in ("study_uid", "study_date", "study_time", "accession", "modalities",
                                       "study_description", "series_count", "instance_count", "patient_id"))
SERIES_FIELDS = ",".join(T[k] for k in ("series_uid", "modality", "series_number", "series_description",
                                        "body_part", "series_instances", "series_date"))


def _val(item: dict, key: str) -> Any:
    el = item.get(T[key]) if isinstance(item, dict) else None
    values = (el or {}).get("Value") if isinstance(el, dict) else None
    if not values:
        return None
    return values if key == "modalities" else values[0]


class DICOMwebHandler(BaseHandler):
    """
    DICOMwebHandler — imaging study and series metadata from a PACS or VNA through DICOMweb QIDO-RS.

        - find_studies:   prior studies for a patient, optionally by modality and date. Read-only.
        - study_metadata: the series of one study (modality, description, body part, image counts). Read-only.

    Only metadata is read: no pixel data, and no patient name, birth date or address (they are neither requested
    nor returned). The patient id is masked to its last 4 characters in results.
    """

    def __init__(
            self,
            *,
            base_url: str | None = None,
            access_token: str | None = None,
            username: str | None = None,
            password: str | None = None,
            **kwargs
    ):
        """
        Args:
            base_url: the DICOMweb root (the QIDO-RS prefix), e.g. https://pacs.example.org/dicom-web.
                Env DICOMWEB_BASE_URL.
            access_token: bearer token. Env DICOMWEB_ACCESS_TOKEN.
            username / password: HTTP basic auth instead of a token. Env DICOMWEB_USERNAME / DICOMWEB_PASSWORD.
        """
        super().__init__(**kwargs)
        self.base_url = base_url or os.getenv("DICOMWEB_BASE_URL") or None
        self._access_token = access_token or os.getenv("DICOMWEB_ACCESS_TOKEN") or None
        self.username = username or os.getenv("DICOMWEB_USERNAME") or None
        self._password = password or os.getenv("DICOMWEB_PASSWORD") or None

    def __repr__(self) -> str:
        return f"DICOMwebHandler(base_url={self.base_url!r})"

    async def _qido(self, path: str, params: dict) -> tuple[list | None, dict | None]:
        base, problem = check_base_url(self.base_url, "DICOMweb base_url")
        if problem:
            return None, problem
        headers = {"Accept": "application/dicom+json"}
        if self._access_token:
            headers["Authorization"] = f"Bearer {self._access_token}"
        elif self.username and self._password:
            headers["Authorization"] = "Basic " + base64.b64encode(f"{self.username}:{self._password}".encode()).decode()
        body, problem = await http_json("GET", f"{base}/{path}", headers=headers, params=params, service="DICOMweb")
        if problem:
            return None, problem
        if body in ("", {}, None):  # 204 No Content: no matches
            return [], None
        if not isinstance(body, list):
            return None, error(502, "The DICOMweb server did not return a DICOM JSON list.")
        return body, None

    @tool
    async def find_studies(self, patient_id: str, modality: str | None = None, since: str | None = None,
                           limit: int = 20) -> dict:
        """
        Find a patient's imaging studies (QIDO-RS /studies). Read-only, metadata only.

        Args:
            patient_id: the patient id (MRN) as stored in the PACS.
            modality: e.g. "CT", "MR", "MG", "US", "CR", "DX" (optional).
            since: only studies on or after this date, YYYY-MM-DD (optional).
            limit: 1-100 (default 20).

        Returns:
            {"studies": [{"studyInstanceUid", "date", "time", "accession", "modalities", "description",
            "seriesCount", "instanceCount", "patientId": "***1234"}]} or {"error": {...}}.
        """
        if not _ID.match(str(patient_id or "")):
            return error(400, "patient_id is not a valid DICOM patient id.")
        params: dict[str, str] = {"PatientID": patient_id, "includefield": STUDY_FIELDS,
                                  "limit": str(clamp(limit, 20, 1, MAX_LIMIT))}
        if modality:
            if not _MODALITY.match(modality):
                return error(400, "modality must be a DICOM modality code such as CT or MR.")
            params["ModalitiesInStudy"] = modality
        if since:
            if not _DATE.match(since):
                return error(400, "since must be a date like 2026-01-31.")
            params["StudyDate"] = since.replace("-", "") + "-"
        items, problem = await self._qido("studies", params)
        if problem:
            return problem
        studies = [{
            "studyInstanceUid": _val(i, "study_uid"), "date": _val(i, "study_date"), "time": _val(i, "study_time"),
            "accession": _val(i, "accession"), "modalities": _val(i, "modalities") or [],
            "description": _val(i, "study_description"), "seriesCount": _val(i, "series_count"),
            "instanceCount": _val(i, "instance_count"), "patientId": mask(_val(i, "patient_id")),
        } for i in items]
        studies.sort(key=lambda s: str(s["date"] or ""), reverse=True)
        return {"studies": studies}

    @tool
    async def study_metadata(self, study_instance_uid: str) -> dict:
        """
        Read the series of one study (QIDO-RS /studies/{uid}/series). Read-only, metadata only (no pixel data).

        Args:
            study_instance_uid: the Study Instance UID, e.g. "1.2.840.113619.2.55.3.1234".

        Returns:
            {"studyInstanceUid", "series": [{"seriesInstanceUid", "modality", "number", "description", "bodyPart",
            "instanceCount", "date"}]} or {"error": {...}}.
        """
        if not _UID.match(str(study_instance_uid or "")) or len(study_instance_uid) > 64:
            return error(400, "study_instance_uid is not a valid DICOM UID.")
        items, problem = await self._qido(f"studies/{study_instance_uid}/series", {"includefield": SERIES_FIELDS})
        if problem:
            return problem
        series = [{
            "seriesInstanceUid": _val(i, "series_uid"), "modality": _val(i, "modality"),
            "number": _val(i, "series_number"), "description": _val(i, "series_description"),
            "bodyPart": _val(i, "body_part"), "instanceCount": _val(i, "series_instances"),
            "date": _val(i, "series_date"),
        } for i in items]
        series.sort(key=lambda s: (s["number"] is None, s["number"] or 0))
        return {"studyInstanceUid": study_instance_uid, "series": series}
