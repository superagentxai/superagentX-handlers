from unittest.mock import AsyncMock, patch

from superagentx_handlers.healthcare import DICOMwebHandler

'''
  Run Pytest (no network needed; the DICOMweb server is mocked):

    pytest --log-cli-level=INFO tests/handlers/healthcare/test_dicomweb_handler.py
'''

MOD = "superagentx_handlers.healthcare.dicomweb.http_json"


def handler() -> DICOMwebHandler:
    return DICOMwebHandler(base_url="https://pacs.example.org/dicom-web", access_token="t")


async def test_find_studies_returns_metadata_without_patient_identity():
    study = {"0020000D": {"vr": "UI", "Value": ["1.2.3.4"]}, "00080020": {"vr": "DA", "Value": ["20261201"]},
             "00080061": {"vr": "CS", "Value": ["CT", "SR"]}, "00081030": {"vr": "LO", "Value": ["CT CHEST"]},
             "00100020": {"vr": "LO", "Value": ["MRN0012345"]}, "00100010": {"vr": "PN", "Value": [{"Alphabetic": "DOE^JANE"}]}}
    with patch(MOD, AsyncMock(return_value=([study], None))) as call:
        out = await handler().find_studies("MRN0012345", modality="CT", since="2026-01-01")
    s = out["studies"][0]
    assert s["studyInstanceUid"] == "1.2.3.4" and s["modalities"] == ["CT", "SR"] and s["patientId"] == "***2345"
    assert "DOE" not in str(out)
    params = call.call_args.kwargs["params"]
    assert params["StudyDate"] == "20260101-" and params["ModalitiesInStudy"] == "CT"
    assert (await handler().find_studies("MRN 1;x"))["error"]["status"] == 400


async def test_study_metadata_lists_series_in_order():
    series = [{"0020000E": {"Value": ["1.2.3.4.2"]}, "00080060": {"Value": ["CT"]}, "00200011": {"Value": [2]}},
              {"0020000E": {"Value": ["1.2.3.4.1"]}, "00080060": {"Value": ["CT"]}, "00200011": {"Value": [1]},
               "00180015": {"Value": ["CHEST"]}}]
    with patch(MOD, AsyncMock(return_value=(series, None))) as call:
        out = await handler().study_metadata("1.2.3.4")
    assert [s["number"] for s in out["series"]] == [1, 2] and out["series"][0]["bodyPart"] == "CHEST"
    assert call.call_args.args[1].endswith("/studies/1.2.3.4/series")
    assert (await handler().study_metadata("1.2/../x"))["error"]["status"] == 400
