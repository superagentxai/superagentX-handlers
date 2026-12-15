import pytest

pytest.importorskip("onnxruntime")
pytest.importorskip("skl2onnx")
pytest.importorskip("sklearn")

import numpy as np
from skl2onnx import to_onnx
from sklearn.datasets import load_iris
from sklearn.linear_model import LogisticRegression

from superagentx_handlers.ml.ml_handler import UniversalMLHandler

'''
  Run Pytest (needs onnxruntime, skl2onnx and scikit-learn; skipped otherwise):

    1.pytest --log-cli-level=INFO tests/handlers/test_onnx_runner.py::test_onnx_predict_proba

'''


async def test_onnx_predict_proba(tmp_path):
    x, y = load_iris(return_X_y=True)
    x = x.astype(np.float32)
    model = LogisticRegression(max_iter=200).fit(x, y)

    onx = to_onnx(model, x[:1], options={id(model): {"zipmap": False}})
    model_path = tmp_path / "iris.onnx"
    model_path.write_bytes(onx.SerializeToString())

    result = await UniversalMLHandler().run(
        framework="onnx",
        model_path=str(model_path),
        inputs=x[:5].tolist(),
        parameters={"method": "predict_proba"},
    )

    probabilities = np.asarray(result["output"])
    assert result["framework"] == "onnx"
    assert probabilities.shape == (5, 3)
    np.testing.assert_allclose(probabilities.sum(axis=1), 1.0, rtol=1e-5)
