import logging
from aiopath import AsyncPath
from typing import Any
import numpy as np
import pandas as pd
from superagentx_handlers.ml.base import BaseRunner
from superagentx.utils.helper import sync_to_async

logger = logging.getLogger(__name__)

SUPPORTED_METHODS = ("predict", "predict_proba")


def _load_session(model_path: str):
    """Create an onnxruntime InferenceSession. ONNX files are loaded as data, no code is executed."""
    try:
        import onnxruntime as ort
    except ImportError as e:
        raise ImportError("The ONNX runner requires the `onnxruntime` package. "
                          "Install it with `pip install onnxruntime`.") from e
    return ort.InferenceSession(model_path, providers=["CPUExecutionProvider"])


def _to_list(value: Any):
    try:
        return value.tolist()
    except AttributeError:
        return value


def _probabilities_to_list(probabilities: Any) -> list:
    """Normalise a classifier's probabilities output to a plain list of per-class lists.

    skl2onnx emits a list of dicts {class: p} when zipmap is on, and a 2-D array when it is off.
    """
    if isinstance(probabilities, list) and probabilities and isinstance(probabilities[0], dict):
        classes = list(probabilities[0].keys())
        return [[float(row[c]) for c in classes] for row in probabilities]
    return np.asarray(probabilities, dtype=float).tolist()


class OnnxRunner(BaseRunner):

    _cache: dict = {}

    def __init__(self):
        self.session = None

    async def load(self, config: dict):
        model_path = config.get("model_path")
        if not model_path:
            raise ValueError("`model_path` is required for onnx models.")
        if not str(model_path).endswith(".onnx"):
            raise ValueError("Unsupported model format. The onnx framework only loads .onnx files.")

        path = AsyncPath(model_path)

        if not await path.exists():
            raise FileNotFoundError(f"Model file not found: '{model_path}'")

        stat = await path.stat()
        mtime = stat.st_mtime
        key = (model_path, mtime)

        if key not in self._cache:
            logger.info(f"Loading ONNX model from '{model_path}' (mtime={mtime})")
            self._cache[key] = await sync_to_async(_load_session, model_path)
        else:
            logger.debug(f"Using cached ONNX model for '{model_path}'")

        self.session = self._cache[key]
        return self.session

    async def run(self, inputs: Any, params: dict):
        if self.session is None:
            raise RuntimeError("Model not loaded. Call `load(config)` before `run()`.")

        if not isinstance(inputs, (list, np.ndarray, pd.DataFrame)):
            raise TypeError(f"`inputs` must be array-like (list, np.ndarray, or pd.DataFrame), "
                            f"got {type(inputs).__name__}.")

        method = params.get("method", "predict")
        if method not in SUPPORTED_METHODS:
            raise ValueError(f"Unsupported method `{method}` for onnx models. "
                             f"Supported methods: {list(SUPPORTED_METHODS)}")

        def infer():
            data = inputs.to_numpy() if isinstance(inputs, pd.DataFrame) else inputs
            x = np.asarray(data, dtype=np.float32)
            if x.ndim == 1:
                x = x.reshape(1, -1)
            if x.ndim != 2:
                raise ValueError(f"`inputs` must be 2-D (rows x features), got shape {x.shape}.")

            input_name = self.session.get_inputs()[0].name
            output_names = [o.name for o in self.session.get_outputs()]
            results = dict(zip(output_names, self.session.run(None, {input_name: x})))

            if method == "predict":
                labels = results["label"] if "label" in results else results[output_names[0]]
                return _to_list(labels)

            if "probabilities" in results:
                probabilities = results["probabilities"]
            elif len(output_names) > 1:
                probabilities = results[output_names[1]]
            else:
                raise ValueError("Model has no probabilities output; `predict_proba` is not supported.")
            return _probabilities_to_list(probabilities)

        logger.info(f"Running ONNX inference with method='{method}'")
        return await sync_to_async(infer)
