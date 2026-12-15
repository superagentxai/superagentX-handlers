# Breast cancer FNA classifier (ONNX example)

> **Research and demonstration only. Not for clinical diagnosis.** This model is trained on a
> single small public dataset and has not been clinically validated. Do not use its output to
> make or support decisions about any patient.

`train.py` trains a gradient-boosted classifier on scikit-learn's built-in Wisconsin Diagnostic
Breast Cancer dataset (`load_breast_cancer()`: 569 samples, 30 features computed from digitised
fine-needle aspirate images). It then exports the model to ONNX so `UniversalMLHandler` can run
it with `framework="onnx"`. ONNX files are loaded as data, so unlike `.pkl`/`.joblib` files no
code runs when the model is loaded.

- Model: `HistGradientBoostingClassifier` calibrated with `CalibratedClassifierCV`
  (sigmoid/Platt, 5-fold). Isotonic calibration is not used because skl2onnx 1.21 converts it
  incorrectly (ONNX probabilities were off by up to 0.27). The script checks that ONNX and
  scikit-learn probabilities match within 1e-4 before writing the file. If conversion or that
  check fails, it falls back to a calibrated `GradientBoostingClassifier` and prints why. The
  model card records which model was used.
- Split: stratified 75/25 train/test split (`random_state=42`). Accuracy, ROC AUC and Brier score
  on the held-out set are printed and written to the model card.
- Export: skl2onnx with `zipmap: False`. The input is named `input`, float32, shape `[N, 30]`,
  with features in `load_breast_cancer().feature_names` order. The outputs are `label`
  (0 = malignant, 1 = benign) and `probabilities` (`[p_malignant, p_benign]`).

## Run it

```bash
pip install scikit-learn skl2onnx onnxruntime numpy
python examples/breast_cancer_fna_model/train.py --out /path/to/models/breast_cancer_fna.onnx
```

This writes `breast_cancer_fna.onnx` and `breast_cancer_fna.model_card.json` (model, version,
dataset, ordered feature names, metrics, intended use and known limits). `--out` defaults to
`breast_cancer_fna.onnx` in the current directory. Do not commit the generated model file.

## Use it from a registry agent

Set the agent's `UniversalMLHandler` tool call to the ONNX framework and point `model_path` at
the file. The ONNX runner needs `onnxruntime` installed where the agent runs.

```python
from superagentx_handlers.ml.ml_handler import UniversalMLHandler

result = await UniversalMLHandler().run(
    framework="onnx",
    model_path="/path/to/models/breast_cancer_fna.onnx",
    inputs=[[...30 feature values in model-card order...]],
    parameters={"method": "predict_proba"},  # or "predict" for labels
)
# result["output"] -> [[p_malignant, p_benign], ...]
```

In an agent config, pass the same values (`framework: onnx`, `model_path: <absolute path>`) as
the tool arguments.
