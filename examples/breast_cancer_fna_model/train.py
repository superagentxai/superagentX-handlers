"""Train a calibrated gradient-boosted classifier on the Wisconsin Diagnostic Breast Cancer
dataset and export it to ONNX for UniversalMLHandler(framework="onnx").

RESEARCH AND DEMONSTRATION ONLY. NOT FOR CLINICAL DIAGNOSIS.

Usage:
    python train.py [--out breast_cancer_fna.onnx]

Requires: scikit-learn, skl2onnx, onnxruntime, numpy.
"""
import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.datasets import load_breast_cancer
from sklearn.ensemble import GradientBoostingClassifier, HistGradientBoostingClassifier
from sklearn.metrics import accuracy_score, brier_score_loss, roc_auc_score
from sklearn.model_selection import train_test_split
from skl2onnx import to_onnx
from skl2onnx.common.data_types import FloatTensorType

RANDOM_STATE = 42
# Sigmoid (Platt) calibration: skl2onnx 1.21 converts isotonic calibration incorrectly
# (ONNX probabilities differed from scikit-learn's by up to 0.27), while sigmoid matches to ~1e-7.
CALIBRATION = "sigmoid"
PARITY_TOLERANCE = 1e-4


def _convert(model, n_features: int):
    return to_onnx(
        model,
        initial_types=[("input", FloatTensorType([None, n_features]))],
        options={id(model): {"zipmap": False}},
    )


def _check_parity(onx, model, x_test: np.ndarray) -> float:
    """Return the max absolute difference between sklearn and onnxruntime probabilities."""
    import onnxruntime as ort

    sess = ort.InferenceSession(onx.SerializeToString(), providers=["CPUExecutionProvider"])
    outputs = dict(zip([o.name for o in sess.get_outputs()], sess.run(None, {"input": x_test})))
    return float(np.max(np.abs(outputs["probabilities"] - model.predict_proba(x_test))))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default="breast_cancer_fna.onnx", help="output .onnx path")
    args = parser.parse_args()

    out = Path(args.out)
    if out.suffix != ".onnx":
        parser.error("--out must end with .onnx")

    data = load_breast_cancer()
    x = data.data.astype(np.float32)
    y = data.target  # 0 = malignant, 1 = benign
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.25, stratify=y, random_state=RANDOM_STATE
    )

    candidates = [
        ("HistGradientBoostingClassifier", HistGradientBoostingClassifier(random_state=RANDOM_STATE)),
        ("GradientBoostingClassifier", GradientBoostingClassifier(random_state=RANDOM_STATE)),
    ]
    model = onx = None
    for name, base in candidates:
        calibrated = CalibratedClassifierCV(base, method=CALIBRATION, cv=5).fit(x_train, y_train)
        try:
            converted = _convert(calibrated, x.shape[1])
        except Exception as e:  # skl2onnx raises several error types for unsupported models
            print(f"skl2onnx could not convert calibrated {name}: {e}; trying the next model")
            continue
        parity = _check_parity(converted, calibrated, x_test)
        if parity > PARITY_TOLERANCE:
            print(f"ONNX output for calibrated {name} differs from scikit-learn by {parity:.3g}; "
                  "trying the next model")
            continue
        model, model_name, onx = calibrated, name, converted
        break
    if onx is None:
        raise SystemExit("No candidate model could be converted to ONNX.")

    proba = model.predict_proba(x_test)
    malignant_proba = proba[:, list(model.classes_).index(0)]
    metrics = {
        "accuracy": round(float(accuracy_score(y_test, model.predict(x_test))), 4),
        "roc_auc": round(float(roc_auc_score(y_test, proba[:, 1])), 4),
        "brier_score_malignant": round(float(brier_score_loss((y_test == 0).astype(int), malignant_proba)), 4),
        "test_samples": int(len(y_test)),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(onx.SerializeToString())

    card = {
        "model": f"CalibratedClassifierCV({model_name}, method='{CALIBRATION}', cv=5)",
        "version": "1.0.0",
        "format": "onnx",
        "dataset": "Wisconsin Diagnostic Breast Cancer (sklearn.datasets.load_breast_cancer), "
                   "569 samples, 30 features",
        "input": {"name": "input", "dtype": "float32", "shape": [None, len(data.feature_names)]},
        "feature_names": list(data.feature_names),
        "classes": {"0": "malignant", "1": "benign"},
        "outputs": {"label": "predicted class", "probabilities": "per-class probabilities [malignant, benign]"},
        "metrics": {**metrics, "split": "stratified 75/25, random_state=42",
                    "onnx_max_abs_proba_diff": parity},
        "intended_use": "research and demonstration only, not for clinical diagnosis",
        "known_limits": [
            "single small dataset (569 samples from one institution)",
            "features are measurements from digitised FNA images and must be computed the same way",
            "not validated prospectively or on external populations",
        ],
    }
    card_path = out.with_suffix(".model_card.json")
    card_path.write_text(json.dumps(card, indent=2))

    print(f"Model:       {card['model']}")
    print(f"Accuracy:    {metrics['accuracy']}")
    print(f"ROC AUC:     {metrics['roc_auc']}")
    print(f"Brier score: {metrics['brier_score_malignant']} (malignant class, lower is better)")
    print(f"ONNX vs sklearn max |proba diff|: {parity:.2e}")
    print(f"Wrote {out} and {card_path}")


if __name__ == "__main__":
    main()
