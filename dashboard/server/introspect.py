"""Explanations computed from the real models: SHAP values for the fast lane, class
probabilities and attention for the graph lane."""

from __future__ import annotations

import numpy as np
import xgboost as xgb

from services.bouncer.features import FEATURE_NAMES
from services.bouncer.model import BouncerModel


def _matrix(features: dict[str, float]) -> np.ndarray:
    return np.array([[float(features[name]) for name in FEATURE_NAMES]])


def bouncer_explain(model: BouncerModel, features: dict[str, float]) -> dict:
    """The fast lane's calibrated flood probability for one feature vector, with the raw
    booster margin and the calibration temperature that turns one into the other."""
    x = _matrix(features)
    dmatrix = xgb.DMatrix(x, feature_names=FEATURE_NAMES)
    # pred_contribs gives exact TreeSHAP values in log-odds: one per feature, then the bias.
    # They add up to the margin, so every bar on screen is part of the model's real output.
    contribs = model._booster.predict(dmatrix, pred_contribs=True)[0]
    return {
        "p_flood": float(model.predict_proba(x)[0]),
        "margin": float(model._booster.predict(dmatrix, output_margin=True)[0]),
        "contributions": {name: float(value)
                          for name, value in zip(FEATURE_NAMES, contribs[:-1], strict=True)},
        "bias": float(contribs[-1]),
        "temperature": float(model._scaler.temperature),
    }


def detective_explain(model, snapshot, verdict=None, k: int = 3) -> dict:
    raise NotImplementedError
