"""Explanations computed from the real models: SHAP values for the fast lane, class
probabilities and attention for the graph lane."""

from __future__ import annotations


def bouncer_explain(model, features: dict[str, float]) -> dict:
    raise NotImplementedError


def detective_explain(model, snapshot, verdict=None, k: int = 3) -> dict:
    raise NotImplementedError
