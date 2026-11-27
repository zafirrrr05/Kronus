"""Explanations computed from the real models: SHAP values for the fast lane, class
probabilities and attention for the graph lane."""

from __future__ import annotations

import numpy as np
import xgboost as xgb

from dashboard.server import contract as C
from libs.schemas import DetectionVerdict, GraphSnapshot
from services.bouncer.features import FEATURE_NAMES
from services.bouncer.model import BouncerModel
from services.detective.model import (
    RAW_CLASSES,
    DetectiveModel,
    forward_with_attention,
    snapshot_to_arrays,
)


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


CLASS_NAMES = [label.value for label in RAW_CLASSES]


def _softmax(logits) -> np.ndarray:
    values = np.asarray(logits, dtype=float)
    exp = np.exp(values - values.max())
    return exp / exp.sum()


def detective_explain(model: DetectiveModel, snapshot: GraphSnapshot,
                      verdict: DetectionVerdict | None = None, k: int = 3) -> dict:
    """The graph lane's view of one window: class probabilities from the same forward pass
    the pipeline uses, every host and link, and each link's attention score."""
    nodes = [C.GraphNodeView(id=n.node_id, degree_in=n.degree_in, degree_out=n.degree_out,
                             bytes_total=n.bytes_total, ports=n.unique_ports_contacted)
             for n in snapshot.nodes]
    pipeline_edges = set(verdict.evidence.edge_ids) if verdict is not None else set()
    method = verdict.evidence.attribution_method if verdict is not None else "attention_rollout"
    method = getattr(method, "value", method)
    edge_ids = list(verdict.evidence.edge_ids) if verdict is not None else []
    if not snapshot.edges:
        evidence = C.EvidenceInfo(method=method, edge_ids=edge_ids, tied_edges=0, k=k,
                                  discriminative=False)
        return {"probs": {}, "nodes": nodes, "edges": [], "evidence": evidence}
    node_feats, src_idx, dst_idx, edge_feats, _, edge_pairs = snapshot_to_arrays(snapshot)
    logits, rollout = forward_with_attention(model.params, node_feats, src_idx, dst_idx,
                                             edge_feats)
    probs = _softmax(logits)
    attention = np.asarray(rollout, dtype=float)
    edges = []
    for i, (edge, (src, dst)) in enumerate(zip(snapshot.edges, edge_pairs, strict=True)):
        edge_id = f"{src}->{dst}"
        edges.append(C.GraphEdgeView(
            id=edge_id, src=src, dst=dst, bytes=edge.bytes, flows=edge.flow_count,
            attention=float(attention[i]), in_pipeline_evidence=edge_id in pipeline_edges))
    return {
        "probs": {name: float(p) for name, p in zip(CLASS_NAMES, probs, strict=True)},
        "nodes": nodes,
        "edges": edges,
        "evidence": _evidence(attention, method, edge_ids, k),
    }


def _evidence(attention: np.ndarray, method: str, edge_ids: list[str], k: int) -> C.EvidenceInfo:
    """How many links score at least as high as the k-th highest. When more than k do, the
    top k the pipeline reports were picked from a tie, so they cannot be called the reason."""
    ranked = np.sort(attention)[::-1]
    kth = ranked[min(k, len(ranked)) - 1]
    tied = int((attention >= kth - 1e-6).sum())
    return C.EvidenceInfo(method=method, edge_ids=edge_ids, tied_edges=tied, k=k,
                          discriminative=tied <= k)
