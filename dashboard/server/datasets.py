"""Loads a dataset file through the repository's own loaders, with honest provenance."""

from __future__ import annotations

import csv
import hashlib
import math
import os
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from dashboard.server import contract as C
from libs.constants import DataOrigin, Label, Protocol
from twin.cicids2017 import load_cicids2017
from twin.cicids2018 import load_cicids2018
from twin.nsl_kdd import NSLKDDRow, load_nsl_kdd
from twin.unsw_nb15 import load_unsw_nb15

NSL_TEST_SHA256 = "fa46b0935342616aa83b7c2578db355b6a7aaabbc492248172c7a1e8b7ab8f84"
NSL_TRAIN_SHA256 = "1b86d2f957b33082081bba410fe129b475efebcc13c9014c3f447c8271aadf95"


class DatasetError(ValueError):
    """A file that cannot be used, with a message a presenter can act on."""


@dataclass
class LoadedDataset:
    info: C.DatasetInfo
    rows: list


NSL_FIELDS = 43
NSL_PROTOCOLS = {"tcp", "udp", "icmp"}
KRONUS_COLUMNS = {"source_ip", "dest_ip", "dest_port", "protocol", "bytes", "duration_ms"}
CIC2017_COLUMNS = {"Source IP", "Destination IP", "Flow Duration", "Label",
                   "Total Length of Fwd Packets"}
CIC2018_COLUMNS = {"Dst Port", "Protocol", "Timestamp", "Flow Duration", "TotLen Fwd Pkts",
                   "TotLen Bwd Pkts", "Label"}
UNSW_COLUMNS = {"attack_cat", "proto", "dur", "sbytes", "dbytes"}


def _first_line(path: Path) -> str:
    """The first line of the file, decoded leniently (CIC files are often Windows-1252)."""
    path = Path(path)
    if not path.is_file():
        raise DatasetError(f"File not found: {path.name}")
    with open(path, "rb") as f:
        raw = f.readline()
    if not raw.strip():
        raise DatasetError(f"{path.name} is empty: there is no header or data line to read.")
    try:
        return raw.decode("utf-8-sig").strip("\r\n")
    except UnicodeDecodeError:
        return raw.decode("latin-1").strip("\r\n")


def _columns(line: str) -> list[str]:
    """Header names with surrounding spaces and quotes removed (CIC headers have both)."""
    return [part.strip().strip('"').strip("'").strip() for part in line.split(",")]


def detect_format(path: Path) -> str:
    """Names the loader for this file from its first line, or raises DatasetError saying why
    the file cannot be replayed."""
    line = _first_line(path)
    fields = _columns(line)
    if len(fields) == NSL_FIELDS and fields[1].lower() in NSL_PROTOCOLS:
        return "nsl_kdd"
    header = set(fields)
    if KRONUS_COLUMNS <= header:
        return "kronus_csv"
    if "Inbound" in header or "SimillarHTTP" in header:
        raise DatasetError(
            "This looks like a CIC-DDoS2019 file. CIC-DDoS2019 is not supported for replay "
            "because its flows cannot be turned back into the per-flow events the pipeline "
            "reads. Its committed results are on the Evidence screen.")
    if CIC2017_COLUMNS <= header:
        return "cic_ids2017"
    if CIC2018_COLUMNS <= header:
        return "cicids2018"
    if UNSW_COLUMNS <= header:
        return "unsw_nb15"
    if {"Flow Duration", "Label"} <= header and "Source IP" not in header:
        raise DatasetError(
            "This CIC flow file has no Source IP or Destination IP columns (it is a "
            "MachineLearningCVE file). Use the TrafficLabelling CSVs of CIC-IDS2017, which "
            "keep the addresses the graph lane needs.")
    raise DatasetError(_unrecognised(fields))


def _unrecognised(fields: list[str]) -> str:
    shown = ", ".join(fields[:6]) + (" ..." if len(fields) > 6 else "")
    return ("Unrecognised file format. Supported: NSL-KDD (KDDTrain+/KDDTest+ .txt), "
            "CIC-IDS2017 TrafficLabelling CSVs, CSE-CIC-IDS2018 CSVs, UNSW-NB15 CSVs, and a "
            "CSV with the columns source_ip, dest_ip, dest_port, protocol, bytes, duration_ms "
            f"and an optional label. First line seen: {shown}")


LABEL_MAP = {"benign": "normal", "normal": "normal", "flood": "dos", "dos": "dos",
             "port_scan": "probe", "probe": "probe"}
CATEGORY_TO_LABEL = {"normal": Label.BENIGN, "dos": Label.FLOOD, "probe": Label.PORT_SCAN}
PROTOCOLS = {"tcp": Protocol.TCP, "udp": Protocol.UDP, "icmp": Protocol.ICMP,
             "6": Protocol.TCP, "17": Protocol.UDP, "1": Protocol.ICMP}


def _open_text(path: Path):
    """Opens a CSV as text: UTF-8 (with or without BOM), falling back to Windows-1252."""
    with open(path, "rb") as f:
        sample = f.read(1 << 20)
    try:
        sample.decode("utf-8-sig")
        encoding = "utf-8-sig"
    except UnicodeDecodeError:
        encoding = "latin-1"
    # errors="replace": a stray byte after the first megabyte must not abort the load.
    return open(path, encoding=encoding, errors="replace", newline="")


def _count(value: str, column: str) -> int:
    text = (value or "").strip()
    try:
        number = float(text)
    except ValueError:
        raise ValueError(f"{column} must be a number, got {text!r}") from None
    if not math.isfinite(number) or number < 0:
        raise ValueError(f"{column} must be zero or more, got {text!r}")
    return int(number)


def _port(value: str | None, column: str) -> int | None:
    text = (value or "").strip()
    if not text:
        return None
    port = _count(text, column)
    if port > 65535:
        raise ValueError(f"{column} must be at most 65535, got {text!r}")
    return port


def _category(raw: str) -> str:
    key = raw.strip().lower()
    if not key:
        return "unlabelled"
    return LABEL_MAP.get(key, "other")


def load_kronus_csv(path: Path, max_rows: int | None = None) -> list[NSLKDDRow]:
    """Reads the dashboard's own CSV format into the loaders' shared row shape.

    A row that cannot be read raises DatasetError naming its line (the header is line 1).
    """
    rows: list[NSLKDDRow] = []
    with _open_text(path) as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None:
            raise DatasetError(f"{Path(path).name} has no header line.")
        reader.fieldnames = [name.strip() for name in reader.fieldnames]
        has_label = "label" in reader.fieldnames
        for record in reader:
            if max_rows is not None and len(rows) >= max_rows:
                break
            try:
                source_ip = (record.get("source_ip") or "").strip()
                dest_ip = (record.get("dest_ip") or "").strip()
                if not source_ip or not dest_ip:
                    raise ValueError("source_ip and dest_ip must not be empty")
                raw_label = (record.get("label") or "").strip() if has_label else ""
                category = _category(raw_label)
                protocol = PROTOCOLS.get((record.get("protocol") or "").strip().lower(),
                                         Protocol.OTHER)
                rows.append(NSLKDDRow(
                    source_ip=source_ip, dest_ip=dest_ip,
                    source_port=_port(record.get("source_port"), "source_port"),
                    dest_port=_port(record.get("dest_port"), "dest_port"),
                    protocol=protocol,
                    total_bytes=_count(record.get("bytes"), "bytes"),
                    duration_ms=_count(record.get("duration_ms"), "duration_ms"),
                    raw_label=raw_label, category=category,
                    kronus_label=CATEGORY_TO_LABEL.get(category), difficulty=0,
                    features={}, origin=DataOrigin.REAL,
                ))
            except (ValueError, TypeError) as exc:
                raise DatasetError(f"Line {reader.line_num}: {exc}") from None
    return rows


def _label_index(header_line: str, label_column: str) -> int | None:
    names = _columns(header_line)
    return names.index(label_column) if label_column in names else None


def _row_label(line: str, index: int) -> str:
    fields = next(csv.reader([line]), [])
    return fields[index].strip() if index < len(fields) else ""


def label_quotas(counts: dict[str, int], max_rows: int) -> dict[str, int]:
    """How many rows to keep per label: the rarest labels first, each getting an equal share
    of what is left, so no label disappears from a sample."""
    quotas: dict[str, int] = {}
    remaining, left = max_rows, len(counts)
    for label, count in sorted(counts.items(), key=lambda item: (item[1], item[0])):
        quota = min(count, max(1, remaining // left))
        quotas[label] = quota
        remaining -= quota
        left -= 1
    return quotas


def sample_by_label(path: Path, label_column: str, max_rows: int) -> Path | None:
    """Writes a temporary copy of a large labelled CSV holding at most about `max_rows` data
    rows. Every label keeps its first rows in file order. Returns None when no sample is
    needed (small file or no label column); the caller deletes the returned file."""
    with _open_text(path) as f:
        header = f.readline()
        index = _label_index(header.strip("\r\n"), label_column)
        if index is None:
            return None
        counts: dict[str, int] = {}
        total = 0
        for line in f:
            if not line.strip():
                continue
            label = _row_label(line, index)
            counts[label] = counts.get(label, 0) + 1
            total += 1
    if total <= max_rows:
        return None
    quotas = label_quotas(counts, max_rows)
    kept: dict[str, int] = {}
    handle, name = tempfile.mkstemp(suffix=Path(path).suffix or ".csv", prefix="kronus-sample-")
    with _open_text(path) as source, os.fdopen(handle, "w", encoding="utf-8",
                                               newline="") as out:
        out.write(source.readline())
        for line in source:
            if not line.strip():
                continue
            label = _row_label(line, index)
            if kept.get(label, 0) < quotas[label]:
                kept[label] = kept.get(label, 0) + 1
                out.write(line)
    return Path(name)


LABEL_COLUMNS = {"cic_ids2017": "Label", "cicids2018": "Label", "unsw_nb15": "attack_cat",
                 "kronus_csv": "label"}
HOSTS = {
    "nsl_kdd": ("reconstructed_label_informed",
                "NSL-KDD has no IP addresses. twin/nsl_kdd.py rebuilds them, and uses the "
                "attack category to decide which rows share a source host."),
    "unsw_nb15": ("reconstructed_label_informed",
                  "These UNSW-NB15 files have no IP addresses. twin/unsw_nb15.py rebuilds them "
                  "using the attack category."),
    "cicids2018": ("reconstructed",
                   "These CSE-CIC-IDS2018 files have no source or destination addresses. "
                   "twin/cicids2018.py rebuilds them."),
    "cic_ids2017": ("real", "Source and destination addresses come from the capture itself."),
    "kronus_csv": ("real", "Addresses are taken from your file as given."),
}


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_rows(fmt: str, path: Path, max_rows: int) -> list:
    """Calls the repository's loader for this format."""
    if fmt == "nsl_kdd":
        return load_nsl_kdd(path)
    if fmt == "cic_ids2017":
        return load_cicids2017(path)
    if fmt == "cicids2018":
        return load_cicids2018(path, sample_per_file=None, with_features=False)
    if fmt == "unsw_nb15":
        return load_unsw_nb15(path)
    return load_kronus_csv(path, max_rows=max_rows + 1)


def load_dataset(path: Path, dataset_id: str, name: str,
                 max_rows: int = 200_000) -> LoadedDataset:
    """Loads a file through the repository's own loader and describes it honestly."""
    path = Path(path)
    fmt = detect_format(path)
    sha = file_sha256(path)
    sample = None
    if fmt in LABEL_COLUMNS:
        sample = sample_by_label(path, LABEL_COLUMNS[fmt], max_rows)
    try:
        rows = _read_rows(fmt, sample or path, max_rows)
    except DatasetError:
        raise
    except Exception as exc:  # any loader failure is reported to the presenter as is
        raise DatasetError(f"The {fmt} loader could not read {path.name}: {exc}") from exc
    finally:
        if sample is not None:
            sample.unlink(missing_ok=True)
    truncated = sample is not None
    if len(rows) > max_rows:
        rows, truncated = rows[:max_rows], True
    if not rows:
        raise DatasetError(f"{path.name} has no usable rows: every row was empty or had a "
                           "label the loader does not know.")
    categories = dict(Counter(row.category for row in rows))
    labelled = any(category != "unlabelled" for category in categories)
    hosts, provenance = HOSTS[fmt]
    warnings = []
    if truncated:
        warnings.append(f"Large file: {len(rows):,} rows were kept (every label keeps its first "
                        f"rows in file order). Results describe this sample, not the whole "
                        f"file.")
    if sha == NSL_TRAIN_SHA256:
        warnings.append("This is the training file for the default models. Scores on it are "
                        "not a test result.")
    if not labelled:
        warnings.append("No labels in this file, so no accuracy can be computed.")
    info = C.DatasetInfo(
        id=dataset_id, name=name, format=fmt, rows=len(rows), truncated=truncated,
        sha256=sha, categories=categories, labelled=labelled,
        hosts=hosts, provenance=provenance, warnings=warnings,
    )
    return LoadedDataset(info=info, rows=rows)
