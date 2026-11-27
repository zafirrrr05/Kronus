"""Loads a dataset file through the repository's own loaders, with honest provenance."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from dashboard.server import contract as C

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


def load_dataset(path: Path, dataset_id: str, name: str,
                 max_rows: int = 200_000) -> LoadedDataset:
    raise NotImplementedError
