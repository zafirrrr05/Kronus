import hashlib
from collections import Counter

import pytest

from dashboard.server.datasets import (
    NSL_TEST_SHA256,
    DatasetError,
    detect_format,
    load_dataset,
)
from dashboard.server.profiles import discover_profiles, load_profile, run_caveats
from twin.nsl_kdd import load_nsl_kdd

from .conftest import NSL_TEST, write_kronus_csv

CIC2017 = ("Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol,"
           " Timestamp, Flow Duration,Total Length of Fwd Packets,"
           " Total Length of Bwd Packets, Label\n")
UNSW = "id,dur,proto,service,state,sbytes,dbytes,ct_srv_src,ct_dst_ltm,attack_cat,label\n"
CIC2018 = "Dst Port,Protocol,Timestamp,Flow Duration,TotLen Fwd Pkts,TotLen Bwd Pkts,Label\n"


def cic2017_file(path, benign=30, dos=4):
    lines = [CIC2017]
    for i in range(benign + dos):
        label = "BENIGN" if i < benign else "DDoS"
        lines.append(f"f{i},10.0.0.{i % 200},1000,10.0.1.1,80,6,7/7/2017 15:30,{1000 + i},"
                     f"100,200,{label}\n")
    path.write_text("".join(lines), encoding="utf-8")
    return path


def test_nsl_kdd_loads_through_the_repo_loader(nsl):
    expected = load_nsl_kdd(NSL_TEST)
    assert nsl.info.format == "nsl_kdd"
    assert nsl.info.rows == len(expected) == len(nsl.rows)
    assert nsl.info.categories == dict(Counter(r.category for r in expected))
    assert nsl.info.sha256 == hashlib.sha256(NSL_TEST.read_bytes()).hexdigest()
    assert nsl.info.sha256 == NSL_TEST_SHA256
    assert nsl.info.labelled and not nsl.info.truncated
    assert [r.source_ip for r in nsl.rows[:50]] == [r.source_ip for r in expected[:50]]


def test_nsl_kdd_discloses_label_informed_hosts(nsl):
    assert nsl.info.hosts == "reconstructed_label_informed"
    assert "category" in nsl.info.provenance


def test_cic_ids2017_uses_real_addresses(tmp_path):
    ds = load_dataset(cic2017_file(tmp_path / "a.csv"), "x", "x")
    assert ds.info.format == "cic_ids2017"
    assert ds.info.hosts == "real"
    assert ds.info.rows == 34
    assert ds.rows[0].source_ip == "10.0.0.0"


def test_large_files_are_sampled_without_losing_a_label(tmp_path):
    ds = load_dataset(cic2017_file(tmp_path / "a.csv", benign=300, dos=6), "x", "x", max_rows=40)
    assert ds.info.truncated
    assert ds.info.rows <= 40
    assert ds.info.categories["dos"] == 6
    assert ds.info.categories["normal"] > 0
    assert any("rows" in w for w in ds.info.warnings)


def test_unsw_and_cicids2018_are_recognised(tmp_path):
    a = tmp_path / "u.csv"
    a.write_text(UNSW + "1,0.1,tcp,http,FIN,10,20,1,1,Normal,0\n"
                 "2,0.1,tcp,-,FIN,10,20,5,1,DoS,1\n", encoding="utf-8")
    b = tmp_path / "c.csv"
    b.write_text(CIC2018 + "80,6,16/02/2018 08:00:00,1000,10,20,Benign\n"
                 "80,6,16/02/2018 08:00:01,1000,10,20,DoS attacks-Hulk\n", encoding="utf-8")
    u, c = load_dataset(a, "u", "u"), load_dataset(b, "c", "c")
    assert (u.info.format, u.info.hosts) == ("unsw_nb15", "reconstructed_label_informed")
    assert (c.info.format, c.info.hosts) == ("cicids2018", "reconstructed")
    assert u.info.rows == c.info.rows == 2


def test_generic_csv_round_trips_real_rows(tmp_path, nsl):
    path = write_kronus_csv(tmp_path / "k.csv", nsl.rows[:60])
    ds = load_dataset(path, "k", "k")
    assert (ds.info.format, ds.info.hosts, ds.info.rows) == ("kronus_csv", "real", 60)
    assert [r.category for r in ds.rows] == [
        r.category if r.category in ("normal", "dos", "probe") else "other" for r in nsl.rows[:60]]


def test_unlabelled_csv_is_marked(tmp_path):
    p = tmp_path / "n.csv"
    p.write_text("source_ip,dest_ip,dest_port,protocol,bytes,duration_ms\n"
                 "1.1.1.1,2.2.2.2,80,tcp,10,5\n", encoding="utf-8")
    ds = load_dataset(p, "n", "n")
    assert not ds.info.labelled
    assert ds.info.warnings


def test_bad_row_names_the_line(tmp_path):
    p = tmp_path / "bad.csv"
    p.write_text("source_ip,dest_ip,dest_port,protocol,bytes,duration_ms,label\n"
                 "1.1.1.1,2.2.2.2,80,tcp,10,5,benign\n"
                 "1.1.1.1,2.2.2.2,80,tcp,not-a-number,5,benign\n", encoding="utf-8")
    with pytest.raises(DatasetError, match="Line 3"):
        load_dataset(p, "b", "b")


@pytest.mark.parametrize("header", [
    "Source IP,Destination IP,Inbound,SimillarHTTP,Label\n",   # CIC-DDoS2019
    "Destination Port,Flow Duration,Label\n",                  # CIC-IDS2017 without addresses
    "a,b,c\n",
])
def test_unsupported_files_are_refused_with_a_reason(tmp_path, header):
    p = tmp_path / "x.csv"
    p.write_text(header + "1,2,3\n", encoding="utf-8")
    with pytest.raises(DatasetError) as err:
        detect_format(p)
    assert len(str(err.value)) > 20


def test_missing_file(tmp_path):
    with pytest.raises(DatasetError):
        load_dataset(tmp_path / "nope.csv", "n", "n")


def test_registry_profile_is_discovered(root, profile):
    ids = {p.id: p for p in discover_profiles(root)}
    assert ids["registry"].has_bouncer and ids["registry"].has_detective
    assert ids["registry"].trained_on == "NSL-KDD"
    assert profile.bouncer is not None and profile.detective is not None
    with pytest.raises(KeyError):
        load_profile("no-such-profile", root)


def test_profile_with_one_lane(tmp_path, root):
    import shutil

    shutil.copytree(root / "models/registry/bouncer",
                    tmp_path / "models/experiments/cicddos2019/bouncer")
    found = {p.id: p for p in discover_profiles(tmp_path)}
    p = found["experiments/cicddos2019"]
    assert p.has_bouncer and not p.has_detective
    assert p.trained_on == "CIC-DDoS2019"


def test_caveats_tell_the_truth_about_a_run(nsl, profile, tmp_path):
    live = " ".join(run_caveats(nsl.info, profile.info, "live", "scenario")).lower()
    assert "firewall" in live and "category" in live and "scenario" in live
    other = load_dataset(cic2017_file(tmp_path / "a.csv"), "x", "x")
    cross = " ".join(run_caveats(other.info, profile.info, "benchmark", "scenario")).lower()
    assert "cross-dataset" in cross and "firewall" not in cross
