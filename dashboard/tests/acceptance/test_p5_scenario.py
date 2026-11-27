from datetime import timedelta

from dashboard.server.scenario import build_stream

ORDER = ["calm", "flood", "scan", "calm2", "flood2", "mixed", "lull"]
SIZES = [200, 250, 400, 200, 250, 300, 100]


def split(steps):
    chapters = []
    for s in steps:
        if s.kind == "chapter":
            chapters.append((s.chapter, []))
        else:
            chapters[-1][1].append(s)
    return chapters


def test_scenario_chapters(nsl):
    chapters = split(build_stream(nsl.rows, "scenario"))
    assert [c.id for c, _ in chapters] == ORDER
    assert [len(e) for _, e in chapters] == SIZES
    assert [c.index for c, _ in chapters] == list(range(len(ORDER)))
    assert all(c.title and c.caption for c, _ in chapters)
    wanted = ["normal", "dos", "probe", "normal", "dos", None, "normal"]
    for (_, events), category in zip(chapters, wanted, strict=True):
        if category:
            assert {e.row.category for e in events} == {category}
    assert [e.row for e in chapters[5][1]] == nsl.rows[:300]
    normal = [r for r in nsl.rows if r.category == "normal"]
    assert [e.row for e in chapters[3][1]] == normal[200:400]
    assert [e.row for e in chapters[6][1]] == normal[400:500]


def test_replay_clock(nsl):
    chapters = split(build_stream(nsl.rows, "scenario"))
    for _, events in chapters:
        gaps = {b.ts - a.ts for a, b in zip(events, events[1:], strict=False)}
        assert gaps == {timedelta(milliseconds=20)}
    for (_, a), (_, b) in zip(chapters, chapters[1:], strict=False):
        assert b[0].ts - a[-1].ts >= timedelta(seconds=120)


def test_file_order_is_capped_and_unshuffled(nsl):
    chapters = split(build_stream(nsl.rows, "file"))
    assert len(chapters) == 1
    events = chapters[0][1]
    assert len(events) == 5000
    assert [e.row for e in events[:100]] == nsl.rows[:100]


def test_a_dataset_without_attacks_falls_back_to_file_order(nsl):
    quiet = [r for r in nsl.rows if r.category == "normal"][:50]
    assert [c.id for c, _ in split(build_stream(quiet, "scenario"))] == ["file"]
