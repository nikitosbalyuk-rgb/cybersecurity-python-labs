import json
from pathlib import Path

import pandas as pd
import pytest

from labs.lab05.analysis import analyze_dataset
from labs.lab05.main import main
from labs.lab05.parsing import parse_page


def test_parse_page_extracts_only_container_cards():
    html = """
    <html><body>
      <article class="measurement" data-id="OUTSIDE">
        <time datetime="2026-10-19">2026-10-19</time>
        <span class="group">group-1</span>
        <span class="x">10</span><span class="y">20</span>
      </article>
      <main id="measurements">
        <article class="measurement featured" data-id="V01-001">
          <h2>Observation <span>1</span></h2>
          <time datetime="2026-10-19">Date: 2026-10-19</time>
          <span class="group"> group-1 </span>
          <span class="x"> 12,5 </span>
          <span class="y"> 50,00 </span>
        </article>
      </main>
    </body></html>
    """
    records = parse_page(html, "page_1.html")
    assert len(records) == 1
    assert records[0]["record_id"] == "V01-001"
    assert records[0]["x"] == "12,5"
    assert records[0]["y"] == "50,00"


def test_cleaning_comma_missing_y_and_invalid_y():
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "ID-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10,5",
                "y": "1200,50",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "ID-2",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "5",
                "y": "-",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "ID-3",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "5",
                "y": "abc",
            },
        ]
    )
    clean_df, rejected_df, _, summary = analyze_dataset(
        raw_df, variant=1, threshold=1000
    )
    assert len(clean_df) == 2
    assert len(rejected_df) == 1
    assert rejected_df.iloc[0]["record_id"] == "ID-3"
    assert clean_df.iloc[0]["x"] == pytest.approx(10.5)
    assert clean_df.iloc[0]["y"] == pytest.approx(1200.5)
    assert pd.isna(clean_df.iloc[1]["y"])
    assert summary["quality"]["missing_y_count"] == 1


def test_duplicate_record_id_keeps_first():
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "DUP-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10",
                "y": "100",
            },
            {
                "source_file": "page_2.html",
                "card_index": 1,
                "record_id": "DUP-1",
                "observed_at": "2026-10-20",
                "group": "group-2",
                "x": "20",
                "y": "200",
            },
        ]
    )
    clean_df, _, _, summary = analyze_dataset(raw_df, variant=1, threshold=1000)
    assert len(clean_df) == 1
    assert clean_df.iloc[0]["source_file"] == "page_1.html"
    assert clean_df.iloc[0]["y"] == pytest.approx(100.0)
    assert summary["quality"]["duplicate_count"] == 1


def test_control_example_section_6_2():
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "C-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "1",
                "y": "10",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "C-2",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "2",
                "y": "",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "C-3",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "3",
                "y": "30",
            },
        ]
    )
    _, _, group_summary_df, summary = analyze_dataset(raw_df, variant=1, threshold=30)
    row = group_summary_df.iloc[0]
    assert row["rows"] == 3
    assert row["known_y"] == 2
    assert row["missing_y"] == 1
    assert row["mean_y"] == pytest.approx(20.0)
    assert row["median_y"] == pytest.approx(20.0)
    assert row["above_count"] == 1
    assert summary["numpy_summary"]["mean_y"] == pytest.approx(20.0)
    assert summary["numpy_summary"]["std_y"] == pytest.approx(10.0)
    assert summary["correlation"]["overall"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }


def test_negative_perfect_correlation():
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": i,
                "record_id": f"N-{i}",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": str(x_val),
                "y": str(y_val),
            }
            for i, (x_val, y_val) in enumerate([(1, 3), (2, 2), (3, 1)], start=1)
        ]
    )
    _, _, _, summary = analyze_dataset(raw_df, variant=1, threshold=2)
    assert summary["correlation"]["overall"]["status"] == "ok"
    assert summary["correlation"]["overall"]["r"] == pytest.approx(-1.0)


def test_full_run_variant_01(tmp_path: Path):
    data_dir = Path("labs/lab05/data/variant_01")
    out_dir = tmp_path / "run_01"
    exit_code = main(["--input-dir", str(data_dir), "--output-dir", str(out_dir)])
    assert exit_code == 0

    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    assert summary["correlation"]["by_group"]["group-4"]["status"] == "constant_input"
