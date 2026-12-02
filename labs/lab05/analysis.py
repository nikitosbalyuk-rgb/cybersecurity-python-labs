import math
import re
from datetime import datetime
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import pearsonr

ALLOWED_GROUPS = {"group-1", "group-2", "group-3", "group-4"}
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]
REJECTED_COLUMNS = [*RAW_COLUMNS, "reason"]
MISSING_Y_MARKERS = {"", "-", "–", "—"}


def _is_valid_date(value: str) -> bool:
    if not DATE_PATTERN.fullmatch(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        return False
    return True


def _parse_non_negative_float(value: str) -> float | None:
    text = value.strip().replace(",", ".")
    if not text:
        return None
    try:
        num = float(text)
    except ValueError:
        return None
    if not math.isfinite(num) or num < 0:
        return None
    return num


def clean_records(
    raw_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:

    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []

    for row in raw_df.to_dict(orient="records"):
        record_id = str(row.get("record_id", "")).strip()
        observed_at = str(row.get("observed_at", "")).strip()
        group = str(row.get("group", "")).strip()
        x_raw = str(row.get("x", "")).strip()
        y_raw = str(row.get("y", "")).strip()

        reason: str | None = None
        x_num: float | None = None
        y_num: float | None = None

        if not record_id:
            reason = "Порожній record_id"
        elif not _is_valid_date(observed_at):
            reason = "Некоректна дата observed_at"
        elif group not in ALLOWED_GROUPS:
            reason = "Неприпустима група"
        else:
            x_num = _parse_non_negative_float(x_raw)
            if x_num is None:
                reason = "Некоректне значення x"
            elif y_raw in MISSING_Y_MARKERS:
                y_num = None
            else:
                y_num = _parse_non_negative_float(y_raw)
                if y_num is None:
                    reason = "Некоректне значення y"

        if reason is not None:
            rejected_row = {col: row.get(col, "") for col in RAW_COLUMNS}
            rejected_row["reason"] = reason
            rejected_rows.append(rejected_row)
        else:
            valid_rows.append(
                {
                    "source_file": row.get("source_file", ""),
                    "card_index": int(row.get("card_index", 0)),
                    "record_id": record_id,
                    "observed_at": observed_at,
                    "group": group,
                    "x": x_num,
                    "y": y_num,
                }
            )

    rejected_df = pd.DataFrame(rejected_rows, columns=REJECTED_COLUMNS)
    valid_df = pd.DataFrame(valid_rows, columns=RAW_COLUMNS)

    if not valid_df.empty:
        valid_df["x"] = pd.to_numeric(valid_df["x"], errors="raise")
        valid_df["y"] = pd.to_numeric(valid_df["y"], errors="coerce")
        clean_df = valid_df.drop_duplicates(
            subset=["record_id"], keep="first"
        ).reset_index(drop=True)
    else:
        clean_df = valid_df.copy()

    raw_count = len(raw_df)
    rejected_count = len(rejected_df)
    duplicate_count = int(len(valid_df) - len(clean_df))
    clean_count = len(clean_df)
    missing_y_count = int(clean_df["y"].isna().sum()) if not clean_df.empty else 0

    if raw_count != rejected_count + duplicate_count + clean_count:
        raise ValueError("Порушено баланс кількості рядків під час очищення.")

    quality = {
        "raw_count": raw_count,
        "rejected_count": rejected_count,
        "duplicate_count": duplicate_count,
        "clean_count": clean_count,
        "missing_y_count": missing_y_count,
    }
    return clean_df, rejected_df, quality


def build_group_summary(clean_df: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Формує групове зведення за стовпцем group."""
    rows_out: list[dict[str, Any]] = []
    for group_name, grp in clean_df.groupby("group", sort=True):
        total_rows = len(grp)
        known_series = grp["y"].dropna()
        known_count = len(known_series)
        missing_count = total_rows - known_count

        if known_count > 0:
            mean_y: float | None = float(known_series.mean())
            median_y: float | None = float(known_series.median())
            above_count = int((known_series >= threshold).sum())
        else:
            mean_y = None
            median_y = None
            above_count = 0

        rows_out.append(
            {
                "group": str(group_name),
                "rows": total_rows,
                "known_y": known_count,
                "missing_y": missing_count,
                "mean_y": mean_y,
                "median_y": median_y,
                "above_count": above_count,
            }
        )

    return pd.DataFrame(
        rows_out,
        columns=[
            "group",
            "rows",
            "known_y",
            "missing_y",
            "mean_y",
            "median_y",
            "above_count",
        ],
    )


def compute_numpy_summary(clean_df: pd.DataFrame) -> dict[str, float | None]:
    """Обчислює середнє та стандартне відхилення (ddof=0) для відомих y."""
    known_y = clean_df["y"].dropna().to_numpy(dtype=float)
    if known_y.size == 0:
        return {"mean_y": None, "std_y": None}

    mean_val = float(np.mean(known_y))
    std_val = float(np.std(known_y, ddof=0))
    if not (math.isfinite(mean_val) and math.isfinite(std_val)):
        raise ValueError("Помилка обчислення NumPy: отримано NaN або нескінченність.")

    return {"mean_y": mean_val, "std_y": std_val}


def _compute_correlation_for_df(df: pd.DataFrame) -> dict[str, Any]:
    complete = df[df["x"].notna() & df["y"].notna()]
    pairs = len(complete)
    if pairs < 3:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}

    x_arr = complete["x"].to_numpy(dtype=float)
    y_arr = complete["y"].to_numpy(dtype=float)
    if np.ptp(x_arr) == 0.0 or np.ptp(y_arr) == 0.0:
        return {"pairs": pairs, "r": None, "status": "constant_input"}

    result = pearsonr(x_arr, y_arr)
    r_val = float(result.statistic)
    if not math.isfinite(r_val):
        raise ValueError("Помилка обчислення кореляції: нескінченне або NaN значення.")

    return {"pairs": pairs, "r": r_val, "status": "ok"}


def analyze_dataset(
    raw_df: pd.DataFrame, variant: int, threshold: float
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    clean_df, rejected_df, quality = clean_records(raw_df)
    if quality["clean_count"] == 0:
        raise ValueError("Після очищення не залишилося жодного придатного рядка.")

    group_summary_df = build_group_summary(clean_df, threshold)
    numpy_summary = compute_numpy_summary(clean_df)

    overall_corr = _compute_correlation_for_df(clean_df)
    by_group_corr = {
        str(group_name): _compute_correlation_for_df(grp)
        for group_name, grp in clean_df.groupby("group", sort=True)
    }

    summary = {
        "variant": int(variant),
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary,
        "correlation": {
            "overall": overall_corr,
            "by_group": by_group_corr,
        },
    }
    return clean_df, rejected_df, group_summary_df, summary
