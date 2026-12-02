import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import analyze_dataset
from labs.lab05.parsing import parse_page
from shared.student import VARIANT_NUMBER

THRESHOLD_T = 1000
INPUT_FILES = ("page_1.html", "page_2.html")


def _read_html_file(path: Path) -> str:
    if not path.is_file():
        raise FileNotFoundError(f"Відсутній вхідний файл: {path}")
    return path.read_text(encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Парсинг HTML та аналіз даних (Лабораторна робота №5, Варіант 1)."
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        help="Каталог із файлами page_1.html та page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Новий або порожній каталог для збереження результатів",
    )
    args = parser.parse_args(argv)

    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir)

    if output_dir.exists():
        if not output_dir.is_dir():
            sys.stderr.write(
                f"Помилка: шлях виводу '{output_dir}' існує і не є каталогом.\n"
            )
            return 1
        if any(output_dir.iterdir()):
            sys.stderr.write(
                f"Помилка: каталог результатів '{output_dir}' непорожній. "
                "Оберіть новий або порожній каталог.\n"
            )
            return 1

    all_records: list[dict[str, object]] = []
    for filename in INPUT_FILES:
        file_path = input_dir / filename
        try:
            html_text = _read_html_file(file_path)
            all_records.extend(parse_page(html_text, filename))
        except FileNotFoundError as exc:
            sys.stderr.write(f"Помилка: {exc}\n")
            return 1
        except UnicodeDecodeError:
            sys.stderr.write(
                f"Помилка: файл '{file_path}' має некоректне кодування UTF-8.\n"
            )
            return 1
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"Помилка обробки '{file_path}': {exc}\n")
            return 1

    raw_df = pd.DataFrame(all_records)
    try:
        clean_df, rejected_df, group_summary_df, summary = analyze_dataset(
            raw_df, variant=VARIANT_NUMBER, threshold=THRESHOLD_T
        )
    except ValueError as exc:
        sys.stderr.write(f"Помилка аналізу даних: {exc}\n")
        return 1

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        clean_df.to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")
        rejected_df.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")
        group_summary_df.to_csv(
            output_dir / "group_summary.csv", index=False, encoding="utf-8"
        )
        with open(output_dir / "summary.json", "w", encoding="utf-8") as fh:
            json.dump(summary, fh, ensure_ascii=False, indent=2, allow_nan=False)
    except (OSError, ValueError) as exc:
        sys.stderr.write(
            f"Помилка запису в '{output_dir}' (результат може бути неповним): {exc}\n"
        )
        return 1

    print(f"Аналіз успішно завершено. Результати збережено у '{output_dir}'.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
