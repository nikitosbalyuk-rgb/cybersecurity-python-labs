from bs4 import BeautifulSoup


def parse_page(html: str, source_file: str) -> list[dict[str, object]]:
    """Розбирає HTML-сторінку та повертає список первинних записів."""
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one("main#measurements")
    if container is None:
        raise ValueError(
            f"Неправильна структура сторінки '{source_file}': "
            "відсутній контейнер main#measurements."
        )

    cards = container.select("article.measurement")
    if not cards:
        raise ValueError(
            f"Неправильна структура сторінки '{source_file}': "
            "відсутні картки article.measurement."
        )

    records: list[dict[str, object]] = []
    for idx, card in enumerate(cards, start=1):
        raw_id = card.get("data-id")
        record_id = raw_id.strip() if isinstance(raw_id, str) else ""

        time_el = card.select_one("time")
        raw_date = time_el.get("datetime") if time_el is not None else ""
        observed_at = raw_date.strip() if isinstance(raw_date, str) else ""

        group_el = card.select_one(".group")
        group = group_el.get_text(" ", strip=True) if group_el is not None else ""

        x_el = card.select_one(".x")
        x_val = x_el.get_text(" ", strip=True) if x_el is not None else ""

        y_el = card.select_one(".y")
        y_val = y_el.get_text(" ", strip=True) if y_el is not None else ""

        records.append(
            {
                "source_file": source_file,
                "card_index": idx,
                "record_id": record_id,
                "observed_at": observed_at,
                "group": group,
                "x": x_val,
                "y": y_val,
            }
        )

    return records
