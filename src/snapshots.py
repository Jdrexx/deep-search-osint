"""Offline comparison of bundled synthetic DNS snapshots."""

from dataclasses import asdict, dataclass
from html import escape
from typing import Literal

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

SnapshotId = Literal["baseline", "migration", "follow-up"]
DOMAIN = "northwind.example"


@dataclass(frozen=True)
class Snapshot:
    """A captured DNS configuration for the fictional domain."""

    label: str
    captured_at: str
    source: str
    records: tuple[tuple[str, str, tuple[str, ...]], ...]


SNAPSHOTS = {
    "baseline": Snapshot(
        "Before migration",
        "2026-12-01T09:00:00Z",
        "Bundled fixture · pre-change configuration",
        (
            (DOMAIN, "A", ("192.0.2.10",)),
            (DOMAIN, "MX", ("10 mail-old.northwind.example.",)),
            (DOMAIN, "NS", ("ns1.northwind.example.",)),
            ("_old." + DOMAIN, "TXT", ("legacy-service=enabled",)),
        ),
    ),
    "migration": Snapshot(
        "After migration",
        "2026-12-02T14:00:00Z",
        "Bundled fixture · migration configuration",
        (
            (DOMAIN, "A", ("192.0.2.21", "192.0.2.20")),
            (DOMAIN, "MX", ("10 mail.northwind.example.",)),
            (DOMAIN, "NS", ("ns1.northwind.example.",)),
            ("_status." + DOMAIN, "TXT", ("migration=complete",)),
        ),
    ),
    "follow-up": Snapshot(
        "Post-migration check",
        "2026-12-03T10:30:00Z",
        "Bundled fixture · follow-up configuration",
        (
            (DOMAIN, "A", ("192.0.2.20", "192.0.2.21")),
            (DOMAIN, "MX", ("10 mail.northwind.example.",)),
            (DOMAIN, "NS", ("ns1.northwind.example.", "ns2.northwind.example.")),
            ("_status." + DOMAIN, "TXT", ("migration=complete",)),
        ),
    ),
}


def _compare(before: Snapshot, after: Snapshot) -> dict:
    prior = {
        (owner, kind): sorted(set(values)) for owner, kind, values in before.records
    }
    current = {
        (owner, kind): sorted(set(values)) for owner, kind, values in after.records
    }
    counts = dict.fromkeys(("added", "removed", "changed", "unchanged"), 0)
    changes = []
    for owner, kind in sorted(prior.keys() | current.keys()):
        old = prior.get((owner, kind), [])
        new = current.get((owner, kind), [])
        if not old:
            status = "added"
        elif not new:
            status = "removed"
        elif old != new:
            status = "changed"
        else:
            status = "unchanged"
        counts[status] += 1
        changes.append(
            {
                "owner": owner,
                "record_type": kind,
                "status": status,
                "before": old,
                "after": new,
            }
        )
    return {"domain": DOMAIN, "counts": counts, "changes": changes}


def _options(selected: SnapshotId) -> str:
    return "".join(
        f'<option value="{key}"{" selected" if key == selected else ""}>'
        f"{escape(snapshot.label)}</option>"
        for key, snapshot in SNAPSHOTS.items()
    )


def _values(values: list[str]) -> str:
    if not values:
        return '<span class="empty">No record</span>'
    return "<br>".join(f"<code>{escape(value)}</code>" for value in values)


def _provenance(snapshot: Snapshot) -> str:
    return (
        f"{escape(snapshot.source)}<br>"
        f'<time datetime="{escape(snapshot.captured_at)}">{escape(snapshot.captured_at)}</time>'
    )


def _rows(changes: list[dict]) -> str:
    return "".join(
        f'<tr><th scope="row"><strong>{escape(row["record_type"])}</strong>'
        f"<small>{escape(row['owner'])}</small></th>"
        f'<td><span class="status {row["status"]}">{row["status"].title()}</span></td>'
        f"<td>{_values(row['before'])}</td><td>{_values(row['after'])}</td></tr>"
        for row in changes
    )


router = APIRouter()


@router.get("/api/demo/snapshots/compare")
def compare_snapshots(before: SnapshotId = "baseline", after: SnapshotId = "migration"):
    """Return the record-set diff and provenance for two bundled snapshots."""
    prior, current = SNAPSHOTS[before], SNAPSHOTS[after]
    return {
        **_compare(prior, current),
        "before": asdict(prior),
        "after": asdict(current),
    }


@router.get("/demo/snapshots", response_class=HTMLResponse)
def snapshot_demo(before: SnapshotId = "baseline", after: SnapshotId = "migration"):
    """Render the offline comparison demo and snapshot selectors."""
    prior, current = SNAPSHOTS[before], SNAPSHOTS[after]
    result = _compare(prior, current)
    totals = " · ".join(
        f"{count} {status}" for status, count in result["counts"].items()
    )
    return f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>DNS snapshot comparison · Deep Search</title>
    <style>
        * {{ box-sizing: border-box; }}
        html {{ color-scheme: dark; }}
        body {{ margin: 0; background: #0f172a; color: #e2e8f0; font: 16px/1.5 system-ui, sans-serif; }}
        a {{ color: #86efac; }}
        main {{ width: min(100% - 2rem, 68rem); margin: 2rem auto; }}
        h1 {{ font-size: clamp(1.8rem, 5vw, 3rem); line-height: 1.12; margin-bottom: .5rem; }}
        h2 {{ font-size: 1.15rem; margin-bottom: .3rem; }}
        form {{ display: flex; align-items: end; flex-wrap: wrap; gap: 1rem; margin: 1.4rem 0; }}
        label {{ display: grid; gap: .3rem; font-weight: 600; }}
        select, button {{ padding: .6rem .8rem; font: inherit; border-radius: .5rem; }}
        select {{ background: #1e293b; border: 1px solid #64748b; min-width: 14rem; }}
        button {{ background: #86efac; border: 1px solid #86efac; color: #052e16; font-weight: 700; cursor: pointer; }}
        .table-wrap {{ overflow-x: auto; border: 1px solid #475569; border-radius: .8rem; background: #111827; }}
        table {{ border-collapse: collapse; width: 100%; min-width: 42rem; text-align: left; }}
        th, td {{ padding: .85rem 1rem; vertical-align: top; border-bottom: 1px solid #334155; }}
        thead {{ background: #1e293b; }}
        tbody tr:last-child > * {{ border-bottom: 0; }}
        small, time, .empty, .source {{ color: #cbd5e1; font-size: .86rem; }}
        small {{ display: block; font-weight: 400; }}
        .source {{ margin: .14rem 0 0; font-weight: 400; }}
        .status {{ padding: .12rem .45rem; border: 1px solid currentColor; border-radius: .35rem; white-space: nowrap; }}
        .changed {{ color: #fde68a; }} .added {{ color: #86efac; }} .removed {{ color: #fecaca; }}
        footer {{ margin: 1rem 0; }}
    </style>
</head>
<body>
<main>
    <nav aria-label="Main"><a href="/">Deep Search</a></nav>
    <h1>DNS snapshot comparison</h1>
    <p>Compare saved configurations for <strong>{DOMAIN}</strong>. This offline demo uses fictional DNS records.</p>
    <form action="/demo/snapshots" method="get">
        <label>Before <select name="before">{_options(before)}</select></label>
        <label>After <select name="after">{_options(after)}</select></label>
        <button type="submit">Compare snapshots</button>
    </form>
    <h2>Record differences</h2>
    <p>{totals}</p>
    <div class="table-wrap" role="region" tabindex="0" aria-label="DNS record differences">
        <table>
            <thead><tr>
                <th scope="col">Record</th><th scope="col">Status</th>
                <th scope="col">Before · {escape(prior.label)}
                    <p class="source">{_provenance(prior)}</p></th>
                <th scope="col">After · {escape(current.label)}
                    <p class="source">{_provenance(current)}</p></th>
            </tr></thead>
            <tbody>{_rows(result["changes"])}</tbody>
        </table>
    </div>
    <footer><a href="/api/demo/snapshots/compare?before={before}&amp;after={after}">View comparison JSON</a></footer>
</main>
</body>
</html>"""
