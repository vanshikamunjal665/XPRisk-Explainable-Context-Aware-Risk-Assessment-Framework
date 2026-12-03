"""Plotly figures with the dashboard's shared colour scheme. Data in, figure out."""

from __future__ import annotations

from typing import Any, Iterable

import plotly.graph_objects as go

from dashboard.transforms import COVERAGE_COLORS, DECISION_COLORS, DECISIONS, SEVERITY_COLORS

_LAYOUT = dict(
    margin=dict(l=10, r=10, t=40, b=10),
    legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
    font=dict(size=13),
)


def _fig(title: str, height: int = 320) -> go.Figure:
    fig = go.Figure()
    fig.update_layout(title=dict(text=title, x=0, font=dict(size=15)), height=height, **_LAYOUT)
    return fig


def decision_donut(counts: dict[str, int]) -> go.Figure:
    labels = [d for d in DECISIONS if counts.get(d)]
    fig = _fig("Decision distribution")
    fig.add_trace(go.Pie(
        labels=labels, values=[counts[d] for d in labels], hole=0.6, sort=False,
        marker=dict(colors=[DECISION_COLORS[d] for d in labels]), textinfo="label+value",
    ))
    fig.update_layout(showlegend=False)
    return fig


def bar(pairs: Iterable[tuple[str, int]], title: str, palette: dict[str, str] | None = None,
        *, horizontal: bool = False, height: int = 300) -> go.Figure:
    pairs = list(pairs)
    keys = [k for k, _ in pairs]
    values = [v for _, v in pairs]
    colors = [(palette or {}).get(k, "#2563EB") for k in keys]
    fig = _fig(title, height)
    if horizontal:
        fig.add_trace(go.Bar(y=keys, x=values, orientation="h", marker_color=colors, text=values, textposition="auto"))
        fig.update_yaxes(autorange="reversed")
    else:
        fig.add_trace(go.Bar(x=keys, y=values, marker_color=colors, text=values, textposition="auto"))
    return fig


def coverage_bar(levels: dict[str, int]) -> go.Figure:
    return bar(levels.items(), "Assessments by coverage level", COVERAGE_COLORS)


def _bands(fig: go.Figure, thresholds: dict[str, float] | None) -> None:
    if not thresholds:
        return
    safe, warning = thresholds.get("safe"), thresholds.get("warning")
    if safe is None or warning is None:
        return
    for y0, y1, decision in ((0, safe, "SAFE"), (safe, warning, "WARNING"), (warning, 100, "BLOCK")):
        fig.add_hrect(y0=y0, y1=y1, fillcolor=DECISION_COLORS[decision], opacity=0.07, line_width=0,
                      annotation_text=decision, annotation_position="top left",
                      annotation_font=dict(size=10, color=DECISION_COLORS[decision]))


def trend_chart(rows: list[dict[str, Any]], thresholds: dict[str, float] | None = None,
                title: str = "Risk score over time") -> go.Figure:
    fig = _fig(title, 360)
    _bands(fig, thresholds)
    fig.add_trace(go.Scatter(
        x=[r["timestamp"] for r in rows], y=[r["risk_score"] for r in rows], mode="lines",
        line=dict(color="rgba(148,163,184,.8)", width=2), showlegend=False, hoverinfo="skip",
    ))
    for decision in [*DECISIONS, "—"]:
        sub = [r for r in rows if r["decision"] == decision]
        if not sub:
            continue
        fig.add_trace(go.Scatter(
            x=[r["timestamp"] for r in sub], y=[r["risk_score"] for r in sub], mode="markers", name=decision,
            marker=dict(size=10, color=DECISION_COLORS.get(decision, "#64748B"), line=dict(width=1, color="white")),
            customdata=[[r["deployment"], r["branch"], r["environment"]] for r in sub],
            hovertemplate="%{customdata[0]} · %{customdata[2]} · %{customdata[1]}<br>score %{y:.1f}<extra>"
                          + decision + "</extra>",
        ))
    fig.update_yaxes(range=[0, 105], title="risk score")
    return fig


def score_gauge(score: float, thresholds: dict[str, float], decision: str) -> go.Figure:
    safe, warning = thresholds.get("safe", 30.0), thresholds.get("warning", 70.0)
    fig = go.Figure(go.Indicator(
        mode="gauge+number", value=score, number=dict(suffix=" / 100", font=dict(size=34)),
        gauge=dict(
            axis=dict(range=[0, 100]),
            bar=dict(color=DECISION_COLORS.get(decision, "#64748B"), thickness=0.3),
            steps=[
                dict(range=[0, safe], color="rgba(22,163,74,.18)"),
                dict(range=[safe, warning], color="rgba(217,119,6,.18)"),
                dict(range=[warning, 100], color="rgba(220,38,38,.18)"),
            ],
            threshold=dict(line=dict(color="white", width=3), thickness=0.8, value=score),
        ),
    ))
    fig.update_layout(height=260, margin=dict(l=40, r=40, t=30, b=10))
    return fig


def contribution_bar(rows: list[dict[str, Any]], top: int = 15) -> go.Figure:
    rows = sorted(rows, key=lambda r: r["raw_risk"] or 0, reverse=True)[:top]
    fig = _fig(f"Largest contributions (top {len(rows)} on this page)", max(260, 28 * len(rows) + 80))
    fig.add_trace(go.Bar(
        y=[f"{r['rank']}. {str(r['finding'])[:48]}" for r in rows], x=[r["raw_risk"] for r in rows],
        orientation="h", marker_color=[SEVERITY_COLORS.get(r["severity"], "#64748B") for r in rows],
        text=[f"{r['raw_risk']:g}" for r in rows], textposition="auto",
        hovertemplate="%{y}<br>raw risk %{x}<extra></extra>",
    ))
    fig.update_yaxes(autorange="reversed")
    fig.update_xaxes(title="raw risk units")
    return fig
