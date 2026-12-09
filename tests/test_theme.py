"""HU-14: light theme tokens meet WCAG 2.2 AA for text, and 3:1 for copper UI."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

CSS_PATH = Path("src/web/ui/static/css/app.css")

# Pairs measured for the formal audit (Doc F). Normal text is 4.5:1; copper UI is 3:1.
DARK = {
    "canvas": "#2b2118",
    "surface": "#35291f",
    "text": "#f7f3e3",
    "muted": "#a69b8c",
    "link": "#c49a5a",
    "copper": "#a8763e",
}
LIGHT = {
    "canvas": "#f7f3e3",
    "surface": "#efe8d6",
    "text": "#2b2118",
    "muted": "#5c5146",
    "link": "#6b4423",
    "copper": "#6b4423",
}


def _channel(value: float) -> float:
    return value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4


def _luminance(hex_color: str) -> float:
    red, green, blue = (int(hex_color[index : index + 2], 16) / 255 for index in (1, 3, 5))
    return 0.2126 * _channel(red) + 0.7152 * _channel(green) + 0.0722 * _channel(blue)


def contrast(foreground: str, background: str) -> float:
    lighter, darker = sorted((_luminance(foreground), _luminance(background)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def test_text_and_copper_pairs_meet_wcag_aa() -> None:
    css = CSS_PATH.read_text(encoding="utf-8")
    assert 'html[data-theme="light"]' in css
    assert ":focus-visible" in css and "outline: 2px solid var(--copper)" in css
    for theme in (DARK, LIGHT):
        for role in ("text", "muted", "link"):
            assert contrast(theme[role], theme["canvas"]) >= 4.5
            assert contrast(theme[role], theme["surface"]) >= 4.5
        assert contrast(theme["copper"], theme["canvas"]) >= 3
        assert contrast(theme["copper"], theme["surface"]) >= 3
        for token in theme.values():
            assert token in css


def test_theme_toggle_is_a_named_control_without_inline_style(client: TestClient) -> None:
    html = client.get("/").text
    assert 'src="/static/js/theme-init.js"' in html
    assert 'data-theme-toggle' in html
    assert "Tema claro" in html
    assert 'aria-pressed="false"' in html
    assert "style=" not in html
    script = client.get("/static/js/app.js").text
    assert 'localStorage.setItem("cti-theme"' in script
    assert 'setAttribute("data-theme", "light")' in script
    init = client.get("/static/js/theme-init.js").text
    assert "localStorage.getItem" in init
