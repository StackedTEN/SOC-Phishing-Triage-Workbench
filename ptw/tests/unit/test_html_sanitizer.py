"""Unit tests for HTML sanitizer."""
from __future__ import annotations
import pytest
from app.utils.html_sanitizer import sanitize_email_html, sanitize_text_for_display


class TestSanitizeEmailHTML:
    def test_strips_script_tags(self):
        result = sanitize_email_html("<p>Hello</p><script>alert('xss')</script>")
        assert "<script>" not in result
    def test_strips_event_handlers(self):
        result = sanitize_email_html('<p onclick="evil()">Click</p>')
        assert "onclick" not in result
    def test_preserves_formatting(self):
        result = sanitize_email_html("<p>Hello <strong>World</strong></p>")
        assert "<strong>" in result and "Hello" in result
    def test_deactivates_links(self):
        result = sanitize_email_html('<a href="https://evil.com">Click</a>')
        assert 'data-original-href' in result
    def test_strips_iframe(self):
        result = sanitize_email_html('<iframe src="http://evil.com"></iframe>')
        assert "<iframe" not in result
    def test_empty(self):
        assert sanitize_email_html("") == ""
    def test_truncates(self):
        result = sanitize_email_html("x" * 100_000, max_length=1000)
        assert len(result) < 10_000

class TestSanitizeTextForDisplay:
    def test_escapes_html(self):
        result = sanitize_text_for_display("<script>alert(1)</script>")
        assert "<script>" not in result
        assert "&lt;script&gt;" in result
    def test_plain_text(self):
        assert "Hello" in sanitize_text_for_display("Hello world")
    def test_empty(self):
        assert sanitize_text_for_display("") == ""
