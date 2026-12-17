"""Bounded external response tests."""

import pytest

from sentinelai.integrations.http import read_bounded_response
from sentinelai.integrations.models import IntegrationError


class Response:
    def __init__(self, body: bytes, headers=None):
        self.body = body
        self.headers = headers or {}

    def read(self, *args):
        return self.body if not args else self.body[: args[0]]


def test_response_size_is_bounded():
    with pytest.raises(IntegrationError, match="size limit"):
        read_bounded_response(Response(b"12345"), 4)


def test_content_length_is_rejected_before_reading():
    with pytest.raises(IntegrationError, match="size limit"):
        read_bounded_response(Response(b"ok", {"Content-Length": "100"}), 4)


def test_invalid_response_encoding_is_safe():
    with pytest.raises(IntegrationError, match="encoding"):
        read_bounded_response(Response(b"\xff"), 10)
