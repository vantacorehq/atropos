"""Regression tests for transport and runtime boundary validation."""
import pytest

import atropos as at


def test_transport_rejects_invalid_limits_and_hosts():
    redactor = at.Redactor()
    vault = at.Vault(redactor)
    with pytest.raises(ValueError):
        at.SecureTransport(vault, redactor, timeout=float("nan"))
    with pytest.raises(ValueError):
        at.SecureTransport(vault, redactor, max_bytes=-1)
    with pytest.raises(ValueError):
        at.SecureTransport(vault, redactor, retries=True)
    with pytest.raises(ValueError):
        at.SecureTransport(vault, redactor, allow_hosts=["https://example.com"])


def test_poll_source_rejects_invalid_url_and_schedule():
    redactor = at.Redactor()
    transport = at.SecureTransport(at.Vault(redactor), redactor)
    with pytest.raises(ValueError):
        at.HTTPPollSource(transport, "file:///etc/passwd")
    with pytest.raises(ValueError):
        at.HTTPPollSource(transport, "https://example.com", interval=0)
    with pytest.raises(ValueError):
        at.HTTPPollSource(transport, "https://example.com", max_batches=0)


def test_engine_rejects_invalid_window_and_queue_bounds():
    with pytest.raises(ValueError):
        at.Atropos(window_seconds=0)
    with pytest.raises(ValueError):
        at.Atropos(max_window=0)


def test_cli_value_parsers_reject_non_finite_and_malformed_values():
    with pytest.raises(at.argparse.ArgumentTypeError):
        at._positive_float("nan")
    with pytest.raises(at.argparse.ArgumentTypeError):
        at._positive_int("0")
    with pytest.raises(at.argparse.ArgumentTypeError):
        at._nonnegative_float("-1")
    with pytest.raises(at.argparse.ArgumentTypeError):
        at._header("Authorization")


def test_selftest():
    assert at.selftest() == 0
