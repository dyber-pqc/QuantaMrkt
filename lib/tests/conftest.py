"""Shared fixtures."""

from __future__ import annotations

import pytest


@pytest.fixture(scope="session")
def ml_dsa():
    """The pure-Python ML-DSA-87 implementation (a core dependency)."""
    return pytest.importorskip("dilithium_py.ml_dsa").ML_DSA_87


@pytest.fixture(scope="session")
def keypairs(ml_dsa):
    """Platform keys: active, retired, and one that is not published."""
    return {"active": ml_dsa.keygen(), "retired": ml_dsa.keygen(), "other": ml_dsa.keygen()}
