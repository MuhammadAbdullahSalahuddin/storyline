import numpy as np

from storyline.eval.drift import psi, psi_cat


def test_psi_identical_is_zero():
    x = np.random.default_rng(42).normal(size=2000)
    assert psi(x, x) < 1e-6


def test_psi_detects_shift():
    rng = np.random.default_rng(42)
    assert psi(rng.normal(0, 1, 2000), rng.normal(2, 1, 2000)) > 0.25


def test_psi_cat_new_category_is_major():
    assert psi_cat(["a"] * 90 + ["b"] * 10, ["c"] * 100) > 0.25
