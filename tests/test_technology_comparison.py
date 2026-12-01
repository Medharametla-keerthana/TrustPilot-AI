
import pytest

from modules.technology_comparison import compare_technologies


def test_low_comparison():
    result = compare_technologies("LOW")
    assert result["criticality"] == "LOW"
    assert result["ai"]["suitability"] == "HIGH"
    assert result["quantum"]["suitability"] == "LOW"


def test_medium_comparison():
    result = compare_technologies("MEDIUM")
    assert result["criticality"] == "MEDIUM"
    assert "APPROVAL" in result["ai"]["suitability"]


def test_high_comparison():
    result = compare_technologies("HIGH")
    assert result["criticality"] == "HIGH"
    assert "OVERSIGHT" in result["ai"]["suitability"]


def test_invalid_comparison():
    with pytest.raises(ValueError):
        compare_technologies("UNKNOWN")
