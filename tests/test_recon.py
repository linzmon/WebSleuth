from unittest.mock import MagicMock, patch

import requests

from modules.recon import reconnaissance


def test_invalid_target():
    result = reconnaissance("ftp://example.com")

    assert "error" in result
    assert result["error"] == "Invalid HTTP/HTTPS target"


@patch("modules.recon.requests.get")
def test_successful_reconnaissance(mock_get):
    mock_response = MagicMock()

    mock_response.url = "https://example.com/"
    mock_response.status_code = 200
    mock_response.text = "<html><title>Example Site</title></html>"

    mock_response.headers = {
        "Server": "nginx",
        "Content-Type": "text/html"
    }

    mock_response.raw.headers.getlist.return_value = []

    mock_get.return_value = mock_response

    result = reconnaissance("https://example.com/")

    assert result["status_code"] == 200
    assert result["title"] == "Example Site"
    assert result["server"] == "nginx"
    assert result["https"] is True
    assert result["cookies"] == []


@patch("modules.recon.requests.get")
def test_connection_error(mock_get):
    mock_get.side_effect = requests.ConnectionError(
        "Connection failed"
    )

    result = reconnaissance("https://example.com/")

    assert "error" in result
    assert "Connection failed" in result["error"]
