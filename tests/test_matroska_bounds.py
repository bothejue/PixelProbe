import pytest

from pixelprobe.utils.matroska import check_matroska_bounds


def element(identifier, payload):
    size = len(payload)
    assert size < 127
    return bytes.fromhex(identifier) + bytes([0x80 | size]) + payload


def segment(body, declared_size=None):
    size = len(body) if declared_size is None else declared_size
    return element('1a45dfa3', element('4282', b'matroska')) + bytes.fromhex(
        '18538067'
    ) + bytes([0x80 | size]) + body


def seek_head(offset):
    entry = element('53ab', bytes.fromhex('1254c367'))
    entry += element('53ac', offset.to_bytes(1, 'big'))
    return element('114d9b74', element('4dbb', entry))


@pytest.mark.parametrize(
    ('data', 'verdict', 'detail'),
    [
        (segment(seek_head(len(seek_head(0))) + element('1254c367', b'')),
         'pass', 'No out-of-bounds'),
        (segment(seek_head(120) + element('1f43b675', b'')),
         'corrupt', 'Tags at byte'),
        (segment(element('1f43b675', b''), declared_size=120),
         'corrupt', 'beyond the'),
        (element('1a45dfa3', element('4282', b'matroska')) +
         bytes.fromhex('18538067ff') + seek_head(80), 'corrupt', 'Tags at byte'),
        (b'truncated-header', 'inconclusive', 'EBML'),
    ]
)
def test_matroska_bounds(tmp_path, data, verdict, detail):
    file_path = tmp_path / 'fixture.mkv'
    file_path.write_bytes(data)
    with file_path.open('rb') as stream:
        result = check_matroska_bounds(stream)
    assert result.verdict == verdict
    assert detail in result.detail


def test_unknown_segment_size_is_valid(tmp_path):
    file_path = tmp_path / 'live.mkv'
    file_path.write_bytes(
        element('1a45dfa3', element('4282', b'matroska')) +
        bytes.fromhex('18538067ff') + element('1f43b675', b'')
    )
    with file_path.open('rb') as stream:
        assert check_matroska_bounds(stream).verdict == 'pass'


def test_api_requires_authentication(app):
    with app.test_client() as client:
        response = client.post('/api/check-matroska', json={'file_path': '/unused.mkv'})
    assert response.status_code == 401


def test_api_returns_bounded_verdict(app, monkeypatch, tmp_path):
    file_path = tmp_path / 'fixture.mkv'
    file_path.write_bytes(segment(seek_head(120)))
    monkeypatch.setattr(
        'pixelprobe.utils.security.get_allowed_scan_paths', lambda: [str(tmp_path)]
    )
    with app.test_request_context(
        '/api/check-matroska', method='POST', json={'file_path': str(file_path)}
    ):
        from pixelprobe.api.scan_routes import check_matroska
        handler = check_matroska
        while hasattr(handler, '__wrapped__'):
            handler = handler.__wrapped__
        response = handler()
    assert response['verdict'] == 'corrupt'
    assert 'Tags' in response['detail']
