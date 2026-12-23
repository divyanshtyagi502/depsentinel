import zipfile

import pytest

from depsentinel.fetcher import FetchError, extract, get_metadata


def make_zip(path, files):
    with zipfile.ZipFile(path, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return path


def test_normal_file_is_extracted(tmp_path):
    archive = make_zip(tmp_path / "a.zip", {"pkg/main.py": "print('hi')"})
    assert extract(archive, tmp_path / "out") == []
    assert (tmp_path / "out" / "pkg" / "main.py").exists()


def test_path_escape_is_blocked(tmp_path):
    archive = make_zip(tmp_path / "b.zip", {"../evil.py": "x = 1"})
    assert extract(archive, tmp_path / "out") == ["../evil.py"]
    assert not (tmp_path / "evil.py").exists()


def test_bad_package_name_is_rejected():
    with pytest.raises(FetchError):
        get_metadata("../requests")