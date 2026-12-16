import math

from app.core.entropy import calculate_entropy, file_entropy


def test_empty_data_returns_zero():
    assert calculate_entropy(b"") == 0.0


def test_identical_bytes_have_zero_entropy():
    assert calculate_entropy(b"AAAAAAAAAA") == 0.0


def test_two_equally_common_bytes():
    assert calculate_entropy(b"ABABABAB") == 1.0


def test_four_equally_common_bytes():
    assert calculate_entropy(b"ABCD" * 10) == 2.0


def test_all_256_byte_values_have_entropy_eight():
    data = bytes(range(256))
    assert calculate_entropy(data) == 8.0


def test_entropy_is_rounded_to_four_decimal_places():
    result = calculate_entropy(b"AAABBC")
    assert result == round(result, 4)


def test_entropy_stays_between_zero_and_eight():
    data = bytes(range(100))
    result = calculate_entropy(data)
    assert 0.0 <= result <= 8.0


def test_file_entropy_reads_file_without_modifying_it(tmp_path):
    test_file = tmp_path / "entropy_test.txt"
    content = b"ABABABAB"
    test_file.write_bytes(content)

    result = file_entropy(test_file)

    assert result == 1.0
    assert test_file.read_bytes() == content


def test_empty_file_returns_zero(tmp_path):
    test_file = tmp_path / "empty.txt"
    test_file.write_bytes(b"")

    assert file_entropy(test_file) == 0.0


def test_missing_file_returns_zero(tmp_path):
    test_file = tmp_path / "missing.txt"

    assert file_entropy(test_file) == 0.0


def test_directory_returns_zero(tmp_path):
    assert file_entropy(tmp_path) == 0.0