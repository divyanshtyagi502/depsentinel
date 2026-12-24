from depsentinel.typosquat import check_name, distance

POPULAR = ["requests", "numpy", "pandas", "flask", "python-dateutil"]


def test_swapped_letters_count_as_one_edit():
    assert distance("reqeusts", "requests") == 1


def test_typos_are_flagged():
    for typo, real in [("reqeusts", "requests"), ("numppy", "numpy"), ("dateutil-python", "python-dateutil")]:
        result = check_name(typo, POPULAR)
        assert result["verdict"] == "suspicious"
        assert result["matches"][0]["package"] == real


def test_real_and_unrelated_names_are_not_flagged():
    assert check_name("Pandas", POPULAR)["verdict"] == "popular"
    assert check_name("beautifulsoup4", POPULAR)["verdict"] == "no-match"