from depsentinel.ml import models_want_review


def test_model_review_rule():
    assert models_want_review(0.6, 0.7)
    assert not models_want_review(0.9, 0.05)  # CodeBERT disagrees strongly
    assert models_want_review(0.85, None)
    assert not models_want_review(0.6, None)
    assert not models_want_review(None, 0.9)