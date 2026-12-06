"""Static-analysis fixture: deliberately flagged, never called by the test suite."""


def evaluate_untrusted_text(text):
    return eval(text)
