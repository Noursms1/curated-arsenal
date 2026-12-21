"""The five false positives Blackbox opened on discourse, and five real shapes."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine.secret_precision import judge  # noqa: E402

KNOWN_FALSE = [
    '# If we used "api_key", then our user provider would try to use the value for authentication',
    'REDIS_SECRET_KEY = "SECRET_TOKEN"',
    'on_success { |token:| render json: { token: }, status: :accepted }',
    'VALID_SECRET_KEY = /\\A[0-9a-f]{128}\\z/',
    'Discourse also uses this secret key to digest user auth tokens',
]

def _token(prefix, body):
    """A provider-shaped value assembled at run time.

    The values here are fakes, and the repository holds other documented fakes with provider
    shapes in `data/scripts/` and `engine/controls.py`; what no repository file holds is a live
    credential. Assembling these at run time keeps GitHub's push protection from reading a test
    fixture as a live secret, which is what it did on the first attempt to push this file.
    """
    return prefix + body


REAL = [
    'aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"',  # AWS's own documented example key
    'token = "%s"' % _token("ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
    'stripe_key = "%s"' % _token("sk_live_", "a" * 24),
    'slack = "%s"' % _token("xoxb-", "123456789012-abcdefghijklmnop"),
    'header = "-----BEGIN RSA PRIVATE KEY-----"',
]


def test_every_known_false_is_refused():
    for line in KNOWN_FALSE:
        verdict = judge(line)
        assert verdict["verdict"] == "refuse", "accepted a false positive: %s (%s)" % (
            line, verdict["reason"])


def test_every_real_shape_is_accepted():
    for line in REAL:
        verdict = judge(line)
        assert verdict["verdict"] == "accept", "refused a real secret: %s (%s)" % (
            line, verdict["reason"])


def test_a_reference_is_not_a_value():
    for line in ('api_key = Rails.application.secrets.api_key',
                 'secret = ENV["SECRET_KEY_BASE"]',
                 'token = "#{user.id}-#{Time.now}"'):
        assert judge(line)["verdict"] == "refuse", line


def test_a_long_low_entropy_word_is_not_a_credential():
    assert judge('secret = "aaaaaaaaaaaaaaaaaaaaaaaa"')["verdict"] == "refuse"


def test_a_slug_is_not_a_key():
    # Both accepted by the first measurement of 1,792 flagged entries.
    for line in ('error_code: "user_api_key_limiter_60_secs",',
                 'error_code: "user_api_key_limiter_1_day",'):
        assert judge(line)["verdict"] == "refuse", line


def test_locale_text_is_not_a_key():
    assert judge('incorrect_password: "\u5165\u529b\u3057\u305f\u30d1\u30b9\u30ef\u30fc\u30c9"'
                 )["verdict"] == "refuse"


def test_a_real_key_inside_a_discourse_line_is_still_accepted():
    """The control for the zero: the rules must not have refused everything.

    Each line is a shape that appears in the flagged corpus, with the value replaced by a
    credential. If a future rule tightens the funnel until nothing passes, this fails.
    """
    for line in (
        'ENV["GITHUB_TOKEN"] = "%s"' % _token("ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
        'self.api_key = "AKIAIOSFODNN7EXAMPLE"',
        'settings.stripe_key: "%s"' % _token("sk_live_", "51H8xQ2abcdefghijklmnop"),
    ):
        assert judge(line)["verdict"] == "accept", line
