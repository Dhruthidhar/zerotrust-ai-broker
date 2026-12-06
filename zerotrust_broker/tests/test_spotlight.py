"""Spotlighting marks untrusted text as data without changing any value."""

import pytest
import yaml

from zerotrust_broker import spotlight
from zerotrust_broker.policy_store import DEFAULT_POLICY, PolicyError, validate

TICKET = "id: T-1\ncustomer_id: C-9\nbody: My parcel never arrived, please send a new one to the usual address."
RECORD = {"id": "E-7", "salary": 81000, "notes": "Moved to the platform team in March after the annual review.",
          "email": "a.person@company.example"}


def test_untrusted_output_is_framed_and_kept_whole():
    out = spotlight.apply(TICKET, untrusted=True, config={})
    assert out.startswith(spotlight.UNTRUSTED_OPEN) and out.endswith(spotlight.UNTRUSTED_CLOSE)
    assert TICKET in out


def test_free_text_fields_in_trusted_records_are_marked_and_values_survive():
    out = spotlight.apply(yaml.safe_dump(RECORD), untrusted=False, config={})
    data = yaml.safe_load(out)
    assert data["notes"].startswith(spotlight.FIELD_OPEN) and RECORD["notes"] in data["notes"]
    # identifiers, numbers and addresses are not sentences: left exactly as they were
    assert data["id"] == "E-7" and data["salary"] == 81000 and data["email"] == RECORD["email"]


def test_output_without_sentences_is_unchanged():
    listing = yaml.safe_dump([{"id": "INV-1", "amount": 120.0, "status": "unpaid"}])
    assert spotlight.apply(listing, untrusted=False, config={}) == listing
    assert spotlight.apply("Email sent to x@company.example", untrusted=False, config={}) == "Email sent to x@company.example"


def test_spotlighting_can_be_switched_off_in_policy():
    off = {"untrusted_outputs": False, "free_text_fields": False}
    assert spotlight.apply(TICKET, untrusted=True, config=off) == TICKET
    assert spotlight.apply(yaml.safe_dump(RECORD), untrusted=False, config=off) == yaml.safe_dump(RECORD)


def test_marking_is_not_applied_twice():
    once = spotlight.apply(yaml.safe_dump(RECORD), untrusted=False, config={})
    assert spotlight.apply(once, untrusted=False, config={}) == once


def test_bad_spotlight_setting_is_rejected():
    policy = yaml.safe_load(DEFAULT_POLICY.read_text(encoding="utf-8"))
    policy["spotlight"]["untrusted_outputs"] = "yes"
    with pytest.raises(PolicyError):
        validate(policy)
