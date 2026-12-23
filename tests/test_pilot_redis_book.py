# -*- coding: utf-8 -*-
"""The pilot book over the deployment's own store.

On Vercel the requests live in Redis, and `book_from_env()` wraps the access
layer's `RedisRestStateStore` in `RedisBook`. That store speaks its commands
through `_command`; it has no `command` method. A book that called `command`
therefore raised `AttributeError` on every read and every write, which the book
turned into `BookError` and the route into a 503 `pilot_unreadable` - the pilot
form could not store a request at all on the deployment, and the admin list
could not read one.

The double below is the store's real surface and nothing more: `_command` and
the attributes a caller may read. It deliberately has no `command`, so a book
that invents one fails here rather than on the deployment.
"""
from __future__ import annotations

import json

import pytest

from engine import pilot as pilot_module
from engine.pilot import BookError, RedisBook


class RestStoreDouble:
    """`RedisRestStateStore`'s surface: `_command(*parts)`, answered in memory."""

    kind = "redis"

    def __init__(self):
        self.hashes = {}
        self.lists = {}

    def _command(self, *parts):
        name, args = str(parts[0]).upper(), [str(part) for part in parts[1:]]
        if name == "HSET":
            bucket = self.hashes.setdefault(args[0], {})
            for field, value in zip(args[1::2], args[2::2]):
                bucket[field] = value
            return len(args[1:]) // 2
        if name == "HGET":
            return self.hashes.get(args[0], {}).get(args[1])
        if name == "HMGET":
            bucket = self.hashes.get(args[0], {})
            return [bucket.get(field) for field in args[1:]]
        if name == "HLEN":
            return len(self.hashes.get(args[0], {}))
        if name == "HEXISTS":
            return int(args[1] in self.hashes.get(args[0], {}))
        if name == "HDEL":
            return int(self.hashes.get(args[0], {}).pop(args[1], None) is not None)
        if name == "LPUSH":
            bucket = self.lists.setdefault(args[0], [])
            for value in args[1:]:
                bucket.insert(0, value)
            return len(bucket)
        if name == "LRANGE":
            bucket = self.lists.get(args[0], [])
            start, stop = int(args[1]), int(args[2])
            return bucket[start:] if stop == -1 else bucket[start:stop + 1]
        if name == "LREM":
            bucket = self.lists.get(args[0], [])
            removed = [value for value in bucket if value == args[2]]
            self.lists[args[0]] = [value for value in bucket if value != args[2]]
            return len(removed)
        if name == "GET":
            return self.hashes.get(args[0]) if isinstance(self.hashes.get(args[0]), str) else None
        raise AssertionError("the book sent a command the store does not answer: %s" % name)


def _record(case_id="case-1", **extra):
    record = {"case_id": case_id, "name": "A buyer", "email": "buyer@example.test"}
    record.update(extra)
    return record


def test_the_double_has_no_command_method():
    """The premise of every test here: the deployment's store has no `command`."""
    assert not hasattr(RestStoreDouble(), "command")
    assert hasattr(RestStoreDouble(), "_command")


def test_a_request_is_stored_and_read_back_through_the_deployments_store():
    book = RedisBook(RestStoreDouble())

    book.put(_record())

    assert book.count() == 1
    assert book.ids() == ["case-1"]
    assert book.get("case-1")["email"] == "buyer@example.test"
    assert [record["case_id"] for record in book.list()] == ["case-1"]


def test_the_admin_list_reads_what_the_form_stored():
    """The pair that broke together on the deployment, read in the order it happens."""
    book = RedisBook(RestStoreDouble())
    book.put(_record("case-1"))
    book.put(_record("case-2", email="second@example.test"))

    listed = book.list()

    assert [record["case_id"] for record in listed] == ["case-2", "case-1"]
    assert listed[0]["email"] == "second@example.test"


def test_a_deleted_request_does_not_come_back_in_the_list():
    book = RedisBook(RestStoreDouble())
    book.put(_record())

    assert book.delete("case-1") is True

    assert book.get("case-1") is None
    assert book.list() == []
    assert book.is_deleted("case-1") is True
    # The index entry lingering must not resurrect the record.
    book.put(_record("case-2"))
    assert [record["case_id"] for record in book.list()] == ["case-2"]


def test_an_update_overwrites_in_place_without_touching_the_index():
    book = RedisBook(RestStoreDouble())
    book.put(_record())

    book.update(_record(state="sent"))

    assert book.get("case-1")["state"] == "sent"
    assert book.ids() == ["case-1"]


def test_a_store_that_fails_is_a_book_error_and_not_a_crash():
    """The route turns `BookError` into a 503 with no internal reason leaked."""

    class Unreachable(RestStoreDouble):
        def _command(self, *parts):
            raise OSError("connection refused")

    book = RedisBook(Unreachable())

    with pytest.raises(BookError):
        book.list()
