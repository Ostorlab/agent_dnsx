"""Unittests for the wordlists shipped with the agent."""

import pathlib
import re

_WORDLISTS = pathlib.Path(__file__).parent.parent / "agent" / "wordlists"
_LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")


def test10kWordlist_always_holdsUniqueHostNames() -> None:
    """Every word of the 10k list can be a host name, and none is tried twice."""
    words = (_WORDLISTS / "10k_list.txt").read_text(encoding="utf-8").splitlines()

    assert len(words) == 10_000
    assert len(set(words)) == 10_000
    assert [
        word
        for word in words
        if any(_LABEL.fullmatch(label) is None for label in word.split("."))
    ] == []


def test10kWordlist_always_startsWithTheMostCommonHostNames() -> None:
    """The list is ordered by frequency, so a brute force cut by its time budget tried the common names."""
    words = (_WORDLISTS / "10k_list.txt").read_text(encoding="utf-8").splitlines()

    assert {"www", "mail", "vpn", "smtp", "webmail", "autodiscover", "ns1"} <= set(
        words[:100]
    )
