"""Tests for the choice of the brute force wordlist."""

from collections.abc import Callable
from typing import Any

import pytest
import pytest_subprocess
from ostorlab.agent.message import message

from agent import dnsx_agent

SMALL_WORDLIST = "agent/wordlists/100_list.txt"
MAIN_DOMAIN_WORDLIST = "agent/wordlists/10k_list.txt"


def _wordlists_used(
    fp: pytest_subprocess.FakeProcess,
    agent: dnsx_agent.DnsxAgent,
    domain: str,
    control: dict[str, Any],
) -> list[str]:
    """Send a domain in a control envelope holding `control`, and return the `-w` value of each brute force run."""
    fp.register([fp.any()], occurrences=10)
    raw_domain = message.Message.from_data(
        "v3.asset.domain_name", data={"name": domain}
    ).raw
    raw_envelope = message.Message.from_data(
        "v3.control", data={**control, "message": raw_domain}
    ).raw

    agent.process_message("v3.asset.domain_name.uuid", raw_envelope)

    return [str(call[list(call).index("-w") + 1]) for call in fp.calls if "-w" in call]


@pytest.mark.parametrize("domain", ["example.com", "example.co.uk", "Example.com."])
def testAgentDnsx_whenScanTargetIsAMainDomain_triesTheMainDomainWordlistAfterTheOther(
    fp: pytest_subprocess.FakeProcess,
    dnsx_wordlist_agent_factory: Callable[..., dnsx_agent.DnsxAgent],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain: str,
) -> None:
    agent = dnsx_wordlist_agent_factory(SMALL_WORDLIST, MAIN_DOMAIN_WORDLIST)

    assert _wordlists_used(
        fp, agent, domain, {"control": {"agents": ["inject_asset"]}}
    ) == [SMALL_WORDLIST, MAIN_DOMAIN_WORDLIST]


def testAgentDnsx_whenControlEnvelopeHasNoAgentPath_triesTheMainDomainWordlist(
    fp: pytest_subprocess.FakeProcess,
    dnsx_wordlist_agent_factory: Callable[..., dnsx_agent.DnsxAgent],
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> None:
    agent = dnsx_wordlist_agent_factory(SMALL_WORDLIST, MAIN_DOMAIN_WORDLIST)

    assert _wordlists_used(fp, agent, "example.com", {}) == [
        SMALL_WORDLIST,
        MAIN_DOMAIN_WORDLIST,
    ]


@pytest.mark.parametrize(
    ("domain", "path"),
    [
        ("m13.example.com", ["inject_asset"]),
        ("example.net", ["inject_asset", "all_tlds"]),
        ("m13.example.com", ["inject_asset", "subfinder"]),
    ],
)
def testAgentDnsx_whenDomainIsASubdomainOrFoundByAnAgent_triesNoMainDomainWordlist(
    fp: pytest_subprocess.FakeProcess,
    dnsx_wordlist_agent_factory: Callable[..., dnsx_agent.DnsxAgent],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain: str,
    path: list[str],
) -> None:
    agent = dnsx_wordlist_agent_factory(SMALL_WORDLIST, MAIN_DOMAIN_WORDLIST)

    assert _wordlists_used(fp, agent, domain, {"control": {"agents": path}}) == [
        SMALL_WORDLIST
    ]


def testAgentDnsx_whenMainDomainWordlistIsMissing_triesTheOtherOnly(
    fp: pytest_subprocess.FakeProcess,
    dnsx_wordlist_agent_factory: Callable[..., dnsx_agent.DnsxAgent],
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> None:
    agent = dnsx_wordlist_agent_factory(SMALL_WORDLIST, "/missing_list.txt")

    assert _wordlists_used(
        fp, agent, "example.com", {"control": {"agents": ["inject_asset"]}}
    ) == [SMALL_WORDLIST]


def testAgentDnsx_whenMainDomainWordlistIsNotSet_usesTheSameWordlistForEveryDomain(
    fp: pytest_subprocess.FakeProcess,
    dnsx_wordlist_agent_factory: Callable[..., dnsx_agent.DnsxAgent],
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> None:
    agent = dnsx_wordlist_agent_factory(SMALL_WORDLIST)

    assert _wordlists_used(
        fp, agent, "example.com", {"control": {"agents": ["inject_asset"]}}
    ) == [SMALL_WORDLIST]
