"""Tests for the choice of the brute force wordlist."""

from collections.abc import Callable

import pytest
from ostorlab.agent.message import message
from pytest_mock import plugin

from agent import dnsx_agent

SMALL_WORDLIST = "agent/wordlists/100_list.txt"
MAIN_DOMAIN_WORDLIST = "agent/wordlists/10k_list.txt"


def _wordlists_used(
    mocker: plugin.MockerFixture,
    agent: dnsx_agent.DnsxAgent,
    domain: str,
    path: list[str],
) -> list[str]:
    """Process a domain that went through the agents of `path`, and return the wordlists of its brute force."""
    mocker.patch.object(agent, "_run_dnsx_resolve", return_value=None)
    mocker.patch.object(agent, "_run_dnsx_txt", return_value=None)
    discover = mocker.patch.object(agent, "_run_dnsx_discover", return_value=[])
    agent._control_message = message.Message.from_data(
        "v3.control", data={"control": {"agents": path}, "message": b""}
    )

    agent.process(
        message.Message.from_data("v3.asset.domain_name", data={"name": domain})
    )

    return [call.args[1] for call in discover.call_args_list]


@pytest.mark.parametrize("domain", ["example.com", "example.co.uk", "Example.com."])
def testAgentDnsx_whenScanTargetIsAMainDomain_usesTheMainDomainWordlist(
    mocker: plugin.MockerFixture,
    dnsx_wordlist_agent_factory: Callable[..., dnsx_agent.DnsxAgent],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain: str,
) -> None:
    agent = dnsx_wordlist_agent_factory(SMALL_WORDLIST, MAIN_DOMAIN_WORDLIST)

    assert _wordlists_used(mocker, agent, domain, ["inject_asset"]) == [
        MAIN_DOMAIN_WORDLIST
    ]


@pytest.mark.parametrize(
    ("domain", "path"),
    [
        ("m13.example.com", ["inject_asset"]),
        ("example.net", ["inject_asset", "all_tlds"]),
        ("m13.example.com", ["inject_asset", "subfinder"]),
    ],
)
def testAgentDnsx_whenDomainIsASubdomainOrFoundByAnAgent_usesTheOtherWordlist(
    mocker: plugin.MockerFixture,
    dnsx_wordlist_agent_factory: Callable[..., dnsx_agent.DnsxAgent],
    agent_persist_mock: dict[str | bytes, str | bytes],
    domain: str,
    path: list[str],
) -> None:
    agent = dnsx_wordlist_agent_factory(SMALL_WORDLIST, MAIN_DOMAIN_WORDLIST)

    assert _wordlists_used(mocker, agent, domain, path) == [SMALL_WORDLIST]


def testAgentDnsx_whenMainDomainWordlistIsMissing_usesTheOtherWordlist(
    mocker: plugin.MockerFixture,
    dnsx_wordlist_agent_factory: Callable[..., dnsx_agent.DnsxAgent],
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> None:
    agent = dnsx_wordlist_agent_factory(SMALL_WORDLIST, "/missing_list.txt")

    assert _wordlists_used(mocker, agent, "example.com", ["inject_asset"]) == [
        SMALL_WORDLIST
    ]


def testAgentDnsx_whenMainDomainWordlistIsNotSet_usesTheSameWordlistForEveryDomain(
    mocker: plugin.MockerFixture,
    dnsx_wordlist_agent_factory: Callable[..., dnsx_agent.DnsxAgent],
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> None:
    agent = dnsx_wordlist_agent_factory(SMALL_WORDLIST)

    assert _wordlists_used(mocker, agent, "example.com", ["inject_asset"]) == [
        SMALL_WORDLIST
    ]
