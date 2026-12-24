"""Unittests for the `brute_force_domains` argument, the domains the brute force is limited to."""

from collections.abc import Callable

import pytest
import pytest_subprocess
from ostorlab.agent.message import message

from agent import dnsx_agent

_BRUTE_FORCE_RATE_FLAGS = " ".join(dnsx_agent._DNSX_BRUTE_FORCE_RATE_FLAGS)

pytestmark = pytest.mark.usefixtures("zone_is_not_wildcard")


def _register_brute_force(fp: pytest_subprocess.FakeProcess, domain: str) -> str:
    """Register a brute force of the domain that finds nothing and return its command."""
    command = (
        f"dnsx -silent -a -r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d {domain} "
        f"-w agent/wordlists/100_list.txt -wd {domain}"
    )
    fp.register(command, stdout="")
    return command


@pytest.mark.parametrize(
    "brute_force_domains",
    [["example.com"], ["Example.COM."], [" example.com. "], "example.com"],
)
@pytest.mark.parametrize("name", ["example.com", "Example.COM", "example.com."])
def testAgentDnsx_whenDomainIsInBruteForceDomains_runsBruteForce(
    name: str,
    brute_force_domains: list[str] | str,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
) -> None:
    """A listed domain is brute forced, whatever its case, spaces and trailing dot, also when passed as a scalar."""
    register_domain_resolve()
    register_tls_rpt_lookup()
    command = _register_brute_force(fp, name)
    agent = build_brute_force_agent(1800, brute_force_domains=brute_force_domains)
    agent.start()

    agent.process(message.Message.from_data("v3.asset.domain_name", {"name": name}))

    assert fp.call_count(command) == 1


@pytest.mark.parametrize(
    ("name", "brute_force_domains"),
    [
        ("api.example.com", ["example.com"]),
        ("other.example.net", ["example.com"]),
        ("example.com", []),
    ],
)
def testAgentDnsx_whenDomainIsNotInBruteForceDomains_onlyEmitsItsRecords(
    name: str,
    brute_force_domains: list[str],
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
) -> None:
    """A subdomain of a listed domain, another domain, or any domain with an empty list is resolved only."""
    register_domain_resolve(f'{{"host":"{name}","a":["192.0.2.10"]}}')
    register_tls_rpt_lookup()
    command = _register_brute_force(fp, name)
    agent = build_brute_force_agent(1800, brute_force_domains=brute_force_domains)
    agent.start()

    agent.process(message.Message.from_data("v3.asset.domain_name", {"name": name}))

    assert fp.call_count(command) == 0
    assert [(m.data["name"], m.data["values"]) for m in agent_mock] == [
        (name, ["192.0.2.10"])
    ]


def testAgentDnsx_whenNoBruteForceDomains_bruteForcesEveryDomain(
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
) -> None:
    """Without the argument, a subdomain is brute forced like any other domain."""
    register_domain_resolve()
    register_tls_rpt_lookup()
    command = _register_brute_force(fp, "api.example.com")
    agent = build_brute_force_agent(1800)
    agent.start()

    agent.process(
        message.Message.from_data("v3.asset.domain_name", {"name": "api.example.com"})
    )

    assert fp.call_count(command) == 1
