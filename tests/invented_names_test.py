"""Unittests for the check that drops the hosts name servers invent under load."""

import json
import logging
import pathlib
from collections.abc import Callable

import pytest
import pytest_subprocess
from ostorlab.agent.message import message

from agent import dnsx_agent

pytestmark = pytest.mark.usefixtures("zone_is_not_wildcard")

_WILDCARD_ADDRESS = "10.0.0.1"
_INVENTED_NAME_ANSWER = json.dumps(
    {"host": "0a.ostorlab.co", "a": [_WILDCARD_ADDRESS], "status_code": "NOERROR"}
)


def _emitted_hosts(messages: list[message.Message]) -> list[str]:
    """The names of the hosts emitted as domain names."""
    return [m.data["name"] for m in messages if m.selector == "v3.asset.domain_name"]


def testAgentDnsx_whenInventedNamesResolve_dropsTheHostsOnTheirAddresses(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_brute_force_lookup: Callable[..., None],
    register_tls_rpt_lookup: Callable[..., None],
    register_invented_names_probe: Callable[..., None],
) -> None:
    """Only the hosts with no other address than the ones of invented names are dropped, with their records."""
    register_brute_force_lookup(
        "ostorlab.co",
        [
            {"host": "fake.ostorlab.co", "a": [_WILDCARD_ADDRESS]},
            {"host": "real.ostorlab.co", "a": ["10.0.0.2"]},
            {"host": "both.ostorlab.co", "a": [_WILDCARD_ADDRESS, "10.0.0.2"]},
            {"host": "ipv6.ostorlab.co", "aaaa": ["2001:db8::1"]},
        ],
    )
    register_tls_rpt_lookup()
    register_invented_names_probe(stdout=_INVENTED_NAME_ANSWER)
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert _emitted_hosts(agent_mock) == [
        "real.ostorlab.co",
        "both.ostorlab.co",
        "ipv6.ostorlab.co",
    ]
    assert "fake.ostorlab.co" not in {m.data["name"] for m in agent_mock}


def testAgentDnsx_whenInventedNamesDoNotResolve_keepsHostsSharingAnAddress(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_brute_force_lookup: Callable[..., None],
    register_tls_rpt_lookup: Callable[..., None],
    register_invented_names_probe: Callable[..., None],
) -> None:
    """Real hosts behind one address are kept when the name servers do not invent answers."""
    register_brute_force_lookup(
        "ostorlab.co",
        [
            {"host": "api.ostorlab.co", "a": [_WILDCARD_ADDRESS]},
            {"host": "www.ostorlab.co", "a": [_WILDCARD_ADDRESS]},
        ],
    )
    register_tls_rpt_lookup()
    register_invented_names_probe()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert _emitted_hosts(agent_mock) == ["api.ostorlab.co", "www.ostorlab.co"]


def testAgentDnsx_whenHostsDiscovered_asksDistinctInventedNamesUnderTheDomain(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_brute_force_lookup: Callable[..., None],
    register_tls_rpt_lookup: Callable[..., None],
    register_invented_names_probe: Callable[..., None],
) -> None:
    """The check needs many names, a name server only invents answers when it gets many questions."""
    asked_names: list[str] = []

    def _record_names(process: pytest_subprocess.fake_popen.FakePopen) -> None:
        names_file = pathlib.Path(str(process.args[-1]))
        asked_names.extend(names_file.read_text().splitlines())

    register_brute_force_lookup(
        "ostorlab.co", [{"host": "www.ostorlab.co", "a": ["10.0.0.2"]}]
    )
    register_tls_rpt_lookup()
    register_invented_names_probe(callback=_record_names)
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert len(set(asked_names)) == dnsx_agent._INVENTED_NAMES_COUNT
    assert all(name.endswith(".ostorlab.co") for name in asked_names) is True


def testAgentDnsx_whenInventedNamesRunFails_keepsHostsAndLogsOneName(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_brute_force_lookup: Callable[..., None],
    register_tls_rpt_lookup: Callable[..., None],
    register_invented_names_probe: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A failed run proves nothing, so the hosts are kept and the log does not hold all the names."""
    register_brute_force_lookup(
        "ostorlab.co", [{"host": "www.ostorlab.co", "a": ["10.0.0.2"]}]
    )
    register_tls_rpt_lookup()
    register_invented_names_probe(returncode=1, stderr="resolver error")
    dnsx_record_wordlist_agent.start()

    with caplog.at_level(logging.WARNING):
        dnsx_record_wordlist_agent.process(scan_message)

    assert _emitted_hosts(agent_mock) == ["www.ostorlab.co"]
    failures = [
        r.getMessage() for r in caplog.records if "resolver error" in r.getMessage()
    ]
    assert len(failures) == 1
    assert failures[0].count(".ostorlab.co") == 1
