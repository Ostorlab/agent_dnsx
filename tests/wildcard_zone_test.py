"""Unittests for the wildcard zone check that guards the brute force."""

import logging
import pathlib
import re
import uuid
from collections.abc import Callable

import pytest
import pytest_mock
import pytest_subprocess
from ostorlab.agent.message import message

from agent import dnsx_agent

_BRUTE_FORCE_RATE_FLAGS = " ".join(dnsx_agent._DNSX_BRUTE_FORCE_RATE_FLAGS)

_BRUTE_FORCE_COMMAND = (
    f"dnsx -silent -a -r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co "
    "-w agent/wordlists/100_list.txt -wd ostorlab.co"
)
_DOMAIN_ANSWER = '{"host":"ostorlab.co","a":["216.150.1.1"],"status_code":"NOERROR"}'
_FIRST_PROBE_ANSWER = (
    '{"host":"0a.ostorlab.co","a":["10.0.0.1"],"status_code":"NOERROR"}'
)
_SECOND_PROBE_ANSWER = (
    '{"host":"0b.ostorlab.co","a":["10.0.0.2"],"status_code":"NOERROR"}'
)

_RANDOM_NAME = f"fake-{uuid.UUID(int=10).hex}.ostorlab.co"


@pytest.fixture
def fixed_random_name(mocker: pytest_mock.MockerFixture) -> None:
    """Make the random part of every random name the one of `_RANDOM_NAME`."""
    mocker.patch("uuid.uuid4", return_value=uuid.UUID(int=10))


def _emitted_names(agent_mock: list[message.Message]) -> list[tuple[str, str]]:
    """The selector and the name of the messages under a brute forced host."""
    return [
        (m.selector, m.data["name"])
        for m in agent_mock
        if m.data["name"] != "ostorlab.co"
    ]


def testAgentDnsx_whenRandomSubdomainResolves_skipsBruteForce(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
) -> None:
    """A zone answering any name with the address of the domain itself is not brute forced."""
    probed_hosts: list[str] = []

    def _record_probe(process: pytest_subprocess.fake_popen.FakePopen) -> None:
        probed_hosts.append(pathlib.Path(str(process.args[-1])).read_text())

    register_domain_resolve(
        '{"host":"ostorlab.co","a":["216.150.1.1"],"status_code":"NOERROR"}'
    )
    register_tls_rpt_lookup(
        '{"host":"_smtp._tls.ostorlab.co",'
        '"txt":["v=TLSRPTv1; rua=mailto:tlsrpt@ostorlab.co"],"status_code":"NOERROR"}'
    )
    register_wildcard_probe(
        stdout='{"host":"0123456789abcdef0123456789abcdef.ostorlab.co",'
        '"a":["216.150.1.1"],"status_code":"NOERROR"}\n',
        callback=_record_probe,
    )
    fp.register(_BRUTE_FORCE_COMMAND, stdout="www.ostorlab.co")
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(_BRUTE_FORCE_COMMAND) == 0
    assert {
        (m.data["name"], m.data["record"], tuple(m.data["values"])) for m in agent_mock
    } == {
        ("ostorlab.co", "a", ("216.150.1.1",)),
        ("ostorlab.co", "tls_rpt", ("v=TLSRPTv1; rua=mailto:tlsrpt@ostorlab.co",)),
    }
    assert len(probed_hosts) == 1
    assert all(host.endswith(".ostorlab.co") for host in probed_hosts) is True
    assert "ostorlab.co" not in probed_hosts


def testAgentDnsx_whenRandomSubdomainResolvesToOtherAddressThanDomain_runsBruteForce(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
) -> None:
    """A wildcard answering another address than the domain is brute forced, `-wd` keeps the real hosts."""
    register_domain_resolve(
        '{"host":"ostorlab.co","a":["216.150.1.1"],"status_code":"NOERROR"}'
    )
    register_tls_rpt_lookup()
    register_wildcard_probe(
        stdout='{"host":"0123456789abcdef0123456789abcdef.ostorlab.co",'
        '"a":["10.10.10.10"],"status_code":"NOERROR"}\n'
    )
    fp.register(_BRUTE_FORCE_COMMAND, stdout="admin.ostorlab.co")
    register_domain_resolve(
        '{"host":"admin.ostorlab.co","a":["164.90.232.184"],"status_code":"NOERROR"}'
    )
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(_BRUTE_FORCE_COMMAND) == 1
    assert [
        (
            m.selector,
            m.data["name"],
            m.data.get("record"),
            tuple(m.data.get("values", ())),
        )
        for m in agent_mock
    ] == [
        ("v3.asset.domain_name.dns_record", "ostorlab.co", "a", ("216.150.1.1",)),
        ("v3.asset.domain_name", "admin.ostorlab.co", None, ()),
        (
            "v3.asset.domain_name.dns_record",
            "admin.ostorlab.co",
            "a",
            ("164.90.232.184",),
        ),
    ]


def testAgentDnsx_whenRandomSubdomainDoesNotResolve_runsBruteForce(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., list[str | pytest_subprocess.utils.Any]],
) -> None:
    """A zone that does not answer for a random name is brute forced."""
    register_domain_resolve(
        '{"host":"ostorlab.co","a":["216.150.1.1"],"status_code":"NOERROR"}'
    )
    register_tls_rpt_lookup()
    wildcard_probe_command = register_wildcard_probe()
    fp.register(_BRUTE_FORCE_COMMAND, stdout="")
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(wildcard_probe_command) == 2
    assert fp.call_count(_BRUTE_FORCE_COMMAND) == 1


def testAgentDnsx_whenWildcardProbeFails_runsBruteForce(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., list[str | pytest_subprocess.utils.Any]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A failed probe proves nothing, so the brute force still runs with its own wildcard filter."""
    register_domain_resolve(
        '{"host":"ostorlab.co","a":["216.150.1.1"],"status_code":"NOERROR"}'
    )
    register_tls_rpt_lookup()
    wildcard_probe_command = register_wildcard_probe(
        returncode=1, stderr="resolver error"
    )
    fp.register(_BRUTE_FORCE_COMMAND, stdout="")
    dnsx_record_wordlist_agent.start()

    with caplog.at_level(logging.WARNING):
        dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(wildcard_probe_command) == 1
    assert fp.call_count(_BRUTE_FORCE_COMMAND) == 1
    messages = [r.getMessage() for r in caplog.records]
    assert any(
        re.search(
            r"failed for [0-9a-f]{32}\.ostorlab\.co \(exit 1\): resolver error", text
        )
        is not None
        for text in messages
    )


def testAgentDnsx_whenSecondWildcardProbeFails_runsBruteForce(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., list[str | pytest_subprocess.utils.Any]],
) -> None:
    """A wildcard on another address than the domain is brute forced when it can not be compared twice."""
    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    wildcard_probe_command = register_wildcard_probe(
        stdout=_FIRST_PROBE_ANSWER, occurrences=1
    )
    register_wildcard_probe(returncode=1, stderr="resolver error", occurrences=1)
    fp.register(_BRUTE_FORCE_COMMAND, stdout="")
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(wildcard_probe_command) == 2
    assert fp.call_count(_BRUTE_FORCE_COMMAND) == 1


def testAgentDnsx_whenDomainHasNoAddressAndWildcardIsFixed_runsBruteForce(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., list[str | pytest_subprocess.utils.Any]],
) -> None:
    """A wildcard with a fixed address on a domain without address is left to the `-wd` filter."""
    register_domain_resolve()
    register_tls_rpt_lookup()
    wildcard_probe_command = register_wildcard_probe(
        stdout='{"host":"0123456789abcdef0123456789abcdef.ostorlab.co",'
        '"a":["10.10.10.10"],"status_code":"NOERROR"}\n'
    )
    fp.register(_BRUTE_FORCE_COMMAND, stdout="")
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(wildcard_probe_command) == 2
    assert fp.call_count(_BRUTE_FORCE_COMMAND) == 1


@pytest.mark.parametrize("domain_answer", [_DOMAIN_ANSWER, ""])
@pytest.mark.parametrize(
    ("first_answer", "second_answer"),
    [
        (_FIRST_PROBE_ANSWER, _SECOND_PROBE_ANSWER),
        (_FIRST_PROBE_ANSWER, ""),
        ("", _SECOND_PROBE_ANSWER),
    ],
)
def testAgentDnsx_whenRandomSubdomainsResolveDifferently_skipsBruteForce(
    domain_answer: str,
    first_answer: str,
    second_answer: str,
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
) -> None:
    """The `-wd` filter lets fake hosts through when the wildcard changes its addresses, so nothing is tried."""
    register_domain_resolve(domain_answer)
    register_tls_rpt_lookup()
    register_wildcard_probe(stdout=first_answer, occurrences=1)
    register_wildcard_probe(stdout=second_answer, occurrences=1)
    fp.register(_BRUTE_FORCE_COMMAND, stdout="fake.ostorlab.co")
    register_domain_resolve('{"host":"fake.ostorlab.co","a":["10.0.0.3"]}')
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(_BRUTE_FORCE_COMMAND) == 0
    assert [m for m in agent_mock if m.selector == "v3.asset.domain_name"] == []


@pytest.mark.usefixtures("agent_persist_mock", "fixed_random_name")
def testAgentDnsx_whenRandomNameResolvesWithTheHosts_dropsHostsOnItsAddresses(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A zone that refuses a random name before the brute force can answer for it during the brute force."""
    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    register_wildcard_probe()
    fp.register(
        _BRUTE_FORCE_COMMAND,
        stdout="fake.ostorlab.co\nadmin.ostorlab.co\nmixed.ostorlab.co\nfake6.ostorlab.co",
    )
    register_domain_resolve(
        '{"host":"fake.ostorlab.co","a":["10.0.0.1"]}\n'
        '{"host":"admin.ostorlab.co","a":["164.90.232.184"]}\n'
        f'{{"host":"{_RANDOM_NAME}","a":["10.0.0.1","10.0.0.2"],"aaaa":["fd00::1"]}}\n'
        '{"host":"mixed.ostorlab.co","a":["10.0.0.1","164.90.232.185"]}\n'
        '{"host":"fake6.ostorlab.co","a":["10.0.0.2"],"aaaa":["fd00::1"]}'
    )
    dnsx_record_wordlist_agent.start()

    with caplog.at_level(logging.WARNING):
        dnsx_record_wordlist_agent.process(scan_message)

    assert _emitted_names(agent_mock) == [
        ("v3.asset.domain_name", "admin.ostorlab.co"),
        ("v3.asset.domain_name.dns_record", "admin.ostorlab.co"),
        ("v3.asset.domain_name", "mixed.ostorlab.co"),
        ("v3.asset.domain_name.dns_record", "mixed.ostorlab.co"),
    ]
    assert (
        "dropping 2 hosts of ostorlab.co, random subdomains resolve to the same addresses"
        in caplog.messages
    )


@pytest.mark.usefixtures("agent_persist_mock", "fixed_random_name")
def testAgentDnsx_whenAddressesOfAHostAreOnSeveralLines_comparesAllOfThem(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
) -> None:
    """A host with one address of its own is kept, and every address of a random name is a fake one."""
    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    register_wildcard_probe()
    fp.register(_BRUTE_FORCE_COMMAND, stdout="fake.ostorlab.co\nadmin.ostorlab.co")
    register_domain_resolve(
        '{"host":"admin.ostorlab.co","a":["164.90.232.184"]}\n'
        '{"host":"admin.ostorlab.co","a":null,"aaaa":["fd00::1"]}\n'
        f'{{"host":"{_RANDOM_NAME}","a":["10.0.0.1"]}}\n'
        f'{{"host":"{_RANDOM_NAME}","aaaa":["fd00::1"]}}\n'
        '{"host":"fake.ostorlab.co","a":["10.0.0.1"]}'
    )
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert [
        name
        for selector, name in _emitted_names(agent_mock)
        if selector == "v3.asset.domain_name"
    ] == ["admin.ostorlab.co"]


@pytest.mark.usefixtures("agent_persist_mock", "fixed_random_name")
def testAgentDnsx_whenNoRandomNameResolvesWithTheHosts_keepsHostsSharingAnAddress(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
) -> None:
    """Real hosts often share the server of the domain."""
    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    register_wildcard_probe()
    fp.register(_BRUTE_FORCE_COMMAND, stdout="api.ostorlab.co\nadmin.ostorlab.co")
    register_domain_resolve(
        '{"host":"api.ostorlab.co","a":["216.150.1.1"]}\n'
        '{"host":"admin.ostorlab.co","a":["216.150.1.1"]}'
    )
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert [
        name
        for selector, name in _emitted_names(agent_mock)
        if selector == "v3.asset.domain_name"
    ] == ["api.ostorlab.co", "admin.ostorlab.co"]


@pytest.mark.usefixtures("agent_mock", "agent_persist_mock")
def testAgentDnsx_whenBruteForceFindsHosts_spreadsRandomNamesAmongThem(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
) -> None:
    """dnsx asks the names in alphabetical order: there is a random name at every step of the lookup."""
    lookups: list[list[str]] = []
    hosts = [f"host{index}.ostorlab.co" for index in range(10, 50)]

    def _record_lookup(process: pytest_subprocess.fake_popen.FakePopen) -> None:
        lookups.append(pathlib.Path(str(process.args[-1])).read_text().splitlines())

    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    register_wildcard_probe()
    fp.register(_BRUTE_FORCE_COMMAND, stdout="\n".join(reversed(hosts)))
    register_domain_resolve(callback=_record_lookup)
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert len(lookups) == 1
    asked = sorted(lookups[0])
    assert [name for name in asked if name in hosts] == hosts
    random_positions = [index for index, name in enumerate(asked) if name not in hosts]
    assert random_positions == list(range(0, 60, 3))
    assert len(set(asked)) == 60
    assert all(
        re.fullmatch(r"host\d\d-[0-9a-f]{32}\.ostorlab\.co", asked[index]) is not None
        for index in random_positions
    )


@pytest.mark.usefixtures("agent_mock", "agent_persist_mock")
def testAgentDnsx_whenHostHasLongLabel_makesRandomNamesOfValidLength(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
) -> None:
    """A DNS label has at most 63 characters."""
    lookups: list[list[str]] = []

    def _record_lookup(process: pytest_subprocess.fake_popen.FakePopen) -> None:
        lookups.append(pathlib.Path(str(process.args[-1])).read_text().splitlines())

    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    register_wildcard_probe()
    fp.register(_BRUTE_FORCE_COMMAND, stdout=f"{'z' * 63}.ostorlab.co")
    register_domain_resolve(callback=_record_lookup)
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert len(lookups) == 1
    assert len(lookups[0]) == 21
    assert {len(name.split(".")[0]) for name in lookups[0]} == {63}
