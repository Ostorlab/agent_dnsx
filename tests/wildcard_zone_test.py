"""Unittests for the wildcard zone check that guards the brute force."""

import logging
import pathlib
import re
import uuid
from collections.abc import Callable

import pytest
import pytest_subprocess
from ostorlab.agent.message import message

from agent import dnsx_agent

_DOMAIN_ANSWER = '{"host":"ostorlab.co","a":["216.150.1.1"],"status_code":"NOERROR"}'
_FIRST_PROBE_ANSWER = (
    '{"host":"0a.ostorlab.co","a":["10.0.0.1"],"status_code":"NOERROR"}'
)
_SECOND_PROBE_ANSWER = (
    '{"host":"0b.ostorlab.co","a":["10.0.0.2"],"status_code":"NOERROR"}'
)

# Answers given to random names: one address of each type, on two lines.
_RANDOM_NAMES_ANSWER = (
    '{"host":"0c.ostorlab.co","a":["10.0.0.1"]}\n'
    '{"host":"0d.ostorlab.co","a":["10.0.0.2"],"aaaa":["fd00::1"]}'
)


def _brute_force_command(fp: pytest_subprocess.FakeProcess) -> list[object]:
    """The dnsx brute force command, on any wordlist file."""
    return [
        "dnsx",
        "-silent",
        "-a",
        "-r",
        dnsx_agent._DNSX_RESOLVERS,
        *dnsx_agent._DNSX_BRUTE_FORCE_RATE_FLAGS,
        "-d",
        "ostorlab.co",
        "-w",
        fp.any(max=1),
        "-wd",
        "ostorlab.co",
    ]


def _file_recorder(
    files: list[list[str]], option: str
) -> Callable[[pytest_subprocess.fake_popen.FakePopen], None]:
    """A callback appending the lines of the file passed to a dnsx run with `option` to `files`."""

    def _record(process: pytest_subprocess.fake_popen.FakePopen) -> None:
        args = [str(arg) for arg in process.args]
        files.append(
            pathlib.Path(args[args.index(option) + 1]).read_text().splitlines()
        )

    return _record


def _emitted_domain_names(agent_mock: list[message.Message]) -> list[str]:
    """The brute forced hosts emitted as domain names."""
    return [
        name
        for selector, name in _emitted_names(agent_mock)
        if selector == "v3.asset.domain_name"
    ]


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
    fp.register(_brute_force_command(fp), stdout="www.ostorlab.co")
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(_brute_force_command(fp)) == 0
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
    register_random_names_lookup: Callable[..., None],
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
    fp.register(_brute_force_command(fp), stdout="admin.ostorlab.co")
    register_random_names_lookup('{"host":"0c.ostorlab.co","a":["10.10.10.10"]}')
    register_domain_resolve(
        '{"host":"admin.ostorlab.co","a":["164.90.232.184"],"status_code":"NOERROR"}'
    )
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(_brute_force_command(fp)) == 1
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
    fp.register(_brute_force_command(fp), stdout="")
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(wildcard_probe_command) == 2
    assert fp.call_count(_brute_force_command(fp)) == 1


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
    fp.register(_brute_force_command(fp), stdout="")
    dnsx_record_wordlist_agent.start()

    with caplog.at_level(logging.WARNING):
        dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(wildcard_probe_command) == 1
    assert fp.call_count(_brute_force_command(fp)) == 1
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
    fp.register(_brute_force_command(fp), stdout="")
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(wildcard_probe_command) == 2
    assert fp.call_count(_brute_force_command(fp)) == 1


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
    fp.register(_brute_force_command(fp), stdout="")
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(wildcard_probe_command) == 2
    assert fp.call_count(_brute_force_command(fp)) == 1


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
    fp.register(_brute_force_command(fp), stdout="fake.ostorlab.co")
    register_domain_resolve('{"host":"fake.ostorlab.co","a":["10.0.0.3"]}')
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(_brute_force_command(fp)) == 0
    assert [m for m in agent_mock if m.selector == "v3.asset.domain_name"] == []


@pytest.mark.usefixtures("agent_persist_mock")
def testAgentDnsx_whenRandomNamesResolveAfterTheBruteForce_dropsHostsOnTheirAddresses(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
    register_random_names_lookup: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A zone that refuses a random name before the brute force can answer for it during the brute force."""
    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    register_wildcard_probe()
    fp.register(
        _brute_force_command(fp),
        stdout="fake.ostorlab.co\nadmin.ostorlab.co\nmixed.ostorlab.co\nfake6.ostorlab.co",
    )
    register_random_names_lookup(_RANDOM_NAMES_ANSWER)
    register_domain_resolve(
        '{"host":"fake.ostorlab.co","a":["10.0.0.1"]}\n'
        '{"host":"admin.ostorlab.co","a":["164.90.232.184"]}\n'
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


@pytest.mark.usefixtures("agent_persist_mock")
def testAgentDnsx_whenAddressesOfAHostAreOnSeveralLines_comparesAllOfThem(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
    register_random_names_lookup: Callable[..., None],
) -> None:
    """A host with one address of its own is kept."""
    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    register_wildcard_probe()
    fp.register(_brute_force_command(fp), stdout="fake.ostorlab.co\nadmin.ostorlab.co")
    register_random_names_lookup(_RANDOM_NAMES_ANSWER)
    register_domain_resolve(
        '{"host":"admin.ostorlab.co","a":["164.90.232.184"]}\n'
        '{"host":"admin.ostorlab.co","a":null,"aaaa":["fd00::1"]}\n'
        '{"host":"fake.ostorlab.co","a":["10.0.0.1"]}'
    )
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert _emitted_domain_names(agent_mock) == ["admin.ostorlab.co"]


@pytest.mark.usefixtures("agent_persist_mock")
@pytest.mark.parametrize("returncode", [0, 1])
def testAgentDnsx_whenNoRandomNameResolvesAfterTheBruteForce_keepsHostsSharingAnAddress(
    returncode: int,
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
    register_random_names_lookup: Callable[..., None],
) -> None:
    """Real hosts often share the server of the domain, and a failed lookup proves nothing."""
    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    register_wildcard_probe()
    fp.register(_brute_force_command(fp), stdout="api.ostorlab.co\nadmin.ostorlab.co")
    register_random_names_lookup(returncode=returncode)
    register_domain_resolve(
        '{"host":"api.ostorlab.co","a":["216.150.1.1"]}\n'
        '{"host":"admin.ostorlab.co","a":["216.150.1.1"]}'
    )
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert _emitted_domain_names(agent_mock) == [
        "api.ostorlab.co",
        "admin.ostorlab.co",
    ]


@pytest.mark.usefixtures("agent_persist_mock")
def testAgentDnsx_whenBruteForceRuns_asksItsRandomWordsAgainWithNewRandomNames(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
    register_random_names_lookup: Callable[..., None],
) -> None:
    """A resolver that caches the answers of the brute force caches the ones of its random words too."""
    wordlists: list[list[str]] = []
    lookups: list[list[str]] = []
    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    register_wildcard_probe()
    fp.register(
        _brute_force_command(fp),
        stdout="www.ostorlab.co",
        callback=_file_recorder(wordlists, "-w"),
    )
    register_random_names_lookup(callback=_file_recorder(lookups, "-l"))
    register_domain_resolve('{"host":"www.ostorlab.co","a":["164.90.232.184"]}')
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    words = pathlib.Path("agent/wordlists/100_list.txt").read_text().split()
    assert len(wordlists) == 1
    assert wordlists[0][: len(words)] == words
    random_words = wordlists[0][len(words) :]
    assert len(set(random_words)) == 500
    # dnsx asks the words in alphabetical order: each word is followed by its random words.
    assert {re.sub(r"-[0-9a-f]{32}$", "", word) for word in random_words} == set(words)
    assert len(lookups) == 1
    assert len(set(lookups[0])) == 1000
    assert {f"{word}.ostorlab.co" for word in random_words} < set(lookups[0])
    assert all(name.endswith(".ostorlab.co") for name in lookups[0]) is True


@pytest.mark.usefixtures("agent_persist_mock")
def testAgentDnsx_whenBruteForcePrintsRandomWords_neitherResolvesNorEmitsThem(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
    register_random_names_lookup: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The `-wd` filter can let a random word through like any fake host."""
    lookups: list[list[str]] = []
    monkeypatch.setattr(uuid, "uuid4", lambda: uuid.UUID(int=10))
    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    register_wildcard_probe()
    fp.register(
        _brute_force_command(fp),
        stdout=f"www-{uuid.UUID(int=10).hex}.ostorlab.co\nwww.ostorlab.co",
    )
    register_random_names_lookup()
    register_domain_resolve(
        '{"host":"www.ostorlab.co","a":["164.90.232.184"]}',
        callback=_file_recorder(lookups, "-l"),
    )
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert lookups == [["www.ostorlab.co"]]
    assert _emitted_domain_names(agent_mock) == ["www.ostorlab.co"]


def testAgentDnsx_whenWordIsLong_makesRandomWordsOfValidLength(
    tmp_path: pathlib.Path,
) -> None:
    """A DNS label has at most 63 characters."""
    wordlist = tmp_path / "long.txt"
    wordlist.write_text("z" * 63)

    chunks = list(dnsx_agent._wordlist_chunks(str(wordlist), 10))

    assert len(chunks) == 1
    assert chunks[0][1] == 1
    assert {len(word) for word in chunks[0][2]} == {63}


@pytest.mark.usefixtures("agent_persist_mock")
def testAgentDnsx_whenFakeHostsAreDropped_theyDoNotCountTowardMaxSubdomains(
    scan_message: message.Message,
    build_max_subdomains_agent: Callable[[int], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    fp: pytest_subprocess.FakeProcess,
    monkeypatch: pytest.MonkeyPatch,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
    register_random_names_lookup: Callable[..., None],
) -> None:
    """The next chunk still runs when the hosts of the first one are all fake."""
    monkeypatch.setattr(dnsx_agent, "_BRUTE_FORCE_CHUNK_WORDS", 40)
    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    register_wildcard_probe()
    fp.register(_brute_force_command(fp), stdout="fake.ostorlab.co")
    fp.register(_brute_force_command(fp), stdout="real.ostorlab.co")
    register_random_names_lookup(_RANDOM_NAMES_ANSWER, occurrences=2)
    register_domain_resolve('{"host":"fake.ostorlab.co","a":["10.0.0.1"]}')
    register_domain_resolve('{"host":"real.ostorlab.co","a":["1.1.1.1"]}')
    agent = build_max_subdomains_agent(1)
    agent.start()

    agent.process(scan_message)

    assert _emitted_domain_names(agent_mock) == ["real.ostorlab.co"]


@pytest.mark.usefixtures("agent_persist_mock")
def testAgentDnsx_whenFakeHostsTakeMaxSubdomains_looksUpTheOtherHostsOfTheChunk(
    scan_message: message.Message,
    build_max_subdomains_agent: Callable[[int], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    register_wildcard_probe: Callable[..., None],
    register_random_names_lookup: Callable[..., None],
) -> None:
    """Real hosts take the places of the fake ones. Fake hosts and hosts without an answer use no place."""
    lookups: list[list[str]] = []
    register_domain_resolve(_DOMAIN_ANSWER)
    register_tls_rpt_lookup()
    register_wildcard_probe()
    fp.register(
        _brute_force_command(fp),
        stdout="fake1.ostorlab.co\nfake2.ostorlab.co\nfake3.ostorlab.co\n"
        "gone.ostorlab.co\nreal1.ostorlab.co\nreal2.ostorlab.co\nreal3.ostorlab.co",
    )
    register_random_names_lookup(_RANDOM_NAMES_ANSWER)
    register_domain_resolve(
        '{"host":"fake1.ostorlab.co","a":["10.0.0.1"]}\n'
        '{"host":"fake2.ostorlab.co","a":["10.0.0.1"]}',
        callback=_file_recorder(lookups, "-l"),
    )
    register_domain_resolve(
        '{"host":"fake3.ostorlab.co","a":["10.0.0.1"]}\n'
        '{"host":"real1.ostorlab.co","a":["1.1.1.1"]}\n'
        '{"host":"real2.ostorlab.co","a":["1.1.1.2"]}\n'
        '{"host":"real3.ostorlab.co","a":["1.1.1.3"]}',
        callback=_file_recorder(lookups, "-l"),
    )
    agent = build_max_subdomains_agent(2)
    agent.start()

    agent.process(scan_message)

    assert lookups == [
        ["fake1.ostorlab.co", "fake2.ostorlab.co"],
        [
            "fake3.ostorlab.co",
            "gone.ostorlab.co",
            "real1.ostorlab.co",
            "real2.ostorlab.co",
            "real3.ostorlab.co",
        ],
    ]
    assert _emitted_domain_names(agent_mock) == [
        "real1.ostorlab.co",
        "real2.ostorlab.co",
    ]
