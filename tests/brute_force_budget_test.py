"""Unittests for the brute force run in wordlist chunks within a time budget."""

import logging
import pathlib
import re
import subprocess
import uuid
from collections.abc import Callable

import pytest
import pytest_mock
import pytest_subprocess
from ostorlab.agent.message import message
from pytest_mock import plugin as pytest_mock_plugin

from agent import dnsx_agent

# The random names the agent looks up with the hosts of a brute force.
_RANDOM_NAME_PATTERN = re.compile(r"-[0-9a-f]{32}\.")

_WORDLIST = "agent/wordlists/100_list.txt"

pytestmark = pytest.mark.usefixtures("zone_is_not_wildcard")


def _wordlist_words() -> list[str]:
    """The words of the 100 words list."""
    return [
        line.strip()
        for line in pathlib.Path(_WORDLIST).read_text().splitlines()
        if line.strip() != ""
    ]


def _discovery_command(fp: pytest_subprocess.FakeProcess) -> list[object]:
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


def _hosts_resolve_command(fp: pytest_subprocess.FakeProcess) -> list[object]:
    """The dnsx command resolving a file of hosts."""
    return [
        "dnsx",
        "-silent",
        "-a",
        "-aaaa",
        "-cname",
        "-ns",
        "-txt",
        "-ptr",
        "-mx",
        "-soa",
        "-caa",
        "-resp",
        "-json",
        "-r",
        dnsx_agent._DNSX_RESOLVERS,
        "-l",
        fp.any(max=1),
    ]


class _FakeClock:
    """A monotonic clock moved forward by hand."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def fake_clock(monkeypatch: pytest.MonkeyPatch) -> _FakeClock:
    """Replace the monotonic clock the agent reads the brute force budget from."""
    clock = _FakeClock()
    monkeypatch.setattr(dnsx_agent.time, "monotonic", clock)
    return clock


@pytest.fixture
def chunk_of_40_words(monkeypatch: pytest.MonkeyPatch) -> None:
    """Split the 100 words list into chunks of 40, 40 and 20 words."""
    monkeypatch.setattr(dnsx_agent, "_BRUTE_FORCE_CHUNK_WORDS", 40)


def _chunk_recorder(
    chunks: list[list[str]], on_run: Callable[[], None] | None = None
) -> Callable[[pytest_subprocess.fake_popen.FakePopen], None]:
    """A callback appending the words of the chunk passed to a discovery run to `chunks`, then calling `on_run`."""

    def _record(process: pytest_subprocess.fake_popen.FakePopen) -> None:
        args = list(process.args)
        chunks.append(
            pathlib.Path(str(args[args.index("-w") + 1])).read_text().splitlines()
        )
        if on_run is not None:
            on_run()

    return _record


def _hosts_recorder(
    resolved: list[list[str]],
) -> Callable[[pytest_subprocess.fake_popen.FakePopen], None]:
    """A callback appending the hosts of the file passed to a resolve run to `resolved`, without the random names."""

    def _record(process: pytest_subprocess.fake_popen.FakePopen) -> None:
        names = pathlib.Path(str(process.args[-1])).read_text().splitlines()
        resolved.append(
            [name for name in names if _RANDOM_NAME_PATTERN.search(name) is None]
        )

    return _record


def _time_out(process: pytest_subprocess.fake_popen.FakePopen) -> None:
    """A callback making the run time out, as `subprocess.run` does once its `timeout` passes."""
    raise subprocess.TimeoutExpired(process.args, 0)


def _emitted_domain_names(agent_mock: list[message.Message]) -> list[str]:
    """The names of the domain name messages the agent emitted."""
    return sorted(
        m.data["name"] for m in agent_mock if m.selector == "v3.asset.domain_name"
    )


def testAgentDnsx_whenWordlistLongerThanChunk_runsDiscoveryPerChunkAndEmitsEachChunkHosts(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    fake_clock: _FakeClock,
    chunk_of_40_words: None,
) -> None:
    """Each chunk is a discovery run, and its new hosts are resolved before the next chunk starts."""
    chunks: list[list[str]] = []
    resolved: list[list[str]] = []
    emitted_before_chunk: list[list[str]] = []

    def _snapshot() -> None:
        emitted_before_chunk.append(_emitted_domain_names(agent_mock))

    register_domain_resolve("")
    register_tls_rpt_lookup()
    discovery = _discovery_command(fp)
    fp.register(
        discovery, stdout="a.ostorlab.co", callback=_chunk_recorder(chunks, _snapshot)
    )
    fp.register(discovery, stdout="", callback=_chunk_recorder(chunks, _snapshot))
    fp.register(
        discovery,
        stdout="A.ostorlab.co\nc.ostorlab.co",
        callback=_chunk_recorder(chunks, _snapshot),
    )
    fp.register(
        _hosts_resolve_command(fp),
        stdout='{"host":"a.ostorlab.co","a":["1.1.1.1"]}',
        callback=_hosts_recorder(resolved),
    )
    fp.register(
        _hosts_resolve_command(fp),
        stdout='{"host":"c.ostorlab.co","a":["3.3.3.3"]}',
        callback=_hosts_recorder(resolved),
    )
    agent = build_brute_force_agent(1800)
    agent.start()

    agent.process(scan_message)

    assert [len(chunk) for chunk in chunks] == [40, 40, 20]
    assert [word for chunk in chunks for word in chunk] == _wordlist_words()
    assert emitted_before_chunk == [[], ["a.ostorlab.co"], ["a.ostorlab.co"]]
    assert resolved == [["a.ostorlab.co"], ["c.ostorlab.co"]]
    assert _emitted_domain_names(agent_mock) == ["a.ostorlab.co", "c.ostorlab.co"]


def testAgentDnsx_whenBudgetSpentAfterChunk_emitsItsHostsAndStartsNoOtherChunk(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    fake_clock: _FakeClock,
    chunk_of_40_words: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A chunk ending past the budget keeps its hosts, and no chunk starts after it."""
    chunks: list[list[str]] = []

    def _spend_budget() -> None:
        fake_clock.now = 150.0

    register_domain_resolve("")
    register_tls_rpt_lookup()
    fp.register(
        _discovery_command(fp),
        stdout="a.ostorlab.co",
        callback=_chunk_recorder(chunks, _spend_budget),
    )
    fp.register(
        _hosts_resolve_command(fp), stdout='{"host":"a.ostorlab.co","a":["1.1.1.1"]}'
    )
    agent = build_brute_force_agent(100)
    agent.start()

    with caplog.at_level(logging.INFO):
        agent.process(scan_message)

    assert len(chunks) == 1
    assert _emitted_domain_names(agent_mock) == ["a.ostorlab.co"]
    assert "its 100 seconds budget is spent" in caplog.text
    assert "brute force of ostorlab.co tried 40 words" in caplog.text


def testAgentDnsx_whenChunkRunsPastBudget_keepsEarlierChunkHosts(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    fake_clock: _FakeClock,
    chunk_of_40_words: None,
    caplog: pytest.LogCaptureFixture,
    mocker: pytest_mock_plugin.MockerFixture,
) -> None:
    """A chunk still running when the budget runs out is stopped, the hosts of the chunks before it are kept."""
    run = mocker.spy(subprocess, "run")

    def _leave_a_tenth_of_a_second() -> None:
        fake_clock.now = 99.9

    register_domain_resolve("")
    register_tls_rpt_lookup()
    fp.register(
        _discovery_command(fp),
        stdout="a.ostorlab.co",
        callback=_chunk_recorder([], _leave_a_tenth_of_a_second),
    )
    fp.register(
        _hosts_resolve_command(fp), stdout='{"host":"a.ostorlab.co","a":["1.1.1.1"]}'
    )
    fp.register(_discovery_command(fp), stdout="b.ostorlab.co", callback=_time_out)
    agent = build_brute_force_agent(100)
    agent.start()

    with caplog.at_level(logging.INFO):
        agent.process(scan_message)

    discovery_timeouts = [
        call.kwargs["timeout"] for call in run.call_args_list if "-wd" in call.args[0]
    ]
    assert discovery_timeouts == [pytest.approx(100), pytest.approx(0.1)]
    assert _emitted_domain_names(agent_mock) == ["a.ostorlab.co"]
    assert "its 100 seconds budget ran out during a run" in caplog.text
    assert "brute force of ostorlab.co tried 40 words" in caplog.text


def testAgentDnsx_whenMaxSubdomainsReachedInLaterChunk_capsAcrossChunksAndStops(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    fake_clock: _FakeClock,
    chunk_of_40_words: None,
) -> None:
    """`max_subdomains` counts the hosts of every chunk, and no chunk starts once it is reached."""
    resolved: list[list[str]] = []
    register_domain_resolve("")
    register_tls_rpt_lookup()
    fp.register(_discovery_command(fp), stdout="a.ostorlab.co")
    fp.register(
        _hosts_resolve_command(fp),
        stdout='{"host":"a.ostorlab.co","a":["1.1.1.1"]}',
        callback=_hosts_recorder(resolved),
    )
    fp.register(_discovery_command(fp), stdout="b.ostorlab.co\nc.ostorlab.co")
    fp.register(
        _hosts_resolve_command(fp),
        stdout='{"host":"b.ostorlab.co","a":["2.2.2.2"]}',
        callback=_hosts_recorder(resolved),
    )
    agent = build_brute_force_agent(1800, max_subdomains=2)
    agent.start()

    agent.process(scan_message)

    assert len([call for call in fp.calls if "-wd" in call]) == 2
    assert resolved == [["a.ostorlab.co"], ["b.ostorlab.co"]]
    assert _emitted_domain_names(agent_mock) == ["a.ostorlab.co", "b.ostorlab.co"]


def testAgentDnsx_whenHostsResolveTimesOut_logsAndKeepsProcessing(
    scan_message: message.Message,
    dnsx_record_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
    mocker: pytest_mock_plugin.MockerFixture,
) -> None:
    """A record lookup running past its 600 seconds timeout returns no result, the TLS-RPT lookup still runs."""
    run = mocker.spy(subprocess, "run")
    fp.register(_hosts_resolve_command(fp), callback=_time_out)
    register_tls_rpt_lookup(
        '{"host":"_smtp._tls.ostorlab.co","txt":["v=TLSRPTv1; rua=mailto:tls@ostorlab.co"]}'
    )
    dnsx_record_agent.start()

    dnsx_record_agent.process(scan_message)

    assert [call.kwargs["timeout"] for call in run.call_args_list] == [600, 600]
    assert "dnsx resolve of 1 hosts timed out after 600 seconds" in caplog.text
    assert [m.data["record"] for m in agent_mock] == ["tls_rpt"]


def testAgentDnsx_whenSingleNameLookupTimesOut_logsAndEmitsNothing(
    scan_message: message.Message,
    dnsx_record_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_domain_resolve: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The TLS-RPT lookup running past its timeout is stopped and emits nothing."""
    register_domain_resolve("")
    fp.register(
        [
            "dnsx",
            "-silent",
            "-txt",
            "-resp",
            "-json",
            "-r",
            dnsx_agent._DNSX_RESOLVERS,
            "-l",
            fp.any(max=1),
        ],
        callback=_time_out,
    )
    dnsx_record_agent.start()

    dnsx_record_agent.process(scan_message)

    assert "timed out for _smtp._tls.ostorlab.co after 600 seconds" in caplog.text
    assert agent_mock == []


def testAgentDnsx_whenChunkHostsResolveFails_hostsDoNotCountTowardMaxSubdomains(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    fake_clock: _FakeClock,
    chunk_of_40_words: None,
) -> None:
    """Hosts whose resolve returns nothing are not emitted, so the next chunks still run and fill the cap."""
    register_domain_resolve("")
    register_tls_rpt_lookup()
    fp.register(_discovery_command(fp), stdout="a.ostorlab.co")
    fp.register(_hosts_resolve_command(fp), stdout="")
    fp.register(_discovery_command(fp), stdout="b.ostorlab.co")
    fp.register(
        _hosts_resolve_command(fp), stdout='{"host":"b.ostorlab.co","a":["2.2.2.2"]}'
    )
    agent = build_brute_force_agent(1800, max_subdomains=1)
    agent.start()

    agent.process(scan_message)

    assert len([call for call in fp.calls if "-wd" in call]) == 2
    assert _emitted_domain_names(agent_mock) == ["b.ostorlab.co"]


def testAgentDnsx_whenWordlistCanNotBeRead_logsErrorAndRunsNoBruteForce(
    scan_message: message.Message,
    dnsx_wordlist_agent_factory: Callable[[str], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A wordlist gone after the usable check is logged, and the domain is processed without a brute force."""
    monkeypatch.setattr(dnsx_agent, "_is_usable_wordlist", lambda wordlist: True)
    register_domain_resolve("")
    register_tls_rpt_lookup()
    agent = dnsx_wordlist_agent_factory(str(tmp_path / "removed_list.txt"))
    agent.start()

    agent.process(scan_message)

    assert all("-wd" not in call for call in fp.calls)
    assert "removed_list.txt can not be read" in caplog.text


@pytest.mark.usefixtures("agent_persist_mock", "chunk_of_40_words")
def testAgentDnsx_whenFakeHostsAreDropped_theyDoNotCountTowardMaxSubdomains(
    scan_message: message.Message,
    build_max_subdomains_agent: Callable[[int], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    fp: pytest_subprocess.FakeProcess,
    mocker: pytest_mock.MockerFixture,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """The next chunk still runs when the hosts of the first one are all fake."""
    random_name = f"fake-{uuid.UUID(int=10).hex}.ostorlab.co"
    mocker.patch("uuid.uuid4", return_value=uuid.UUID(int=10))
    fp.register(_hosts_resolve_command(fp), stdout="")
    register_tls_rpt_lookup()
    fp.register(_discovery_command(fp), stdout="fake.ostorlab.co")
    fp.register(
        _hosts_resolve_command(fp),
        stdout='{"host":"fake.ostorlab.co","a":["10.0.0.1"]}\n'
        f'{{"host":"{random_name}","a":["10.0.0.1"]}}',
    )
    fp.register(_discovery_command(fp), stdout="real.ostorlab.co")
    fp.register(
        _hosts_resolve_command(fp),
        stdout='{"host":"real.ostorlab.co","a":["1.1.1.1"]}',
    )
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
    mocker: pytest_mock.MockerFixture,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """Real hosts take the places of the fake ones. Fake hosts and hosts without an answer use no place."""
    mocker.patch("uuid.uuid4", return_value=uuid.UUID(int=10))
    resolved: list[list[str]] = []
    fp.register(_hosts_resolve_command(fp), stdout="")
    register_tls_rpt_lookup()
    fp.register(
        _discovery_command(fp),
        stdout="fake1.ostorlab.co\nfake2.ostorlab.co\nfake3.ostorlab.co\n"
        "gone.ostorlab.co\nreal1.ostorlab.co\nreal2.ostorlab.co\nreal3.ostorlab.co",
    )
    fp.register(
        _hosts_resolve_command(fp),
        stdout='{"host":"fake1.ostorlab.co","a":["10.0.0.1"]}\n'
        '{"host":"fake2.ostorlab.co","a":["10.0.0.1"]}\n'
        f'{{"host":"fake1-{uuid.UUID(int=10).hex}.ostorlab.co","a":["10.0.0.1"]}}',
        callback=_hosts_recorder(resolved),
    )
    fp.register(
        _hosts_resolve_command(fp),
        stdout='{"host":"fake3.ostorlab.co","a":["10.0.0.1"]}\n'
        f'{{"host":"fake3-{uuid.UUID(int=10).hex}.ostorlab.co","a":["10.0.0.1"]}}\n'
        '{"host":"real1.ostorlab.co","a":["1.1.1.1"]}\n'
        '{"host":"real2.ostorlab.co","a":["1.1.1.2"]}\n'
        '{"host":"real3.ostorlab.co","a":["1.1.1.3"]}',
        callback=_hosts_recorder(resolved),
    )
    agent = build_max_subdomains_agent(2)
    agent.start()

    agent.process(scan_message)

    assert resolved == [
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
