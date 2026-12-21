"""Unittests for the wildcard zone check that guards the brute force."""

import pathlib
from collections.abc import Callable

import pytest_subprocess
from ostorlab.agent.message import message

from agent import dnsx_agent

_BRUTE_FORCE_COMMAND = (
    f"dnsx -silent -a -r {dnsx_agent._DNSX_RESOLVERS} -d ostorlab.co "
    "-w agent/wordlists/100_list.txt -wd ostorlab.co"
)


def _probe_command(fp: pytest_subprocess.FakeProcess) -> list[object]:
    return [
        "dnsx",
        "-silent",
        "-a",
        "-aaaa",
        "-r",
        dnsx_agent._DNSX_RESOLVERS,
        "-l",
        fp.any(max=1),
    ]


def _register_domain_lookups(
    fp: pytest_subprocess.FakeProcess, register_tls_rpt_lookup: Callable[..., None]
) -> None:
    fp.register(
        [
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
        ],
        stdout="",
    )
    register_tls_rpt_lookup()


def testAgentDnsx_whenRandomSubdomainResolves_skipsBruteForce(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """A zone answering for any name is not brute forced: every word of the list would resolve."""
    probed_hosts: list[str] = []

    def _record_probe(process: pytest_subprocess.fake_popen.FakePopen) -> None:
        probed_hosts.append(pathlib.Path(str(process.args[-1])).read_text())

    _register_domain_lookups(fp, register_tls_rpt_lookup)
    fp.register(
        _probe_command(fp),
        stdout="0123456789abcdef0123456789abcdef.ostorlab.co\n",
        callback=_record_probe,
    )
    fp.register(_BRUTE_FORCE_COMMAND, stdout="www.ostorlab.co")
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(_BRUTE_FORCE_COMMAND) == 0
    assert len(agent_mock) == 0
    assert len(probed_hosts) == 1
    assert probed_hosts[0].endswith(".ostorlab.co") is True
    assert probed_hosts[0] != "ostorlab.co"


def testAgentDnsx_whenRandomSubdomainDoesNotResolve_runsBruteForce(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """A zone that does not answer for a random name is brute forced."""
    _register_domain_lookups(fp, register_tls_rpt_lookup)
    fp.register(_probe_command(fp), stdout="")
    fp.register(_BRUTE_FORCE_COMMAND, stdout="")
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(_BRUTE_FORCE_COMMAND) == 1


def testAgentDnsx_whenWildcardProbeFails_runsBruteForce(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """A failed probe proves nothing, so the brute force still runs with its own wildcard filter."""
    _register_domain_lookups(fp, register_tls_rpt_lookup)
    fp.register(_probe_command(fp), returncode=1, stderr="resolver error")
    fp.register(_BRUTE_FORCE_COMMAND, stdout="")
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert fp.call_count(_BRUTE_FORCE_COMMAND) == 1
