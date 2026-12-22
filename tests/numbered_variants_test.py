"""Unittests for the numbered variants the brute force tries after the wordlist."""

import json
import logging
import pathlib
from collections.abc import Callable

import pytest
import pytest_subprocess
from ostorlab.agent.message import message
from pytest_mock import plugin as pytest_mock_plugin

from agent import dnsx_agent


def _fake_dnsx(
    fp: pytest_subprocess.FakeProcess,
    zone: set[str],
    on_brute_force: Callable[[], None] | None = None,
) -> list[list[str]]:
    """Answer every dnsx run from a zone of host names, and return the words of each brute force run."""
    brute_forced: list[list[str]] = []

    def _answer(process: pytest_subprocess.fake_popen.FakePopen) -> None:
        args = [str(arg) for arg in process.args]
        if "-wd" not in args:
            asked = pathlib.Path(args[args.index("-l") + 1]).read_text().split()
            found = [
                json.dumps({"host": host, "a": ["192.0.2.1"]})
                for host in asked
                if host in zone and "-aaaa" in args
            ]
        else:
            domain = args[args.index("-d") + 1]
            words = pathlib.Path(args[args.index("-w") + 1]).read_text().split()
            brute_forced.append(words)
            found = [f"{word}.{domain}" for word in words if f"{word}.{domain}" in zone]
            if on_brute_force is not None:
                on_brute_force()
        process.stdout.write("\n".join(found).encode())
        process.stdout.seek(0)

    fp.register(["dnsx", fp.any()], stdout=b"", callback=_answer, occurrences=20)
    return brute_forced


def _emitted_hosts(agent_mock: list[message.Message]) -> set[str]:
    """The names of the domain name messages the agent emitted."""
    return {m.data["name"] for m in agent_mock if m.selector == "v3.asset.domain_name"}


def testAgentDnsx_whenHostFoundHasANumber_emitsTheOtherNumbersThatResolve(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    """`ns1` is in the wordlist, `ns7` and `ns42` are not."""
    zone = {"ns1.ostorlab.co", "ns7.ostorlab.co", "ns42.ostorlab.co"}
    brute_forced = _fake_dnsx(fp, zone)
    agent = build_brute_force_agent(1800)

    agent.process(scan_message)

    assert _emitted_hosts(agent_mock) == zone
    assert set(brute_forced[1]) == {f"ns{number}" for number in range(100)} - {"ns1"}


def testAgentDnsx_whenVariantFoundHasAnotherWidth_triesThePaddedNumbersOnce(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    """`ns1` leads to `ns12`, and `ns12` to `ns07`. No name is tried twice."""
    zone = {"ns1.ostorlab.co", "ns12.ostorlab.co", "ns07.ostorlab.co"}
    brute_forced = _fake_dnsx(fp, zone)
    agent = build_brute_force_agent(1800)

    agent.process(scan_message)

    assert _emitted_hosts(agent_mock) == zone
    assert [len(words) for words in brute_forced] == [100, 99, 10]
    assert "ns1" not in brute_forced[1] + brute_forced[2]
    assert set(brute_forced[2]) == {f"ns0{number}" for number in range(10)}


@pytest.mark.parametrize(
    ("host", "variants"),
    [
        ("web4", {f"web{number}" for number in range(100)}),
        (
            "web04",
            {f"web{number}" for number in range(100)}
            | {f"web{number:02d}" for number in range(100)},
        ),
        (
            "srv001",
            {f"srv{number}" for number in range(100)}
            | {f"srv{number:03d}" for number in range(100)},
        ),
        (
            "srv120",
            {f"srv{number}" for number in range(100)}
            | {f"srv{number:03d}" for number in range(100)},
        ),
        ("web4-eu", {f"web{number}-eu" for number in range(100)}),
        ("db2-web4", {f"db2-web{number}" for number in range(100)}),
        ("web4.eu", {f"web{number}.eu" for number in range(100)}),
        ("7", {str(number) for number in range(100)}),
    ],
)
def testNumberedVariants_whenFirstLabelHasANumber_replacesTheLastOne(
    host: str, variants: set[str]
) -> None:
    assert dnsx_agent._numbered_variants(host) == variants


@pytest.mark.parametrize("host", ["www", "www.web4", "ostorlab"])
def testNumberedVariants_whenFirstLabelHasNoNumber_returnsNothing(host: str) -> None:
    assert dnsx_agent._numbered_variants(host) == set()


def testAgentDnsx_whenNoHostFoundHasANumber_runsNoOtherBruteForce(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    brute_forced = _fake_dnsx(fp, {"www.ostorlab.co", "ostorlab.co"})
    agent = build_brute_force_agent(1800)

    agent.process(scan_message)

    assert _emitted_hosts(agent_mock) == {"www.ostorlab.co"}
    assert len(brute_forced) == 1


def testAgentDnsx_whenBruteForcedDomainHasANumberItself_triesNoVariantOfIt(
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    """The brute force of a domain stays under it: `web4.ostorlab.co` does not lead to `web5.ostorlab.co`."""
    zone = {"web4.ostorlab.co", "web5.ostorlab.co", "www.web4.ostorlab.co"}
    brute_forced = _fake_dnsx(fp, zone)
    agent = build_brute_force_agent(1800)

    agent.process(
        message.Message.from_data(
            "v3.asset.domain_name", data={"name": "web4.ostorlab.co"}
        )
    )

    assert _emitted_hosts(agent_mock) == {"www.web4.ostorlab.co"}
    assert len(brute_forced) == 1


def testAgentDnsx_whenMaxSubdomainsReachedByTheWordlist_triesNoVariant(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    caplog: pytest.LogCaptureFixture,
    mocker: pytest_mock_plugin.MockerFixture,
) -> None:
    numbered_variants = mocker.spy(dnsx_agent, "_numbered_variants")
    brute_forced = _fake_dnsx(fp, {"ns1.ostorlab.co", "ns7.ostorlab.co"})
    agent = build_brute_force_agent(1800, max_subdomains=1)

    with caplog.at_level(logging.INFO):
        agent.process(scan_message)

    assert _emitted_hosts(agent_mock) == {"ns1.ostorlab.co"}
    assert len(brute_forced) == 1
    assert "tried 100 words" in caplog.text
    numbered_variants.assert_not_called()


def testAgentDnsx_whenBudgetSpentByTheWordlist_triesNoVariant(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    mocker: pytest_mock_plugin.MockerFixture,
) -> None:
    """The variants share the time budget of the wordlist."""
    clock = mocker.patch.object(dnsx_agent.time, "monotonic", return_value=0.0)
    numbered_variants = mocker.spy(dnsx_agent, "_numbered_variants")

    def _spend_budget() -> None:
        clock.return_value = 101.0

    brute_forced = _fake_dnsx(
        fp, {"ns1.ostorlab.co", "ns7.ostorlab.co"}, on_brute_force=_spend_budget
    )
    agent = build_brute_force_agent(100)

    agent.process(scan_message)

    assert _emitted_hosts(agent_mock) == {"ns1.ostorlab.co"}
    assert len(brute_forced) == 1
    numbered_variants.assert_not_called()


def _domain_message(name: str) -> message.Message:
    return message.Message.from_data("v3.asset.domain_name", data={"name": name})


def testAgentDnsx_whenAnotherAgentReportsANumberedHost_emitsTheOtherNumbersThatResolve(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    """No wordlist holds `fra-app-3`: another agent finds it, and it leads to `fra-app-12`."""
    _fake_dnsx(fp, {"fra-app-3.ostorlab.co", "fra-app-12.ostorlab.co"})
    agent = build_brute_force_agent(1800)
    agent.process(scan_message)
    assert _emitted_hosts(agent_mock) == set()

    agent.process(_domain_message("fra-app-3.ostorlab.co"))

    assert _emitted_hosts(agent_mock) == {"fra-app-12.ostorlab.co"}


def testAgentDnsx_whenParentOfTheReportedHostIsNotInTheScan_triesNoVariant(
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    """The neighbours of a host on a shared domain belong to other owners."""
    brute_forced = _fake_dnsx(fp, {"vm-3.hosting.example", "vm-4.hosting.example"})
    agent = build_brute_force_agent(1800)

    agent.process(_domain_message("vm-3.hosting.example"))

    assert _emitted_hosts(agent_mock) == set()
    assert len(brute_forced) == 1


def testAgentDnsx_whenParentOfTheReportedHostIsOutOfScope_triesNoVariant(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    """The parent was received too, and left out by `scope_domain_regex`."""
    _fake_dnsx(fp, {"app-3.ostorlab.co", "app-4.ostorlab.co"})
    agent = build_brute_force_agent(1800, scope_domain_regex=r"^app-3\.ostorlab\.co$")
    agent.process(scan_message)

    agent.process(_domain_message("app-3.ostorlab.co"))

    assert _emitted_hosts(agent_mock) == set()


def testAgentDnsx_whenParentReceivedWithCapitalsAndTrailingDot_triesTheVariantsOfTheReportedHost(
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    _fake_dnsx(fp, {"fra-app-3.ostorlab.co", "fra-app-12.ostorlab.co"})
    agent = build_brute_force_agent(1800)
    agent.process(_domain_message("Ostorlab.co."))

    agent.process(_domain_message("fra-app-3.ostorlab.co"))

    assert _emitted_hosts(agent_mock) == {"fra-app-12.ostorlab.co"}


def testAgentDnsx_whenMaxSubdomainsIsOne_emitsOneVariantOfTheReportedHost(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    """The reported host was not found by the brute force, so it takes no slot of `max_subdomains`."""
    _fake_dnsx(fp, {"fra-app-3.ostorlab.co", "fra-app-12.ostorlab.co"})
    agent = build_brute_force_agent(1800, max_subdomains=1)
    agent.process(scan_message)

    agent.process(_domain_message("fra-app-3.ostorlab.co"))

    assert _emitted_hosts(agent_mock) == {"fra-app-12.ostorlab.co"}


def testAgentDnsx_whenASiblingSweepFindsAHostAnEarlierSweepReported_emitsItsRecordsOnce(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    """`fra-app-3` and then `fra-app-03` are reported, the sweeps of both find `fra-app-12`."""
    _fake_dnsx(fp, {"fra-app-3.ostorlab.co", "fra-app-12.ostorlab.co"})
    agent = build_brute_force_agent(1800)
    agent.process(scan_message)
    agent.process(_domain_message("fra-app-3.ostorlab.co"))

    agent.process(_domain_message("fra-app-03.ostorlab.co"))

    records = [
        m
        for m in agent_mock
        if m.selector == "v3.asset.domain_name.dns_record"
        and m.data["name"] == "fra-app-12.ostorlab.co"
    ]
    assert len(records) == 1


def testAgentDnsx_whenASiblingSweepFindsAHostAnotherAgentReported_emitsItsRecordsOnce(
    scan_message: message.Message,
    build_brute_force_agent: Callable[..., dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    """`fra-app-3` is reported and processed, then the sweep of `fra-app-7`, which does not resolve, finds it."""
    _fake_dnsx(fp, {"fra-app-3.ostorlab.co"})
    agent = build_brute_force_agent(1800)
    agent.process(scan_message)
    agent.process(_domain_message("fra-app-3.ostorlab.co"))

    agent.process(_domain_message("fra-app-7.ostorlab.co"))

    records = [
        m
        for m in agent_mock
        if m.selector == "v3.asset.domain_name.dns_record"
        and m.data["name"] == "fra-app-3.ostorlab.co"
    ]
    assert len(records) == 1
    assert _emitted_hosts(agent_mock) == set()
