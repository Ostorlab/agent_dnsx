"""Pytest fixture for the Dnsx agent."""

import itertools
import json
import pathlib
from collections.abc import Callable

import pytest
import pytest_subprocess
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message
from ostorlab.runtimes import definitions as runtime_definitions
from ostorlab.utils import definitions as utils_definitions

from agent import dnsx_agent

_RECORD_AGENT_PORTS = itertools.count(5310)


@pytest.fixture
def scan_message():
    """Creates a dummy message of type v3.asset.domain_name to be used by the agent for testing purposes."""
    selector = "v3.asset.domain_name"
    msg_data = {
        "name": "ostorlab.co",
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def ip_v4_message():
    """Creates a dummy message of type v3.asset.ip.v4 to be used by the agent for testing purposes."""
    selector = "v3.asset.ip.v4"
    msg_data = {
        "host": "8.8.8.8",
        "version": 4,
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def ip_v6_message():
    """Creates a dummy message of type v3.asset.ip.v6 to be used by the agent for testing purposes."""
    selector = "v3.asset.ip.v6"
    msg_data = {
        "host": "2001:4860:4860::8888",
        "version": 6,
    }
    return message.Message.from_data(selector, data=msg_data)


@pytest.fixture
def test_agent1(agent_mock: list[message.Message]):
    del agent_mock
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/dnsx",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            args=[
                utils_definitions.Arg(
                    name="wordlist",
                    type="string",
                    value=json.dumps("agent/wordlists/100_list.txt").encode(),
                ),
            ],
            healthcheck_port=5301,
        )
        return dnsx_agent.DnsxAgent(definition, settings)


@pytest.fixture
def test_agent2(agent_mock: list[message.Message]):
    del agent_mock
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/dnsx",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            args=[],
            healthcheck_port=5302,
        )
        return dnsx_agent.DnsxAgent(definition, settings)


@pytest.fixture
def test_agent3(agent_mock: list[message.Message]):
    del agent_mock
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/dnsx",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            args=[
                utils_definitions.Arg(
                    name="wordlist",
                    type="string",
                    value=json.dumps("agent/wordlists/100_list.txt").encode(),
                ),
                utils_definitions.Arg(
                    name="max_subdomains", type="int", value=json.dumps(1).encode()
                ),
            ],
            healthcheck_port=5303,
        )
        return dnsx_agent.DnsxAgent(definition, settings)


@pytest.fixture
def dnsx_ip_agent(agent_mock: list[message.Message]):
    """DNSX Agent fixture without arguments for testing IP reverse PTR lookups."""
    del agent_mock
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/dnsx",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            args=[],
            healthcheck_port=5304,
        )
        return dnsx_agent.DnsxAgent(definition, settings)


@pytest.fixture
def dnsx_ip_agent_reporting_missing_ptr(
    agent_mock: list[message.Message],
) -> dnsx_agent.DnsxAgent:
    """DNSX Agent fixture reporting IPs without a PTR record as an empty PTR answer."""
    del agent_mock
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/dnsx",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            args=[
                utils_definitions.Arg(
                    name="report_missing_ptr",
                    type="boolean",
                    value=json.dumps(True).encode(),
                ),
            ],
            healthcheck_port=next(_RECORD_AGENT_PORTS),
        )
        return dnsx_agent.DnsxAgent(definition, settings)


@pytest.fixture
def register_ptr_lookup(fp: pytest_subprocess.FakeProcess):
    """Register the reverse PTR lookup the agent runs for an IP asset."""

    def _register(stdout: str = "", returncode: int = 0, stderr: str = "") -> None:
        fp.register(
            [
                "dnsx",
                "-silent",
                "-ptr",
                "-resp",
                "-json",
                "-r",
                dnsx_agent._DNSX_RESOLVERS,
                "-l",
                fp.any(max=1),
            ],
            stdout=stdout,
            returncode=returncode,
            stderr=stderr,
        )

    return _register


@pytest.fixture
def register_ptr_nxdomain_lookup(fp: pytest_subprocess.FakeProcess):
    """Register the PTR status lookup the agent runs for an IP without a PTR value."""

    def _register(stdout: str = "", returncode: int = 0) -> None:
        fp.register(
            [
                "dnsx",
                "-silent",
                "-ptr",
                "-rcode",
                "nxdomain",
                "-r",
                dnsx_agent._DNSX_RESOLVERS,
                "-l",
                fp.any(max=1),
            ],
            stdout=stdout,
            returncode=returncode,
        )

    return _register


@pytest.fixture
def dnsx_agent_with_domain_scope_arg(agent_mock: list[message.Message]):
    """DNSX Agent fixture with domain scope argument for testing purposes."""
    del agent_mock
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/dnsx",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            args=[
                utils_definitions.Arg(
                    name="scope_domain_regex",
                    type="string",
                    value=json.dumps(".*ostorlab.co").encode(),
                ),
            ],
            healthcheck_port=5301,
        )
        return dnsx_agent.DnsxAgent(definition, settings)


@pytest.fixture
def dnsx_record_agent(
    agent_mock: list[message.Message],
) -> dnsx_agent.DnsxAgent:
    """DNSX Agent fixture without arguments, on a healthcheck port unique to each build."""
    del agent_mock
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/dnsx",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            args=[],
            healthcheck_port=next(_RECORD_AGENT_PORTS),
        )
        return dnsx_agent.DnsxAgent(definition, settings)


@pytest.fixture
def dnsx_record_wordlist_agent(
    agent_mock: list[message.Message],
) -> dnsx_agent.DnsxAgent:
    """DNSX Agent fixture with a wordlist, on a healthcheck port unique to each build."""
    del agent_mock
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/dnsx",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            args=[
                utils_definitions.Arg(
                    name="wordlist",
                    type="string",
                    value=json.dumps("agent/wordlists/100_list.txt").encode(),
                ),
            ],
            healthcheck_port=next(_RECORD_AGENT_PORTS),
        )
        return dnsx_agent.DnsxAgent(definition, settings)


@pytest.fixture
def dnsx_wordlist_agent_factory(
    agent_mock: list[message.Message],
) -> Callable[[str], dnsx_agent.DnsxAgent]:
    """Factory building a DNSX Agent for a wordlist path, on a healthcheck port unique to each build."""
    del agent_mock

    def _build(wordlist: str) -> dnsx_agent.DnsxAgent:
        with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
            definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
            settings = runtime_definitions.AgentSettings(
                key="agent/ostorlab/dnsx",
                bus_url="NA",
                bus_exchange_topic="NA",
                redis_url="redis://redis",
                args=[
                    utils_definitions.Arg(
                        name="wordlist",
                        type="string",
                        value=json.dumps(wordlist).encode(),
                    ),
                ],
                healthcheck_port=next(_RECORD_AGENT_PORTS),
            )
            return dnsx_agent.DnsxAgent(definition, settings)

    return _build


@pytest.fixture
def register_tls_rpt_lookup(fp: pytest_subprocess.FakeProcess):
    """Register the TLS-RPT lookup the agent runs for every in scope domain."""

    def _register(stdout: str = "", returncode: int = 0, stderr: str = "") -> None:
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
            stdout=stdout,
            returncode=returncode,
            stderr=stderr,
        )

    return _register


@pytest.fixture
def register_domain_resolve(fp: pytest_subprocess.FakeProcess):
    """Register the record lookup the agent runs on a file of hosts."""

    def _register(
        stdout: str = "", callback: Callable[..., None] | None = None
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
            stdout=stdout,
            callback=callback,
        )

    return _register


@pytest.fixture
def register_wildcard_probe(fp: pytest_subprocess.FakeProcess):
    """Register the two random name probes the agent runs before a brute force."""

    def _register(
        stdout: str = "",
        returncode: int = 0,
        stderr: str = "",
        callback: Callable[..., None] | None = None,
        occurrences: int = 2,
    ) -> list[str | pytest_subprocess.utils.Any]:
        command = [
            "dnsx",
            "-silent",
            "-a",
            "-resp",
            "-json",
            "-r",
            dnsx_agent._DNSX_RESOLVERS,
            "-l",
            fp.any(max=1),
        ]
        fp.register(
            command,
            stdout=stdout,
            returncode=returncode,
            stderr=stderr,
            callback=callback,
            occurrences=occurrences,
        )
        return command

    return _register


@pytest.fixture
def register_random_names_lookup(fp: pytest_subprocess.FakeProcess):
    """Register the lookup of random names the agent runs after a brute force that finds hosts."""

    def _register(
        stdout: str = "",
        returncode: int = 0,
        stderr: str = "",
        callback: Callable[..., None] | None = None,
        occurrences: int = 1,
    ) -> list[str | pytest_subprocess.utils.Any]:
        command = [
            "dnsx",
            "-silent",
            "-a",
            "-aaaa",
            "-resp",
            "-json",
            "-r",
            dnsx_agent._DNSX_RESOLVERS,
            *dnsx_agent._DNSX_BRUTE_FORCE_RATE_FLAGS,
            "-l",
            fp.any(max=1),
        ]
        fp.register(
            command,
            stdout=stdout,
            returncode=returncode,
            stderr=stderr,
            callback=callback,
            occurrences=occurrences,
        )
        return command

    return _register


@pytest.fixture
def zone_is_not_wildcard(
    register_wildcard_probe: Callable[..., None],
    register_random_names_lookup: Callable[..., None],
) -> None:
    """Make the random names asked before and after every brute force of the test answer nothing."""
    register_wildcard_probe(occurrences=10)
    register_random_names_lookup(occurrences=10)


@pytest.fixture
def build_max_subdomains_agent(
    agent_mock: list[message.Message],
) -> Callable[[int], dnsx_agent.DnsxAgent]:
    """Builder of DNSX Agents with a wordlist and a cap on subdomains, each on its own healthcheck port."""
    del agent_mock

    def _build(max_subdomains: int) -> dnsx_agent.DnsxAgent:
        with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
            definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
            settings = runtime_definitions.AgentSettings(
                key="agent/ostorlab/dnsx",
                bus_url="NA",
                bus_exchange_topic="NA",
                redis_url="redis://redis",
                args=[
                    utils_definitions.Arg(
                        name="wordlist",
                        type="string",
                        value=json.dumps("agent/wordlists/100_list.txt").encode(),
                    ),
                    utils_definitions.Arg(
                        name="max_subdomains",
                        type="int",
                        value=json.dumps(max_subdomains).encode(),
                    ),
                ],
                healthcheck_port=next(_RECORD_AGENT_PORTS),
            )
            return dnsx_agent.DnsxAgent(definition, settings)

    return _build


@pytest.fixture
def register_brute_force_lookup(fp: pytest_subprocess.FakeProcess):
    """Register the resolve, discovery and host resolve runs of a domain, the first resolve returning nothing."""

    def _register(domain: str, results: list[dict[str, object]]) -> None:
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
        fp.register(
            [
                "dnsx",
                "-silent",
                "-a",
                "-r",
                dnsx_agent._DNSX_RESOLVERS,
                *dnsx_agent._DNSX_BRUTE_FORCE_RATE_FLAGS,
                "-d",
                domain,
                "-w",
                fp.any(max=1),
                "-wd",
                domain,
            ],
            stdout="\n".join(str(result.get("host", domain)) for result in results),
        )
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
            stdout="\n".join(json.dumps(result) for result in results),
        )

    return _register


@pytest.fixture
def build_brute_force_agent(
    agent_mock: list[message.Message],
) -> Callable[..., dnsx_agent.DnsxAgent]:
    """Builder of DNSX Agents with the 100 words list, a brute force budget and an optional cap on subdomains."""
    del agent_mock

    def _build(
        brute_force_timeout: float, max_subdomains: int | None = None
    ) -> dnsx_agent.DnsxAgent:
        args = [
            utils_definitions.Arg(
                name="wordlist",
                type="string",
                value=json.dumps("agent/wordlists/100_list.txt").encode(),
            ),
            utils_definitions.Arg(
                name="brute_force_timeout",
                type="number",
                value=json.dumps(brute_force_timeout).encode(),
            ),
        ]
        if max_subdomains is not None:
            args.append(
                utils_definitions.Arg(
                    name="max_subdomains",
                    type="int",
                    value=json.dumps(max_subdomains).encode(),
                )
            )
        with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
            definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
            settings = runtime_definitions.AgentSettings(
                key="agent/ostorlab/dnsx",
                bus_url="NA",
                bus_exchange_topic="NA",
                redis_url="redis://redis",
                args=args,
                healthcheck_port=next(_RECORD_AGENT_PORTS),
            )
            return dnsx_agent.DnsxAgent(definition, settings)

    return _build
