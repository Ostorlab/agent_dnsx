"""Unittests for Dnsx agent."""

import json
import logging
import pathlib
import re
from collections.abc import Callable

import pytest
import pytest_subprocess
from ostorlab.agent.message import message
from ostorlab.testing import agent as agent_testing

from agent import dnsx_agent

# The random names the agent looks up with the hosts of a brute force.
_RANDOM_NAME_PATTERN = re.compile(r"-[0-9a-f]{32}\.")

_BRUTE_FORCE_RATE_FLAGS = " ".join(dnsx_agent._DNSX_BRUTE_FORCE_RATE_FLAGS)

pytestmark = pytest.mark.usefixtures("zone_is_not_wildcard")


def _host_resolve_command(fp: pytest_subprocess.FakeProcess) -> list[object]:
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


def _hosts_file_recorder(
    resolved_files: list[list[str]],
) -> Callable[[pytest_subprocess.fake_popen.FakePopen], None]:
    """A callback appending the hosts of the file passed to a resolve run to `resolved_files`."""

    def _record_hosts(process: pytest_subprocess.fake_popen.FakePopen) -> None:
        hosts_file = pathlib.Path(str(process.args[-1]))
        names = hosts_file.read_text().splitlines()
        resolved_files.append(
            [name for name in names if _RANDOM_NAME_PATTERN.search(name) is None]
        )

    return _record_hosts


def _register_brute_force(
    fp: pytest_subprocess.FakeProcess,
    resolve_stdout: str,
    wordlist: str = "agent/wordlists/100_list.txt",
) -> None:
    """Register the discovery run of a brute force, and the resolve run of the hosts it discovers.

    The discovery prints the hosts of the resolve JSON lines, like dnsx does with `-wd`.
    """
    hosts = [json.loads(line)["host"] for line in resolve_stdout.splitlines()]
    fp.register(
        f"dnsx -silent -a -r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co -w {wordlist} -wd ostorlab.co",
        stdout="\n".join(hosts),
    )
    if len(hosts) > 0:
        fp.register(_host_resolve_command(fp), stdout=resolve_stdout)


def testAgentDnsx_whenDomainNameAssetWithWordlist_runScan(
    scan_message,
    test_agent1,
    agent_mock,
    agent_persist_mock,
    fp,
    register_tls_rpt_lookup,
):
    """Tests running the agent and emitting vulnerabilities."""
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
        stdout='{"host":"www.ostorlab.co","resolver":["1.0.0.1:53","8.8.8.8:53","8.8.4.4:53","1.1.1.1:53"],'
        '"a":["164.90.232.184","3.67.255.218"],'
        '"aaaa":["2a05:d014:275:cb00:ec0d:12e2:df27:aa60","2a03:b0c0:3:d0::d23:4001"],'
        '"cname":["ostorlab-public-website.netlify.com"],"soa":["dns1.p04.nsone.net","hostmaster.nsone.net"],'
        '"has_internal_ips":false,"status_code":"NOERROR","timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )
    _register_brute_force(
        fp,
        '{"host":"www.ostorlab.co","resolver":["1.0.0.1:53","8.8.8.8:53","8.8.4.4:53","1.1.1.1:53"],'
        '"a":["164.90.232.184","3.67.255.218"],'
        '"aaaa":["2a05:d014:275:cb00:ec0d:12e2:df27:aa60","2a03:b0c0:3:d0::d23:4001"],'
        '"cname":["ostorlab-public-website.netlify.com"],"soa":["dns1.p04.nsone.net","hostmaster.nsone.net"],'
        '"has_internal_ips":false,"status_code":"NOERROR","timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )

    register_tls_rpt_lookup()

    test_agent1.start()
    test_agent1.process(scan_message)

    assert len(agent_mock) > 0
    assert agent_mock[0].selector == "v3.asset.domain_name.dns_record"


def testAgentDnsx_whenDomainNameAsset_runScan(
    scan_message,
    test_agent2,
    agent_mock,
    agent_persist_mock,
    fp,
    register_tls_rpt_lookup,
):
    """Tests running the agent and emitting vulnerabilities."""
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
        stdout='{"host":"www.ostorlab.co","resolver":["1.0.0.1:53","8.8.8.8:53","8.8.4.4:53","1.1.1.1:53"],'
        '"a":["164.90.232.184","3.67.255.218"],'
        '"aaaa":["2a05:d014:275:cb00:ec0d:12e2:df27:aa60","2a03:b0c0:3:d0::d23:4001"],'
        '"cname":["ostorlab-public-website.netlify.com"],"soa":["dns1.p04.nsone.net","hostmaster.nsone.net"],'
        '"has_internal_ips":false,"status_code":"NOERROR","timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )
    _register_brute_force(
        fp,
        '{"host":"www.ostorlab.co","resolver":["1.0.0.1:53","8.8.8.8:53","8.8.4.4:53","1.1.1.1:53"],'
        '"a":["164.90.232.184","3.67.255.218"],'
        '"aaaa":["2a05:d014:275:cb00:ec0d:12e2:df27:aa60","2a03:b0c0:3:d0::d23:4001"],'
        '"cname":["ostorlab-public-website.netlify.com"],"soa":["dns1.p04.nsone.net","hostmaster.nsone.net"],'
        '"has_internal_ips":false,"status_code":"NOERROR","timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )

    register_tls_rpt_lookup()

    test_agent2.start()
    test_agent2.process(scan_message)

    assert len(agent_mock) > 0
    assert agent_mock[0].selector == "v3.asset.domain_name.dns_record"


def testAgentDnsx_whenMaxSubDomainsSet_runScan(
    scan_message,
    test_agent3,
    agent_mock,
    agent_persist_mock,
    fp,
    register_tls_rpt_lookup,
):
    """Tests running the agent and emitting vulnerabilities."""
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
        stdout='{"host":"www.ostorlab.co","resolver":["1.0.0.1:53","8.8.8.8:53","8.8.4.4:53","1.1.1.1:53"],'
        '"a":["164.90.232.184","3.67.255.218"],'
        '"aaaa":["2a05:d014:275:cb00:ec0d:12e2:df27:aa60","2a03:b0c0:3:d0::d23:4001"],'
        '"cname":["ostorlab-public-website.netlify.com"],"soa":["dns1.p04.nsone.net","hostmaster.nsone.net"],'
        '"has_internal_ips":false,"status_code":"NOERROR","timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )
    _register_brute_force(
        fp,
        '{"host":"www.ostorlab.co","resolver":["1.0.0.1:53","8.8.8.8:53","8.8.4.4:53","1.1.1.1:53"],'
        '"a":["164.90.232.184","3.67.255.218"],'
        '"aaaa":["2a05:d014:275:cb00:ec0d:12e2:df27:aa60","2a03:b0c0:3:d0::d23:4001"],'
        '"cname":["ostorlab-public-website.netlify.com"],"soa":["dns1.p04.nsone.net","hostmaster.nsone.net"],'
        '"has_internal_ips":false,"status_code":"NOERROR","timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )

    register_tls_rpt_lookup()

    test_agent3.start()
    test_agent3.process(scan_message)

    # 2 capped resolve records, then the 4 records of the brute-forced host www.ostorlab.co and its domain name.
    assert len(agent_mock) == 7
    assert agent_mock[0].selector == "v3.asset.domain_name.dns_record"
    assert [m.data["name"] for m in agent_mock[:2]] == ["ostorlab.co", "ostorlab.co"]
    assert [m.data["name"] for m in agent_mock[2:]] == ["www.ostorlab.co"] * 5
    assert [m.selector for m in agent_mock].count("v3.asset.domain_name") == 1


def testAgentDnsx_withDomainScopeArgAndDomainMessageInScope_runScan(
    scan_message: message.Message,
    dnsx_agent_with_domain_scope_arg: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup,
):
    """Ensure the domain scope argument is enforced, and domains in the scope should be scanned."""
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
        stdout='{"host":"www.ostorlab.co","resolver":["1.0.0.1:53","8.8.8.8:53","8.8.4.4:53","1.1.1.1:53"],'
        '"a":["164.90.232.184","3.67.255.218"],'
        '"aaaa":["2a05:d014:275:cb00:ec0d:12e2:df27:aa60","2a03:b0c0:3:d0::d23:4001"],'
        '"cname":["ostorlab-public-website.netlify.com"],"soa":["dns1.p04.nsone.net","hostmaster.nsone.net"],'
        '"has_internal_ips":false,"status_code":"NOERROR","timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )
    _register_brute_force(
        fp,
        '{"host":"www.ostorlab.co","resolver":["1.0.0.1:53","8.8.8.8:53","8.8.4.4:53","1.1.1.1:53"],'
        '"a":["164.90.232.184","3.67.255.218"],'
        '"aaaa":["2a05:d014:275:cb00:ec0d:12e2:df27:aa60","2a03:b0c0:3:d0::d23:4001"],'
        '"cname":["ostorlab-public-website.netlify.com"],"soa":["dns1.p04.nsone.net","hostmaster.nsone.net"],'
        '"has_internal_ips":false,"status_code":"NOERROR","timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )

    register_tls_rpt_lookup()

    dnsx_agent_with_domain_scope_arg.start()
    dnsx_agent_with_domain_scope_arg.process(scan_message)

    assert len(agent_mock) > 0
    assert agent_mock[0].selector == "v3.asset.domain_name.dns_record"


def testAgentDnsx_withDomainScopeArgAndDomainMessageNotInScope_targetShouldNotBeScanned(
    dnsx_agent_with_domain_scope_arg: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup,
):
    """Ensure the domain scope argument is enforced, and domains not in the scope should not be scanned."""
    del agent_persist_mock
    scan_message = message.Message.from_data(
        "v3.asset.domain_name", data={"name": "www.google.com"}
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
        stdout='{"host":"www.ostorlab.co","resolver":["1.0.0.1:53","8.8.8.8:53","8.8.4.4:53","1.1.1.1:53"],'
        '"a":["164.90.232.184","3.67.255.218"],'
        '"aaaa":["2a05:d014:275:cb00:ec0d:12e2:df27:aa60","2a03:b0c0:3:d0::d23:4001"],'
        '"cname":["ostorlab-public-website.netlify.com"],"soa":["dns1.p04.nsone.net","hostmaster.nsone.net"],'
        '"has_internal_ips":false,"status_code":"NOERROR","timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )
    _register_brute_force(
        fp,
        '{"host":"www.ostorlab.co","resolver":["1.0.0.1:53","8.8.8.8:53","8.8.4.4:53","1.1.1.1:53"],'
        '"a":["164.90.232.184","3.67.255.218"],'
        '"aaaa":["2a05:d014:275:cb00:ec0d:12e2:df27:aa60","2a03:b0c0:3:d0::d23:4001"],'
        '"cname":["ostorlab-public-website.netlify.com"],"soa":["dns1.p04.nsone.net","hostmaster.nsone.net"],'
        '"has_internal_ips":false,"status_code":"NOERROR","timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )

    register_tls_rpt_lookup()

    dnsx_agent_with_domain_scope_arg.start()
    dnsx_agent_with_domain_scope_arg.process(scan_message)

    assert len(agent_mock) == 0


def testAgentDnsx_whenIPv4AssetWithPtrRecord_emitsDomainNameAndDnsRecord(
    ip_v4_message, dnsx_ip_agent, agent_mock, agent_persist_mock, fp
):
    """Tests reverse PTR lookup for an IPv4 asset emits the discovered hostname and its DNS record evidence."""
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
        stdout='{"host":"8.8.8.8","resolver":["1.0.0.1:53","8.8.8.8:53"],'
        '"ptr":["dns.google"],"status_code":"NOERROR",'
        '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )

    dnsx_ip_agent.start()
    dnsx_ip_agent.process(ip_v4_message)

    assert len(agent_mock) == 2
    assert agent_mock[0].selector == "v3.asset.domain_name.dns_record"
    assert agent_mock[0].data["name"] == "8.8.8.8"
    assert agent_mock[0].data["record"] == "ptr"
    assert agent_mock[0].data["values"] == ["dns.google"]
    assert agent_mock[1].selector == "v3.asset.domain_name"
    assert agent_mock[1].data["name"] == "dns.google"


def testAgentDnsx_whenIPv6AssetWithPtrRecord_emitsDomainNameAndDnsRecord(
    ip_v6_message, dnsx_ip_agent, agent_mock, agent_persist_mock, fp
):
    """Tests reverse PTR lookup for an IPv6 asset emits the discovered hostname and its DNS record evidence."""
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
        stdout='{"host":"2001:4860:4860::8888","resolver":["1.0.0.1:53","8.8.8.8:53"],'
        '"ptr":["dns.google"],"status_code":"NOERROR",'
        '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )

    dnsx_ip_agent.start()
    dnsx_ip_agent.process(ip_v6_message)

    assert len(agent_mock) == 2
    assert agent_mock[0].selector == "v3.asset.domain_name.dns_record"
    assert agent_mock[0].data["name"] == "2001:4860:4860::8888"
    assert agent_mock[0].data["record"] == "ptr"
    assert agent_mock[0].data["values"] == ["dns.google"]
    assert agent_mock[1].selector == "v3.asset.domain_name"
    assert agent_mock[1].data["name"] == "dns.google"


def testAgentDnsx_whenIPAssetWithoutPtrRecord_emitsNothing(
    ip_v4_message, dnsx_ip_agent, agent_mock, agent_persist_mock, fp
):
    """Tests an IP with no PTR record is handled gracefully and emits nothing."""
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
        stdout="",
    )

    dnsx_ip_agent.start()
    dnsx_ip_agent.process(ip_v4_message)

    assert len(agent_mock) == 0


def testAgentDnsx_whenIPLookupFails_emitsNothing(
    ip_v4_message, dnsx_ip_agent, agent_mock, agent_persist_mock, fp
):
    """Tests a failing PTR lookup does not crash the agent and emits nothing."""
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
        returncode=1,
        stdout="",
    )

    dnsx_ip_agent.start()
    dnsx_ip_agent.process(ip_v4_message)

    assert len(agent_mock) == 0


def testAgentDnsx_whenIPLookupFails_logsExitCodeAndStderr(
    ip_v4_message: message.Message,
    dnsx_ip_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_ptr_lookup: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A failed PTR lookup logs dnsx's exit code and error, the same as the domain lookups."""
    register_ptr_lookup(returncode=2, stderr="could not read resolvers")
    dnsx_ip_agent.start()

    with caplog.at_level(logging.WARNING):
        dnsx_ip_agent.process(ip_v4_message)

    messages = [r.getMessage() for r in caplog.records]
    assert any(
        "failed for 8.8.8.8 (exit 2)" in text and "could not read resolvers" in text
        for text in messages
    )


def testAgentDnsx_whenSameIPProcessedTwice_processesItOnlyOnce(
    ip_v4_message, dnsx_ip_agent, agent_mock, agent_persist_mock, fp
):
    """Tests the same IP asset is not processed twice."""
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
        stdout='{"host":"8.8.8.8","resolver":["1.0.0.1:53","8.8.8.8:53"],'
        '"ptr":["dns.google"],"status_code":"NOERROR",'
        '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )

    dnsx_ip_agent.start()
    dnsx_ip_agent.process(ip_v4_message)
    dnsx_ip_agent.process(ip_v4_message)

    assert len(agent_mock) == 2


def testAgentDnsx_whenHostnameDiscoveredFromMultipleIPs_emitsHostnameOnce(
    ip_v4_message, ip_v6_message, dnsx_ip_agent, agent_mock, agent_persist_mock, fp
):
    """Tests the same hostname discovered from different IPs is emitted as a domain name only once."""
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
        stdout='{"host":"8.8.8.8","resolver":["1.0.0.1:53","8.8.8.8:53"],'
        '"ptr":["dns.google"],"status_code":"NOERROR",'
        '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
        occurrences=2,
    )

    dnsx_ip_agent.start()
    dnsx_ip_agent.process(ip_v4_message)
    dnsx_ip_agent.process(ip_v6_message)

    assert len(agent_mock) == 3
    domain_name_messages = [
        m for m in agent_mock if m.selector == "v3.asset.domain_name"
    ]
    assert len(domain_name_messages) == 1
    assert domain_name_messages[0].data["name"] == "dns.google"


def testAgentDnsx_whenPtrHostnameEndsWithDot_emitsNormalizedHostname(
    ip_v4_message, dnsx_ip_agent, agent_mock, agent_persist_mock, fp
):
    """Tests the trailing dot of a PTR hostname is stripped before emitting the domain name."""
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
        stdout='{"host":"8.8.8.8","resolver":["1.0.0.1:53","8.8.8.8:53"],'
        '"ptr":["dns.google."],"status_code":"NOERROR",'
        '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )

    dnsx_ip_agent.start()
    dnsx_ip_agent.process(ip_v4_message)

    domain_name_messages = [
        m for m in agent_mock if m.selector == "v3.asset.domain_name"
    ]
    assert len(domain_name_messages) == 1
    assert domain_name_messages[0].data["name"] == "dns.google"


def testAgentDnsx_whenDomainHasSoaRecord_emitsSoaAsPresentationString(
    scan_message: message.Message,
    test_agent2: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup,
):
    """dnsx returns SOA as an object while every other record is a list of strings, so it
    must be rendered before it reaches a repeated string proto field."""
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
        stdout='{"host":"ostorlab.co","soa":[{"name":"ostorlab.co","ns":"dns1.p04.nsone.net.",'
        '"mailbox":"hostmaster.nsone.net.","serial":1,"refresh":43200,"retry":7200,'
        '"expire":1209600,"minttl":3600}],"status_code":"NOERROR"}',
    )

    register_tls_rpt_lookup()

    test_agent2.start()
    test_agent2.process(scan_message)

    soa_messages = [m for m in agent_mock if m.data.get("record") == "soa"]
    assert len(soa_messages) == 1
    assert soa_messages[0].selector == "v3.asset.domain_name.dns_record"
    assert soa_messages[0].data["values"] == [
        "dns1.p04.nsone.net. hostmaster.nsone.net. 1 43200 7200 1209600 3600"
    ]


def testAgentDnsx_whenDomainHasCaaRecord_emitsCaaRecord(
    scan_message: message.Message,
    dnsx_record_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup,
):
    """CAA names the authorities allowed to issue certificates for the domain.

    dnsx returns the record values only, without the flags and tag a zone file carries,
    so an issue entry and an iodef entry are indistinguishable downstream.
    """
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
        stdout='{"host":"github.com","caa":["sectigo.com","globalsign.com",'
        '"letsencrypt.org","digicert.com"],"status_code":"NOERROR"}',
    )

    register_tls_rpt_lookup()

    dnsx_record_agent.start()
    dnsx_record_agent.process(scan_message)

    caa_messages = [m for m in agent_mock if m.data.get("record") == "caa"]
    assert len(caa_messages) == 1
    assert caa_messages[0].selector == "v3.asset.domain_name.dns_record"
    assert caa_messages[0].data["values"] == [
        "sectigo.com",
        "globalsign.com",
        "letsencrypt.org",
        "digicert.com",
    ]


def testAgentDnsx_whenDomainHasNullMx_emitsMxRecordWithRootLabel(
    scan_message: message.Message,
    dnsx_record_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup,
):
    """A null MX (RFC 7505) reaches dnsx as an empty string and is emitted as the root label."""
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
        stdout='{"host":"github.com","mx":[""],"status_code":"NOERROR"}',
    )

    register_tls_rpt_lookup()

    dnsx_record_agent.start()
    dnsx_record_agent.process(scan_message)

    mx_messages = [m for m in agent_mock if m.data.get("record") == "mx"]
    assert len(mx_messages) == 1
    assert mx_messages[0].selector == "v3.asset.domain_name.dns_record"
    assert mx_messages[0].data["values"] == ["."]


def testAgentDnsx_whenDomainHasMx_emitsMxRecordUnchanged(
    scan_message: message.Message,
    dnsx_record_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup,
):
    """A regular MX hostname is emitted exactly as dnsx returned it."""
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
        stdout='{"host":"github.com","mx":["smtp.google.com"],"status_code":"NOERROR"}',
    )

    register_tls_rpt_lookup()

    dnsx_record_agent.start()
    dnsx_record_agent.process(scan_message)

    mx_messages = [m for m in agent_mock if m.data.get("record") == "mx"]
    assert len(mx_messages) == 1
    assert mx_messages[0].selector == "v3.asset.domain_name.dns_record"
    assert mx_messages[0].data["values"] == ["smtp.google.com"]


def testAgentDnsx_whenDomainHasTlsRptRecord_emitsItAgainstTheDomain(
    scan_message: message.Message,
    dnsx_record_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup,
):
    """TLS-RPT is published at _smtp._tls but emitted against the domain itself."""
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
        stdout='{"host":"ostorlab.co","a":["216.150.1.1"],"status_code":"NOERROR"}',
    )
    register_tls_rpt_lookup(
        '{"host":"_smtp._tls.ostorlab.co",'
        '"txt":["v=TLSRPTv1; rua=mailto:tlsrpt@ostorlab.co"],"status_code":"NOERROR"}',
    )

    dnsx_record_agent.start()
    dnsx_record_agent.process(scan_message)

    tls_rpt_messages = [m for m in agent_mock if m.data.get("record") == "tls_rpt"]
    assert len(tls_rpt_messages) == 1
    assert tls_rpt_messages[0].selector == "v3.asset.domain_name.dns_record"
    assert tls_rpt_messages[0].data["name"] == "ostorlab.co"
    assert tls_rpt_messages[0].data["values"] == [
        "v=TLSRPTv1; rua=mailto:tlsrpt@ostorlab.co"
    ]


def testAgentDnsx_whenTlsRptLookupFails_logsExitCodeAndStderr(
    scan_message: message.Message,
    dnsx_record_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_tls_rpt_lookup: Callable[..., None],
    register_domain_resolve: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A failed TLS-RPT lookup reports why it failed and emits no TLS-RPT record."""
    register_domain_resolve()
    register_tls_rpt_lookup(returncode=2, stderr="could not read resolvers")
    dnsx_record_agent.start()

    with caplog.at_level(logging.WARNING):
        dnsx_record_agent.process(scan_message)

    assert [m for m in agent_mock if m.data.get("record") == "tls_rpt"] == []
    assert any(
        "failed for _smtp._tls.ostorlab.co (exit 2): could not read resolvers"
        in r.getMessage()
        for r in caplog.records
    )


def testAgentDnsx_whenDomainHasNoTlsRptRecord_emitsNoTlsRptRecord(
    scan_message: message.Message,
    dnsx_record_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup,
):
    """Most domains publish no TLS-RPT policy, which stays silent rather than emitting."""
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
        stdout='{"host":"ostorlab.co","a":["216.150.1.1"],"status_code":"NOERROR"}',
    )
    register_tls_rpt_lookup()

    dnsx_record_agent.start()
    dnsx_record_agent.process(scan_message)

    assert len([m for m in agent_mock if m.data.get("record") == "tls_rpt"]) == 0
    assert len([m for m in agent_mock if m.data.get("record") == "a"]) == 1


def testAgentDnsx_whenDomainNameAsset_doesNotLogCommandsAtInfoLevel(
    scan_message,
    dnsx_record_agent,
    agent_mock,
    agent_persist_mock,
    fp,
    register_tls_rpt_lookup,
    caplog,
):
    """Tests that dnsx command lines stay at debug level.

    Every resolution logs its full command line, which floods the shared log
    sink during large scans, so it must not be emitted at INFO.
    """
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
        stdout='{"host":"www.ostorlab.co","resolver":["1.0.0.1:53"],'
        '"a":["164.90.232.184"],"status_code":"NOERROR",'
        '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )
    _register_brute_force(
        fp,
        '{"host":"www.ostorlab.co","resolver":["1.0.0.1:53"],'
        '"a":["164.90.232.184"],"status_code":"NOERROR",'
        '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )
    register_tls_rpt_lookup()
    dnsx_record_agent.start()

    with caplog.at_level(logging.DEBUG):
        dnsx_record_agent.process(scan_message)

    command_records = [
        record for record in caplog.records if "running command" in record.getMessage()
    ]
    assert len(command_records) > 0
    assert all(record.levelno == logging.DEBUG for record in command_records)


def testAgentDnsx_whenIPv4Asset_doesNotLogCommandsAtInfoLevel(
    ip_v4_message, dnsx_ip_agent, agent_mock, agent_persist_mock, fp, caplog
):
    """Tests that the reverse PTR lookup command line stays at debug level."""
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
        stdout='{"host":"8.8.8.8","resolver":["1.0.0.1:53"],'
        '"ptr":["dns.google"],"status_code":"NOERROR",'
        '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )
    dnsx_ip_agent.start()

    with caplog.at_level(logging.DEBUG):
        dnsx_ip_agent.process(ip_v4_message)

    command_records = [
        record for record in caplog.records if "running command" in record.getMessage()
    ]
    assert len(command_records) > 0
    assert all(record.levelno == logging.DEBUG for record in command_records)


def testAgentDnsx_whenWordlistConfigured_doesNotLogBruteForceCommandAtInfoLevel(
    scan_message,
    dnsx_record_wordlist_agent,
    agent_mock,
    agent_persist_mock,
    fp,
    register_tls_rpt_lookup,
    caplog,
):
    """Tests that the wordlist brute-force command line stays at debug level."""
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
        stdout='{"host":"www.ostorlab.co","resolver":["1.0.0.1:53"],'
        '"a":["164.90.232.184"],"status_code":"NOERROR",'
        '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )
    _register_brute_force(
        fp,
        '{"host":"www.ostorlab.co","resolver":["1.0.0.1:53"],'
        '"a":["164.90.232.184"],"status_code":"NOERROR",'
        '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    with caplog.at_level(logging.DEBUG):
        dnsx_record_wordlist_agent.process(scan_message)

    brute_force_records = [
        record
        for record in caplog.records
        if "running command" in record.getMessage() and "-w" in record.getMessage()
    ]
    assert len(brute_force_records) > 0
    assert all(record.levelno == logging.DEBUG for record in brute_force_records)


@pytest.mark.parametrize("ip", ["1.1.1.1", "2606:4700:4700::1001"])
def testAgentDnsx_whenDnsRecordNameIsAnIP_skipsTheDomainScan(
    ip: str,
    dnsx_record_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    """PTR evidence carries the IP as its name, which is not a domain to resolve."""
    fp.register([fp.any()], occurrences=2)
    ptr_record = message.Message.from_data(
        "v3.asset.domain_name.dns_record",
        data={"name": ip, "record": "ptr", "values": ["one.one.one.one"]},
    )

    dnsx_record_agent.start()
    dnsx_record_agent.process(ptr_record)

    assert len(fp.calls) == 0
    assert len(agent_mock) == 0


def testAgentDnsx_whenReportMissingPtrAndIPAnswersNxdomain_emitsEmptyPtrAnswer(
    ip_v4_message: message.Message,
    dnsx_ip_agent_reporting_missing_ptr: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_ptr_lookup,
    register_ptr_nxdomain_lookup,
) -> None:
    """An IP without a PTR record is reported as a PTR answer with no hostname."""
    register_ptr_lookup()
    register_ptr_nxdomain_lookup("8.8.8.8 [NXDOMAIN]\n")

    dnsx_ip_agent_reporting_missing_ptr.start()
    dnsx_ip_agent_reporting_missing_ptr.process(ip_v4_message)

    assert len(agent_mock) == 1
    assert agent_mock[0].selector == "v3.asset.domain_name.dns_record"
    assert agent_mock[0].data["name"] == "8.8.8.8"
    assert agent_mock[0].data["record"] == "ptr"
    assert agent_mock[0].data.get("values", []) == []


def testAgentDnsx_whenReportMissingPtrIsOff_emitsNothingForIPWithoutPtrRecord(
    ip_v4_message: message.Message,
    dnsx_ip_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_ptr_lookup,
    register_ptr_nxdomain_lookup,
) -> None:
    """Without the argument, an IP without a PTR record stays silent."""
    register_ptr_lookup()
    register_ptr_nxdomain_lookup("8.8.8.8 [NXDOMAIN]\n")

    dnsx_ip_agent.start()
    dnsx_ip_agent.process(ip_v4_message)

    assert len(agent_mock) == 0
    assert len(fp.calls) == 1


def testAgentDnsx_whenReportMissingPtrAndPtrLookupFails_emitsNothing(
    ip_v4_message: message.Message,
    dnsx_ip_agent_reporting_missing_ptr: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_ptr_lookup,
    register_ptr_nxdomain_lookup,
) -> None:
    """A failed dnsx run is not an answer, so nothing is reported for the IP."""
    register_ptr_lookup(returncode=1)
    register_ptr_nxdomain_lookup("8.8.8.8 [NXDOMAIN]\n")

    dnsx_ip_agent_reporting_missing_ptr.start()
    dnsx_ip_agent_reporting_missing_ptr.process(ip_v4_message)

    assert len(agent_mock) == 0
    assert len(fp.calls) == 1


@pytest.mark.parametrize(
    ("stdout", "returncode"),
    [
        ("", 0),
        ("8.8.8.8 [NXDOMAIN]\n", 1),
    ],
)
def testAgentDnsx_whenReportMissingPtrAndNoNxdomainAnswer_emitsNothing(
    stdout: str,
    returncode: int,
    ip_v4_message: message.Message,
    dnsx_ip_agent_reporting_missing_ptr: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_ptr_lookup,
    register_ptr_nxdomain_lookup,
) -> None:
    """Timeouts and SERVFAIL leave dnsx output empty like a missing PTR, so only NXDOMAIN is reported."""
    register_ptr_lookup()
    register_ptr_nxdomain_lookup(stdout, returncode)

    dnsx_ip_agent_reporting_missing_ptr.start()
    dnsx_ip_agent_reporting_missing_ptr.process(ip_v4_message)

    assert len(agent_mock) == 0


def testAgentDnsx_whenReportMissingPtrAndIPHasPtrRecord_emitsDomainNameAndDnsRecord(
    ip_v4_message: message.Message,
    dnsx_ip_agent_reporting_missing_ptr: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_ptr_lookup,
    register_ptr_nxdomain_lookup,
) -> None:
    """PTR hostnames are emitted as before and no status lookup runs."""
    register_ptr_lookup(
        '{"host":"8.8.8.8","resolver":["1.0.0.1:53","8.8.8.8:53"],'
        '"ptr":["dns.google"],"status_code":"NOERROR",'
        '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}'
    )
    register_ptr_nxdomain_lookup("8.8.8.8 [NXDOMAIN]\n")

    dnsx_ip_agent_reporting_missing_ptr.start()
    dnsx_ip_agent_reporting_missing_ptr.process(ip_v4_message)

    assert len(agent_mock) == 2
    assert agent_mock[0].selector == "v3.asset.domain_name.dns_record"
    assert agent_mock[0].data["name"] == "8.8.8.8"
    assert agent_mock[0].data["record"] == "ptr"
    assert agent_mock[0].data["values"] == ["dns.google"]
    assert agent_mock[1].selector == "v3.asset.domain_name"
    assert agent_mock[1].data["name"] == "dns.google"
    assert len(fp.calls) == 1


def testDnsRecordMessage_whenPtrValuesAreEmpty_reachesReceiversWithoutValues() -> None:
    """An empty repeated field is not on the wire, so receivers read the empty PTR answer without values."""
    selector = "v3.asset.domain_name.dns_record"
    emitted = message.Message.from_data(
        selector, data={"name": "8.8.8.8", "record": "ptr", "values": []}
    )

    received = message.Message.from_raw(selector, emitted.raw)

    assert received.data["name"] == "8.8.8.8"
    assert received.data["record"] == "ptr"
    assert "values" not in received.data


def testAgentDnsx_whenWordlistConfigured_onlyBruteForceCommandCarriesWildcardOption(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """Only the wordlist brute force asks dnsx to filter wildcard answers."""
    brute_force_command = (
        "dnsx -silent -a "
        f"-r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co "
        "-w agent/wordlists/100_list.txt -wd ostorlab.co"
    )
    fp.register(brute_force_command)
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
        ]
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    wildcard_calls = [call for call in fp.calls if "-wd" in call]
    assert fp.call_count(brute_force_command) == 1
    assert len(wildcard_calls) == 1
    assert "-w" in wildcard_calls[0]
    assert len(fp.calls) == 5


def testAgentDnsx_whenNoWordlist_runsNoCommandWithWildcardOption(
    scan_message: message.Message,
    dnsx_record_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
) -> None:
    """Without a wordlist there is no brute force, so no command carries -wd."""
    fp.register([fp.any()], occurrences=3)
    dnsx_record_agent.start()

    dnsx_record_agent.process(scan_message)

    assert len(fp.calls) > 0
    assert all("-wd" not in call for call in fp.calls)


def testAgentDnsx_whenIPAsset_ptrLookupCarriesNoWildcardOption(
    ip_v4_message: message.Message,
    dnsx_ip_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_ptr_lookup: Callable[..., None],
) -> None:
    """The PTR lookup of an IP asset never filters wildcard answers."""
    register_ptr_lookup()
    dnsx_ip_agent.start()

    dnsx_ip_agent.process(ip_v4_message)

    assert len(fp.calls) > 0
    assert all("-wd" not in call for call in fp.calls)


def testAgentDnsx_whenWildcardFilteredBruteForceOutputIsEmpty_emitsNoBruteForceRecord(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """A wildcard domain whose every brute-forced host is filtered out yields no record."""
    _register_brute_force(
        fp,
        "",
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
        stdout="",
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert len(agent_mock) == 0


def testAgentDnsx_whenWildcardFilteredBruteForceKeepsOneHost_emitsOnlyThatHostRecords(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """The one host that survives the wildcard filter is the only one reported."""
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
    _register_brute_force(
        fp,
        '{"host":"admin.ostorlab.co","resolver":["1.0.0.1:53"],'
        '"a":["164.90.232.184"],"cname":["admin.netlify.com"],'
        '"status_code":"NOERROR","timestamp":"2022-04-05T17:25:59.876762366+02:00"}',
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    records = {
        (m.data["record"], tuple(m.data["values"]))
        for m in agent_mock
        if m.selector == "v3.asset.domain_name.dns_record"
    }
    assert records == {
        ("a", ("164.90.232.184",)),
        ("cname", ("admin.netlify.com",)),
    }
    assert [(m.selector, m.data["name"]) for m in agent_mock] == [
        ("v3.asset.domain_name", "admin.ostorlab.co"),
        ("v3.asset.domain_name.dns_record", "admin.ostorlab.co"),
        ("v3.asset.domain_name.dns_record", "admin.ostorlab.co"),
    ]


def testAgentDnsx_whenBruteForceResolvesSubdomain_emitsRecordsAndDomainNameUnderIt(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_tls_rpt_lookup: Callable[..., None],
    register_brute_force_lookup: Callable[..., None],
) -> None:
    """A brute-forced host is the name of its records and is emitted as a domain name."""
    register_brute_force_lookup(
        "ostorlab.co", [{"host": "m31.ostorlab.co.", "a": ["1.1.1.1"]}]
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert [(m.selector, m.data["name"]) for m in agent_mock] == [
        ("v3.asset.domain_name", "m31.ostorlab.co"),
        ("v3.asset.domain_name.dns_record", "m31.ostorlab.co"),
    ]
    assert agent_mock[1].data["record"] == "a"
    assert agent_mock[1].data["values"] == ["1.1.1.1"]


def testAgentDnsx_whenBruteForcedHostComesBackAsDomainName_doesNotScanItAgain(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_tls_rpt_lookup: Callable[..., None],
    register_brute_force_lookup: Callable[..., None],
) -> None:
    """The agent receives the domain names it emits, so a brute-forced host is not resolved or brute-forced again."""
    register_brute_force_lookup(
        "ostorlab.co", [{"host": "m31.ostorlab.co.", "a": ["1.1.1.1"]}]
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()
    dnsx_record_wordlist_agent.process(scan_message)
    emitted = len(agent_mock)

    dnsx_record_wordlist_agent.process(
        message.Message.from_data(
            "v3.asset.domain_name", data={"name": "m31.ostorlab.co"}
        )
    )

    assert len(agent_mock) == emitted


def testAgentDnsx_whenBruteForceHostHasCapitals_emitsLowercasedName(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_tls_rpt_lookup: Callable[..., None],
    register_brute_force_lookup: Callable[..., None],
) -> None:
    """DNS names are case insensitive, so the host is lowercased."""
    register_brute_force_lookup(
        "ostorlab.co", [{"host": "WWW.Ostorlab.co", "a": ["1.1.1.1"]}]
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert [(m.selector, m.data["name"]) for m in agent_mock] == [
        ("v3.asset.domain_name", "www.ostorlab.co"),
        ("v3.asset.domain_name.dns_record", "www.ostorlab.co"),
    ]


def testAgentDnsx_whenQueriedDomainHasCapitalsAndTrailingDot_keepsItsSubdomains(
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> None:
    """The queried domain is normalized like the host, so its subdomains are not dropped."""
    dnsx_record_wordlist_agent._emit_brute_force_results(
        "Ostorlab.co.",
        [
            {"host": "WWW.Ostorlab.co.", "a": ["1.1.1.1"]},
            {"host": "ostorlab.co", "a": ["2.2.2.2"]},
        ],
    )

    assert [(m.selector, m.data["name"]) for m in agent_mock] == [
        ("v3.asset.domain_name", "www.ostorlab.co"),
        ("v3.asset.domain_name.dns_record", "www.ostorlab.co"),
        ("v3.asset.domain_name.dns_record", "ostorlab.co"),
    ]


def testAgentDnsx_whenBruteForceHostFoundTwiceInARun_emitsOneDomainName(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_tls_rpt_lookup: Callable[..., None],
    register_brute_force_lookup: Callable[..., None],
) -> None:
    """A host repeated in the dnsx output is emitted as a domain name once."""
    register_brute_force_lookup(
        "ostorlab.co",
        [
            {"host": "m31.ostorlab.co", "a": ["1.1.1.1"]},
            {"host": "m31.ostorlab.co", "aaaa": ["2606:4700:4700::1111"]},
        ],
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    selectors = [m.selector for m in agent_mock]
    assert selectors.count("v3.asset.domain_name.dns_record") == 2
    assert selectors.count("v3.asset.domain_name") == 1


def testAgentDnsx_whenBruteForceHostFoundFromTwoMessages_emitsOneDomainName(
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_tls_rpt_lookup: Callable[..., None],
    register_brute_force_lookup: Callable[..., None],
) -> None:
    """A host found by the brute force of two messages is emitted as a domain name once per scan."""
    register_brute_force_lookup(
        "ostorlab.co", [{"host": "m31.ostorlab.co", "a": ["1.1.1.1"]}]
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()
    domain_message = message.Message.from_data(
        "v3.asset.domain_name", data={"name": "ostorlab.co"}
    )

    dnsx_record_wordlist_agent.process(domain_message)
    agent_persist_mock.pop(b"agent_dnsx_asset")
    register_brute_force_lookup(
        "ostorlab.co", [{"host": "m31.ostorlab.co", "a": ["1.1.1.1"]}]
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.process(domain_message)

    selectors = [m.selector for m in agent_mock]
    assert selectors.count("v3.asset.domain_name.dns_record") == 2
    assert selectors.count("v3.asset.domain_name") == 1


@pytest.mark.parametrize(
    "result",
    [
        {"host": "ostorlab.co", "a": ["1.1.1.1"]},
        {"host": "Ostorlab.co.", "a": ["1.1.1.1"]},
        {"a": ["1.1.1.1"]},
    ],
)
def testAgentDnsx_whenBruteForceResultIsQueriedDomain_emitsNoDomainName(
    result: dict[str, object],
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_tls_rpt_lookup: Callable[..., None],
    register_brute_force_lookup: Callable[..., None],
) -> None:
    """Records of the queried domain keep its name and are not a discovered domain."""
    register_brute_force_lookup("ostorlab.co", [result])
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert [(m.selector, m.data["name"]) for m in agent_mock] == [
        ("v3.asset.domain_name.dns_record", "ostorlab.co")
    ]


@pytest.mark.parametrize(
    "host", ["evil.test", "notostorlab.co", "ostorlab.co.evil.test"]
)
def testAgentDnsx_whenBruteForceHostIsOutsideQueriedDomain_emitsNothing(
    host: str,
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_tls_rpt_lookup: Callable[..., None],
    register_brute_force_lookup: Callable[..., None],
) -> None:
    """A host that is not the queried domain or one of its subdomains is untrusted and dropped."""
    register_brute_force_lookup("ostorlab.co", [{"host": host, "a": ["1.1.1.1"]}])
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert len(agent_mock) == 0


def testAgentDnsx_whenMaxSubdomainsIsOne_emitsOnlyOneBruteForcedHost(
    scan_message: message.Message,
    build_max_subdomains_agent: Callable[[int], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_tls_rpt_lookup: Callable[..., None],
    register_brute_force_lookup: Callable[..., None],
) -> None:
    """The cap counts distinct hosts, the first one keeps all its records and later hosts are dropped."""
    register_brute_force_lookup(
        "ostorlab.co",
        [
            {
                "host": "a.ostorlab.co",
                "a": ["1.1.1.1"],
                "aaaa": ["2606:4700:4700::1111"],
            },
            {"host": "b.ostorlab.co", "a": ["1.1.1.2"]},
        ],
    )
    register_tls_rpt_lookup()
    agent = build_max_subdomains_agent(1)
    agent.start()

    agent.process(scan_message)

    assert [(m.selector, m.data["name"]) for m in agent_mock] == [
        ("v3.asset.domain_name", "a.ostorlab.co"),
        ("v3.asset.domain_name.dns_record", "a.ostorlab.co"),
        ("v3.asset.domain_name.dns_record", "a.ostorlab.co"),
    ]


def testAgentDnsx_whenMaxSubdomainsIsTwo_queriedDomainDoesNotCountTowardTheCap(
    scan_message: message.Message,
    build_max_subdomains_agent: Callable[[int], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    register_tls_rpt_lookup: Callable[..., None],
    register_brute_force_lookup: Callable[..., None],
) -> None:
    """Three subdomain hosts and the queried domain yield exactly two announced hosts."""
    register_brute_force_lookup(
        "ostorlab.co",
        [
            {"host": "ostorlab.co", "a": ["1.1.1.1"]},
            {"host": "a.ostorlab.co", "a": ["1.1.1.2"]},
            {"host": "b.ostorlab.co", "a": ["1.1.1.3"]},
            {"host": "c.ostorlab.co", "a": ["1.1.1.4"]},
            {"host": "a.ostorlab.co", "aaaa": ["2606:4700:4700::1111"]},
        ],
    )
    register_tls_rpt_lookup()
    agent = build_max_subdomains_agent(2)
    agent.start()

    agent.process(scan_message)

    announced = [
        m.data["name"] for m in agent_mock if m.selector == "v3.asset.domain_name"
    ]
    assert announced == ["a.ostorlab.co", "b.ostorlab.co"]
    assert [
        m.data["name"] for m in agent_mock if m.selector.endswith("dns_record")
    ] == [
        "ostorlab.co",
        "a.ostorlab.co",
        "b.ostorlab.co",
        "a.ostorlab.co",
    ]


def testAgentDnsx_whenResolveAnswersForOtherHost_keepsQueriedDomainName(
    scan_message: message.Message,
    dnsx_record_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """The resolve path is unchanged: records stay under the queried domain."""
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
        stdout='{"host":"www.ostorlab.co","a":["1.1.1.1"]}',
    )
    register_tls_rpt_lookup()
    dnsx_record_agent.start()

    dnsx_record_agent.process(scan_message)

    assert [(m.selector, m.data["name"]) for m in agent_mock] == [
        ("v3.asset.domain_name.dns_record", "ostorlab.co")
    ]


_RESOLVE_COMMAND_STDOUT = (
    '{"host":"ostorlab.co","resolver":["1.0.0.1:53"],"a":["164.90.232.184"],'
    '"status_code":"NOERROR","timestamp":"2022-04-05T17:25:59.876762366+02:00"}'
)
_BRUTE_FORCE_COMMAND_STDOUT = (
    '{"host":"www.ostorlab.co","resolver":["1.0.0.1:53"],'
    '"cname":["ostorlab-public-website.netlify.com"],"status_code":"NOERROR",'
    '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}'
)
_TLS_RPT_STDOUT = (
    '{"host":"_smtp._tls.ostorlab.co","resolver":["1.0.0.1:53"],'
    '"txt":["v=TLSRPTv1; rua=mailto:tls@ostorlab.co"],"status_code":"NOERROR",'
    '"timestamp":"2022-04-05T17:25:59.876762366+02:00"}'
)


def _register_wordlist_commands(
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[[str], None],
    wordlist: str,
) -> None:
    """Register the resolution, TLS-RPT and brute force dnsx commands of a wordlist scan."""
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
        stdout=_RESOLVE_COMMAND_STDOUT,
    )
    register_tls_rpt_lookup(_TLS_RPT_STDOUT)
    _register_brute_force(fp, _BRUTE_FORCE_COMMAND_STDOUT, wordlist)


@pytest.mark.parametrize("content", ["", "\n", "  \n\t\n"])
def testAgentDnsx_whenWordlistFileIsEmpty_skipsBruteForceAndLogsError(
    content: str,
    scan_message: message.Message,
    dnsx_wordlist_agent_factory: Callable[[str], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: agent_testing.Storage,
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[[str], None],
    tmp_path: pathlib.Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Tests that an empty wordlist file skips the brute force and logs the path at error level."""
    wordlist = tmp_path / "empty.txt"
    wordlist.write_text(content)
    _register_wordlist_commands(fp, register_tls_rpt_lookup, str(wordlist))
    agent = dnsx_wordlist_agent_factory(str(wordlist))
    agent.start()

    with caplog.at_level(logging.INFO):
        agent.process(scan_message)

    brute_force_command = (
        "dnsx -silent -a "
        f"-r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co -w {wordlist} -wd ostorlab.co"
    )
    error_records = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert fp.call_count(brute_force_command) == 0
    assert len(error_records) == 1
    assert str(wordlist) in error_records[0].getMessage()
    assert len([m for m in agent_mock if m.data.get("record") == "a"]) == 1
    assert len([m for m in agent_mock if m.data.get("record") == "tls_rpt"]) == 1
    assert len([m for m in agent_mock if m.data.get("record") == "cname"]) == 0


def testAgentDnsx_whenWordlistFileIsMissing_skipsBruteForceAndLogsError(
    scan_message: message.Message,
    dnsx_wordlist_agent_factory: Callable[[str], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: agent_testing.Storage,
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[[str], None],
    tmp_path: pathlib.Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Tests that a missing wordlist file skips the brute force and logs the path at error level."""
    wordlist = tmp_path / "missing.txt"
    _register_wordlist_commands(fp, register_tls_rpt_lookup, str(wordlist))
    agent = dnsx_wordlist_agent_factory(str(wordlist))
    agent.start()

    with caplog.at_level(logging.INFO):
        agent.process(scan_message)

    brute_force_command = (
        "dnsx -silent -a "
        f"-r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co -w {wordlist} -wd ostorlab.co"
    )
    error_records = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert fp.call_count(brute_force_command) == 0
    assert len(error_records) == 1
    assert str(wordlist) in error_records[0].getMessage()
    assert len([m for m in agent_mock if m.data.get("record") == "a"]) == 1
    assert len([m for m in agent_mock if m.data.get("record") == "tls_rpt"]) == 1
    assert len([m for m in agent_mock if m.data.get("record") == "cname"]) == 0


def testAgentDnsx_whenWordlistFileCannotBeRead_skipsBruteForceAndLogsError(
    scan_message: message.Message,
    dnsx_wordlist_agent_factory: Callable[[str], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: agent_testing.Storage,
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[[str], None],
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Tests that a wordlist that cannot be read skips the brute force instead of crashing."""
    wordlist = tmp_path / "unreadable.txt"
    wordlist.write_text("www\n")
    _register_wordlist_commands(fp, register_tls_rpt_lookup, str(wordlist))
    agent = dnsx_wordlist_agent_factory(str(wordlist))
    agent.start()

    def _denied(*args: object, **kwargs: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(pathlib.Path, "is_file", lambda self: True)
    monkeypatch.setattr(pathlib.Path, "open", _denied)

    with caplog.at_level(logging.INFO):
        agent.process(scan_message)

    brute_force_command = (
        "dnsx -silent -a "
        f"-r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co -w {wordlist} -wd ostorlab.co"
    )
    error_records = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert fp.call_count(brute_force_command) == 0
    assert len(error_records) == 1
    assert str(wordlist) in error_records[0].getMessage()
    assert len([m for m in agent_mock if m.data.get("record") == "a"]) == 1


def testAgentDnsx_whenWordlistIsUnusable_logsItOnceForSeveralDomains(
    scan_message: message.Message,
    dnsx_wordlist_agent_factory: Callable[[str], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: agent_testing.Storage,
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[[str], None],
    tmp_path: pathlib.Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Tests that the wordlist is checked and logged once per agent, not once per domain."""
    wordlist = tmp_path / "missing.txt"
    _register_wordlist_commands(fp, register_tls_rpt_lookup, str(wordlist))
    _register_wordlist_commands(fp, register_tls_rpt_lookup, str(wordlist))
    agent = dnsx_wordlist_agent_factory(str(wordlist))
    agent.start()
    other_domain = message.Message.from_data(
        "v3.asset.domain_name", data={"name": "example.com"}
    )

    with caplog.at_level(logging.INFO):
        agent.process(scan_message)
        agent.process(other_domain)

    error_records = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(error_records) == 1
    assert str(wordlist) in error_records[0].getMessage()


def testAgentDnsx_whenWordlistFileHasEntries_runsBruteForce(
    scan_message: message.Message,
    dnsx_wordlist_agent_factory: Callable[[str], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: agent_testing.Storage,
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[[str], None],
    tmp_path: pathlib.Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Tests that a non-empty wordlist file runs the brute force once and logs no error."""
    wordlist = tmp_path / "entries.txt"
    wordlist.write_text("www\nmail\n")
    _register_wordlist_commands(fp, register_tls_rpt_lookup, str(wordlist))
    agent = dnsx_wordlist_agent_factory(str(wordlist))
    agent.start()

    with caplog.at_level(logging.INFO):
        agent.process(scan_message)

    brute_force_command = (
        "dnsx -silent -a "
        f"-r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co -w {wordlist} -wd ostorlab.co"
    )
    assert fp.call_count(brute_force_command) == 1
    assert len([r for r in caplog.records if r.levelno == logging.ERROR]) == 0
    assert len([m for m in agent_mock if m.data.get("record") == "a"]) == 1
    assert len([m for m in agent_mock if m.data.get("record") == "tls_rpt"]) == 1
    assert len([m for m in agent_mock if m.data.get("record") == "cname"]) == 1


def testAgentDnsx_whenBruteForceDiscoversHosts_emitsRecordsAndDomainNameForEachHost(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """The hosts printed by the discovery are resolved and emitted under their own names."""
    fp.register(
        _host_resolve_command(fp),
        stdout="",
    )
    _register_brute_force(
        fp,
        '{"host":"m29.ostorlab.co","a":["1.1.1.1"]}\n{"host":"m30.ostorlab.co","a":["2.2.2.2"]}',
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert sorted(
        (m.selector, m.data["name"])
        for m in agent_mock
        if m.selector == "v3.asset.domain_name"
    ) == [
        ("v3.asset.domain_name", "m29.ostorlab.co"),
        ("v3.asset.domain_name", "m30.ostorlab.co"),
    ]
    assert sorted(
        (m.data["name"], m.data["values"][0])
        for m in agent_mock
        if m.selector == "v3.asset.domain_name.dns_record"
    ) == [("m29.ostorlab.co", "1.1.1.1"), ("m30.ostorlab.co", "2.2.2.2")]


def testAgentDnsx_whenWordlistConfigured_discoveryKeepsWildcardFilterWithoutJson(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """The brute force runs one discovery command with the wordlist and `-wd`, and no `-json`."""
    fp.register([fp.any()], occurrences=3)
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    discovery_calls = [call for call in fp.calls if "-w" in call]
    assert len(discovery_calls) == 1
    assert "-json" not in discovery_calls[0]
    assert "-resp" not in discovery_calls[0]
    assert discovery_calls[0][discovery_calls[0].index("-wd") + 1] == "ostorlab.co"
    assert discovery_calls[0][discovery_calls[0].index("-d") + 1] == "ostorlab.co"
    assert (
        discovery_calls[0][discovery_calls[0].index("-w") + 1]
        == "agent/wordlists/100_list.txt"
    )


def testAgentDnsx_whenWordlistConfigured_discoveryCapsRateAndQueryWait(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """The discovery runs 100 threads capped at 400 names per second, two attempts of 2 seconds per name."""
    fp.register([fp.any()], occurrences=3)
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    discovery_calls = [call for call in fp.calls if "-w" in call]
    assert len(discovery_calls) == 1
    flags = discovery_calls[0]
    assert flags[flags.index("-t") + 1] == "100"
    assert flags[flags.index("-rl") + 1] == "400"
    assert flags[flags.index("-retry") + 1] == "2"
    assert flags[flags.index("-timeout") + 1] == "2s"


def testAgentDnsx_whenDomainScanned_queriesCloudflareAndGoogleResolversOnly(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """Every dnsx run leaves out Quad9, which drops or refuses bulk queries."""
    fp.register([fp.any()], occurrences=3)
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    resolvers = {call[list(call).index("-r") + 1] for call in fp.calls}
    assert resolvers == {"1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4"}


def testAgentDnsx_whenDiscoveryOutputIsBlank_runsNoHostResolveAndWarns(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Blank discovery lines are no host: only the domain resolve, TLS-RPT and discovery run, and a warning is logged."""
    fp.register(
        _host_resolve_command(fp),
        stdout="",
    )
    fp.register(
        f"dnsx -silent -a -r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co "
        "-w agent/wordlists/100_list.txt -wd ostorlab.co",
        stdout="\n  \n\n",
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    with caplog.at_level(logging.WARNING):
        dnsx_record_wordlist_agent.process(scan_message)

    assert len(fp.calls) == 5
    assert len(agent_mock) == 0
    assert "no host discovered for domain ostorlab.co" in caplog.text


def _register_empty_first_resolve(fp: pytest_subprocess.FakeProcess) -> None:
    """Register the first resolve of the queried domain, returning nothing."""
    fp.register(
        _host_resolve_command(fp),
        stdout="",
    )


def testAgentDnsx_whenBruteForceDiscoveryFails_logsExitCodeAndStderr(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A failed discovery run logs dnsx's exit code and error, not an empty result."""
    _register_empty_first_resolve(fp)
    fp.register(
        f"dnsx -silent -a -r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co "
        "-w agent/wordlists/100_list.txt -wd ostorlab.co",
        returncode=1,
        stderr="flag provided but not defined",
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    with caplog.at_level(logging.WARNING):
        dnsx_record_wordlist_agent.process(scan_message)

    messages = [r.getMessage() for r in caplog.records]
    assert any(
        "exit 1" in text and "flag provided but not defined" in text
        for text in messages
    )


def testAgentDnsx_whenBruteForcedHostsResolveToNothing_logsTheirCountNotTheirNames(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An empty resolve of the discovered hosts logs how many there were, not every name."""
    hosts = [f"h{index}.ostorlab.co" for index in range(50)]
    _register_empty_first_resolve(fp)
    fp.register(
        f"dnsx -silent -a -r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co "
        "-w agent/wordlists/100_list.txt -wd ostorlab.co",
        stdout="\n".join(hosts),
    )
    _register_empty_first_resolve(fp)
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    with caplog.at_level(logging.WARNING):
        dnsx_record_wordlist_agent.process(scan_message)

    messages = [r.getMessage() for r in caplog.records]
    assert any("50" in text and "ostorlab.co" in text for text in messages)
    assert all("h49.ostorlab.co" not in text for text in messages)


def testAgentDnsx_whenHostResolveFails_logsExitCodeAndStderr(
    scan_message: message.Message,
    dnsx_record_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A failed resolve run logs dnsx's exit code and error, not an empty result."""
    fp.register(
        _host_resolve_command(fp), returncode=2, stderr="could not read resolvers"
    )
    register_tls_rpt_lookup()
    dnsx_record_agent.start()

    with caplog.at_level(logging.WARNING):
        dnsx_record_agent.process(scan_message)

    messages = [r.getMessage() for r in caplog.records]
    assert any(
        "exit 2" in text and "could not read resolvers" in text for text in messages
    )
    assert all("no result" not in text for text in messages)


def testAgentDnsx_whenMaxSubdomainsIsSet_resolvesOnlyTheCappedDiscoveredHosts(
    scan_message: message.Message,
    build_max_subdomains_agent: Callable[[int], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """Hosts past the cap are never emitted, so they are not resolved either."""
    resolved_files: list[list[str]] = []

    fp.register(_host_resolve_command(fp), stdout="")
    fp.register(
        f"dnsx -silent -a -r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co "
        "-w agent/wordlists/100_list.txt -wd ostorlab.co",
        stdout="a.ostorlab.co\nb.ostorlab.co\na.ostorlab.co\nc.ostorlab.co\nd.ostorlab.co",
    )
    fp.register(
        _host_resolve_command(fp),
        stdout='{"host":"a.ostorlab.co","a":["1.1.1.1"]}\n'
        '{"host":"b.ostorlab.co","a":["1.1.1.2"]}',
        callback=_hosts_file_recorder(resolved_files),
    )
    register_tls_rpt_lookup()
    agent = build_max_subdomains_agent(2)
    agent.start()

    agent.process(scan_message)

    assert resolved_files == [["a.ostorlab.co", "b.ostorlab.co"]]


def testAgentDnsx_whenDiscoveryReturnsCaseAndDotVariants_resolvesEachHostOnce(
    scan_message: message.Message,
    dnsx_record_wordlist_agent: dnsx_agent.DnsxAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """Hosts that only differ by case or a trailing dot are written once to the resolve file."""
    resolved_files: list[list[str]] = []

    fp.register(_host_resolve_command(fp), stdout="")
    fp.register(
        f"dnsx -silent -a -r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co "
        "-w agent/wordlists/100_list.txt -wd ostorlab.co",
        stdout="WWW.ostorlab.co\nwww.ostorlab.co\nwww.ostorlab.co.\napi.ostorlab.co",
    )
    fp.register(
        _host_resolve_command(fp),
        stdout="",
        callback=_hosts_file_recorder(resolved_files),
    )
    register_tls_rpt_lookup()
    dnsx_record_wordlist_agent.start()

    dnsx_record_wordlist_agent.process(scan_message)

    assert resolved_files == [["www.ostorlab.co", "api.ostorlab.co"]]


def testAgentDnsx_whenDiscoveryPrintsHostOutsideDomain_doesNotResolveOrCountIt(
    scan_message: message.Message,
    build_max_subdomains_agent: Callable[[int], dnsx_agent.DnsxAgent],
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    fp: pytest_subprocess.FakeProcess,
    register_tls_rpt_lookup: Callable[..., None],
) -> None:
    """A stray line outside the queried domain takes no cap slot and is not resolved."""
    resolved_files: list[list[str]] = []

    fp.register(_host_resolve_command(fp), stdout="")
    fp.register(
        f"dnsx -silent -a -r {dnsx_agent._DNSX_RESOLVERS} {_BRUTE_FORCE_RATE_FLAGS} -d ostorlab.co "
        "-w agent/wordlists/100_list.txt -wd ostorlab.co",
        stdout="evil.example.com\nnotostorlab.co\na.ostorlab.co",
    )
    fp.register(
        _host_resolve_command(fp),
        stdout="",
        callback=_hosts_file_recorder(resolved_files),
    )
    register_tls_rpt_lookup()
    agent = build_max_subdomains_agent(1)
    agent.start()

    agent.process(scan_message)

    assert resolved_files == [["a.ostorlab.co"]]
