"""Dnsx Agent implementation"""

import ipaddress
import json
import logging
import pathlib
import re
import subprocess
import tempfile
import uuid
from collections.abc import Callable
from typing import Any

from ostorlab.agent import agent
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message as m
from ostorlab.agent.mixins import agent_persist_mixin as persist_mixin
from ostorlab.runtimes import definitions as runtime_definitions
from rich import logging as rich_logging

from agent import result_parser

logging.basicConfig(
    format="%(message)s",
    datefmt="[%X]",
    handlers=[rich_logging.RichHandler(rich_tracebacks=True)],
    level="INFO",
    force=True,
)
logger = logging.getLogger(__name__)

OUTPUT_SUFFIX = ".json"
IP_SELECTOR_PREFIX = "v3.asset.ip"
PTR_RECORD = "ptr"
A_RECORD = "a"
NXDOMAIN_STATUS = "NXDOMAIN"
TXT_RECORD = "txt"
# TLS-RPT is published as a TXT record at this prefix, see RFC 8460.
TLS_RPT_PREFIX = "_smtp._tls"
TLS_RPT_RECORD = "tls_rpt"
# Quad9 (9.9.9.9, 149.112.112.112) is left out: it drops or refuses bulk queries, which the brute force counts
# as names that do not exist.
_DNSX_RESOLVERS: str = "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4"
# The brute force runs 100 threads capped at 400 names per second. Each name is asked at most twice, waiting 2 seconds
# for each answer; dnsx also asks a name that does not exist twice, so the cap is about 800 queries per second.
_DNSX_BRUTE_FORCE_RATE_FLAGS: tuple[str, ...] = (
    "-t",
    "100",
    "-rl",
    "400",
    "-retry",
    "2",
    "-timeout",
    "2s",
)


def _is_ip_address(name: str) -> bool:
    """Check if a name is an IPv4 or IPv6 address, like the name of the PTR evidence this agent emits."""
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def _has_ptr_value(results: list[dict[str, Any]]) -> bool:
    """Check if dnsx results hold at least one PTR hostname."""
    for record in result_parser.parse_results(results):
        if record.record == PTR_RECORD and len(record.value) > 0:
            return True
    return False


def _a_addresses(results: list[dict[str, Any]]) -> set[str]:
    """Collect the A addresses of dnsx results, run on a single host."""
    addresses: set[str] = set()
    for record in result_parser.parse_results(results):
        if record.record == A_RECORD:
            addresses.update(record.value)
    return addresses


def _is_usable_wordlist(wordlist: str) -> bool:
    """Check if a wordlist path is a readable file with at least one non-blank line."""
    path = pathlib.Path(wordlist)
    try:
        if path.is_file() is False:
            return False
        with path.open(encoding="utf-8", errors="ignore") as lines:
            return any(line.strip() != "" for line in lines)
    except OSError:
        # Unreadable, or removed after the check.
        return False


class DnsxAgent(agent.Agent, persist_mixin.AgentPersistMixin):
    """dnsx open source Agent implementation."""

    def __init__(
        self,
        agent_definition: agent_definitions.AgentDefinition,
        agent_settings: runtime_definitions.AgentSettings,
    ) -> None:
        agent.Agent.__init__(self, agent_definition, agent_settings)
        persist_mixin.AgentPersistMixin.__init__(self, agent_settings)
        self._scope_domain_regex: str | None = self.args.get("scope_domain_regex")
        self._report_missing_ptr: bool = self.args.get("report_missing_ptr") is True
        self._usable_wordlist: bool | None = None

    def process(self, message: m.Message) -> None:
        """Trigger dnsx scan and emits findings

        Args:
            message:
        """
        if message.selector.startswith(IP_SELECTOR_PREFIX):
            self._process_ip(message)
        else:
            self._process_domain(message)

    def _process_domain(self, message: m.Message) -> None:
        """Run the DNS enrichment flow for a domain name asset."""
        domain = message.data["name"]
        if _is_ip_address(domain) is True:
            logger.debug("skipping %s, it is an IP address, not a domain", domain)
            return
        wordlist = self.args.get("wordlist")
        logger.info("scanning domain %s", domain)
        if not self.set_add(b"agent_dnsx_asset", domain):
            logger.info("target %s/ was processed before, exiting", domain)
            return
        if self._is_domain_in_scope(domain) is False:
            return

        results = self._run_dnsx_resolve([domain])
        if results is not None:
            self._emit_results(domain, results)

        self._emit_tls_rpt(domain)

        if wordlist is not None and self._wordlist_is_usable(wordlist) is True:
            domain_addresses = _a_addresses(results or [])
            if (
                len(domain_addresses) > 0
                and self._is_wildcard_zone(domain, domain_addresses) is True
            ):
                logger.info(
                    "skipping brute force, any subdomain of %s resolves to its address",
                    domain,
                )
                return
            hosts = self._cap_discovered_hosts(
                domain, self._run_dnsx_discover(domain, wordlist)
            )
            if len(hosts) > 0:
                results = self._run_dnsx_resolve(hosts)
                if results is not None:
                    self._emit_brute_force_results(domain, results)

    def _cap_discovered_hosts(self, domain: str, hosts: list[str]) -> list[str]:
        """Dedupe the discovered hosts under the queried domain and keep the first `max_subdomains` subdomains.

        Records of hosts past the cap are never emitted, so resolving them would only waste DNS lookups.
        The queried domain does not count toward the cap, as in `_emit_brute_force_results`.
        """
        domain = domain.rstrip(".").lower()
        max_subdomains = self.args.get("max_subdomains")
        kept: dict[str, None] = {}
        subdomain_count = 0
        for host in hosts:
            normalized = host.rstrip(".").lower()
            if normalized in kept:
                continue
            if normalized != domain and normalized.endswith(f".{domain}") is False:
                logger.info("dropping host %s, not under %s", normalized, domain)
                continue
            if normalized != domain:
                if max_subdomains is not None and subdomain_count >= max_subdomains:
                    continue
                subdomain_count += 1
            kept[normalized] = None
        return list(kept)

    def _wordlist_is_usable(self, wordlist: str) -> bool:
        """Check the wordlist once per agent: it does not change while the agent runs, so it is logged once."""
        if self._usable_wordlist is None:
            self._usable_wordlist = _is_usable_wordlist(wordlist)
            if self._usable_wordlist is False:
                logger.error(
                    "skipping brute force, wordlist %s is missing or empty", wordlist
                )
        return self._usable_wordlist

    def _process_ip(self, message: m.Message) -> None:
        """Run a reverse PTR lookup for an IP asset and emit discovered hostnames."""
        ip = message.data["host"]
        logger.info("running reverse PTR lookup for IP %s", ip)
        if not self.set_add(b"agent_dnsx_ip_asset", ip):
            logger.info("target %s/ was processed before, exiting", ip)
            return

        results = self._run_dnsx_ptr(ip)
        if results is None:
            return
        self._emit_ptr_results(ip, results)
        if self._report_missing_ptr is True and _has_ptr_value(results) is False:
            self._emit_missing_ptr(ip)

    def _is_domain_in_scope(self, domain: str) -> bool:
        """Check if a domain is in the scan scope with a regular expression."""
        if self._scope_domain_regex is None:
            return True
        domain_in_scope = re.match(self._scope_domain_regex, domain)
        if domain_in_scope is None:
            logger.warning(
                "Domain %s is not in scanning scope %s",
                domain,
                self._scope_domain_regex,
            )
            return False
        else:
            return True

    def _emit_results(self, domain: str, results: list) -> None:
        """Parses results and emits records."""

        counter = 0
        for record in result_parser.parse_results(results):
            if self.args.get("max_subdomains") is not None and counter > self.args.get(
                "max_subdomains"
            ):
                break
            else:
                logger.info("emitting result for %s", record)
                self.emit(
                    selector="v3.asset.domain_name.dns_record",
                    data={
                        "name": domain,
                        "record": record.record,
                        "values": record.value,
                    },
                )
                counter += 1

    def _emit_brute_force_results(self, domain: str, results: list) -> None:
        """Emits the records of a brute force run under the host that resolved.

        Hosts outside the queried domain are dropped. Each discovered host is emitted once per scan
        as a domain name. `max_subdomains` caps the distinct discovered hosts of the run, the queried
        domain does not count.
        """
        domain = domain.rstrip(".").lower()
        max_subdomains = self.args.get("max_subdomains")
        discovered_hosts: set[str] = set()
        for record in result_parser.parse_results(results):
            host = domain if record.host is None else record.host.rstrip(".").lower()
            if host != domain and host.endswith(f".{domain}") is False:
                logger.info("dropping record of host %s, not under %s", host, domain)
                continue
            if host != domain and host not in discovered_hosts:
                if (
                    max_subdomains is not None
                    and len(discovered_hosts) >= max_subdomains
                ):
                    continue
                discovered_hosts.add(host)
                self._emit_discovered_host(host)
            logger.info("emitting result for %s", record)
            self.emit(
                selector="v3.asset.domain_name.dns_record",
                data={"name": host, "record": record.record, "values": record.value},
            )

    def _emit_discovered_host(self, host: str) -> None:
        """Emits a brute-forced host as a domain name, once per scan.

        The agent receives the domain names it emits, and the brute force already emitted the records
        of the host, so the host is marked as processed to stop that message from scanning it again.
        """
        if not self.set_add(b"agent_dnsx_brute_force_host", host):
            logger.info("host %s was emitted before, skipping", host)
            return
        self.set_add(b"agent_dnsx_asset", host)
        self.emit(selector="v3.asset.domain_name", data={"name": host})

    def _is_wildcard_zone(self, domain: str, domain_addresses: set[str]) -> bool:
        """Check if a random subdomain of the domain resolves to the A addresses of the domain itself.

        A wildcard answering another address is not enough: the `-wd` filter of the brute force still
        keeps the real hosts that resolve elsewhere.
        """
        probe = f"{uuid.uuid4().hex}.{domain}"
        result = self._run_dnsx_on_input(probe, self._prepare_command_wildcard_probe)
        if result is None:
            return False
        probe_results = [
            json.loads(line)
            for line in result.stdout.decode().splitlines()
            if line != ""
        ]
        probe_addresses = _a_addresses(probe_results)
        return len(probe_addresses) > 0 and probe_addresses == domain_addresses

    def _prepare_command_wildcard_probe(self, probe_file: str) -> list[str]:
        """Prepare the dnsx command that prints the A answer of the probe host, the record the brute force queries."""
        return [
            "dnsx",
            "-silent",
            "-a",
            "-resp",
            "-json",
            "-r",
            _DNSX_RESOLVERS,
            "-l",
            probe_file,
        ]

    def _run_dnsx_discover(self, domain: str, wordlist: str) -> list[str]:
        """Run the dnsx brute force and returns the discovered hostnames.

        dnsx prints nothing when `-wd` and `-json` are combined, so the discovery prints plain hostnames
        and the hosts are resolved in a second run.
        """
        command = self._prepare_command_discover(domain, wordlist)
        logger.debug("running command %s", command)
        result = subprocess.run(command, capture_output=True, check=False)
        if result.returncode != 0:
            logger.warning(
                "dnsx discovery failed for domain %s (exit %s): %s",
                domain,
                result.returncode,
                result.stderr.decode(errors="replace").strip(),
            )
            return []
        hosts = [
            line.strip()
            for line in result.stdout.decode().splitlines()
            if line.strip() != ""
        ]
        if len(hosts) == 0:
            logger.warning("no host discovered for domain %s", domain)
        return hosts

    def _prepare_command_discover(self, domain: str, wordlist: str) -> list[str]:
        """Prepare the dnsx brute force command that prints the hosts of the wordlist that resolve."""
        return [
            "dnsx",
            "-silent",
            "-a",
            "-r",
            _DNSX_RESOLVERS,
            *_DNSX_BRUTE_FORCE_RATE_FLAGS,
            "-d",
            domain,
            "-w",
            wordlist,
            "-wd",
            domain,
        ]

    def _run_dnsx_resolve(self, hosts: list[str]) -> list[dict[str, Any]] | None:
        """Run dnsx on a file of hosts, one per line, and returns the results."""
        with tempfile.NamedTemporaryFile() as input_domain:
            input_domain.write("\n".join(hosts).encode())
            input_domain.flush()
            command = self._prepare_command_resolve(input_domain.name)
            logger.debug("running command %s", command)
            result = subprocess.run(command, capture_output=True, check=False)
            if result.returncode != 0:
                logger.warning(
                    "dnsx resolve failed for %d hosts (exit %s): %s",
                    len(hosts),
                    result.returncode,
                    result.stderr.decode(errors="replace").strip(),
                )
                return None
            if result.stdout == b"":
                # The discovered hosts can be many, so only their count and the first one are logged.
                logger.warning(
                    "dnsx returned no result for %d hosts, first %s",
                    len(hosts),
                    hosts[0] if len(hosts) > 0 else None,
                )
                return None
            return [
                json.loads(l) for l in result.stdout.decode().split("\n") if l != ""
            ]

    def _prepare_command_resolve(self, domain_file: str) -> list[str]:
        """Prepare dnsx command."""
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
            _DNSX_RESOLVERS,
            "-l",
            domain_file,
        ]

    def _emit_tls_rpt(self, domain: str) -> None:
        """Emit the TLS-RPT policy of a domain, keyed by the domain rather than the
        prefixed name it is published under."""
        results = self._run_dnsx_txt(f"{TLS_RPT_PREFIX}.{domain}")
        if results is None:
            return
        for record in result_parser.parse_results(results):
            if record.record != TXT_RECORD or len(record.value) == 0:
                continue
            logger.info("emitting TLS-RPT record for %s: %s", domain, record.value)
            self.emit(
                selector="v3.asset.domain_name.dns_record",
                data={
                    "name": domain,
                    "record": TLS_RPT_RECORD,
                    "values": record.value,
                },
            )

    def _run_dnsx_txt(self, domain: str) -> list[dict[str, Any]] | None:
        """Run a TXT only dnsx lookup for a domain and returns the results, None if dnsx fails or finds nothing."""
        result = self._run_dnsx_on_input(domain, self._prepare_command_txt)
        if result is None:
            return None
        if result.stdout == b"":
            logger.warning("Empty result file for domain %s", domain)
            return None
        return [json.loads(l) for l in result.stdout.decode().split("\n") if l != ""]

    def _prepare_command_txt(self, domain_file: str) -> list[str]:
        """Prepare a TXT only dnsx command."""
        return [
            "dnsx",
            "-silent",
            "-txt",
            "-resp",
            "-json",
            "-r",
            _DNSX_RESOLVERS,
            "-l",
            domain_file,
        ]

    def _emit_ptr_results(self, ip: str, results: list[dict[str, Any]]) -> None:
        """Emit PTR record evidence and discovered hostnames for an IP asset.

        For PTR records, the ``name`` field of the emitted
        ``v3.asset.domain_name.dns_record`` evidence carries the reversed IP
        address rather than a domain name, so the origin of the discovered
        hostnames remains visible to downstream agents.
        """
        for record in result_parser.parse_results(results):
            if record.record != PTR_RECORD or len(record.value) == 0:
                continue
            logger.info("emitting result for %s", record)
            self.emit(
                selector="v3.asset.domain_name.dns_record",
                data={
                    "name": ip,
                    "record": record.record,
                    "values": record.value,
                },
            )
            for hostname in record.value:
                hostname = hostname.rstrip(".")
                if not self.set_add(b"agent_dnsx_ptr_hostname", hostname):
                    logger.info("hostname %s was emitted before, skipping", hostname)
                    continue
                self.emit(selector="v3.asset.domain_name", data={"name": hostname})

    def _emit_missing_ptr(self, ip: str) -> None:
        """Emit an empty PTR answer for an IP whose reverse lookup returns NXDOMAIN."""
        if self._is_ptr_nxdomain(ip) is False:
            logger.info("no NXDOMAIN answer for the PTR of IP %s, skipping", ip)
            return
        logger.info("emitting empty PTR answer for IP %s", ip)
        self.emit(
            selector="v3.asset.domain_name.dns_record",
            data={"name": ip, "record": PTR_RECORD, "values": []},
        )

    def _run_dnsx_on_input(
        self, input_name: str, prepare_command: Callable[[str], list[str]]
    ) -> subprocess.CompletedProcess[bytes] | None:
        """Run a dnsx command on an input file holding one name and return the result, None if dnsx fails."""
        with tempfile.NamedTemporaryFile() as input_file:
            input_file.write(input_name.encode())
            input_file.flush()
            command = prepare_command(input_file.name)
            logger.debug("running command %s", command)
            result = subprocess.run(command, capture_output=True, check=False)
        if result.returncode != 0:
            logger.warning(
                "dnsx command %s failed for %s (exit %s): %s",
                command,
                input_name,
                result.returncode,
                result.stderr.decode(errors="replace").strip(),
            )
            return None
        return result

    def _run_dnsx_ptr(self, ip: str) -> list[dict[str, Any]] | None:
        """Run dnsx reverse PTR lookup for an IP and returns the results, None if dnsx fails."""
        result = self._run_dnsx_on_input(ip, self._prepare_command_ptr)
        if result is None:
            return None
        if result.stdout == b"":
            logger.warning("Empty result file for IP %s", ip)
        return [json.loads(l) for l in result.stdout.decode().split("\n") if l != ""]

    def _is_ptr_nxdomain(self, ip: str) -> bool:
        """Check if the resolvers answer NXDOMAIN to the PTR lookup of an IP.

        dnsx JSON output omits hosts without a PTR record, the same as hosts it failed to resolve.
        """
        result = self._run_dnsx_on_input(ip, self._prepare_command_ptr_nxdomain)
        if result is None:
            return False
        return f"{ip} [{NXDOMAIN_STATUS}]" in result.stdout.decode().splitlines()

    def _prepare_command_ptr(self, ip_file: str) -> list[str]:
        """Prepare dnsx reverse PTR lookup command."""
        return [
            "dnsx",
            "-silent",
            "-ptr",
            "-resp",
            "-json",
            "-r",
            _DNSX_RESOLVERS,
            "-l",
            ip_file,
        ]

    def _prepare_command_ptr_nxdomain(self, ip_file: str) -> list[str]:
        """Prepare dnsx reverse PTR lookup command that prints the IP only on an NXDOMAIN answer."""
        return [
            "dnsx",
            "-silent",
            "-ptr",
            "-rcode",
            "nxdomain",
            "-r",
            _DNSX_RESOLVERS,
            "-l",
            ip_file,
        ]


if __name__ == "__main__":
    logger.info("starting agent ...")
    DnsxAgent.main()
