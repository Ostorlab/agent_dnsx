"""Dnsx Agent implementation"""

import contextlib
import ipaddress
import itertools
import json
import logging
import pathlib
import re
import subprocess
import tempfile
import time
import uuid
from collections.abc import Callable, Generator, Sequence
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
AAAA_RECORD = "aaaa"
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
# dnsx prints the hosts of a `-wd` run only once the whole wordlist is done, so the wordlist is run in chunks
# and a run cut by the time budget loses at most one chunk. At the 135 to 230 words per second measured with the
# rate flags above, a chunk takes 1.5 to 2.5 minutes.
_BRUTE_FORCE_CHUNK_WORDS = 20_000
# A guard against a hung dnsx run, far above the time a lookup of the discovered hosts takes.
_DNSX_LOOKUP_TIMEOUT_SECONDS = 600
# Random words added to each chunk of the wordlist, and number of new random names looked up with them when the chunk
# finds hosts: any of them resolving shows that the zone answers for names that do not exist. With 500 words, a zone
# that does it for 1% of the names is missed less than 1 time in 100.
_RANDOM_WORDS_PER_CHUNK = 500
# A DNS label has at most 63 characters: this prefix, a dash and the 32 characters of a UUID.
_RANDOM_WORD_PREFIX_LENGTH = 30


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


def _normalize_host(host: str) -> str:
    """Return a host in lower case, without the final dot."""
    return host.rstrip(".").lower()


def _addresses_by_host(results: list[dict[str, Any]]) -> dict[str, set[str]]:
    """Collect the A and AAAA addresses of each host of dnsx results."""
    addresses: dict[str, set[str]] = {}
    for record in result_parser.parse_results(results):
        if record.host is not None and record.record in (A_RECORD, AAAA_RECORD):
            addresses.setdefault(_normalize_host(record.host), set()).update(
                record.value
            )
    return addresses


def _hosts_under(domain: str, hosts: list[str]) -> set[str]:
    """Return the normalized hosts that are subdomains of the domain."""
    suffix = f".{_normalize_host(domain)}"
    normalized = {_normalize_host(host) for host in hosts}
    return {host for host in normalized if host.endswith(suffix) is True}


def _random_words(words: Sequence[str]) -> list[str]:
    """Return random words, each starting like a word taken at regular intervals of the sorted words.

    dnsx asks the names of a file in alphabetical order, so the random words are asked all along the brute force.
    """
    ordered_words = sorted(words)
    random_words = []
    for index in range(_RANDOM_WORDS_PER_CHUNK):
        word = ordered_words[index * len(ordered_words) // _RANDOM_WORDS_PER_CHUNK]
        prefix = word.split(".")[0][:_RANDOM_WORD_PREFIX_LENGTH]
        random_words.append(f"{prefix}-{uuid.uuid4().hex}")
    return random_words


def _wordlist_chunks(
    wordlist: str, chunk_words: int
) -> Generator[tuple[str, int, list[str]], None, None]:
    """Yield the path of each chunk of at most `chunk_words` words of the wordlist, its number of words and the random
    words added to it.

    Each chunk file is removed once the next one is asked for. A wordlist that can not be read yields no chunk.
    """
    with contextlib.ExitStack() as stack:
        try:
            lines = stack.enter_context(
                open(wordlist, encoding="utf-8", errors="ignore")
            )
        except OSError as e:
            logger.error(
                "skipping brute force, wordlist %s can not be read: %s", wordlist, e
            )
            return
        words = (line.strip() for line in lines)
        chunks = itertools.batched((word for word in words if word != ""), chunk_words)
        for chunk in chunks:
            random_words = _random_words(chunk)
            with tempfile.NamedTemporaryFile(mode="w", suffix=".txt") as chunk_file:
                chunk_file.write("\n".join([*chunk, *random_words]))
                chunk_file.flush()
                yield chunk_file.name, len(chunk), random_words


def _subdomain_count(domain: str, hosts: set[str]) -> int:
    """Count the hosts other than the queried domain."""
    return len(hosts) - (1 if domain.rstrip(".").lower() in hosts else 0)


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
        self._brute_force_timeout: float | None = self.args.get("brute_force_timeout")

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

        if (
            wordlist is not None
            and self._wordlist_is_usable(wordlist) is True
            and self._can_brute_force(domain, _a_addresses(results or [])) is True
        ):
            self._brute_force(domain, wordlist)

    def _brute_force(self, domain: str, wordlist: str) -> None:
        """Brute force the subdomains of a domain one wordlist chunk at a time, within `brute_force_timeout` seconds.

        The hosts of each chunk are resolved and emitted as soon as it ends, so a brute force cut by the budget
        keeps the hosts of the chunks done before. No chunk starts once the budget is spent or once
        `max_subdomains` subdomains are found.
        """
        deadline = (
            None
            if self._brute_force_timeout is None
            else time.monotonic() + self._brute_force_timeout
        )
        max_subdomains = self.args.get("max_subdomains")
        seen_hosts: set[str] = set()
        words_tried = 0
        with contextlib.closing(
            _wordlist_chunks(wordlist, _BRUTE_FORCE_CHUNK_WORDS)
        ) as chunks:
            for chunk, chunk_words, random_words in chunks:
                if (
                    max_subdomains is not None
                    and _subdomain_count(domain, seen_hosts) >= max_subdomains
                ):
                    logger.info(
                        "stopping brute force of %s, %d subdomains found",
                        domain,
                        max_subdomains,
                    )
                    break
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    logger.warning(
                        "stopping brute force of %s, its %s seconds budget is spent",
                        domain,
                        self._brute_force_timeout,
                    )
                    break
                discovered = self._run_dnsx_discover(domain, chunk, remaining)
                if discovered is None:
                    break
                words_tried += chunk_words
                random_names = {
                    _normalize_host(f"{word}.{domain}") for word in random_words
                }
                discovered = [
                    host
                    for host in discovered
                    if _normalize_host(host) not in random_names
                ]
                hosts = self._cap_discovered_hosts(domain, discovered, seen_hosts)
                if len(hosts) == 0:
                    continue
                fake_addresses = self._find_fake_addresses(domain, random_names)
                self._emit_real_hosts(domain, hosts, fake_addresses, seen_hosts)
                other_hosts = sorted(
                    _hosts_under(domain, discovered).difference(hosts, seen_hosts)
                )
                # Fake hosts and hosts without an answer leave places for the hosts past `max_subdomains`.
                if len(self._cap_discovered_hosts(domain, other_hosts, seen_hosts)) > 0:
                    self._emit_real_hosts(
                        domain, other_hosts, fake_addresses, seen_hosts
                    )
        logger.info(
            "brute force of %s tried %d words of %s", domain, words_tried, wordlist
        )

    def _emit_real_hosts(
        self,
        domain: str,
        hosts: list[str],
        fake_addresses: set[str],
        seen_hosts: set[str],
    ) -> None:
        """Look up hosts of the brute force, emit the real ones within `max_subdomains` and add them to `seen_hosts`.

        The hosts that only have fake addresses are dropped. Only the hosts with an answer count toward
        `max_subdomains`.
        """
        results = self._run_dnsx_resolve(hosts)
        if results is None:
            return
        fake_hosts = {
            host
            for host, addresses in _addresses_by_host(results).items()
            if host != _normalize_host(domain)
            and len(addresses) > 0
            and addresses.issubset(fake_addresses) is True
        }
        if len(fake_hosts) > 0:
            logger.warning(
                "dropping %d hosts of %s, random subdomains resolve to the same addresses",
                len(fake_hosts),
                domain,
            )
        answered = {_normalize_host(result.get("host", "")) for result in results}
        kept = self._cap_discovered_hosts(
            domain,
            [host for host in hosts if host in answered and host not in fake_hosts],
            seen_hosts,
        )
        not_emitted = fake_hosts.union(hosts).difference(kept)
        self._emit_brute_force_results(
            domain,
            [
                result
                for result in results
                if _normalize_host(result.get("host", "")) not in not_emitted
            ],
        )
        seen_hosts.update(kept)

    def _find_fake_addresses(self, domain: str, random_names: set[str]) -> set[str]:
        """Return the A and AAAA addresses the zone gives to names that do not exist, empty if none or if dnsx fails.

        Some zones answer that a random name does not exist, then give it the address of a wildcard once they receive
        many queries. A resolver can cache the answers given during the brute force: `random_names`, asked with its
        words, are cached like its fake hosts. New random names are asked too, at the speed of the brute force, for the
        fake hosts that were cached before it.
        """
        new_names = {
            f"{uuid.uuid4().hex}.{domain}" for _ in range(_RANDOM_WORDS_PER_CHUNK)
        }
        result = self._run_dnsx_on_input(
            "\n".join(sorted(random_names | new_names)),
            self._prepare_command_random_names,
        )
        if result is None:
            return set()
        addresses = _addresses_by_host(
            [json.loads(l) for l in result.stdout.decode().split("\n") if l != ""]
        )
        return set().union(*addresses.values())

    def _prepare_command_random_names(self, names_file: str) -> list[str]:
        """Prepare the dnsx command that prints the addresses of random names, at the speed of the brute force."""
        return [
            "dnsx",
            "-silent",
            "-a",
            "-aaaa",
            "-resp",
            "-json",
            "-r",
            _DNSX_RESOLVERS,
            *_DNSX_BRUTE_FORCE_RATE_FLAGS,
            "-l",
            names_file,
        ]

    def _cap_discovered_hosts(
        self, domain: str, hosts: list[str], seen_hosts: set[str]
    ) -> list[str]:
        """Dedupe the discovered hosts under the queried domain and keep the first `max_subdomains` subdomains.

        `seen_hosts` holds the hosts emitted from the earlier chunks of the brute force: they are not kept again and
        count toward the cap.
        Records of hosts past the cap are never emitted, so resolving them would only waste DNS lookups.
        The queried domain does not count toward the cap, as in `_emit_brute_force_results`.
        """
        domain = domain.rstrip(".").lower()
        max_subdomains = self.args.get("max_subdomains")
        kept: dict[str, None] = {}
        subdomain_count = _subdomain_count(domain, seen_hosts)
        for host in hosts:
            normalized = host.rstrip(".").lower()
            if normalized in kept or normalized in seen_hosts:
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

    def _can_brute_force(self, domain: str, domain_addresses: set[str]) -> bool:
        """Check with two random subdomains that a brute force can tell the hosts of a domain from its wildcard.

        - The first one resolves to the addresses of the domain itself: the brute force is not worth running.
        - Neither resolves: there is no wildcard.
        - Both resolve to the same addresses: the `-wd` filter of the brute force drops the names that resolve there.
        - Only one resolves, or they resolve to different addresses: `-wd` lets the fake hosts through.
        """
        first = self._probe_random_subdomain(domain)
        if first is None:
            return True
        if len(first) > 0 and first == domain_addresses:
            logger.info(
                "skipping brute force, any subdomain of %s resolves to its address",
                domain,
            )
            return False
        second = self._probe_random_subdomain(domain)
        if second is None:
            return True
        if first != second:
            logger.warning(
                "skipping brute force, random subdomains of %s do not resolve to the same addresses",
                domain,
            )
            return False
        return True

    def _probe_random_subdomain(self, domain: str) -> set[str] | None:
        """Return the A addresses of a random subdomain of the domain, None if dnsx fails."""
        result = self._run_dnsx_on_input(
            f"{uuid.uuid4().hex}.{domain}", self._prepare_command_wildcard_probe
        )
        if result is None:
            return None
        return _a_addresses(
            [
                json.loads(line)
                for line in result.stdout.decode().splitlines()
                if line != ""
            ]
        )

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

    def _run_dnsx_discover(
        self, domain: str, wordlist: str, timeout: float | None
    ) -> list[str] | None:
        """Run the dnsx brute force and returns the discovered hostnames, None if it runs past `timeout` seconds.

        dnsx prints nothing when `-wd` and `-json` are combined, so the discovery prints plain hostnames
        and the hosts are resolved in a second run.
        """
        command = self._prepare_command_discover(domain, wordlist)
        logger.debug("running command %s", command)
        try:
            result = subprocess.run(
                command, capture_output=True, check=False, timeout=timeout
            )
        except subprocess.TimeoutExpired:
            logger.warning(
                "stopping brute force of %s, its %s seconds budget ran out during a run",
                domain,
                self._brute_force_timeout,
            )
            return None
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
            try:
                result = subprocess.run(
                    command,
                    capture_output=True,
                    check=False,
                    timeout=_DNSX_LOOKUP_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired:
                logger.warning(
                    "dnsx resolve of %d hosts timed out after %d seconds",
                    len(hosts),
                    _DNSX_LOOKUP_TIMEOUT_SECONDS,
                )
                return None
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
        self, input_names: str, prepare_command: Callable[[str], list[str]]
    ) -> subprocess.CompletedProcess[bytes] | None:
        """Run a dnsx command on an input file of names, one per line, and return the result, None if dnsx fails."""
        # The names can be many, so only the first one is logged.
        first_name = input_names.partition("\n")[0]
        with tempfile.NamedTemporaryFile() as input_file:
            input_file.write(input_names.encode())
            input_file.flush()
            command = prepare_command(input_file.name)
            logger.debug("running command %s", command)
            try:
                result = subprocess.run(
                    command,
                    capture_output=True,
                    check=False,
                    timeout=_DNSX_LOOKUP_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired:
                logger.warning(
                    "dnsx command %s timed out for %s after %d seconds",
                    command,
                    first_name,
                    _DNSX_LOOKUP_TIMEOUT_SECONDS,
                )
                return None
        if result.returncode != 0:
            logger.warning(
                "dnsx command %s failed for %s (exit %s): %s",
                command,
                first_name,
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
