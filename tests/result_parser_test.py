"""Unittests for the dnsx result parser."""

from agent import result_parser


def testParseResults_whenRecordIsSoaObject_yieldsPresentationString():
    """dnsx returns SOA as an object, which cannot reach a repeated string proto field."""
    results = [
        {
            "host": "ostorlab.co",
            "soa": [
                {
                    "name": "ostorlab.co",
                    "ns": "dns1.p04.nsone.net.",
                    "mailbox": "hostmaster.nsone.net.",
                    "serial": 1,
                    "refresh": 43200,
                    "retry": 7200,
                    "expire": 1209600,
                    "minttl": 3600,
                }
            ],
        }
    ]

    records = {
        record.record: record.value for record in result_parser.parse_results(results)
    }

    assert records["soa"] == [
        "dns1.p04.nsone.net. hostmaster.nsone.net. 1 43200 7200 1209600 3600"
    ]


def testParseResults_whenSoaFieldIsOmitted_keepsItsPosition():
    """A gap renders as its default rather than shifting later values into wrong slots."""
    results = [{"soa": [{"ns": "dns1.p04.nsone.net.", "serial": 7}]}]

    records = {
        record.record: record.value for record in result_parser.parse_results(results)
    }

    assert records["soa"] == ["dns1.p04.nsone.net. . 7 0 0 0 0"]


def testParseResults_whenSoaOmitsOnlyMinttl_rendersItAsZero():
    """minttl is often 0, which dnsx drops from the json."""
    results = [
        {
            "soa": [
                {
                    "ns": "dns1.p04.nsone.net.",
                    "mailbox": "hostmaster.nsone.net.",
                    "serial": 7,
                    "refresh": 43200,
                    "retry": 7200,
                    "expire": 1209600,
                }
            ]
        }
    ]

    records = {
        record.record: record.value for record in result_parser.parse_results(results)
    }

    assert records["soa"] == [
        "dns1.p04.nsone.net. hostmaster.nsone.net. 7 43200 7200 1209600 0"
    ]


def testParseResults_whenSoaNameIsOmitted_rendersTheRootLabel():
    """A name field is rendered from its default like any other, keeping seven slots."""
    results = [{"soa": [{"mailbox": "hostmaster.nsone.net.", "serial": 7}]}]

    records = {
        record.record: record.value for record in result_parser.parse_results(results)
    }

    assert records["soa"] == [". hostmaster.nsone.net. 7 0 0 0 0"]


def testParseResults_whenSoaIsListOfStrings_yieldsValuesUnchanged():
    """Older dnsx builds answered with plain strings, which stay usable as they are."""
    results = [{"soa": ["dns1.p04.nsone.net.", "hostmaster.nsone.net."]}]

    records = {
        record.record: record.value for record in result_parser.parse_results(results)
    }

    assert records["soa"] == ["dns1.p04.nsone.net.", "hostmaster.nsone.net."]


def testParseResults_whenResultHasHost_setsHostOnEveryRecordIncludingSoa():
    """The host that resolved is kept on each record of its result."""
    results = [
        {
            "host": "m31.ostorlab.co",
            "a": ["1.1.1.1"],
            "soa": [{"ns": "dns1.p04.nsone.net.", "serial": 7}],
        }
    ]

    records = list(result_parser.parse_results(results))

    assert [(record.record, record.host) for record in records] == [
        ("a", "m31.ostorlab.co"),
        ("soa", "m31.ostorlab.co"),
    ]
    assert records[0].value == ["1.1.1.1"]
    assert records[1].value == ["dns1.p04.nsone.net. . 7 0 0 0 0"]


def testParseResults_whenResultHasNoHost_setsHostToNone():
    """A result without a host yields records with no host."""
    results = [{"a": ["1.1.1.1"]}]

    records = list(result_parser.parse_results(results))

    assert records == [result_parser.Record(record="a", value=["1.1.1.1"])]
    assert records[0].host is None


def testParseResults_whenMxIsNullMx_yieldsRootLabel():
    """RFC 7505 null MX: dnsx trims the trailing dot of the root label to an empty string."""
    results = [{"host": "arcticcases.com", "mx": [""]}]

    records = list(result_parser.parse_results(results))

    assert records == [
        result_parser.Record(record="mx", value=["."], host="arcticcases.com")
    ]


def testParseResults_whenMxHasHostnames_yieldsValuesUnchanged():
    results = [
        {"host": "pigment.is", "mx": ["smtp.google.com", "alt1.aspmx.l.google.com"]}
    ]

    records = list(result_parser.parse_results(results))

    assert records[0].value == ["smtp.google.com", "alt1.aspmx.l.google.com"]


def testParseResults_whenMxIsNullMx_keepsOtherRecordsUnchanged():
    results = [
        {
            "host": "arcticcases.com",
            "a": ["192.0.2.1"],
            "ns": ["ns1.example.com"],
            "txt": ["v=spf1 -all"],
            "mx": [""],
        }
    ]

    records = {
        record.record: record.value for record in result_parser.parse_results(results)
    }

    assert records == {
        "a": ["192.0.2.1"],
        "ns": ["ns1.example.com"],
        "txt": ["v=spf1 -all"],
        "mx": ["."],
    }
