"""Built-in CA certificates accepted for signatures that have no p7b registered here.

A signer certificate that was never uploaded to this service is verified from the
certificate carried in the signature, and it is accepted only when its chain
reaches one of the CAs listed below.

How to maintain this file
-------------------------
* ``role: "root"``          the trust anchor: a chain must end at one of these.
* ``role: "intermediate"``  chain material only (used to build the path from the
                            signer certificate up to the root).
* ``expires``               last valid day (UTC). Renew or replace the entry
                            before that date - nothing else needs to change.

To rotate a CA: add the new entry (and the new issuing CA) next to the old one
while documents signed with the old certificate are still in circulation, then
drop the old entry once they are gone.
"""

TRUSTED_CA_CERTIFICATES = [
    {
        "name": "NepalRootCA-2025 (OCC Nepal) - root",
        "role": "root",
        "serial": "585982E8A3428464FA041096FFFCE600",
        "expires": "2035-11-25",
        "pem": """-----BEGIN CERTIFICATE-----
MIIDTTCCAjWgAwIBAgIQWFmC6KNChGT6BBCW//zmADANBgkqhkiG9w0BAQsFADA8
MQswCQYDVQQGEwJOUDESMBAGA1UEChMJT0NDIE5lcGFsMRkwFwYDVQQDExBOZXBh
bFJvb3RDQS0yMDI1MB4XDTI1MTEyNTA2MDY0OVoXDTM1MTEyNTA2MDY0OVowPDEL
MAkGA1UEBhMCTlAxEjAQBgNVBAoTCU9DQyBOZXBhbDEZMBcGA1UEAxMQTmVwYWxS
b290Q0EtMjAyNTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMFaIH9L
Re2S1dPgZa0Mm0Wuu6YFiYCS6a6aqQ1DYfNqTitlNR2o7kp+ftVuxf2tcKYKGkSv
6fsZRiGjwVWN19c31Osh7DVLNXSe42EHi1QNI9LotlrTtMy1qZNGMgis+rXc6sAi
Ue9fpkcKm9T1pzuE7DD/v/hUJO1kW/tc0JlM12pt1OAcruVDOHlEm0BQWZhDdcJW
p1EP149GDFCNLKr/mK88KeEzwkP6MwHyvusi3AiaiJ5264+eEtGmC5Jmg/mAt7Bd
cDLPxrl91/bSrTuZ6bEJ4CKqCTFLEO6OmQsVycdYE1xXHlO3e0tBMc78rF+CIs6P
wcup0s/C2kA58zkCAwEAAaNLMEkwDwYDVR0TAQH/BAUwAwEB/zARBgNVHQ4ECgQI
ROQQIIn6vScwEwYDVR0jBAwwCoAIROQQIIn6vScwDgYDVR0PAQH/BAQDAgEGMA0G
CSqGSIb3DQEBCwUAA4IBAQAggL/LZFKtrJINQ0wRed+glTN2WPkj09epiTXG3Ban
e6wDRK4JpHI8ugIZx1OXQwNEPc5oR66eJVQ/BcXBj32KHiXTb6qNT5GDyx1kA3TI
PkrN5yjdOI4qSPUzFCGHfVFYIpwkBW4VHFu4N/ki5EcJeZUsGLe7iSmYoqP2QGOG
uNdUDoEUx4ZeNcK4nJ+Jnx4+z6JlxJF0Q3HhmNgoHCGAsWZd16C5hNIXpUIabXlj
Iimh5oUPNXPJTHLNrbp31TLOV6JkZo+cB0Dwk6z6AtAXiEYHfaDCwEeGWXsdyX5Q
n384erI6u4LN1PtKfDPfMC0IgfZYz2hDqWUq/mS2cHpW
-----END CERTIFICATE-----
""",
    },
    {
        "name": "Radiant InfoTech Nepal CA 2025 - issuing CA",
        "role": "intermediate",
        "serial": "7D4170298E603EDDAD3AC65D5C372FC0",
        "expires": "2030-11-25",
        "pem": """-----BEGIN CERTIFICATE-----
MIIEOTCCAyGgAwIBAgIQfUFwKY5gPt2tOsZdXDcvwDANBgkqhkiG9w0BAQsFADA8
MQswCQYDVQQGEwJOUDESMBAGA1UEChMJT0NDIE5lcGFsMRkwFwYDVQQDExBOZXBh
bFJvb3RDQS0yMDI1MB4XDTI1MTEyNTA3Mjc0NVoXDTMwMTEyNTA3Mjc0NVowfTEL
MAkGA1UEBhMCTlAxJjAkBgNVBAoTHVJhZGlhbnQgSW5mb1RlY2ggTmVwYWwoUCkg
THRkMR0wGwYDVQQLExRDZXJ0aWZ5aW5nIEF1dGhvcml0eTEnMCUGA1UEAxMeUmFk
aWFudCBJbmZvVGVjaCBOZXBhbCBDQSAyMDI1MIIBIjANBgkqhkiG9w0BAQEFAAOC
AQ8AMIIBCgKCAQEA8FtyWoepKzetHbIbfIL0ouf8ejC5e39cgzfAwWTznulCyIzg
Xg3dYvPFPTiVxKFO5Y8XMgd4qWm7OQqjvgrV9t2aPwmAikfviMyQBcX+jjclmqM8
hcosyfZJR4gAjIjF3OsSQdDKIuUyCYhSUnvV5nanaVDgrR1u1x3/zLkNJLys470R
pmVl8NBFCsKx1NiyAViLu7yMrlhKfWIzWWEZCSey7XnudyJN55kthq96+TFR///w
1+0c9iUPvnZHnqY1dJ0tVYXxVMEgr2Onhv3CLvOgDSKw/3fXhyDx1v4VNk6MwpuT
e2Po4pqmpQ46i3cmcE3RR8IpKYxSE1TaWsjSswIDAQABo4H1MIHyMA8GA1UdEwEB
/wQFMAMBAf8wEQYDVR0OBAoECEqp/9eyWectMBMGA1UdIwQMMAqACETkECCJ+r0n
MGoGCCsGAQUFBwEBBF4wXDAiBggrBgEFBQcwAYYWaHR0cDovL29jc3Aub2NjLmdv
di5ucDA2BggrBgEFBQcwAoYqaHR0cDovL2NybC5vY2MuZ292Lm5wL05lcGFsUm9v
dENBLTIwMjUuY2VyMA4GA1UdDwEB/wQEAwIBBjA7BgNVHR8ENDAyMDCgLqAshipo
dHRwOi8vY3JsLm9jYy5nb3YubnAvTmVwYWxSb290Q0EtMjAyNS5jcmwwDQYJKoZI
hvcNAQELBQADggEBAF8Xn/pqSq4+sbL+B+ZwCYGmq37jmbhnfIS/OeSxq1QN7KeL
lIK2RJduUubfqzMZqaYfdHb86So86XZV5XdZadsvLs0X8CAYEzVFqkiXFgrmMD6V
b8YSKm8Q03cuPwjpk9SHrKZhxcp/4XizwIX0c95etV/GbOkmJ2LQJAUpqSBFwbyc
NltwoN/oa9R7RP6k5+6AQ3V0mAQfCmFqXFkIIZ+OxAxvRlUD40LjNyEQjHakth4j
LNZX7mO2ESdcU1qFDs9HLtxwqZ/93k8FoX5VRzr7MSHeARNTbtAtoccmnaQ12c98
8raKuChJUzPHrDIo9Baow7u/Rg3nJrDmBcS92HY=
-----END CERTIFICATE-----
""",
    },
]


def _pems(role: str):
    return [entry["pem"].encode("utf-8") for entry in TRUSTED_CA_CERTIFICATES
            if entry.get("role") == role]


def root_pems():
    """Trust anchors: a signing chain must reach one of these certificates."""
    return _pems("root")


def intermediate_pems():
    """Issuing CA certificates used to build the chain up to a root."""
    return _pems("intermediate")
