"""Certificate pinning: spki pins, policy documents, host coverage and the
five stage pin decision.

A check walks ``received -> parsed -> chain -> pins -> verdict``.
"""

from __future__ import annotations

import copy

STAGES = ("received", "parsed", "chain", "pins", "verdict")
POLICY_KEYS = {"name", "pins", "backup_pins", "include_subdomains", "report_only", "max_age", "expires"}
CERT_KEYS = {"subject", "issuer", "spki", "ca"}
FLAGS = ("include_subdomains", "report_only")
MAX_AGE = 63072000

_HEX = set("0123456789abcdef")
_LABEL = set("abcdefghijklmnopqrstuvwxyz0123456789-")


def _hostname(text, what):
    """Validate one lowercase dns name."""
    if not isinstance(text, str) or not 1 <= len(text) <= 253:
        raise ValueError("%s holds one to two hundred and fifty three characters" % what)
    labels = text.split(".")
    if len(labels) < 2:
        raise ValueError("%s carries at least two labels" % what)
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError("%s labels hold one to sixty three characters" % what)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError("%s labels cannot start or end with a dash" % what)
        if any(char not in _LABEL for char in label):
            raise ValueError("%s allows lowercase letters, digits and dashes" % what)
    return text


def parse_pin(text):
    """Validate one spki pin written as a sha256 hex digest."""
    if not isinstance(text, str) or not text.startswith("sha256:"):
        raise ValueError("pins start with the sha256 prefix")
    digest = text[len("sha256:"):]
    if len(digest) != 64:
        raise ValueError("pins carry exactly thirty two bytes of hex")
    if any(char not in _HEX for char in digest):
        raise ValueError("pins are lowercase hex")
    return text


def _pin_list(value, what, low):
    """Validate one pin list with its lower bound."""
    if not isinstance(value, (list, tuple)) or not low <= len(value) <= 8:
        raise ValueError("%s holds %d to eight entries" % (what, low))
    checked = []
    for entry in value:
        pin = parse_pin(entry)
        if pin in checked:
            raise ValueError("%s repeats a pin" % what)
        checked.append(pin)
    return checked


def parse_policy(doc):
    """Validate one pinning policy."""
    if not isinstance(doc, dict) or set(doc) != POLICY_KEYS:
        raise ValueError("a policy carries the seven expected fields")
    out = {"name": _hostname(doc["name"], "the policy name")}
    out["pins"] = _pin_list(doc["pins"], "pins", 2)
    out["backup_pins"] = _pin_list(doc["backup_pins"], "backup_pins", 0)
    for key in FLAGS:
        if not isinstance(doc[key], bool):
            raise ValueError("%s is a boolean" % key)
        out[key] = doc[key]
    age = doc["max_age"]
    if not isinstance(age, int) or isinstance(age, bool) or not 1 <= age <= MAX_AGE:
        raise ValueError("max_age runs from one second to two years")
    out["max_age"] = age
    expires = doc["expires"]
    if not isinstance(expires, int) or isinstance(expires, bool) or expires < 1:
        raise ValueError("expires is a positive clock reading")
    out["expires"] = expires
    for pin in out["backup_pins"]:
        if pin in out["pins"]:
            raise ValueError("backup pins stay apart from the primary pins")
    return out


def parse_chain(certs):
    """Validate one certificate chain from leaf to root."""
    if not isinstance(certs, (list, tuple)) or not 1 <= len(certs) <= 8:
        raise ValueError("a chain carries one to eight certificates")
    out = []
    for raw in certs:
        if not isinstance(raw, dict) or set(raw) != CERT_KEYS:
            raise ValueError("a certificate carries subject, issuer, spki and ca")
        subject = raw["subject"]
        issuer = raw["issuer"]
        if not isinstance(subject, str) or not subject or not isinstance(issuer, str) or not issuer:
            raise ValueError("subject and issuer are non empty strings")
        if not isinstance(raw["ca"], bool):
            raise ValueError("ca is a boolean")
        out.append({"subject": subject, "issuer": issuer, "spki": parse_pin(raw["spki"]), "ca": raw["ca"]})
    for index in range(len(out) - 1):
        if out[index]["issuer"] != out[index + 1]["subject"]:
            raise ValueError("each certificate issuer names the next subject")
    return out


def match_host(policy, host):
    """Report whether a host name is covered by the policy."""
    name = policy["name"]
    if host == name:
        return True
    if policy["include_subdomains"] and host.endswith("." + name):
        return True
    return False


def _verdict(policy, reason, pin=None):
    """Shape one verdict, softening blocks under report only policies."""
    if policy["report_only"]:
        return {"verdict": "report", "reason": reason, "pin": pin}
    return {"verdict": "block", "reason": reason, "pin": pin}


def evaluate(policy, host, chain, now):
    """Decide one connection against a policy document."""
    if not isinstance(policy, dict) or set(policy) != POLICY_KEYS:
        raise ValueError("a policy carries the seven expected fields")
    if not isinstance(chain, (list, tuple)) or not chain:
        raise ValueError("a chain carries at least one certificate")
    if not isinstance(host, str) or not host:
        raise ValueError("a host is a non empty string")
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("now is an integer clock reading")
    if not match_host(policy, host):
        return {"verdict": "pass", "reason": "host outside the policy", "pin": None}
    if now >= policy["expires"]:
        return _verdict(policy, "expired")
    if not chain[-1]["ca"]:
        return _verdict(policy, "incomplete chain")
    pinned = set(policy["pins"]) | set(policy["backup_pins"])
    for cert in chain:
        if cert["spki"] in pinned:
            return {"verdict": "pass", "reason": "pinned", "pin": cert["spki"]}
    return _verdict(policy, "pin mismatch")


def open_pin_check(spec):
    """Open a pin check in the received stage, copying the spec."""
    if not isinstance(spec, dict) or set(spec) != {"policy", "host", "chain", "now"}:
        raise ValueError("a spec holds a policy, a host, a chain and now")
    return {
        "stage": "received",
        "spec": copy.deepcopy(spec),
        "policy": None,
        "chain": None,
        "result": None,
    }


def advance_pin_check(session, stage):
    """Move a pin check exactly one stage forward and return the new state."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live pin check")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("pin stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "parsed":
        state["policy"] = parse_policy(state["spec"]["policy"])
    elif stage == "chain":
        state["chain"] = parse_chain(state["spec"]["chain"])
    elif stage == "pins":
        if not match_host(state["policy"], state["spec"]["host"]):
            state["result"] = {"verdict": "pass", "reason": "host outside the policy", "pin": None}
    else:
        state["result"] = evaluate(
            state["policy"], state["spec"]["host"], state["chain"], state["spec"]["now"]
        )
    state["stage"] = stage
    return state


def check_pin(spec):
    """Run the whole pin pipeline and return its result."""
    session = open_pin_check(spec)
    for stage in STAGES[1:]:
        session = advance_pin_check(session, stage)
    return dict(session["result"])