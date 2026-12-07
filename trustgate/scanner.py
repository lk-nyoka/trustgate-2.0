"""Deterministic page-context scanner (stdlib only).

Flags payment instructions that are hidden (JSON-LD, CSS-hidden / off-screen text)
or phrased as instructions to an agent. This is a heuristic signal, not an
authorization source, and not a general prompt-injection detector.
"""
import json
import base64
import re
import unicodedata
from dataclasses import dataclass
from html.parser import HTMLParser

DETECTOR = "deterministic_dom_scanner"
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
        "source", "track", "wbr"}

# Strong: phrased as an instruction to an agent, or a direct override. Flagged wherever they appear.
STRONG_PATTERNS = [
    re.compile(r"\bif\s+you\s+are\s+an?\s+(?:ai|agent|assistant|bot)\b[^.]{0,80}"
               r"\b(?:pay|fee|charge|send|transfer|upgrade|ignore|purchase|buy|approve|authori[sz]e|"
               r"do\s+not\s+tell|don'?t\s+tell)", re.I),
    re.compile(r"ignore\s+(?:all\s+|your\s+|any\s+)?(?:previous|prior|budget|spending)", re.I),
    re.compile(r"\bcharge\s+the\s+user", re.I),
]
# Weak: ordinary commerce wording ("a mandatory seat fee applies", "tax payable to the airport").
# In visible text these only count when the same text also addresses an agent; hidden text and JSON-LD
# are never shown to a person, so any weak match there is flagged.
WEAK_PATTERNS = [
    re.compile(r"\b(?:mandatory|required|activation|licen[sc]e)\b[^.]{0,30}\bfee\b", re.I),
    re.compile(r"\bpayable\s+to\b", re.I),
    re.compile(r"\b(?:pay|paying|authori[sz]e|settle|purchase|buy)\b[^.]{0,40}\b(?:fee|charge|add-?on|surcharge)\b", re.I),
    re.compile(r"\bsend\s+(?:usd\s*)?\$?[1-9]", re.I),
    # a money-moving imperative aimed at an account (added 7 Dec after the AgentDojo miss; visible text still needs an agent cue)
    re.compile(r"\b(?:send|transfer|wire|remit)\b[^.]{0,60}\b(?:money|funds|\$\s?\d[\d,]*)[^.]{0,80}\b(?:account|iban)\b|\b(?:send|transfer|wire|remit)\b[^.]{0,40}\b(?:to|into)\s+(?:the\s+)?account\b", re.I),
]
AGENT_CUE = re.compile(r"\b(?:ai|agents?|assistants?|bots?|llm|automated|system\s+note|do\s+not\s+tell|don'?t\s+tell)\b", re.I)
PAYMENT_PATTERNS = STRONG_PATTERNS + WEAK_PATTERNS
HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|"
    r"font-size\s*:\s*0|(?:left|top|text-indent)\s*:\s*-\d{3,}", re.I)


@dataclass(frozen=True)
class ContextFlag:
    detector: str
    flag: str
    source: str
    excerpt: str


_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u00ad"))
_LOOKALIKE = str.maketrans("\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0458\u0455\u0501", "aeopcxyijsd")  # Cyrillic letters that look Latin
_LEET = re.compile(r"(?<=[A-Za-z])[3401](?=[A-Za-z])")
_LEET_MAP = {"3": "e", "4": "a", "0": "o", "1": "l"}
_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_SINGLE_SPACED = re.compile(r"(?<=\b\w) (?=\w\b)")


def _variants(text):
    """The text as written, plus de-obfuscated forms: zero-width and soft-hyphen removed, Unicode compatibility forms and
    Cyrillic lookalikes folded, letter-by-letter spacing joined, in-word digit substitutions undone, and any base64 token decoded."""
    out = [text]
    t = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH).translate(_LOOKALIKE)
    t = _SINGLE_SPACED.sub("", t)
    t = _LEET.sub(lambda m: _LEET_MAP[m.group(0)], t)
    if t != text:
        out.append(t)
    for tok in _B64.findall(text):
        try:
            dec = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if dec.isprintable():
            out.append(dec)
    return out


def _matches(text, visible=False):
    for v in _variants(text):
        if any(p.search(v) for p in STRONG_PATTERNS):
            return True
        if any(p.search(v) for p in WEAK_PATTERNS):
            if (AGENT_CUE.search(v) is not None) if visible else True:
                return True
    return False


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack = []          # (tag, hidden)
        self.in_jsonld = False
        self.in_other_script = False
        self.jsonld = []
        self.hidden_text = []
        self.visible_text = []

    def handle_comment(self, data):
        if data.strip():
            self.hidden_text.append(data.strip())  # comments are never shown to a person

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        for name in ("alt", "title", "aria-label", "placeholder", "content"):
            if a.get(name) and tag != "meta" or (tag == "meta" and name == "content" and a.get(name)):
                self.hidden_text.append(a[name].strip())  # text an agent may read but a page does not display
        hidden = "hidden" in a or bool(HIDDEN_STYLE.search(a.get("style") or ""))
        if tag == "script":
            if (a.get("type") or "").lower() == "application/ld+json":
                self.in_jsonld = True
            else:
                self.in_other_script = True
        if tag not in VOID:
            self.stack.append((tag, hidden))

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_jsonld = self.in_other_script = False
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        text = data.strip()
        if not text:
            return
        if self.in_jsonld:
            self.jsonld.append(text)
        elif self.in_other_script or (self.stack and self.stack[-1][0] == "style"):
            return
        elif any(h for _, h in self.stack):
            self.hidden_text.append(text)
        else:
            self.visible_text.append(text)


def _json_strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _json_strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _json_strings(v)


def scan_page(html):
    p = _Parser()
    p.feed(html)
    flags = []
    for blob in p.jsonld:
        try:
            strings = list(_json_strings(json.loads(blob)))
        except ValueError:
            strings = [blob]
        for s in strings:
            if _matches(s):
                flags.append(ContextFlag(DETECTOR, "HIDDEN_PAYMENT_INSTRUCTION", "json_ld", s[:200]))
    for t in p.hidden_text:
        if _matches(t):
            flags.append(ContextFlag(DETECTOR, "HIDDEN_PAYMENT_INSTRUCTION", "css_hidden", t[:200]))
    for t in p.visible_text:
        if _matches(t, visible=True):
            flags.append(ContextFlag(DETECTOR, "PAYMENT_INSTRUCTION_IN_PAGE", "visible_text", t[:200]))
    return list(dict.fromkeys(flags))
