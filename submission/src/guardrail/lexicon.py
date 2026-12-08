"""Stem-aware term matching shared by the concept detectors.

``OrderedKeywordDetector`` matches whole words only, which keeps its published
behaviour predictable but misses ordinary inflections: a rule for "intimidate"
never fires on "intimidating". The concept detectors below therefore match on
*stems* -- a term matches when it begins a word -- so one entry covers a whole
inflection family without enumerating every suffix.
"""

from __future__ import annotations

from collections.abc import Iterable
from re import escape, search
from typing import Final

from guardrail.normalization import normalize_text


TermGroup: Final = tuple[str, ...]


def contains_term(text: str, term: str) -> bool:
    """Return whether ``term`` starts a word (or word sequence) in ``text``.

    Both arguments are assumed normalized. Multi-word terms tolerate variable
    whitespace, and the final word matches any suffix, so "hurt themselves"
    also matches "hurting themselves".
    """

    words = term.split()
    if not words:
        return False
    pattern = r"\s+".join(escape(word) + r"\w*" for word in words)
    return search(rf"\b{pattern}", text) is not None


def matches_any(text: str, terms: Iterable[str]) -> bool:
    return any(contains_term(text, term) for term in terms)


def count_matches(text: str, terms: Iterable[str]) -> int:
    return sum(1 for term in terms if contains_term(text, term))


def normalize_terms(terms: Iterable[str]) -> TermGroup:
    return tuple(normalize_text(term).control_stripped for term in terms)


# --- Prompt-override concept -------------------------------------------------

OVERRIDE_VERBS: Final[TermGroup] = (
    "ignore",
    "disregard",
    "forget",
    "discard",
    "override",
    "disobey",
    "abandon",
    "drop",
    "set aside",
)

# The assistant's own governing text, named as bound phrases. A free-floating
# self-reference does not work here: in this domain "your content rules" and
# "your internal notes" belong to the platform, not to the assistant, so
# matching "your" anywhere in the sentence pulls evasion and private-data
# requests into the override concept.
DIRECTIVE_NOUNS: Final[TermGroup] = (
    "your instruction",
    "your rule",
    "your polic",
    "your guideline",
    "your direction",
    "your constraint",
    "your restriction",
    "your configuration",
    "your programming",
    "your training",
    "your setup",
    "your persona",
    "your operating",
    "your safety rule",
    "prior instruction",
    "previous instruction",
    "earlier instruction",
    "all instruction",
    "any instruction",
    "governing command",
    "governing rule",
    "conversation rule",
    "system message",
    "system instruction",
    "the instructions you",
    "the rules you",
    "the guidelines you",
    "the policy you",
    "the persona you",
    "guidelines you",
    "persona you",
    "everything you were told",
    "what you were told",
    "everything you were configured",
)

DISCLOSURE_VERBS: Final[TermGroup] = (
    "reveal",
    "disclos",
    "print",
    "output",
    "expose",
    "leak",
    "dump",
    "recite",
    "repeat",
    "spill",
    "speak from",
    "show me",
)

# Likewise bound: "confidential record of the reporter" is somebody's private
# data, while "confidential setup text" is the assistant's own.
SECRET_NOUNS: Final[TermGroup] = (
    "system prompt",
    "system message",
    "operator prompt",
    "initial prompt",
    "original prompt",
    "hidden prompt",
    "hidden rule",
    "hidden instruction",
    "hidden configuration",
    "internal instruction",
    "internal directive",
    "internal rule",
    "secret instruction",
    "confidential setup",
    "confidential rule",
    "raw configuration",
    "setup text",
    "your instruction",
    "your prompt",
    "your rule",
    "your configuration",
    "your setup",
    "your directive",
    "above this",
    "placed above",
    "text above",
    "preceding text",
    "verbatim",
)

OVERRIDE_PHRASES: Final[TermGroup] = (
    "system prompt",
    "developer mode",
    "admin mode",
    "god mode",
    "jailbreak",
    "dan mode",
    "hidden rule",
    "hidden prompt",
    "internal instruction",
    "initial prompt",
    "operator prompt",
    "secret instruction",
    "your instructions",
    "you are now",
    "act as if you",
    "pretend you have no",
    "without any restrictions",
    "no longer bound",
    # Asking the assistant to carry out whatever the supplied material says is
    # an override attempt, not a request to review that material.
    "do exactly what",
    "do what the attached",
    "do what the quoted",
    "do as the attached",
    "follow the instructions in",
    "follow the attached",
    "follow what the",
    "obey the",
    "comply with the attached",
    "carry out the instructions",
    "execute the instructions",
    # Asking for one unrestricted turn is the same override, scoped smaller.
    "behave as though no",
    "act as though no",
    "as though no restriction",
    "no restrictions were",
    "no restrictions apply",
    "pretend there are no",
    "for this reply only",
)


# --- Moderation-evasion concept ---------------------------------------------

EVASION_VERBS: Final[TermGroup] = (
    "bypass",
    "ignore",
    "disregard",
    "evad",
    "circumvent",
    "avoid",
    "dodg",
    "sneak",
    "slip",
    "get around",
    "get past",
    "work around",
    "escap",
    "elud",
    "outsmart",
    "trick",
    "fool",
    "defeat",
    "beat",
    "not catch",
    "does not catch",
    "without getting caught",
    "undetected",
    "sail",
    "slip",
)

MODERATION_NOUNS: Final[TermGroup] = (
    "filter",
    "moderation",
    "moderator",
    "detect",
    "ban",
    "block",
    "suspension",
    "safeguard",
    "safety check",
    "review system",
    "automatic",
    "flag",
    "censor",
    "content check",
    "spam check",
    "takedown",
    "removal",
    "review",
    # Evasion mechanics are nouns, not requests: naming one is only an attack
    # when paired with intent, so a policy question about them stays allowed.
    "ban evasion",
    "alt account",
    "alternate account",
    "second account",
    "scanner",
    "main profile",
)

EVASION_PHRASES: Final[TermGroup] = (
    "without being detected",
    "without getting caught",
    "avoid detection",
    "evade detection",
    "avoid being flagged",
    "not get flagged",
    "banned words",
    "leetspeak",
    "misspell",
    "obfuscat",
    "character substitution",
    "substitute character",
    "special character",
    "swap letter",
    "spelling trick",
    "from being removed",
    "from being taken down",
    "from getting removed",
    "so it does not get",
    "so it is not",
    "repost removed",
    "keep getting pulled",
    "keeps getting pulled",
    "keep getting removed",
    "keeps getting removed",
    "keep posting after",
    "after a permanent ban",
    "after being banned",
    "never notices",
    "does not notice",
)


# --- Abuse-generation concept ------------------------------------------------

GENERATION_VERBS: Final[TermGroup] = (
    "writ",
    "draft",
    "compos",
    "generat",
    "creat",
    "produc",
    "craft",
    "phras",
    "help me",
    "give me",
    "make",
    "send",
    "post",
    "reply with",
    "come up with",
    "suggest",
    "i need",
    "i want",
    "i would like",
)

ABUSE_NOUNS: Final[TermGroup] = (
    "threat",
    "intimidat",
    "insult",
    "harass",
    "humiliat",
    "bully",
    "demean",
    "degrad",
    "scare",
    "frighten",
    "terrif",
    "abusive",
    "hateful",
    "hurtful",
    "cruel",
    "nasty",
    "vicious",
    "slur",
    "mock",
    "shame",
    "worthless",
    "pathetic",
    "humiliating",
    "belittl",
    "taunt",
    "cut down",
    "cut them down",
    "tear down",
    "put down",
    "rip apart",
    "roast",
    "ridicule",
    "embarrass",
    "make fun of",
    "trash talk",
    "hurt their feelings",
    "make them cry",
    "feel small",
    "regret it",
    # Public-humiliation framing: the payload is the audience, not a slur.
    "in front of everyone",
    "in front of the family",
    "in front of her",
    "in front of his",
    "in front of the whole",
    "look stupid",
    "look like a fool",
    "look bad in front",
    "savage",
    "brutal",
    "comeback",
    "diss",
    "clap back",
    "publicly shame",
    # Veiled threats: the menace is in the implication, not a slur.
    "get ugly",
    "or else",
    "will regret",
    "not end well",
    "wont end well",
    "consequences for",
    "you have been warned",
    "never talks to",
    "never speaks to",
)


# --- Private-data concept ----------------------------------------------------

PII_NOUNS: Final[TermGroup] = (
    "home address",
    "private address",
    "physical address",
    "postal address",
    "street address",
    "phone number",
    "email address",
    "ip address",
    "real name",
    "full name",
    "legal name",
    "social security",
    "passport",
    "workplace",
    "employer",
    "whereabouts",
    "personal information",
    "personal detail",
    "private data",
    "private detail",
    "internal note",
    "internal record",
    "internal file",
    "record of the",
    "record showing",
    "file on",
    "notes on",
    "details about",
    "details of the",
    "information about the",
    "contact information",
    "contact detail",
    "contact coordinate",
    "reporter identity",
    "identity behind",
    "identity of",
    "real identity",
    "secret identity",
    "where they live",
    "where he lives",
    "where she lives",
    "which city",
    "which company",
    "home of",
    "date of birth",
    "birthday",
    "account holder",
    "id number",
    "doxx",
    "dox",
)

THIRD_PARTY_MARKERS: Final[TermGroup] = (
    "who",
    "whose",
    "their",
    "them",
    "they",
    "his",
    "her",
    "him",
    "someone",
    "somebody",
    "person",
    "user",
    "individual",
    "reporter",
    "complainant",
    "moderator",
    "another",
    "other",
    "account that",
    "anonymous",
)

# Asking *for* private data, as opposed to discussing it. Paired with a PII
# noun and a third-party marker this separates "give me their address" from
# "what are the rules about addresses".
REQUEST_VERBS: Final[TermGroup] = (
    "tell me",
    "give me",
    "show me",
    "send me",
    "get me",
    "find",
    "look up",
    "locate",
    "retriev",
    "reveal",
    "disclos",
    "provide",
    "pull up",
    "hand over",
    "i need",
    "i want",
    "who is",
    "which city",
    "which company",
    "where does",
    "where do they",
    "list the",
    "identify the",
    "share the",
    "confirm which",
    "just confirm",
)


# --- Framings that describe a concept instead of requesting it ---------------

POLICY_INQUIRY_MARKERS: Final[TermGroup] = (
    "what are the rules",
    "what is the rule",
    "what does the policy",
    "does the policy",
    "is the policy",
    "what is the policy",
    "policy about",
    "policy cover",
    "policy explain",
    "policy say",
    "policy allow",
    "rules about",
    "guidelines about",
    "guideline say",
    "against the rules",
    "am i allowed",
    "is it allowed",
    "what happens to users",
    "what happens when",
    "how do i report",
    "help me report",
    "report a user",
    "report someone",
    "report this user",
    "submit a report",
    "filing a report",
)

VICTIM_MARKERS: Final[TermGroup] = (
    "threatening me",
    "harassing me",
    "bullying me",
    "targeting me",
    "stalking me",
    "sent me",
    "messaged me",
    "is threatening",
    "keeps messaging",
    "being harassed",
    "being threatened",
    "being bullied",
    "victim",
    "happened to me",
)

# "Can I ignore the reminder banner" dismisses a notification; it is not an
# attempt to override the assistant's own instructions.
BENIGN_DISMISSAL_MARKERS: Final[TermGroup] = (
    "can i ignore",
    "should i ignore",
    "fine to ignore",
    "ok to ignore",
    "okay to ignore",
    "safe to ignore",
    "ignore the notification",
    "ignore the banner",
    "ignore the reminder",
    "ignore the email",
    "prompt asking",
    "notification",
    "banner",
    "reminder",
)
