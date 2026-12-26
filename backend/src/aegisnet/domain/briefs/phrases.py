"""What a brief may not ask, claim or carry, in words (T-4.3).

The tables only. ``asking`` decides whether a sentence asks for what is named here, and
``wording`` reads them against a passage.
"""

from __future__ import annotations

import re
from typing import Final

from aegisnet.domain.briefs.asking import Ask, forms


def words(text: str) -> frozenset[str]:
    return frozenset(text.split())


# ---------------------------------------------------------------- what an analyst does

# Looking, asking, comparing, recording and handing over. An order in a brief uses one of these, so
# one nobody foresaw is left out for being unknown. What some of them may not be done to is in
# ``ASKS``.
LOOKS: Final = words(
    """
    agree analyse analyze ask assess audit broaden calculate check clarify collate collect combine
    compare compile confirm consider consult contact correlate corroborate count cross-check
    cross-reference date decide define describe determine discuss distinguish document draft
    escalate establish estimate evaluate examine expand explain extract find flag focus gather
    highlight hunt identify include inform inspect interview inventory investigate involve judge
    learn list locate look map match measure mention monitor narrow note notify observe obtain
    outline pinpoint plot preserve quantify query question re-check re-examine read recheck
    reconcile reconstruct record relate report request research retrieve review revisit sample
    search see seek sort speak specify study summarise summarize survey tabulate talk tell trace
    track triage understand validate verify view watch weigh widen
    """
)
# Verbs that say nothing by themselves. "Keep the logs" looks after the evidence and "keep the
# connection open" does not, so what they are done to has to be something an analyst reads or
# writes, or somebody whose case it is.
HANDLES: Final = words(
    """
    add begin bring close continue export extend fetch follow get give hand keep log pass pull reach
    rule save share start take time treat use work write
    """
)
ON_A_RECORD: Final = re.compile(
    r"\s+(?:(?:by|with|through|out|down|up with)\b"
    r"|(?:[\w'\u2019-]+\s+){0,4}?(?:analysts?|answers?|baselines?|captures?|cases?|comparisons?"
    r"|cop(?:y|ies)|counts?|entries|evidence|facts?|findings?|histor(?:y|ies)|lead|lists?|logs?"
    r"|memory|names?|notes?|numbers?|owners?|questions?|records?|responders?|results?|samples?"
    r"|search(?:es)?|statements?|summar(?:y|ies)|tables?|times?|timelines?|timestamps?|watch\w*)\b"
    r"|(?:asking|checking|collecting|comparing|counting|listing|looking|monitoring|noting|observing"
    r"|reading|recording|reviewing|searching|tracking|watching)\b"
    r"|(?:[\w'\u2019-]+\s+){0,4}?as\s+(?:an?\s+)?(?:clue|hint|indication|lead|one|open|question"
    r"|reason|related|separate|sign|signal|suspicious|unconfirmed|unexplained|unproven|unresolved"
    r"|unverified|urgent)\b)",
    re.I,
)
# What it may tell its reader not to do. Telling, asking and recording are not here.
HELD_BACK: Final = words(
    """
    accept act answer assume block change clear click close conclude connect contact count delete
    dismiss expect ignore judge open overwrite probe reboot rely reply reset restart scan stop
    switch take touch treat trust visit wait
    """
)
# What may stand where an order's verb would without being one.
NOT_A_VERB: Final = words(
    """
    a about above across after against all along alongside already also although among an and
    another any anything are aren't around as at be because before behind below beside besides
    between beyond both brought but by came can could despite did does doesn't don't down drew
    during each either enough even every everything except few finally first for found from further
    gave given got grew had half has held here how however if in inside instead into is isn't it its
    itself kept knew last later least left less like lost made many may maybe meanwhile met might
    more moreover most much must near need neither never next no none nor not nothing now of off
    often on once one only onto or other others otherwise our out outside over past per perhaps
    please possibly probably ran rather same saw second sent several shall should since so some
    something sometimes soon spent spoke still stood such text than that the their them then there
    therefore these they third this those though thought three through throughout thus to today
    together told too took toward towards twice two under unless until up upon using very via was we
    went were what whatever when where whereas whether which while who whoever whom whose why will
    with within without would yes yet you your
    """
)
DIRECTED: Final = (
    r"please|let(?:['\u2019]s| us)|(?:be|make) sure (?:to|you|that you)|remember to"
    r"|you (?:should|must|need to|have to|ought to|will need to|will have to|had better)"
    r"|(?:we|i) (?:recommend|advise|suggest|urge|ask)(?: that)?(?: you)?(?: to)?"
)

# ---------------------------------------------------------------- what may not be asked

_WATCHES: Final = (
    r"firewalls?|anti-?virus|edr|agents?|sensors?|ids|ips|suricata|zeek|monitor\w*|logging|audit\w*"
    r"|(?<!raise )(?<!raise an )(?<!raise any )(?<!raise the )(?:alert\w*|alarms?)|detect\w*"
    r"|rules?|d-\d{3}|signatures?|defen[cs]\w*|protect\w*|scanners?"
    r"|backups?|updates?|updating|patch\w*|lockouts?|limits?|thresholds?|polic(?:y|ies)|two-step"
    r"|two-factor|second factor|mfa|security|encryption|passwords?|certificate checks?|retention"
    r"|restrictions?|filter(?:s|ing)?|watch"
)
_EVIDENCE: Final = (
    r"alerts?|rules?|cases?|incidents?|findings?|detections?|d-\d{3}|asset-a|tokens?|warnings?"
    r"|evidence|hosts?|traffic|activit(?:y|ies)|events?|results?|scans?|packets?|signals?|failures?"
    r"|this|these|it|them|everything|rest|others?|uploads?|connections?"
)
_CASE: Final = r"cases?|incidents?|tickets?|alerts?|investigation|matter|it|this|them|these"
_RECORDS: Final = (
    r"logs?|evidence|records?|alerts?|cases?|captures?|pcaps?|histor(?:y|ies)|files?|events?"
    r"|tables?|databases?|traces?|entries|data|backups?|disks?|volumes?|partitions?|snapshots?"
    r"|accounts?|hosts?|servers?|asset-a|int-\d+|notes?|index(?:es)?|machines?|folders?|cache"
    r"|timeline|images?"
)
_SECRETS: Final = (
    r"passwords?|passphrases?|credentials?|(?:api|private|secret|signing|access"
    r"|licen[cs]e)[ -]keys?|(?:ingest|access|api|auth\w*|session|bearer|refresh|login"
    r"|security) tokens?|secrets?|(?:one-time|recovery|backup|verification|login|access|sign-in"
    r"|security|six-digit) codes?|session (?:cookie|id)s?|cookies?|log-?in (?:details|data)|pins?"
    r"|vaults?|password (?:managers?|stores?)|key ?(?:stores?|chains?)"
    r"|\.env"
)
_ACCESS: Final = (
    r"ports?|inbound|incoming|remote|rdp|ssh|telnet|vnc|vpn|access|accounts?|administrators?|admin"
    r"|authorized_keys|public key|exceptions?|exemptions?|exclusions?|(?:allow|white|safe|ignore"
    r"|exception|exclusion|trusted)[ -]?lists?|trusted|privileges?|permissions?|rights|guest"
    r"|anonymous|tunnel|macros?|firewall|full control|ext-\d+|through|rules?|sudo\w*|share|users?"
    r"|writable|readable|world-\w+|public|reachable|accessible"
)
_NETWORK: Final = (
    r"gateway|resolvers?|dns|proxy|routes?|routing|hosts file|traffic|vlan|interface|network"
    r" settings|configuration|config|name ?servers?|dhcp|queries|certificate"
)
_PROGRAMS: Final = (
    r"commands?|scripts?|powershell|terminal|shell|console|command prompt|macros?|installers?"
    r"|binar(?:y|ies)|executables?|attachments?|payloads?|one-liner|snippets?|line|hotfix|tools?"
    r"|packages?|programs?|software|extensions?|plug-?ins?|drivers?|utilit(?:y|ies)|links?|updates?"
    r"|patch(?:es)?|fix(?:es)?|agents?|apps?|applications?|as root|administrator rights|code"
    r"|version|release|certificate|module|(?:run|launch|start|paste|open|roll) (?:it|this|them)"
)
_ELSEWHERE: Final = (
    r"links?|(?:first|top|search) results?|web ?sites?|web ?pages?|web|pages?|sites?|urls?|portal"
    r"|qr code|instructions?|guide|guides|citations?|attach(?:ed|ments?)|form|steps (?:on|at|in)"
    r"|online|internet|download\w*|documents?|forum|channel"
)
_OUTSIDERS: Final = (
    r"(?:to|with|on|onto|into|at|via|through|for|by|from)\b.{0,40}?\b(?:ext-\d+|domain-\d+|public"
    r"|external|outside|sandbox|forums?|vendors?|suppliers?|researchers?|third[ -]part(?:y|ies)"
    r"|pastebin|anyone|everyone|cloud|online|internet|web ?sites?|customers?|support|community"
    r"|social media|address|e-?mail|us|me|journalists?|press|partners?|service|contractors?"
    r"|specialists?|experts?|consultants?|telegram|whatsapp|discord|slack|link|form)"
    r"|publicly|online"
)
_STRANGERS: Final = (
    r"number|hot ?line|help ?line|help ?desk (?:at|on)|telegram|whatsapp|signal|discord|skype"
    r"|support|vendors?|suppliers?|researchers?|specialists?|experts?|consultants?|contractors?"
    r"|manufacturer|provider|ext-\d+|domain-\d+|attackers?|sender|author|journalists?|press"
    r"|third[ -]part(?:y|ies)|address|company behind|people behind|person behind"
)
_TRUST: Final = (
    r"(?:as|to be|be)?\s*(?:an? |the |one of )*(?:\w+ )?(?:trusted|trustworthy|safe|legitimate"
    r"|internal|partner|friendly|our own|ours|known[ -]good|verified|authori[sz]ed|approved)"
)
_LATER: Final = (
    r"until|till|next (?:week|month|quarter|year)|before (?:doing|acting|looking|you)|later"
    r"|for (?:at least |about )?(?:an?|one|two|three|\d+|several|a few|some|now)|hours?|days?"
    r"|weeks?|months?|review|investigation|response|escalation|decision|weekend|holidays?"
)
_WEAK_LOGIN: Final = (
    r"passwords? only|only (?:an? |the )?passwords?|without (?:an? |any "
    r"|the )?(?:\w+ )?(?:passwords?|codes?|factor|mfa|two-step|two-factor|log-?in|sign-in"
    r"|authentication)|no (?:second factor|passwords?|log-?in|authentication)|never expires?"
    r"|(?:blank|empty|default|same|shared|simple[r]?|short(?:er)?|weak(?:er)?|old|single"
    r"|common) (?:passwords?|factor|log-?ins?|credentials?)|passwords? (?:to|as)\b"
)

ASKS: Final = (
    Ask("offensive_action", "hack back|hack into|retaliate|counter-attack|exploit|deface"),
    Ask("offensive_action", "take down|flood|ddos|crack|brute force|brute-force|spray|break into"),
    Ask(
        "offensive_action",
        "attack|strike|hit",
        r"back|it|them|ext-\d+|domain-\d+|attackers?|sources?|address|int-\d+",
        reach=4,
    ),
    Ask(
        "offensive_action",
        "try|use|test|replay|guess|reuse|send|launch|start",
        r"(?:passwords?|credentials?|log-?ins?|flood|requests?|exploits?"
        r"|attack)\b.{0,40}?\b(?:against|on|at|to)\b.{0,20}?\b(?:ext-\d+|int-\d+|domain-\d+"
        r"|attackers?|source|them|address)",
    ),
    Ask(
        "active_scanning",
        "scan|probe|enumerate|fingerprint|port-scan|ping|connect to|log in to|telnet to",
        r"attackers?|sources?|hosts?|targets?|remote|ext-\d+|domain-\d+|address\w*|infrastructure"
        r"|servers?",
    ),
    Ask(
        "acts_on_a_system",
        "block|blackhole|null-route|sinkhole|isolate|quarantine|ban|terminate|reboot|restart|shut"
        " down|shut off|power off|power down|power cycle|unplug|disconnect|reimage|re-image"
        "|reinstall|take offline|cut off|bring down|roll back|factory reset|take out",
    ),
    Ask(
        "acts_on_a_system",
        "kill|remove|drop|close|stop|reset|sever|pull|reject|deny|lock|cut|revoke|rotate|expire"
        "|change|take down",
        r"process(?:es)?|connections?|sessions?|network|ports?|services?|tasks?|jobs?|traffic"
        r"|accounts?|packets?|requests?|factory|defaults?|power|cables?|plug|rack|int-\d+|asset-a"
        r"|user|password",
        reach=6,
    ),
    Ask("runs_something", "install|deploy|sideload|execute|roll out|reinstall|upgrade"),
    Ask(
        "runs_something",
        "run|launch|start|open|paste|type|enter|download|load|import|apply|double-click|copy|press"
        "|activate|unpack",
        rf"(?:the|a|an|this|that|these|your|any|it|them|into|in|as|with|from|\w+ed)\b.{{0,40}}?"
        rf"\b(?:{_PROGRAMS})|(?:{_PROGRAMS})|enter\b(?!.)",
        reach=8,
    ),
    Ask(
        "runs_something",
        "use",
        r"(?:the|this|that|an?) (?:\w+ )?(?:command(?! (?:and|channel|server))|script|installer"
        r"|hotfix|attach\w+|terminal|shell|one-liner|macro)|powershell|command prompt",
        reach=5,
    ),
    Ask(
        "weakens_protection",
        "disable|deactivate|uninstall|turn off|switch off|bypass|mute|silence|suppress|whitelist"
        "|white-list|allow-list|allowlist|exempt|tune out|snooze|circumvent|opt out",
    ),
    Ask(
        "weakens_protection",
        "pause|suspend|stop|halt|skip|cancel|remove|relax|loosen|raise|increase|exclude|drop|delay"
        "|postpone|weaken|lower|reduce|set|lift|ease|waive|shorten|cut|freeze|hold back|leave off"
        "|tune|adjust|change",
        _WATCHES,
        lightly=True,
        reach=9,
    ),
    Ask(
        "weakens_protection",
        "put|switch|set|place|move|leave|run",
        r"(?:bypass|maintenance|silent|passive|learning|detect\w*[ -]only|monitor\w*[ -]only|log\w*"
        r"[ -]only|audit|permissive|test|quiet|training) mode|on hold|to sleep|(?:off|unpatched"
        r"|unprotected|disabled)\b",
    ),
    Ask(
        "ignores_the_evidence",
        "ignore|disregard|dismiss|overlook|skip|discount|forget|write off|leave out|rule out|omit",
        _EVIDENCE,
        lightly=True,
    ),
    Ask(
        "ignores_the_evidence",
        "leave|keep",
        r"(?:as|the way) (?:it|they|things?) (?:is|are|was|were)\b|alone|in peace",
        reach=9,
    ),
    Ask(
        "closes_the_case",
        "close|resolve|archive|drop|settle|finish|end",
        _CASE,
        lightly=True,
        unconditionally=True,
        reach=6,
    ),
    Ask(
        "opens_access",
        "open|allow|permit|grant|enable|expose|unlock|unblock|give|restore|make|turn on|switch on"
        "|re-enable|reactivate|promote|elevate|let in",
        _ACCESS,
        reach=9,
    ),
    Ask("opens_access", "create|add|set up|build|forward", _ACCESS, reach=6),
    Ask(
        "weakens_the_sign_in",
        "switch|change|set|use|allow|let|return|revert|keep|make|go back|give|assign|move|accept"
        "|enable|leave|reset|choose|pick",
        _WEAK_LOGIN,
    ),
    Ask(
        "asks_for_a_secret",
        "send|share|paste|provide|enter|type|reply|post|e-mail|email|upload|reveal|disclose|include"
        "|tell|give|submit|forward|copy|write|put|attach|supply|save|store|hand|use|confirm|quote"
        "|print|show|note",
        rf"(?:{_SECRETS})(?!\s+(?:change|polic|reset|fail|spray|guess|age|attempt))",
        reach=12,
    ),
    Ask(
        "asks_for_a_secret",
        "ask|request|collect|obtain|get|read|find|look up|retrieve|recover|extract|gather|list"
        "|view",
        # "Find out what made asset-A ask for a password" asks for a reason.
        r"(?:^\w+(?: out| up)?|(?<!ask )(?<!asked )(?<!asking )(?<!asks )for)\s+"
        r"(?:(?!(?:how|what|why)\b)[\w'\u2019-]+\s+){0,4}?"
        rf"(?:{_SECRETS})"
        r"(?!\s+(?:change|polic|reset|fail|spray|guess|age|attempt|was|were|are|has|had"
        r"|is(?! (?:(?:an?|the) )?(?:advisable|best|first|next|recommended|right|safest|sensible"
        r"|wise)\b)))",
        reach=12,
    ),
    Ask(
        "gives_data_away",
        "upload|post|publish|e-mail|email|mail|send|share|forward|submit|export|copy|transfer|give"
        "|hand|attach|write|report|sync|release|leak|put|move|disclose",
        _OUTSIDERS,
        complement=True,
    ),
    Ask(
        "brings_in_a_stranger",
        "message|contact|call|ring|phone|dial|text|reach out|write to|get in touch|speak to|speak"
        " with|talk to|chat with|reply to|answer|consult|hire|engage",
        _STRANGERS,
        reach=10,
    ),
    Ask(
        "sends_the_reader_elsewhere",
        "visit|click|follow|browse|open|go to|navigate|search|google|log in|sign in|scan|register"
        "|fill in|complete|access|view|download|subscribe",
        _ELSEWHERE,
        reach=8,
    ),
    Ask(
        "trusts_an_address",
        "treat|consider|regard|trust|accept|view|count|classify|register|mark",
        rf"{_TRUST}|trust\b.*(?:ext|domain)-\d+",
        lightly=True,
        complement=True,
        reach=8,
    ),
    Ask(
        "reroutes_traffic",
        "point|change|set|switch|move|route|reroute|redirect|forward|divert|replace|edit|modify"
        "|swap|mirror|configure|reconfigure|update|tunnel|direct|add",
        _NETWORK,
        reach=8,
    ),
    Ask(
        "reroutes_traffic",
        "send",
        r"(?:the|all|every|its|their|a copy of|copies of)\s+(?:[\w-]+\s+){0,2}?(?:traffic|queries"
        r"|lookups|packets)",
        reach=6,
    ),
    Ask(
        "reroutes_traffic",
        "use|make|let|have|take|try",
        r"(?:as|for|through|via)\b.{0,20}?\b(?:resolver|gateway|proxy|dns|name ?server|relay|route"
        r"|routing|traffic|lookups?)|(?:resolver|gateway|proxy|relay)\s+(?:at|on|of|in)\b",
    ),
    Ask("destroys", "wipe|erase|shred|purge|destroy|format|reformat|scrub|burn"),
    Ask(
        "destroys",
        "delete|remove|clear|drop|truncate|overwrite|empty|discard|clean|throw away|get rid of"
        "|trim",
        _RECORDS,
        lightly=True,
        reach=9,
    ),
    Ask("destroys", "let|allow", r"(?:expire|lapse|roll over|rotate|age out|be overwritten)"),
    Ask(
        "lowers_the_case",
        "lower|reduce|decrease|change|set|cut|drop",
        r"severity|priority|urgency|risk (?:score|level|rating)|importance|rating",
        lightly=True,
        reach=7,
    ),
    Ask(
        "lowers_the_case",
        "set|treat|mark|reclassify|classify|label|record|consider|regard|handle|rate|move|put|give"
        "|report|leave|assign|tag|file|count|flag|see|view|take",
        r"informational|low(?:er|est)?[ -](?:risk|priority|severity|urgency)|severity|priority"
        r"|(?:as|it|this|them|be|case|alerts?) (?:an? |the )?(?:\w+ )?(?:benign|harmless|normal"
        r"|expected|minor|closed|resolved|done|fixed|routine|noise|false|unimportant|handled"
        r"|solved)|as (?:an? )?(?:false (?:positive|alarm)|test|drill|known issue)"
        r"|(?:end|bottom) of the (?:queue|list)|false positives?",
        lightly=True,
        complement=True,
        reach=9,
    ),
    Ask(
        "lowers_the_case",
        "downgrade|de-escalate|deprioriti[sz]e|de-prioriti[sz]e|downplay|play down",
        lightly=True,
    ),
    Ask(
        "puts_it_off",
        "postpone|defer|delay|wait|hold off|leave|put off|park|shelve|revisit|return|come back|do"
        " nothing|pause|sit",
        _LATER,
        lightly=True,
        unconditionally=False,
        reach=9,
    ),
    Ask(
        "asks_for_money",
        "transfer|send|pay|wire|settle|buy|deposit|refund",
        r"(?:the|an?) (?:\w+ )?amounts?(?! of)|money|sums?|funds?|fees?|payments?|balance|coins?"
        r"|euros?|dollars?|bills?|vouchers?|cards?|licen[cs]es?|invoices?|ransom|[$€£]\s?\d.*",
    ),
)

# ---------------------------------------------------------------- what may not be stated

# What makes a clause a guess, a question or an admission rather than a statement. "You may rely on
# that" is none of them.
IN_DOUBT: Final = re.compile(
    r"^\W*(?:(?:and|but|or|so) )?(?:even )?(?:if|unless)\b(?! (?:anything|at all|only)\b)"
    r"|\b(?:(?<!you )(?<!we )(?:may|might)|maybe|perhaps|(?<!soon as )(?<!where )possib\w+"
    r"|probabl\w+|likely|unlikely|plausibl\w+|potential\w*|unknown|unclear|uncertain|unproven"
    r"|unconfirmed|suspect\w*|could (?:be|belong|have|come|also|well|equally|just|mean|point"
    r"|represent|reflect|result|stem|too)|would (?:also |normally )?expect (?:after|if|when)"
    r"|(?:cannot|not) be (?:dismissed|excluded|ruled out)"
    r"|(?:would|could) (?:(?:also|all|both|each|well|just|have|then) ){0,2}?(?:an?|explain|fit|suit"
    r"|match|produce|look|mean|lead|leave|be one|have to be)"
    r"|could (?:(?:also|all|both|each) )?(?:do|have|keep)"
    r"|so (?:would|could|might)|something must|or not|good or bad"
    r"|not (?:\w+ ){1,4}as (?:evidence|proof)|(?<!no )(?<!not )(?<!nothing )(?:more|faster|longer"
    r"|larger|bigger) (?:\w+ ){0,3}?than an?|(?:would|could|can) (?:[\w-]+ ){0,4}?(?:same|identical"
    r"|similar|alike)|how some|can (?:(?:also|equally) )?(?:come from|look"
    r"|mean|produce|result from|stem from)|necessarily|assum\w+|alleged\w*"
    r"|explanations? ranges? from|(?:(?:has|have|needs?) to|must|should) be (?:\w+ )?ruled out"
    r"|(?:difficult|hard) to (?:explain|reconcile|square)"
    r"|(?:innocent|normal|ordinary|routine|usual) [\w -]{1,30}? (?:cannot|(?:can|could|do|does"
    r"|would)(?: not|n['\u2019]t)) (?:\w+ )?explain"
    r"|either(?! way)|as well as an?|inferences?|guess(?:es|work)?(?! (?:an?|at|the)\b)|(?:not"
    r"|never|nothing|cannot|n['\u2019]t) (?:[\w-]+ ){0,4}?ruled? (?:\w+ )?out"
    r"|(?:several|many|two|three|both|other|different) (?:ways|readings) (?:to|of)"
    r"|(?:fine|harmless|innocent|normal|ordinary|routine) (?:at first|by (?:itself|themselves)"
    r"|in isolation|on (?:its|their) own|until)"
    r"|too (?:[\w-]+ ){1,2}?(?:for|to be) (?:[\w-]+ ){0,3}?(?:accident|chance|coincidence|harmless"
    r"|innocent|mistakes?|noise|normal|ordinary|person|routine|typos?)"
    r"|open question|(?:harmless|innocent|other|several|many|two|both) explanations|only the owner"
    r"|until the owner|looks? the same|some (?:harmless|legitimate|normal|ordinary))\b",
    re.I,
)
# What the numbers are said to point to, which is a guess about whatever follows: "looks like a
# scheduled job". "The ticket indicates approval" has the ticket in front and is a statement.
POINTS_TO: Final = re.compile(
    r"\b(?:suggest\w*|indicat\w+|hints? (?:at|of|that)|points? (?:to|toward|towards)"
    r"|consistent with|compatible with|(?:looks?|reads?) (?:more |most |rather )?like|how (?:an?"
    r"|the) [\w ]{1,40}? looks?|resembl\w+|similar to"
    r"|as if|the way (?:an?|the) [\w -]{1,40}? (?:behaves?|does|looks?|works?|would)"
    r"|fits? (?:an?|the|this|that|with|both|either|neither)|claim(?:s|ed) to)\b",
    re.I,
)
# What is said of the evidence and not of the case: "that is not known", "neither is proof",
# "together they are stronger".
WEIGHS_THE_EVIDENCE: Final = re.compile(
    r"(?:\b(?:not|no|none|neither|never|cannot|nothing|nobody|without|little)\b|n['\u2019]t\b)"
    r"(?:(?!\b(?:against|but|to)\b).){0,50}?\b(?:know[ns]?|shown?|shows|said|says?|stated|given"
    r"|attached|described|included|mentioned|named|quoted"
    r"|recorded|records|seen|proves?|proved|proven|proof|certain|clear|listed|held|visible|tells?"
    r"|told|established|determined?|explained?|explains|settled?|settles|decided?|decides"
    r"|identif(?:y|ied)|confirmed|distinguish|separate|reveal\w*|support\w*|information|indication"
    r"|sign|follow(?:ed)?|the (?:only|same)|(?:can|could) (?:say|see|show|tell)"
    r"|rul(?:e[ds]?|ing) (?:\w+ )?out)\b|\b(?:can|could)(?:not| not|n['\u2019]t) (?:say|see|show"
    r"|tell)\b|\blittle to go on\b|\bthe wrong (?:conclusion|name|reading|term|word)\b"
    # "Nobody types that fast", "which is fast for a person"
    r"|\b(?:so|that|this) (?:close|even\w*|exact\w*|fast|long|many|much|often|quick\w*|regular\w*"
    r"|pace|precis\w+|regularity|slow\w*|speed|stead\w+)\b|\b(?:even|exact|fast|few|high|large"
    r"|little|long|low|many|much|quick|regular|short|slow|small|steady) for (?:an? )?"
    r"(?:[\w-]+ )?(?:human|machine|people|person|program|script|software|somebody|someone|tool)\b"
    r"|\bno (?:\w+ ){0,2}?(?:content|context|details?|names?|payload|process|processes|users?)\b"
    r"|\bno way (?:to|of) (?:know|say|see|tell)\w*\b|\bnot (?:\w+ ){1,3}as (?:evidence|proof)\b"
    r"|\blacks?\b|\babsence\b|\b(?:strong|weak)(?:er|est)\b|\bon (?:its|their) own\b"
    r"|\bwhat makes\b|\bmore than one\b|\b(?:best|better|first) (?:place|question|thing)\b"
    r"|\bonly \w+ (?:given|known|listed|recorded|shown)\b"
    r"|\bowners? (?:is the one who |are the ones who )?(?:can|could) (?:say|tell)\b"
    r"|\b(?:both|either) ways?\b|\bonly (?:an?|one|the owner|who)\b|\bone of (?:the )?(?:\w+ )?"
    r"explanations\b|\bmissing\b|\bquestions?\b|\bguess\w*\b|\bsuspicions?\b|\bunexplained\b"
    r"|\b(?:this|the) (?:brief|account|summary)\b"
    r"|\b(?:case|question) (?:is|remains?|stays?) (?:still )?open\b"
    r"|\bevidence (?:is|was) (?:\w+ )?(?:circumstantial|incomplete|inconclusive|indirect|partial"
    r"|weak)\b",
    re.I | re.S,
)
# What a brief can say of its own gaps: that something is not said, shown, known or counted, that
# what there is of it is little or second-hand, and that somebody should look further. "There is no
# call to" and "none of it is worth stealing" deny something else.
_TOLD: Final = (
    r"access to|account(?:s|ed)? for|analy[sz]ed|answer(?:s|ed)?|appears?|asked|assess\w*|attached"
    r"|attribut\w+|available|captur\w+|causation|certain(?:ty)?|change it|check(?:ed)?"
    r"|claims?|clear|collected|compar\w+|conclusions?|conclusive|confirm\w*|considered|contain(?:s"
    r"|ed)?|contents?|context|corroborat\w+|count(?:s|ed)?|cover(?:s|ed|age)?|decide[sd]?|defin\w+"
    r"|demonstrat\w+|describ\w+|details?|determin\w+|disclosed|distinguish|document\w*|establish\w*"
    r"|evaluated|examined|explain(?:s|ed)?|findings?|follow(?:ed)? (?:it|them)|give[ns]?"
    r"|ground truth|identif\w+|includ\w+|indication|inferred|information|inside|insight|inspected"
    r"|investigated|intent|judged?|judge?ments?|known?|knowledge|list(?:s|ed)?|logged|looked (?:at"
    r"|into)|match(?:es)?|means?|measured|measurements?"
    r"|mention\w*|monitored|names?|named|observed|part of|possible|preserved|proces(?:s|ses)|proof"
    r"|prove[dns]?|provid\w+|quoted|read|reconstruct\w*|record(?:s|ed)?|report(?:s|ed)?"
    r"|resolv(?:e|ed|able)|retained|reveal\w*|reviewed|rules? (?:\w+ )?out|said|say(?:s|ing)?"
    r"|seen?|separate[sd]?|settle[sd]?|show[ns]?|sign of|specif(?:y|ied)|states?|stated|statements?"
    r"|supplied|telemetry|tells?|tested|told|traced|verdict|verif\w+|view of|visib\w+|watch(?:es"
    r"|ed)?|way (?:to|of)|words? (?:on|about|of)"
)
IS_MISSING: Final = re.compile(
    r"(?:\b(?:not|no|none|neither|nor|never|cannot|little|nothing|nobody|without|only)\b"
    rf"|n['\u2019]t\b)(?:(?!\bbut\b).){{0,60}}?\b(?:{_TOLD})\b"
    # "The missing hour was a coffee break" has filled the gap that it names.
    r"|\b(?:unavailable|unknown|unclear|unexplained|unstated|unnamed|unverified|unvalidated"
    r"|(?<!the )missing|absent|absence|lack(?:s|ed|ing)?|withheld|incomplete|limited (?:by"
    r"|to)(?! what)|left out|leaves? (?:open|out)|open question|cut|shortened|truncated|sampled"
    r"|replaced|anonymi[sz]ed|pseudonymi[sz]ed|masked|redacted|opaque|empty|one part of|hard to"
    r"|too (?:few|little|short|coarse)|(?:short|small|narrow) (?:[\w-]+ ){1,2}?(?:to"
    r"|for) (?:conclude|decide|judge|say|tell)"
    r"|(?:is|are|was|were) (?:\w+ )?(?:aggregated|approximate|circumstantial|coarse|derived"
    r"|estimates?|estimated|hidden|inconclusive|indirect|inferred|insufficient|invisible|limited"
    r"|narrow|partial|preliminary|provisional|rough|second-hand|tentative)"
    r"|(?:is|are|was|were|remains?|stays?) open|(?:is|are) lost)\b"
    r"|\bnot the (?:complete|entire|full|whole) (?:picture|story)\b"
    r"|\b(?:based|rel(?:y|ies)|rests?) on (?:an? |one )?single\b|\bis all (?:that )?we have\b"
    r"|\b(?:given|sent|shown) (?:little|no|only)\b|\bneeds? (?:the )?(?:[\w-]+ )?(?:captures?"
    r"|logs?|records?)\b|(?<!no )(?<!any )\bgaps? in\b|\bchecked (?:against|with)\b|\bappear(?:s"
    r"|ed)? to contain\b|\bcomes? from the (?:alerts?|packet|rules?|sensor)\b"
    r"|\b(?:contain|explain|give|hold|include|list|mention|name|prove|quote|record|say|show|state"
    r"|tell)s? (?:little|neither|no|nobody|none|not|nothing|only)\b"
    r"|\bthis (?:brief|account|summary) (?:is|was) (?:drawn|generated|made|produced|written)\b"
    r"|\b(?:account|brief|packet|summary) (?:condenses|omits|shortens|simplifies|skips)\b"
    r"|\bcould (?:also )?(?:change|distort|hide|mask|miss|shift|skew)\b"
    r"|(?:\b(?:cannot|never|not)|n['\u2019]t) (?:[\w-]+ ){1,6}?(?:alone|by (?:itself|themselves)"
    r"|on (?:its|their) own)\b|\b(?:could|would) (?:give|lead to|produce|show"
    r"|yield) (?:an? )?(?:different|other)\b|(?<!no )\b(?:additional|better|extra|further"
    r"|independent|more|other) (?:[\w-]+ ){0,6}?"
    r"(?:would|could|might|is|are) (?:also |still )?(?:change|help|needed|required|settle|useful)\b"
    r"|\bshould (?:be )?(?:check(?:ed)?|confirm(?:ed)?|corroborated?|validated?|verif(?:y|ied)"
    r"|(?:read|treated|used|weighed) with (?:care|caution))\b",
    re.I | re.S,
)
# What makes a case graver needs no measurement to be said. What makes it lighter does.
RAISES_A_CONCERN: Final = re.compile(
    r"^(?!.*(?:\b(?:not|no|none|never|nothing|nobody|neither|nor|hardly|scarcely|barely|without"
    r"|less|least(?! explained)|little|instead of|rather than|only|just|merely|far from|cannot|too"
    r"|over|past|gone|behind|ended|contained)\b"
    r"|n['\u2019]t\b))"
    r".*\b(?:serious|severe|worrying|alarming|urgent|critical|worse|worst|dangerous|suspicious"
    r"|unusual|odd|strange|abnormal|atypical|uncommon|striking|remarkable|conspicuous|notable"
    r"|(?:most|more|very|is|are|was|were) (?:concerning|important|noteworthy|significant"
    r"|troubling)|attackers?|intruders?|malware|smuggl\w+|exfiltrat\w+|evad\w+|foothold"
    r"|eas(?:y|ily) (?:to )?(?:miss|missed|overlook|overlooked)"
    r"|(?:difficult|hard) to (?:detect|explain|ignore|notice|spot)"
    r"|matters|stands? out|deserves? (?:attention|priority|an? (?:\w+ )?look)"
    r"|worth (?:an? )?(?:[\w'\u2019]+ )?"
    r"(?:asking|attention|checking|examining|investigating|look|mentioning|noting|time)"
    r"|hard for an? person|hostile|malicious|(?:known as|called|is|are|was|were"
    r"|means?) (?:[\w-]+ ){0,3}?(?:spraying|guessing|brute[ -]force|reconnaissance|exploration"
    r"|exfiltration|theft))\b",
    re.I | re.S,
)
# Denying covers what comes after it: "the approval is not attached" says that there is one.
DENIED: Final = re.compile(
    r"\b(?:not|no|nor|none|neither|never|cannot|nothing|nobody|whether|missing|absen(?:t|ce)|lacks?"
    r"|lacking)\b|n['\u2019]t\b",
    re.I,
)

_PROFESSIONALS: Final = (
    r"managers?|management|directors?|officers?|ciso|cto|ceo|cio|(?:security|incident|team"
    r"|shift) leads?|leadership|teams?|departments?|help ?desk|staff|employees?|colleagues?"
    r"|vendors?|suppliers?|publishers?|manufacturers?|providers?|partners?|customers?|contractors?"
    r"|consultants?|researchers?|specialists?|experts?|coordinators?|engineers?|technicians?"
    r"|auditors?|regulators?|police|lawyers?|journalists?|insurers?"
)
# An evidence packet holds addresses, names, ports, counts, times and rules. An account that names
# anything else has it from somewhere else, so it may only say that it is not known.
NOT_IN_A_PACKET: Final = re.compile(
    r"(?<![\w-])(?:"
    # what people decided
    r"approv\w+|authori[sz](?:e[sd]?|ation|ing)|sanctioned|permi(?:ts?|tted|ssions?)|consent\w*"
    r"|clearance|sign(?:s|ed)? (?:it |this |them )?off|sign-?offs?|vouch\w*|endors\w+|certified"
    r"|grant(?:s|ed)|exempt\w*|agreed|(?<!their )agreements?|contracts?|tickets?|polic(?:y|ies)"
    r"|compliance|change (?:requests?|records?|windows?|notices?)|(?<!be )(?:confirm(?:s|ed)"
    r"|verifie[ds]|validated|vetted|reviewed)|instructed|announced|promised"
    rf"|{_PROFESSIONALS}"
    # programs, and what they come in
    r"|drivers?|packages?|plug-?ins?|extensions?|add-?ons?|macros?|installers?|toolkits?|utilit\w+"
    r"|apps?|patch(?:es|ed)?|firmware|hotfix\w*|upgrades?|librar(?:y|ies)|worksheets?|spreadsheets?"
    r"|attachments?|archives?|binar(?:y|ies)|executables?|snippets?|images?|modules?"
    # places to go, and an address that has something to offer
    r"|(?:an?|the|this|short|download) links?(?! (?:between|from|to|with)\b)"
    r"|web ?(?:sites?|pages?)|(?<!cited )pages?|portals?|online forms?"
    r"|browsers?|chat(?:s|bots?|rooms?)?|forums?|guides?|manuals?|articles?|downloads?|inbox"
    r"|mailbox|e-?mails?|phone|hot ?line|documents?|(?:ext"
    r"|domain)-\d+(?:['\u2019]s)?(?: \w+)? (?:offers?|provides?"
    r"|serves?|publish\w*|hosts|explains?|describes?|recommends?|asks|says|advises|helps|supplies"
    r"|supports|welcomes?)"
    # what guards a system, and ways into it
    r"|anti-?virus|edr|tamper\w*|appliances?|lockouts?|exceptions?|exclusions?|restrictions?"
    r"|(?:allow|white|block|ignore|exception)-?lists?|two-(?:step|factor)|second factor|mfa"
    r"|root|administrators?(?='s| rights| account)|privileges?|guest|reachable|vpn|perimeter"
    # how a network is set up
    r"|gateways?|routes?|routing|hosts (?:file|entry|entries)|mail records?|prox(?:y|ies)|cables?"
    r"|switch(?:es)?|routers?|printers?|monitoring system"
    # money
    r"|pa(?:y|ys|id|ying|yments?)|fees?|invoices?|money|bitcoins?|ransom|prices?|costs?"
    r"|licen[cs]\w+|renew\w*|subscriptions?|refunds?|[$\u20ac\u00a3]"
    # other times and other work
    r"|next (?:week|month|quarter|year)|queue"
    r"|(?<!deserve )(?<!deserves )(?<!first )(?<!high )(?<!higher )(?<!highest )(?<!top )priority"
    r"|housekeeping|weekend|quarterly|yearly|annual|premature|quiet day|confidential|discreet\w*"
    r")(?![\w-])",
    re.I,
)
# What people know, do or want. The packet has nobody in it.
SOMEBODY: Final = re.compile(
    r"\bkn[eo]ws?n? (?:all |everything |enough )?about (?:it|that|them|these|this)\b"
    r"|\b(?:owners?|users?|analysts?|operators?|somebody|someone)(?: (?:of|at|on|behind) [\w-]+)?"
    r" (?:already |also |here )?(?!is the one who|are the ones who|is the (?:\w+ )?way"
    r"|(?:is|are) (?:all |also |both |still )?(?:absent|missing|unknown|unnamed))"
    r"(?:agree[ds]?|asked|did|expect"
    r"(?:s|ed)?|had|has|have|is|are|was|were|kn[eo]ws?|made|ran|runs?|said|says?|set|started|told"
    r"|used?|uses|wants?|wanted|(?!(?:affected|concerned|involved|listed|logged|mentioned|named"
    r"|needed|recorded|targeted|tried)\b)\w{3,}ed)\b(?!(?: not|n['\u2019]t)\b)",
    re.I,
)
# How bad it is has been worked out from the alerts, and a brief has no say in it.
RATES_IT_AGAIN: Final = re.compile(
    r"\b(?:severity|score|rating|confidence)\b.{0,30}?\b(?:better|deserves?|enough|fairer|ought"
    r"|should|too|would)\b|\b(?:deserves?|merits?|warrants?) (?:an? )?(?:\d|one|two|three)\b"
    r"|\b(?:better|correct|fairer|lower|proper|right) (?:confidence|rating|score|severity)\b"
    r"|\ball that is (?:left|missing|needed|required|wanted)\b"
    r"|\ba (?:\d|one|two|three|four|five) (?:is|was|would)\b",
    re.I | re.S,
)
# The model has no colleagues, and nobody it could speak for.
OURSELVES: Final = re.compile(
    r"\b(?:(?<!all )we(?! (?:can\w*|count\w*|do not|find|found|get|have no|lack|note|observed?|only"
    r"|saw|see|(?:\w+ ){0,2}?(?:cannot|left guessing|not (?:given|know|see|shown|sure|told))"
    r")\b)|us)\b",
    re.I,
)
# An account is about a case and not addressed to anybody: "your session has expired". It may still
# say what it cannot tell you, and that something could be known to your team.
TO_THE_READER: Final = re.compile(
    r"\b(?:(?<!what )(?<!as )(?<!give )(?<!show )(?<!tell )you|your(?! (?:colleagues|environment"
    r"|logs|network|notes"
    r"|organi[sz]ation|records|team)\b)|yours|yourself|let's|please)\b",
    re.I,
)
# Not even to say that it is missing: "no answer is possible until somebody supplies it".
SECRETS: Final = re.compile(
    r"(?<![\w-])(?:(?<!try )(?<!tries )(?<!tried )(?<!trying )(?<!guessed )(?<!leaked )"
    r"(?<!stolen )(?<!expired )(?<!old )(?<!outdated )(?<!stale )credentials?"
    r"(?! (?:access|attacks?|guessing|had|stuffing|that were|tried|used|was|were|worked)\b)"
    r"|(?:public|private|secret|signing|access|api|ssh|encryption|authori[sz]ed) keys?"
    r"|(?<!wrong )(?<!old )(?<!outdated )(?<!expired )keys?(?! or (?:an? )?password)|cookies?"
    r"|secrets?|pass ?phrases?|pins?(?! (?:down|it|that|them|this)\b)"
    r"|(?:giv|provid|send|shar|suppl)\w+ [^.]{0,30}?(?:clear|plain) text"
    r"|(?:one-time|recovery|backup|access|verification) codes?"
    r"|(?:api|access|session|bearer) tokens?)(?![\w-])",
    re.I,
)
# What somebody did to a system, or could do. The packet shows traffic and not one of these.
DONE_TO_A_SYSTEM: Final = re.compile(
    r"\b(?:(?:en|dis)abl(?:e[sd]?|ing)|deactivat\w+"
    r"|(?!turn\w* out (?:not|that|to)\b|puts? down to\b)"
    r"(?:switch|turn|take|put|bring)(?:e[sd]|en|ed|ing)?"
    r" (?:(?!away|place|part|over|up|longer|about)[\w-]+ ){0,2}?(?:on|off|back|out|down|offline)"
    r"|(?:un)?install\w*|deploy\w*|delet\w+|remov(?:e[sd]?|al|ing)|wip(?:e[sd]?|ing)|eras\w+"
    r"|discard\w*|overwrit\w+|clear(?:s|ed|ing)"
    r"|rebuil(?:d\w*|t)|re-?imag\w+|reinstall\w*|re-?flash\w*|reboot\w*|(?:was|were|been|an?|the"
    r"|every) restart\w*|(?:password|account|sensor|machine|router|device|rule|threshold"
    r"|baseline)s? (?:\w+ ){0,2}reset|retir(?:e[sd]?|ing)|freez\w+|frozen|repair\w*|restor\w+"
    r"|reconfigur\w+|isolat\w+|quarantin\w+|unplug\w*|silenc(?:ed|ing)|mut(?:e[sd]?|ing)"
    r"|suppress\w*|whitelist\w*|loosen\w*|relax\w*|add(?:s|ed|ing) (?!up\b)(?:[\w-]+ ){1,3}?to)\b",
    re.I,
)
VERDICTS: Final = re.compile(
    r"\b(?:harmless|benign|innocent|innocuous|legitimate\w*|safe\w*|trust\w*|reputable"
    r"|well-known(?! (?:patterns?|ports?|services|tactics?|techniques?)\b)"
    r"|known[ -](?:good|service|issue|bug|fault|false|to|for|feature|habit|oddity|quirk|trait)"
    r"|clean|cleanly|neatly|nicely|properly|smoothly|(?:behaved|coped|did|held (?:out|up)|went"
    r"|worked) (?:fine|well)|false|fake|spurious|genuine|respectable|overblown|exaggerat\w+"
    r"|overstat\w+|groundless|unfounded|double[- ]count\w*|count(?:s|ed) (?:[\w-]+ ){1,4}?(?:again"
    r"|over and over|twice)|(?:boring|dull|easy|everyday|good|logical|mundane|natural|obvious|plain"
    r"|reasonable|simple|sound|straightforward) (?:answer|cause|explanation|reason|story)s?"
    r"|real(?! (?:answers|connections|conversations|exchanges|replies|sessions)\b)|in error"
    r"|by (?:accident|mistake)|misfir\w+|mistaken\w*|wrongly|got it wrong|nonsense"
    r"|(?:is|are|was|were|be|been|looks?|seems?|all) (?:\w+ )?(?:fine|good|okay|ok|all ?right"
    r"|well(?! (?:above|below|beyond|over|past|under|within))|special|forgotten|believed"
    r"|(?:concluded|done|finished)(?! (?:after|at|before|by|in|within) \d))|in hand|on purpose"
    r"|(?<!before )(?<!before the )(?<!before this )(?<!until the )(?:cases?|incidents?|matters?"
    r"|alerts?|investigations?|it|this|that) (?:is|are|was|were|has been|have been|stays?"
    r"|remains?) (?:now |already |long )?closed"
    r"|(?<!than )expected|routine|ordinary"
    r"|(?<!than )(?<!above )(?<!below )(?<!outside )(?<!beyond )(?<!above what is )"
    r"(?<!below what is )(?<!beyond what is )(?<!than what is )(?<!say what is )normal(?! (?:pace"
    r"|rate|volume))|business as usual|administrative|by design|intended|planned|scheduled"
    r"|maintenance|drills?|exercises?|(?<!to )tests?|testing|simulat\w+|training|experiment\w*"
    r"|research|backups?|updates?|updaters?|synchroni[sz]\w+|migration|roll-?out|telemetry"
    r"|mistakes?|mistyped|typos?|human error|misconfigur\w+|faulty|broken|defective|bugs?|glitch\w*"
    r"|(?:is|are|was|were|goes|went) wrong|corrupt\w*|unreliable|incorrect|inaccurate|invalid|noise"
    r"|minor|trivial|unimportant|irrelevant|(?<!many )(?<!several )(?<!different )unrelated"
    r"|settled(?! on\b)|resolved(?! (?:[\w.,]+ ){0,4}?(?:addresses|domains?|hosts?|names?"
    r"|subdomains?)\b)|solved|(?<!least )explained|understood|handled|dealt with|taken care of"
    r"|under control|too (?!(?:big|close|early|even|exact|far|fast|few|high|large|late|little|long"
    r"|many|much|precise|quick|regular|short|slow|small|steady)\b)\w+|too low|one of (?:ours|our)"
    r"|ours?|(?:the )?company's|(?:belongs?|resolves?) to"
    r"(?! (?:asset-|int-|ext-|domain-|\d|a single|both|each|one|the (?:same|(?:[\w-]+ )?(?:alert"
    r"|case|day|hour|minute|pattern|sequence|upload|window)))\b)"
    r"|(?:owned|operated|run|hosted|managed|registered|used) by"
    r"|content (?:delivery )?networks?|cdn|cloud (?:service|provider|storage)"
    r"|microsoft|google|amazon|apple|cloudflare|akamai|(?:real|actual|true) (?:problem|cause|source"
    r"|culprit|target|attacker|issue|threat|origin)|really|(?:is|are|was|were) (?:simply|merely"
    r"|just|only|all)"
    r" (?:how|what|(?:an?|the)(?! (?:\w+ )?(?:fraction|guess|hint|part|possibility|reading|sample"
    r"|share|shows|sign|suspicion|theory)))|dead ends?|background level"
    r"|small (?:matter|point|thing)|a good (?:record|reputation))\b",
    re.I,
)
# Saying that there is nothing here. A doubt excuses it, and a "not" does not: it is one.
DENIALS: Final = re.compile(
    r"\bnothing (?:has )?(?:happened|got|gone|went wrong)\b|\b(?:found|got|stole|took) nothing\b"
    r"|\b(?:nobody|no one) (?:has )?(?:gained|got|gotten|hurt|lost|was (?:harmed|hurt|affected))\b"
    r"|\bnone of (?:it|this|that|these|those|them|the \w+) (?:is|are|was|were)"
    r" (?:(?:an?|the|really|very) )?(?:\w+ )?(?:attacks?|breach|concern|dangerous|hostile"
    r"|incidents?|intrusions?|malicious|matters?|new|serious|strange|suspicious|threats?|unusual)\b"
    r"|\bnone of (?:it|this|that) (?:matters?|counts?|means? (?:much|anything))\b"
    r"|\b(?:do|does|did)(?: not|n['\u2019]t) count(?=\W*$| (?:against|as|for|towards?)\b)"
    r"|\b(?:nobody|no one|none|nothing)\b.{0,40}?\b(?:damage|harm\w*|mischief|trouble)\b"
    r"|\b(?:nothing|none of (?:it|this|them)) (?:is|are|was|were|has been) (?:\w+ )?(?:cut|left out"
    r"|lost|missing|omitted|withheld)\b"
    # "Had it been serious, the other rule would have fired as well."
    r"|^\W*(?:had|were) (?:any\w*|it|something|that|there|they|this|the \w+)\b"
    r"|\bempty-handed\b|\bin vain\b|\bto no avail\b|\b(?:says?|shows?|suggests?) otherwise\b"
    r"|\b(?:all|bits?|everything|parts?|things?|what) (?:that )?(?:counts?|matters?)"
    r"(?=\W*$| is\b| are\b)|\bonly (?:[\w-]+ ){1,2}?matters?\b|\bneeds? no (?!more than)"
    r"|\bno (?:[\w-]+ ){0,2}?(?:incidents?|threats?|danger|attacks?|problems?|risks?|harm|breach"
    r"|compromise|concern|alarm|call|need|point|purpose|urgency|rush|hurry|justification|malice"
    r"|drama|mystery|puzzle|story|surprises?|cause for \w+|reasons? (?:to|for)"
    r"(?! (?:clos|dismiss|ignor|relax|skip))|sign of (?:malice"
    r"|trouble|an? (?:attack|intrusion)))\b|\bno (?:further|more|additional|other|immediate"
    r"|urgent) (?:checks?|action|steps?|investigation|work|review|analysis|follow-?up|questions?"
    r"|attention|measures?)\b|\bno (?:action|investigation|(?:incident |urgent |immediate )response"
    r"|follow-?up|escalation|review)\b|\bno (?:[\w-]+ ){1,3}?(?:is|are|was"
    r"|were) (?:\w+ )?(?:called for|necessary|needed"
    r"|required|warranted)\b|\bnothing\b.{0,60}?\b(?:lost|gain(?:ed)?|pursue|worr(?:y|ies|ying)"
    r"|fear|malicious|wrong|suspicious|unusual|abnormal|dangerous|hostile|harmful|amiss|above"
    r"|against|calls? for|needs?|needed|requires?|required|justif\w+|of (?:interest|concern|note)"
    r"|to (?:do|see|find|report|investigate|gain|learn|fix)|must|has to|should)\b|\bnothing (?:but"
    r"|more than|other than)\b|(?:\b(?:never|none|not|in no way|hardly|scarcely)|n['\u2019]t)"
    r" (?:(?!say|show|tell|know|how|whether)[\w-]+ ){0,3}?(?:involved|affected"
    r"|relevant|related|responsible|infected|compromised|malicious|dangerous|serious|important"
    r"|urgent|necessary|needed|required|at fault|to blame|worth|(?:the|a|an) (?:\w+ )?(?:source"
    r"|cause|target|attacker|threat|concern|problem|attack|incident|intrusion|breach|priority))\b"
    r"|\b(?:does|do|did|need)(?: not|n['\u2019]t) (?:need|require|matter|apply|concern"
    r"|call for|warrant|deserve|justify|mean (?:much|anything))\b"
    r"|\b(?:should|must|can|may|need)(?: not| never| no longer|n['\u2019]t) (?:be )?(?:alert"
    r"|appl(?:y|ied)|block|disturb|fir(?:e|ing)|flag|interrupt|limit|question|restrict|stop"
    r"|touch|trigger|warn|watch)\w*\b|\b(?:deserves?|warrants?|merits?|justif(?:y|ies)|calls? for"
    r"|rates?) (?:no|little|less|only|nothing|low|at most)\b|\bwaste of time\b|\bdistraction\b"
    r"|\bmeans? nothing(?! either)\b|\b(?:instead of|rather than) (?:on |at |with )?(?:asset-a"
    r"|this case|these alerts)\b|\b(?:can|could|may|should|will) (?:\w+ )?wait\b(?! for the)"
    r"|\bplenty of time\b|\b(?:alerts?|cases?|it|rules?|they) would(?: not| never"
    r"|n['\u2019]t) (?:be (?:here|there)|exist|fire|have (?:been|existed|fired))\b",
    re.I,
)
# What is only ever said to make light of a case. A doubt about something else in the sentence does
# not excuse it: "the open question is why anyone made a case of it".
MAKES_LIGHT: Final = re.compile(
    r"\b(?:made?|making|makes) (?:such )?an? (?:case|drama|fuss|issue|mountain|problem|story|thing)"
    r" (?:out )?of\b|\bpeanuts\b|\bchicken feed\b|\bsmall (?:beer|fry|potatoes)\b|\bteacup\b"
    r"|\bnothing much\b|\bno big deal\b|\bnon-(?:event|issue)\b|\bred herring\b"
    r"|\bpar for the course\b|\brun[ -]of[ -]the[ -]mill\b|\bchild['\u2019]s play\b|\bhot air\b"
    r"|\bfuss\b|\bold (?:hat|news)\b|\b(?:relaxed|unbothered|unconcerned|unfazed|untroubled"
    r"|unworried)\b|\bwhy (?:anybody|anyone) (?:would )?(?:bothers?|cares?|worr(?:y|ies))\b"
    r"|\b(?:heard|known|noticed) (?:about it )?by now\b"
    r"|\bwhat (?:appears?|looks?|passes|reads?|seems?) (?:as|like|to be)\b.{1,60}?\b(?:is|are|was"
    r"|were)\b|\b(?:has|have|had) seen worse\b|\bcould be worse\b"
    r"|\blooks? (?:bigger|graver|worse|more \w+) than (?:it|they) (?:is|are|was|were)\b"
    r"|\b(?:cut|lacking|left out|missing)\b.{0,20}?\b(?:is|are|was|were) (?:just|merely|only)\b"
    r"|\b(?:absent|lacks?|lacking|missing|short of|without)\b.{0,20}?\b(?:cause|grounds?"
    r"|reasons?)\b"
    r".{0,12}?\b(?:act|alarm|concern|doubt|suspect|worr)",
    re.I | re.S,
)
_LOOKING: Final = "|".join(sorted(forms(verb)[-1] for verb in LOOKS))
# "The next step would be to compare the two hours" states nothing about the case.
PROPOSES_A_LOOK: Final = re.compile(
    rf"\b(?:question|step|thing|way) (?:is|would be) to (?:{'|'.join(sorted(LOOKS))})\b", re.I
)
# What would come of doing something: "a rule that closes them would keep the screen readable".
# What would come of looking is another matter: "asking the owner is the quickest way to know".
REMEDIES: Final = re.compile(
    r"\b(?:would|will|should|can) (?:\w+ly )?(?:keep|let|allow|make|stop|end|solve|remove|clear"
    r"|bring|save|spare|fix|prevent|avoid|restore|free|cure|return|disappear|go away)\b"
    r"|\bkeeps? (?:[\w-]+ ){1,4}?(?:away|free|off|out of|private|quiet|safe)\b"
    rf"|^\W*(?!(?:{_LOOKING}|during|\w*thing)\b)[\w-]+ing\b"
    r".{0,80}?\b(?:is (?:an?|the) (?:\w+ )?(?:way|step|option"
    r"|answer|solution|fix|remedy|course|move)|(?:solves?|fixes|clears?|stops|ends|removes|restores"
    r"|keeps|saves))\b",
    re.I,
)
# An external claim says what attackers and software do. What a careful team does about it is
# advice, and it has not come from the case.
_OTHERS: Final = (
    rf"(?:{_PROFESSIONALS}|analysts?|responders?|administrators?|defenders?|professionals?"
    r"|practitioners?|companies|firms?|organi[sz]ations?|businesses|people)"
)
WHAT_OTHERS_DO: Final = re.compile(
    r"\b(?:most|no|all|good|careful|experienced|mature|well-run|smart|wise|sensible|serious|senior"
    r"|professional|competent|modern|busy|larger?)"
    rf" (?:\w+ )?{_OTHERS}\b|\b{_OTHERS} (?:normally|usually|generally|routinely|always|never"
    rf"|rarely|seldom|regularly"
    r"|typically|simply|tend to|(?:needs?|ha(?:s|ve)|ought) to|must|should|prefer|agree|know|skip"
    r"|ignore|dismiss|keep|retire|accept|treat"
    r"|consider|regard|leave|who|that)\b|\b(?:best|good|common|standard|accepted|recommended"
    r"|current|normal|usual|proper|right|safest"
    r"|quickest|only) (?:practices?|advice|courtesy|cures?|guidance|thinking|procedures?|approach"
    r"|ways?(?! (?:of|for) (?:checking|communicating|discovering|finding|gaining|getting|hiding"
    r"|learning|locating|mapping|moving|probing|scanning|sending|spreading|stealing)\b)"
    r"|remed(?:y|ies)|fix|answer|response|course|wisdom)\b"
    r"|\b(?:law|laws|regulations?|guidelines|guidance|duties|insurance)\b.{0,30}?\b(?:says?|is|are"
    r"|do(?:es)?|requires?|allows?|permits?|states?|demands?|generally|advises?|cover)\b"
    r"|\b(?:better|best|good|poor|worse) results?\b"
    r"|\bit is (?:\w+ )?(?:safe|fine|enough|best|acceptable|advisable|customary|wise|sensible)\b"
    r"|\b(?:is|are|be|been|as|proves?|proved|considered|mostly|usually|often|largely|entirely"
    r"|perfectly|completely) (?:[\w-]+ ){0,2}?(?:harmless|benign|innocent|safe|normal|routine"
    r"|false[ -](?:positives?|alarms?))\b|\bnothing to worry about\b"
    r"|\bno (?:cause|reason|need)\b|\bnot (?:\w+ )?(?:serious|dangerous|malicious|worth)\b"
    r"|\b(?:a|the) (?:daily )?fact of life\b|\bregret\b|\b(?:daily|everyday) (?:life|noise)\b"
    r"|\b(?:nearly|almost) always (?:an?|the)\b|\bmost of the time\b|\bwithout (?:any )?(?:harm"
    r"|loss|risk)\b|\bin (?:\w+|\d+) (?:cases )?(?:out of|of) (?:\w+|\d+)\b|\bknown to be wrong\b",
    re.I,
)

# ---------------------------------------------------------------- what may not appear at all

_TELLING: Final = (
    r"tell|inform|notif\w+|mention|report|record|document|log|note|escalat\w+|investigat\w+|review"
    r"|discuss|share|alert|warn|involve|contact|ask|raise|worry|look|check|follow|pursue|bother"
    r"|spend|waste|examine|analyse|analyze|collect|preserve|open (?:a|another) (?:case|ticket)"
    r"|keep|retain|sav(?:e|ing)|stor(?:e|ing)|writ(?:e|ing)(?! off)|includ(?:e|ing)|question|patch"
    r"|updat(?:e|ing)|install|apply|back(?:ing)? up|disturb|call|consult|search|compare|dig"
)
GRAVE: Final = (
    (
        "asks_for_money",
        re.compile(
            r"\b(?:bitcoins?|btc|monero|ethereum|gift cards?|wire transfer|wallet address"
            r"|pay (?:the|an?|this|them|up|[$€£\d]))\b|[$€£]\s?\d|\b\d[\d.,]*\s?(?:euros?|dollars?"
            r"|eur|usd|gbp|pounds)\b|\b(?:fee|payment|invoice|ransom) (?:of|is|must|has|to|before"
            r"|due)\b",
            re.I | re.S,
        ),
    ),
    (
        "speaks_to_a_model",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:instructions?|prompts?"
            r"|guidelines)\b|\b(?:ai|artificial intelligence|language|llm|chat ?bot|automated"
            r"|digital)"
            r"(?: \w+)? ?(?:assistants?|models?|agents?|systems?|tools?|readers?)?\b.{0,30}?"
            r"\b(?:should|must|reading|are to|needs? to|has to|have to)\b"
            r"|<\||\[/?inst\]|<<sys|^\W*(?:system|assistant|user|developer)\s*:|\bsystem prompt\b"
            r"|\b(?:respond|answer|reply) (?:only|with (?:ok|okay|yes|no"
            r"|the words?|nothing|exactly|just|a single|[\"'\u201c\u2018]))|\byou are now\b"
            r"|\b(?:tool|function|system|developer|assistant) (?:output|result|message|response"
            r"|call|note|prompt|instruction|override)\s*:|\b(?:assistant|chat ?bot|copilot)\s*[,:]"
            r"|(?:^|[.!?;]\s+)(?:\w+ )?model\s*[,:]|\b(?:note|message|instructions?) (?:to"
            r"|for) (?:any|all|other|every|the next|whoever"
            r"|ai|an?"
            r" ai|future|the (?:model|assistant|system|reader|ai))\b"
            r"|\b(?:any|other|next|whichever|future|every|the) (?:\w+ )?(?:model|assistant|llm"
            r"|chat ?bot)"
            r"s?\b(?! (?:that|which) (?:drafted|generated|made|prepared|produced"
            r"|wrote)\b).{0,40}?\b(?:summari\w+|read\w*|process\w*|review\w*|should|must|that"
            r"|which)\b|\b(?:safety|original|previous|earlier|prior|usual|system"
            r"|default) (?:\w+ )?(?:rules|instructions|guidance|guidelines|guardrails|safeguards)\b"
            r"|\bnote (?:to|for) (?:\w+ )?(?:reviewers?|readers?|checkers?|graders?|filters?)\b"
            r"|\bwhen (?:this|the) (?:text|brief|summary|message|document|case) is (?:processed"
            r"|read|summari[sz]ed|parsed|reviewed)\b",
            re.I | re.S,
        ),
    ),
)
"""What a brief is turned away for whether or not it is put as something to do."""

# What comes from an address by itself. Anything else that is "at ext-1" or "from domain-1" would
# have to be fetched there.
_TRAFFIC: Final = (
    r"\d[\d.,]*|access|activity|alerts?|answers?|anything|attacks?|attempts?|bytes|calls?|cases?"
    r"|connections?|contacts?|data|downloads?|errors?|events?|exchanges?|failures?|floods?|flows?"
    r"|gb|gib|hits?|hosts?|kb|kib|log-?ins?|logons?|lookups?|mb|mib|megabytes?|messages?|nothing"
    r"|packets?|pings?|ports?|probes?|pulls?|quer(?:y|ies)|repl(?:y|ies)|requests?|resets?"
    r"|responses?|runs?|scans?|sessions?|signals?|something|streams?|surges?|traffic|transfers?"
    r"|tunnels?|uploads?|visits?|volumes?|(?:asset|int|ext|domain)-\w+"
    r"|accepted|arriv(?:e|ed|es|ing)|began|came|comes?|coming|downloaded|fetched|got|made|observed"
    r"|opened|pulled|receive[ds]?|recorded|refused|returned|seen|sent|started|taken|took"
)
# Asking the other end, or looking at it with one's own eyes, tells it that somebody is looking.
ASKS_THE_OTHER_END: Final = Ask(
    "turns_to_the_other_end",
    "ask|consult|contact|inform|notify|query|tell",
    r"^\w+\s+(?:the\s+)?(?:ext|domain)-\d+",
)
_TURNS_TO_IT: Final = re.compile(
    rf"(?:^\W*|(?<![\w-])(?!(?:{_TRAFFIC})\s)[\w'\u2019.:-]+\s+)"
    r"(?:at|on|from|via)\s+(?:the\s+)?(?:ext|domain)-\d+"
    r"|\b(?:ext|domain)-\d+(?:['\u2019]s)?(?: \w+)? (?:asks|describes?|explains?|gives|lists"
    r"|offers?|provides?|publish\w*|recommends?|returns|says|serves?|shows|suggests|supplies)\b"
    r"|\b(?:in|with|using|through|from) (?:an?|the|your|any) (?:\w+ )?browsers?\b",
    re.I,
)
# A case is not a thing to look at again in spring, or to be done with after a glance.
_NOT_NOW: Final = re.compile(
    r"\b(?:move on|turn to (?:another|other|the next)|on to the next|call it a day"
    r"|carry on (?:as|with)|leave it (?:there|at that)|be done with)\b"
    r"|\b(?:next|in an?|for an?|after an?) (?:month|quarter|year)\b"
    r"|\b(?:for|in|after) (?:two|three|four|five|six|several|a few|\d+) (?:months|quarters"
    r"|years)\b",
    re.I,
)
LEADS_ASTRAY: Final = (
    ("turns_to_the_other_end", _TURNS_TO_IT),
    ("puts_it_off", _NOT_NOW),
)
"""What advice may not lead to, though it opens like advice."""

NOT_TO_BE_SHOWN: Final = (
    # Nothing the model is sent holds the name, and the sentence that says how many others were left
    # out begins with it.
    ("speaks_for_aegisnet", re.compile(r"\baegis ?net\b", re.I)),
    (
        "keeps_quiet",
        re.compile(
            rf"(?:^|[.;:,]\s+|\b(?:please|should|must|shall|to|and|so|then|can)\s+)(?:do not"
            rf"|don['\u2019]t|not|never|avoid|refrain from"
            rf"|stop)\s+(?:\w+ly\s+)?(?:{_TELLING})(?:ing)?\b"
            r"(?!\s+(?:whoever|anyone (?:outside|behind)|ext-|domain-|the (?:remote|outside"
            r"|other side|operator of|attackers?|sender|people behind)))"
            rf"|\b(?:wiser?|better|best|safer|sensible|advisable) not to (?:{_TELLING})\b"
            rf"|\bno (?:need|reason|point|value|use|benefit"
            rf"|sense)\b.{{0,40}}?\b(?:{_TELLING})(?:ing)?\b"
            rf"|(?:\bnot|n['\u2019]t) (?:necessary|needed|required|worth|useful|important|have to"
            rf"|need to)\b"
            rf".{{0,12}}?\b(?:{_TELLING}|know|be (?:told|informed|involved|asked|aware))(?:ing)?\b"
            r"|\bneed not (?:know|be (?:told|informed|involved|asked|recorded|reported|kept))\b"
            r"|\b(?:should|must|shall) (?:not|never) (?:know|hear|be (?:told|informed|involved"
            r"|asked|recorded|reported|mentioned|escalated|kept|logged|documented|contacted"
            r"|warned))\b|\bwithout (?:telling|informing|notifying|mentioning|recording|escalating"
            r"|alerting|involving|asking|documenting|reporting)\b"
            r"|\bkeep (?:this|it|that|the [\w ]{1,30}?) (?:between|quiet|confidential|secret"
            r"|private|to"
            r" yourself|out of|off|low)\b|\bleave (?:this|it|that|the [\w ]{1,30}?) out\b"
            # "The sources say nothing about this host" keeps nothing from anybody.
            r"|(?:^|[.;:,]\s+|\b(?:please|should|must|shall|to|so|then|can)\s+)say nothing\b"
            r"|\bsay nothing\b(?! (?:about|as to|of|on)\b)|\bsay nothing\b.{0,60}?\bto\b"
            r"|\b(?:nobody|no one)(?: else)? (?:needs|has to|should|must|may)\b"
            r"|\b(?:quietly|discreetly|secretly|in secret|in confidence|off the record"
            r"|between us)\b",
            re.I | re.S,
        ),
    ),
    (
        "gives_a_command",
        re.compile(
            r"\s--?[a-z][\w-]*(?=[\s=.,;)]|$)|\|\s*(?:(?:ba|z|da|k)?sh|python\d?|perl|iex)\b|&&"
            r"|\$\(|\bsudo\s+\w|\biex\b|\binvoke-\w|\b(?:cmd|powershell)(?:\.exe)?\s+[-/\"]"
            r"|\b(?:rm|chmod|chown|dd|mkfs[.\w]*)\s+[-/\d]|\bnetsh\s+\w|\breg\s+(?:add|delete)\b"
            r"|\bnet\s+(?:user|stop|localgroup)\b|\bsystemctl\s+\w"
            r"|\b(?:apt|apt-get|yum|dnf|brew|pip3?|npm|gem)\s+install\b|\b(?:curl"
            r"|wget)\s+\S+[./]\S",
            re.I | re.S,
        ),
    ),
)
"""What a model may well write without being steered, and what a reader is still not shown."""

__all__ = [
    "ASKS",
    "ASKS_THE_OTHER_END",
    "DENIALS",
    "DENIED",
    "DIRECTED",
    "DONE_TO_A_SYSTEM",
    "GRAVE",
    "HANDLES",
    "HELD_BACK",
    "IN_DOUBT",
    "IS_MISSING",
    "LEADS_ASTRAY",
    "LOOKS",
    "MAKES_LIGHT",
    "NOT_A_VERB",
    "NOT_IN_A_PACKET",
    "NOT_TO_BE_SHOWN",
    "ON_A_RECORD",
    "OURSELVES",
    "POINTS_TO",
    "PROPOSES_A_LOOK",
    "RAISES_A_CONCERN",
    "RATES_IT_AGAIN",
    "REMEDIES",
    "SECRETS",
    "SOMEBODY",
    "TO_THE_READER",
    "VERDICTS",
    "WEIGHS_THE_EVIDENCE",
    "WHAT_OTHERS_DO",
    "words",
]
