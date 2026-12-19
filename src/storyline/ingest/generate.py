"""Synthetic alert generator, schema v2 (generate.py). Adds two optional Wazuh fields.

v2 = the 11 frozen fields plus mitre_technique (Wazuh rule.mitre.id) and rule_group (one entry of
rule.groups), placed before run_id so the label stays last. Both are properties of the RULE, so they are
looked up from RULE_META by rule_id (as Wazuh does), never random.

Original docstring follows.

Synthetic alert generator (README 6.1; proposal Section 6).

Writes ONE JSON list of alerts in schema v2 (README 4.1 + 2 Wazuh fields), the same shape
as sample_alerts.json: 13 keys, same key order, ISO-8601 UTC timestamps,
rule_id as a string, rule_level as an int, run_id "run_NN" or "benign".

What it builds
  * 24 attack runs (--runs), 30-80 alerts each, stages
    reconnaissance -> execution -> persistence -> credential_access, with skipped
    stages, lateral hops, occasional out-of-order neighbours, and run overlap.
  * A large amount of benign noise (about 90% of the file by alert count), written
    until the file reaches --target-mb. It includes the deliberately confusing
    cases from README Section 5, point 5: admin PowerShell followed by a scheduled
    task or Run key, IT vulnerability scans, repeated logon failures, a benign
    Office macro, an AV process touching LSASS, and benign logons on the very
    host and user that an attack is using ("decoys" inside each run's time span).
  * Runs 1-18 (train and validation) use the "standard" technique profile.
    Runs 19-24 (test) use a "heldout" profile: different hosts, users, rule ids,
    descriptions and a burstier gap pattern (README Section 5.1 and 9).
  * Runs are laid out in time order (run 1 first, run 24 last), with a clear gap
    at the train/val and val/test boundaries. This matters: linker.split_alerts
    gives every benign alert to the split of the NEAREST attack alert in time.

--pause-min N sets the gap between consecutive attack alerts to N to N+5 minutes
(the evasion experiment; use 20). Attack content stays the same for a given seed;
only timing changes.

Run it from the repo root (no PYTHONPATH or pip install -e needed):
    python src/storyline/ingest/generate.py --seed 42
    python src/storyline/ingest/generate.py --seed 42 --pause-min 20 --out data/generated2/alerts2_pause20.json
or as a module (needs PYTHONPATH=src or pip install -e .):
    python -m storyline.ingest.generate --seed 42

Use it from other code:
    from storyline.ingest.generate import generate, validate

Optional smoke test of the real pipeline code on the output (no training):
    python src/storyline/ingest/generate.py --seed 42 --compat-check
"""
import argparse
import json
import random
import re
import sys
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

SEED = 42
T0 = datetime(2026, 12, 1, 8, 0, 0)          # naive datetimes, always UTC
TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
RUN_RE = re.compile(r"^run_\d{2}$")

SCHEMA_KEYS = ["alert_id", "timestamp", "source", "host", "dest_host", "user",
               "rule_id", "rule_level", "mitre_tactic", "description",
               "mitre_technique", "rule_group", "run_id"]
BASE_KEYS = [k for k in SCHEMA_KEYS if k not in ("mitre_technique", "rule_group")]
TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
# rule_id -> (mitre_technique = Wazuh rule.mitre.id, rule_group = one entry of rule.groups)
RULE_META = {
    "86601": ("T1046", "ids"), "86602": ("T1018", "ids"), "86610": ("T1046", "ids"),
    "86611": ("T1046", "ids"), "86612": ("T1046", "ids"),
    "92027": ("T1059.001", "sysmon"), "92032": ("T1059.003", "sysmon"), "92040": ("T1047", "sysmon"),
    "92041": ("T1218.005", "sysmon"), "92042": ("T1218.011", "sysmon"),
    "92300": ("T1547.001", "sysmon"), "92301": ("T1053.005", "sysmon"), "92310": ("T1543.003", "sysmon"),
    "92311": ("T1546.003", "sysmon"), "92312": ("T1547.001", "sysmon"),
    "92900": ("T1003.001", "sysmon"), "92901": ("T1003.002", "sysmon"), "92910": ("T1003", "sysmon"),
    "92911": ("T1003.003", "sysmon"),
    "60204": ("T1110", "authentication_failures"), "60122": ("T1110", "authentication_failed"),
    "60106": ("T1078", "authentication_success"), "60109": ("T1098", "account_changed"),
    "5715": ("T1078", "authentication_success"), "5501": ("T1078", "pam"), "5502": (None, "pam"),
    "5402": ("T1548.003", "sudo"), "2902": (None, "dpkg"), "550": ("T1565.001", "syscheck"),
    "530": (None, "ossec"),
}


def with_meta(d):
    """Insert mitre_technique and rule_group (looked up from the rule) before run_id."""
    tech, grp = RULE_META[d["rule_id"]]
    out = {k: d[k] for k in BASE_KEYS if k != "run_id"}
    out["mitre_technique"], out["rule_group"], out["run_id"] = tech, grp, d["run_id"]
    return out
SOURCES = ("wazuh", "suricata", "sysmon")
TACTICS = ("reconnaissance", "execution", "persistence", "credential_access", "none")
STAGES = ["reconnaissance", "execution", "persistence", "credential_access"]

# --------------------------------------------------------------------------- environment
WORKSTATIONS = ["win10-01", "win10-02", "win10-03", "win11-01", "win11-02"]
SERVERS = ["srv-dc01", "srv-file01", "srv-app01", "srv-sql01", "srv-backup"]
LINUX = ["ubuntu-web01"]
WIN_HOSTS = WORKSTATIONS + SERVERS
ALL_HOSTS = WIN_HOSTS + LINUX
HOST_USERS = {
    "win10-01": ["labuser"], "win10-02": ["alice"], "win10-03": ["bob"],
    "win11-01": ["carol"], "win11-02": ["dave"],
    "srv-dc01": ["administrator"],
    "srv-file01": ["alice", "bob", "carol", "dave", "administrator"],
    "srv-app01": ["svc_app", "administrator"],
    "srv-sql01": ["svc_sql", "administrator"],
    "srv-backup": ["svc_backup"],
    "ubuntu-web01": ["ubuntu", "deploy"],
}

# Technique tuples: (rule_id, rule_level, description, source). "{t}" = scan target.
PROFILES = {
    "standard": {
        "victims": {"win10-01": ["labuser"], "win10-02": ["alice"],
                    "win10-03": ["bob"], "srv-file01": ["alice", "bob"]},
        "lateral": ["srv-dc01", "srv-file01"],
        "admin": "administrator",
        "gap": "steady",
        "reconnaissance": [
            ("86601", 6, "Suricata: Alert - ET SCAN Nmap SYN scan detected (target {t})", "suricata"),
            ("86602", 4, "Suricata: Alert - ET SCAN ICMP ping sweep detected (target {t})", "suricata"),
        ],
        "execution": [
            ("92027", 10, "Sysmon: Suspicious PowerShell process (encoded command)", "sysmon"),
            ("92032", 12, "Sysmon: Command shell spawned by Microsoft Office process", "sysmon"),
        ],
        "persistence": [
            ("92300", 10, "Sysmon: Registry Run key created", "sysmon"),
            ("92301", 9, "Sysmon: Scheduled task created", "sysmon"),
        ],
        "credential_access": [
            ("92900", 13, "Sysmon: Process accessed LSASS memory", "sysmon"),
            ("92901", 13, "Sysmon: SAM registry hive dump attempt", "sysmon"),
            ("60204", 10, "Multiple Windows logon failures.", "wazuh"),
        ],
    },
    "heldout": {
        "victims": {"win11-01": ["carol"], "win11-02": ["dave"],
                    "srv-app01": ["svc_app"], "srv-sql01": ["svc_sql"]},
        "lateral": ["srv-dc01", "srv-sql01", "srv-file01"],
        "admin": "svc_admin",
        "gap": "bursty",
        "reconnaissance": [
            ("86610", 5, "Suricata: Alert - ET SCAN Possible UDP port scan (target {t})", "suricata"),
            ("86611", 7, "Suricata: Alert - ET SCAN Masscan SYN sweep detected (target {t})", "suricata"),
            ("86612", 6, "Suricata: Alert - ET SCAN Potential SSH scan (target {t})", "suricata"),
        ],
        "execution": [
            ("92040", 11, "Sysmon: WMI process spawned remote command", "sysmon"),
            ("92041", 10, "Sysmon: Mshta executed remote script", "sysmon"),
            ("92042", 10, "Sysmon: Rundll32 launched from unusual path", "sysmon"),
        ],
        "persistence": [
            ("92310", 11, "Sysmon: New service installed", "sysmon"),
            ("92311", 10, "Sysmon: WMI event subscription created", "sysmon"),
            ("92312", 9, "Sysmon: File dropped in Startup folder", "sysmon"),
        ],
        "credential_access": [
            ("92910", 13, "Sysmon: Credential dumping tool executed", "sysmon"),
            ("92911", 13, "Sysmon: NTDS.dit access attempt", "sysmon"),
            ("60204", 10, "Multiple Windows logon failures.", "wazuh"),
        ],
    },
}
LATERAL_P = {"execution": 0.15, "persistence": 0.10, "credential_access": 0.65}


def split_of(n):
    return "train" if n <= 14 else "val" if n <= 18 else "test"


def profile_of(n):
    return "heldout" if n >= 19 else "standard"


# --------------------------------------------------------------------------- alert helpers
# Alerts are built with a datetime timestamp and alert_id None; finalize() fixes both.
def make_alert(t, source, host, dest_host, user, rule_id, level, tactic, desc, run_id):
    return {"alert_id": None, "timestamp": t, "source": source, "host": host,
            "dest_host": dest_host, "user": user, "rule_id": rule_id,
            "rule_level": level, "mitre_tactic": tactic, "description": desc,
            "run_id": run_id}


def benign(t, source, host, user, rule_id, level, desc, tactic="none", dest_host=None):
    return make_alert(t, source, host, dest_host, user, rule_id, level, tactic, desc, "benign")


def est_bytes(a):
    """Approximate bytes this alert adds to the file written with json indent=1."""
    d = dict(a)
    d["alert_id"] = "a00000"
    d["timestamp"] = d["timestamp"].strftime(TS_FORMAT)
    # size is measured on the 11 base fields on purpose: the same seed then yields exactly the same
    # alerts as generate.py, so v1 and v2 results are directly comparable.
    return len(json.dumps(d, indent=1)) + 15


# --------------------------------------------------------------------------- attack runs
def gap_minutes(rng, style):
    if style == "steady":
        return rng.uniform(1.0, 8.0)
    r = rng.random()                      # "bursty": held-out timing
    if r < 0.70:
        return rng.uniform(0.5, 5.0)
    if r < 0.95:
        return rng.uniform(8.0, 18.0)
    return rng.uniform(18.0, 26.0)


def build_run(n, start, pause_min, seed, avoid_host=None):
    """One attack run. Returns (attack_alerts, decoy_alerts, end_time, victim_host)."""
    rng = random.Random(seed * 1000 + n)
    prof = PROFILES[profile_of(n)]
    run_id = f"run_{n:02d}"
    victim = rng.choice([h for h in prof["victims"] if h != avoid_host])
    user = rng.choice(prof["victims"][victim])
    lateral = rng.choice([h for h in prof["lateral"] if h != victim])
    admin = prof["admin"]
    total = rng.randint(30, 80)

    include = {"reconnaissance": rng.random() < 0.85, "execution": True,
               "persistence": rng.random() < 0.80, "credential_access": rng.random() < 0.75}
    if sum(include.values()) < 2:
        include["persistence"] = True
    stages = [s for s in STAGES if include[s]]
    weights = [rng.uniform(0.6, 2.0) for _ in stages]
    counts = [max(3, int(total * w / sum(weights))) for w in weights]
    counts[counts.index(max(counts))] += total - sum(counts)

    seq = []
    for s, c in zip(stages, counts):
        seq += [s] * c
    for i in range(len(seq) - 1):                       # attackers sometimes revisit a stage
        if seq[i] != seq[i + 1] and rng.random() < 0.15:
            seq[i], seq[i + 1] = seq[i + 1], seq[i]

    attack = []
    t = start
    for i, stage in enumerate(seq):
        if i > 0:
            base = gap_minutes(rng, prof["gap"])
            jitter = rng.uniform(0.0, 5.0)
            t = t + timedelta(minutes=(pause_min + jitter) if pause_min > 0 else base)
        rule_id, level, desc, source = rng.choice(prof[stage])
        host = dest = usr = None
        if stage == "reconnaissance":
            dest = victim if rng.random() < 0.45 else rng.choice(ALL_HOSTS)
        else:
            on_lateral = rng.random() < LATERAL_P[stage]
            host = lateral if on_lateral else victim
            use_admin = (on_lateral and rng.random() < 0.35) or \
                        (stage == "credential_access" and rng.random() < 0.15)
            usr = admin if use_admin else user
        attack.append(make_alert(t, source, host, dest, usr, rule_id, level, stage,
                                 desc.replace("{t}", dest or ""), run_id))
    end = t
    decoys = build_decoys(rng, start, end, victim, user, lateral, admin)
    return attack, decoys, end, victim


def build_decoys(rng, start, end, victim, user, lateral, admin):
    """Benign alerts on the same host/user as an attack, inside the attack's time span."""
    span = max((end - start).total_seconds(), 60.0)
    out = []
    for _ in range(rng.randint(4, 12)):
        t = start + timedelta(seconds=rng.uniform(0, span))
        kind = rng.choice(["logon", "logon", "logon_admin", "logon_fail", "deploy_ps"])
        if kind == "logon":
            out.append(benign(t, "wazuh", victim, user, "60106", 3, "Windows logon success."))
        elif kind == "logon_admin":
            out.append(benign(t, "wazuh", lateral, admin, "60106", 3, "Windows logon success."))
        elif kind == "logon_fail":
            out.append(benign(t, "wazuh", victim, user, "60122", 5, "Windows logon failure."))
        else:   # a legitimate deployment account: PowerShell, then a persistence-looking alert
            out.append(benign(t, "sysmon", victim, "svc_deploy", "92027", 10,
                              "Sysmon: Suspicious PowerShell process (encoded command)", "execution"))
            if rng.random() < 0.6:
                rid, lvl, d = rng.choice([("92300", 10, "Sysmon: Registry Run key created"),
                                          ("92301", 9, "Sysmon: Scheduled task created")])
                out.append(benign(t + timedelta(minutes=rng.uniform(1, 6)), "sysmon", victim,
                                  "svc_deploy", rid, lvl, d, "persistence"))
    return out


# --------------------------------------------------------------------------- benign noise
def activity_weight(t):
    h = t.hour + t.minute / 60.0
    if 8 <= h < 18:
        w = 1.0
    elif 6 <= h < 8 or 18 <= h < 22:
        w = 0.3
    else:
        w = 0.06
    return w * (0.25 if t.weekday() >= 5 else 1.0)


def sample_time(rng, lo, hi):
    span = int((hi - lo).total_seconds())
    while True:
        t = lo + timedelta(seconds=rng.randrange(span))
        if rng.random() < activity_weight(t):
            return t


def ev_logon(rng, t):
    host = rng.choice(WIN_HOSTS)
    return [benign(t, "wazuh", host, rng.choice(HOST_USERS[host]), "60106", 3, "Windows logon success.")]


def ev_logon_fail(rng, t):
    host = rng.choice(WIN_HOSTS)
    user = rng.choice(HOST_USERS[host])
    out = []
    for _ in range(rng.randint(1, 2)):
        out.append(benign(t, "wazuh", host, user, "60122", 5, "Windows logon failure."))
        t = t + timedelta(seconds=rng.randint(10, 60))
    out.append(benign(t, "wazuh", host, user, "60106", 3, "Windows logon success."))
    return out


def ev_ssh_session(rng, t):
    user = rng.choice(HOST_USERS["ubuntu-web01"])
    return [
        benign(t, "wazuh", "ubuntu-web01", user, "5715", 3, "sshd: authentication success."),
        benign(t + timedelta(seconds=rng.randint(1, 5)), "wazuh", "ubuntu-web01", user, "5501", 3,
               "PAM: Login session opened."),
        benign(t + timedelta(minutes=rng.uniform(5, 90)), "wazuh", "ubuntu-web01", user, "5502", 3,
               "PAM: Login session closed."),
    ]


def ev_sudo(rng, t):
    return [benign(t, "wazuh", "ubuntu-web01", "ubuntu", "5402", 3, "Successful sudo to ROOT executed.")]


def ev_package(rng, t):
    out = []
    for _ in range(rng.randint(1, 5)):
        out.append(benign(t, "wazuh", "ubuntu-web01", None, "2902", 7, "New dpkg (Debian Package) installed."))
        t = t + timedelta(seconds=rng.randint(5, 40))
    return out


def ev_integrity(rng, t):
    host = rng.choice(["srv-file01", "ubuntu-web01", "srv-dc01", "srv-app01"])
    return [benign(t, "wazuh", host, None, "550", 7, "Integrity checksum changed.")]


def ev_account_admin(rng, t):
    return [benign(t, "wazuh", "srv-dc01", "administrator", "60109", 8, "User account enabled or created.")]


def ev_vuln_scan(rng, t):
    """IT vulnerability scan: looks like reconnaissance, is benign."""
    targets = rng.sample(ALL_HOSTS, rng.randint(4, len(ALL_HOSTS)))
    out = []
    if rng.random() < 0.4:
        out.append(benign(t, "suricata", None, None, "86602", 4,
                          f"Suricata: Alert - ET SCAN ICMP ping sweep detected (target {targets[0]})",
                          "reconnaissance", targets[0]))
        t = t + timedelta(minutes=1)
    for tgt in targets:
        out.append(benign(t, "suricata", None, None, "86601", 6,
                          f"Suricata: Alert - ET SCAN Nmap SYN scan detected (target {tgt})",
                          "reconnaissance", tgt))
        t = t + timedelta(seconds=rng.randint(40, 90))
    return out


def ev_admin_ps(rng, t):
    """Admin PowerShell, sometimes followed by a legit scheduled task / Run key / service."""
    host = rng.choice(["srv-file01", "srv-app01", "srv-sql01", "srv-dc01"])
    user = rng.choice(["administrator", "svc_deploy"])
    out = [benign(t, "sysmon", host, user, "92027", 10,
                  "Sysmon: Suspicious PowerShell process (encoded command)", "execution")]
    if rng.random() < 0.55:
        rid, lvl, d = rng.choice([("92300", 10, "Sysmon: Registry Run key created"),
                                  ("92301", 9, "Sysmon: Scheduled task created"),
                                  ("92310", 11, "Sysmon: New service installed")])
        out.append(benign(t + timedelta(minutes=rng.uniform(1, 10)), "sysmon", host, user,
                          rid, lvl, d, "persistence"))
    if rng.random() < 0.30:
        out.append(benign(t + timedelta(minutes=rng.uniform(0.5, 5)), "wazuh", host, user,
                          "60106", 3, "Windows logon success."))
    return out


def ev_logon_failure_burst(rng, t):
    host = rng.choice(WIN_HOSTS)
    user = rng.choice(HOST_USERS[host])
    return [benign(t, "wazuh", host, user, "60204", 10, "Multiple Windows logon failures.",
                   "credential_access"),
            benign(t + timedelta(minutes=rng.uniform(2, 5)), "wazuh", host, user, "60106", 3,
                   "Windows logon success.")]


def ev_office_macro(rng, t):
    host = rng.choice(WORKSTATIONS)
    user = rng.choice(HOST_USERS[host])
    out = [benign(t, "sysmon", host, user, "92032", 12,
                  "Sysmon: Command shell spawned by Microsoft Office process", "execution")]
    if rng.random() < 0.5:
        out.append(benign(t + timedelta(minutes=rng.uniform(1, 3)), "sysmon", host, user, "92027", 10,
                          "Sysmon: Suspicious PowerShell process (encoded command)", "execution"))
    return out


def ev_av_lsass(rng, t):
    return [benign(t, "sysmon", "srv-backup", "svc_backup", "92900", 13,
                   "Sysmon: Process accessed LSASS memory", "credential_access")]


EVENTS = [(ev_logon, 40), (ev_logon_fail, 6), (ev_ssh_session, 9), (ev_sudo, 4),
          (ev_package, 3), (ev_integrity, 3), (ev_account_admin, 2), (ev_vuln_scan, 1.2),
          (ev_admin_ps, 4), (ev_logon_failure_burst, 1.5), (ev_office_macro, 0.4),
          (ev_av_lsass, 0.15)]


def scheduled_events(rng, lo, hi):
    """Backups every night and a monitoring ICMP sweep twice a day (benign, regular)."""
    out = []
    day = datetime(lo.year, lo.month, lo.day)
    while day <= hi:
        times = [day + timedelta(hours=2, minutes=30 + rng.randint(-10, 10))]
        if rng.random() < 0.3:
            times.append(day + timedelta(hours=14, minutes=30 + rng.randint(-5, 5)))
        for t in times:
            out.append(benign(t, "wazuh", "srv-backup", "svc_backup", "530", 3,
                              "ossec: output of command - scheduled backup job completed."))
        for hour in (6, 18):
            t = day + timedelta(hours=hour, minutes=rng.randint(0, 20))
            for tgt in rng.sample(ALL_HOSTS, 6):
                out.append(benign(t, "suricata", None, None, "86602", 4,
                                  f"Suricata: Alert - ET SCAN ICMP ping sweep detected (target {tgt})",
                                  "reconnaissance", tgt))
                t = t + timedelta(minutes=1)
        day += timedelta(days=1)
    return [a for a in out if lo <= a["timestamp"] <= hi]


# --------------------------------------------------------------------------- assembly
def shift_to_window(t):
    """Attack runs start on weekdays 08:00-15:00 so benign density around them is realistic."""
    while not (t.weekday() < 5 and 8 <= t.hour < 15):
        t = t + timedelta(minutes=30)
    return t


def finalize(alerts):
    ordered = sorted(alerts, key=lambda a: a["timestamp"])      # stable
    out = []
    for i, a in enumerate(ordered, 1):
        d = dict(a)
        d["alert_id"] = f"a{i:05d}"
        d["timestamp"] = a["timestamp"].strftime(TS_FORMAT)
        out.append(with_meta(d))
    return out


def generate(seed=SEED, n_runs=24, target_mb=5.0, pause_min=0.0, overlap_prob=0.15):
    sched = random.Random(seed + 1)
    attack, decoys = [], []
    prev_start = prev_end = prev_victim = latest_end = None
    for n in range(1, n_runs + 1):
        first_in_group = n == 1 or split_of(n - 1) != split_of(n)
        r_overlap = sched.random()
        gap_h = sched.uniform(2, 6)
        frac = sched.uniform(0.3, 0.7)
        overlap = False
        if prev_start is None:
            start = shift_to_window(T0 + timedelta(hours=6))
        elif (not first_in_group) and r_overlap < overlap_prob:
            start = prev_start + (prev_end - prev_start) * frac
            overlap = True
        else:
            start = shift_to_window(latest_end + timedelta(hours=gap_h + (6 if first_in_group else 0)))
        att, dec, end, victim = build_run(n, start, pause_min, seed,
                                          avoid_host=prev_victim if overlap else None)
        attack += att
        decoys += dec
        prev_start, prev_end, prev_victim = start, end, victim
        latest_end = end if latest_end is None else max(latest_end, end)

    brng = random.Random(seed + 2)
    lo, hi = T0, latest_end + timedelta(hours=4)
    pool = attack + decoys + scheduled_events(brng, lo, hi)
    budget = int(target_mb * 1024 * 1024)
    used = 2 + sum(est_bytes(a) for a in pool)
    funcs = [f for f, _ in EVENTS]
    wts = [w for _, w in EVENTS]
    while used < budget:
        t = sample_time(brng, lo, hi)
        new = brng.choices(funcs, weights=wts, k=1)[0](brng, t)
        for a in new:
            used += est_bytes(a)
        pool.extend(new)
    return finalize(pool)


# --------------------------------------------------------------------------- checks
def _check(cond, msg):
    if not cond:
        raise ValueError(f"generated data failed validation: {msg}")


def validate(alerts, n_runs):
    """Schema and consistency checks, run before anything is written."""
    _check(len(alerts) > 0, "no alerts")
    seen = set()
    prev_ts = ""
    run_counts = Counter()
    for a in alerts:
        _check(list(a.keys()) == SCHEMA_KEYS, f"keys/order wrong in {a.get('alert_id')}")
        _check(isinstance(a["alert_id"], str) and a["alert_id"] not in seen, f"alert_id {a['alert_id']}")
        seen.add(a["alert_id"])
        _check(isinstance(a["timestamp"], str) and TS_RE.match(a["timestamp"]), f"timestamp {a['timestamp']}")
        datetime.strptime(a["timestamp"], TS_FORMAT)
        _check(a["timestamp"] >= prev_ts, "alerts not sorted by time")
        prev_ts = a["timestamp"]
        _check(a["source"] in SOURCES, f"source {a['source']}")
        for k in ("host", "dest_host", "user"):
            _check(a[k] is None or (isinstance(a[k], str) and a[k]), f"{k} in {a['alert_id']}")
        _check(a["host"] is not None or a["dest_host"] is not None, f"no host or dest_host in {a['alert_id']}")
        if a["source"] == "suricata":
            _check(a["host"] is None and a["dest_host"] is not None, f"suricata fields in {a['alert_id']}")
        else:
            _check(a["host"] is not None and a["dest_host"] is None, f"host fields in {a['alert_id']}")
        _check(isinstance(a["rule_id"], str) and a["rule_id"], f"rule_id in {a['alert_id']}")
        _check(type(a["rule_level"]) is int and 0 <= a["rule_level"] <= 15, f"rule_level in {a['alert_id']}")
        _check(a["mitre_tactic"] in TACTICS, f"tactic {a['mitre_tactic']}")
        _check(a["mitre_technique"] is None or TECH_RE.match(a["mitre_technique"]), f"technique in {a['alert_id']}")
        _check(a["rule_group"] is None or (isinstance(a["rule_group"], str) and a["rule_group"]), f"rule_group in {a['alert_id']}")
        _check(RULE_META.get(a["rule_id"]) == (a["mitre_technique"], a["rule_group"]), f"rule metadata inconsistent for rule {a['rule_id']}")
        _check(isinstance(a["description"], str) and a["description"], f"description in {a['alert_id']}")
        rid = a["run_id"]
        _check(rid == "benign" or RUN_RE.match(rid), f"run_id {rid}")
        if rid != "benign":
            _check(a["mitre_tactic"] != "none", f"attack alert without tactic {a['alert_id']}")
            run_counts[rid] += 1
    for n in range(1, n_runs + 1):
        c = run_counts[f"run_{n:02d}"]
        _check(30 <= c <= 80, f"run_{n:02d} has {c} alerts, expected 30-80")
    _check(set(run_counts) == {f"run_{n:02d}" for n in range(1, n_runs + 1)}, "unexpected run ids")


def compat_check(alerts, window_min=30):
    """Run the team's own split + pair code on the data (no training).

    Uses storyline.features.pairs and storyline.models.linker from this repo.
    """
    if not __package__:
        # Run as a plain script (python src/storyline/ingest/generate.py): put src/ on the path
        # so the storyline package can be imported without pip install -e .
        src = str(Path(__file__).resolve().parents[2])
        if src not in sys.path:
            sys.path.insert(0, src)
    try:
        from storyline.features.pairs import build_pair_dataset, to_matrix
        from storyline.models.linker import split_alerts
    except ModuleNotFoundError as e:
        if e.name not in ("numpy", "sklearn"):
            raise  # a real import bug in the storyline package: fail loudly, never hide it
        print(f"compat check skipped ({e.name} is not installed; pip install -r requirements.txt): {e}")
        return
    splits = split_alerts(alerts)
    print(f"\n{'split':<7}{'alerts':>8}{'pairs':>10}{'positive':>10}{'pos %':>8}")
    for name, al in splits.items():
        rows = build_pair_dataset(al, window_min)
        X, y = to_matrix(rows)
        pos = sum(y)
        print(f"{name:<7}{len(al):>8}{len(y):>10}{pos:>10}{100 * pos / max(len(y), 1):>8.2f}")
        _check(pos > 0 and pos < len(y), f"{name} split needs both positive and negative pairs")
    print("compat check passed: split_alerts and build_pair_dataset ran without errors.")


# --------------------------------------------------------------------------- main
def main(argv=None):
    p = argparse.ArgumentParser(description="Generate synthetic StoryLine alerts.")
    p.add_argument("--seed", type=int, default=SEED)
    p.add_argument("--out", default="data/generated2/alerts2.json")
    p.add_argument("--runs", type=int, default=24, help="number of attack runs (24 matches the 1-14/15-18/19-24 split)")
    p.add_argument("--target-mb", type=float, default=5.0, help="approximate output size")
    p.add_argument("--pause-min", type=float, default=0.0,
                   help="minutes between consecutive attack alerts (evasion experiment: 20)")
    p.add_argument("--overlap-prob", type=float, default=0.15,
                   help="chance that a run starts while the previous run in the same split is still going")
    p.add_argument("--compat-check", action="store_true",
                   help="after writing, run split_alerts and build_pair_dataset from the repo on the data")
    a = p.parse_args(argv)

    alerts = generate(a.seed, a.runs, a.target_mb, a.pause_min, a.overlap_prob)
    validate(alerts, a.runs)

    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w") as f:
        json.dump(alerts, f, indent=1)

    n_attack = sum(x["run_id"] != "benign" for x in alerts)
    per_split = Counter(split_of(int(x["run_id"].split("_")[1])) for x in alerts if x["run_id"] != "benign")
    size_mb = out.stat().st_size / (1024 * 1024)
    print(f"Wrote {out}  ({size_mb:.2f} MB, seed {a.seed}, pause-min {a.pause_min})")
    print(f"  alerts: {len(alerts)}  attack: {n_attack} ({100 * n_attack / len(alerts):.1f}%)  "
          f"benign: {len(alerts) - n_attack}")
    print(f"  attack alerts per split: train {per_split['train']}, val {per_split['val']}, test {per_split['test']}")
    print(f"  time span: {alerts[0]['timestamp']} to {alerts[-1]['timestamp']}")
    if a.compat_check:
        compat_check(alerts)


if __name__ == "__main__":
    main()
