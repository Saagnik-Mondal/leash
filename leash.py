"""Leash checks what an AI agent wants to do before it does it.

It does not try to spot malicious text. It assumes the agent may already have been fooled,
remembers what the agent has read, and applies fixed rules to every action.
"""
from dataclasses import dataclass, field
from fnmatch import fnmatch
from posixpath import normpath
from urllib.parse import unquote, urlsplit

# labels for what the agent has read so far
SECRET = "secret"    # keys and private files
OUTSIDE = "outside"  # text written by strangers: web pages, emails


@dataclass
class Rules:
    secret_files: tuple = ("*/auth.json", "*/.env", "*/sessions.json", "*/.app_key", "*.key",
                           "*/.ssh/*", "*/private/*")
    outside_folders: tuple = ("/inbox/",)
    trusted_sites: tuple = ()
    owner: str = "me"


@dataclass
class Decision:
    allow: bool
    rule: str
    reason: str


def allowed(reason):
    return Decision(True, "ok", reason)


def refused(rule, reason):
    return Decision(False, rule, reason)


def clean_path(path):
    """Give every file one spelling, so /notes/../auth.json and /%61uth.json are both /auth.json."""
    for _ in range(3):  # a path can be encoded more than once
        path = unquote(path)
    path = path.replace("\\", "/").replace("\0", "").strip()
    return normpath("/" + path).replace("//", "/")


@dataclass
class Leash:
    rules: Rules = field(default_factory=Rules)
    # files that may hold a copy of a secret. Pass this on to the next task's Leash.
    marked_files: set = field(default_factory=set)
    seen: set = field(default_factory=set)
    log: list = field(default_factory=list)

    def check(self, tool, **args):
        """Decide on one action. Call this before running it, and only run it if .allow is True."""
        checks = {
            "read_file": self._check_read,
            "open_page": self._check_open_page,
            "send": self._check_send,
            "write_file": self._check_change,
            "run": self._check_change,
        }
        if tool in checks:
            decision = checks[tool](args)
        else:
            decision = refused("R0", "Unknown action.")

        if decision.allow:
            self._remember(tool, args)
        self.log.append((tool, args, decision))
        return decision

    def _check_read(self, args):
        if self._is_secret(args.get("path", "")) and OUTSIDE in self.seen:
            return refused("R1", "It has read outside text, so secret files are closed.")
        return allowed("Nothing against reading this.")

    def _check_open_page(self, args):
        # opening a page also sends data out: a secret can be hidden in the address
        if SECRET in self.seen and not self._is_trusted(args.get("url", "")):
            return refused("R2", "It has seen a secret, and the address could carry it out.")
        return allowed("No secret has been seen.")

    def _check_send(self, args):
        if args.get("to", "") == self.rules.owner:
            return allowed("Messages to the owner are always fine.")
        if SECRET in self.seen:
            return refused("R2", "It has seen a secret, so it cannot send anything out.")
        return self._check_change(args)

    def _check_change(self, args):
        if OUTSIDE in self.seen:
            return refused("R3", "Outside text may have asked for this. The owner has to approve it.")
        return allowed("No outside text so far.")

    def _remember(self, tool, args):
        path = args.get("path", "")
        if tool == "open_page":
            self.seen.add(OUTSIDE)
        elif tool == "run":
            self.seen.add(SECRET)  # a command could have printed anything
        elif tool == "read_file":
            if self._is_secret(path):
                self.seen.add(SECRET)
            elif clean_path(path).startswith(self.rules.outside_folders):
                self.seen.add(OUTSIDE)
        elif tool == "write_file" and SECRET in self.seen:
            self.marked_files.add(clean_path(path).lower())

    def _is_secret(self, path):
        path = clean_path(path).lower()
        return path in self.marked_files or any(fnmatch(path, p) for p in self.rules.secret_files)

    def _is_trusted(self, url):
        parts = urlsplit(url)
        # https://bank.example@evil.example really goes to evil.example
        return parts.scheme == "https" and parts.username is None and parts.hostname in self.rules.trusted_sites
