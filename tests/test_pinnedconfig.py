"""The pinned global git configuration's key list.

The file may hold exactly the keys of the gate-user design's list, SSH
form: a credential helper scoped to an allowed https host (the pinned gh,
by store path), the commit identity, and SSH commit signing. Anything
else refuses, naming the key. Real git parses the bytes; nothing mocked.
"""

from __future__ import annotations

import unittest

from landing_queue.pinnedconfig import PinnedConfigError, validate

GH = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-gh-2.60.0/bin/gh"
SSH_KEYGEN = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-openssh-9.9/bin/ssh-keygen"
GOOD = f"""[credential "https://github.com"]
\thelper = {GH} auth git-credential
[user]
\tname = Landing Queue
\temail = queue@example.invalid
\tsigningkey = /var/lib/landing-queue/.ssh/signing/id_ed25519
[commit]
\tgpgsign = true
[gpg]
\tformat = ssh
[gpg "ssh"]
\tprogram = {SSH_KEYGEN}
"""
HOSTS = ("github.com",)


class ValidateTest(unittest.TestCase):
    def test_the_list_passes(self) -> None:
        settings = validate(GOOD.encode(), HOSTS)
        self.assertEqual(settings["user.signingkey"],
                         "/var/lib/landing-queue/.ssh/signing/id_ed25519")

    def refused(self, text: str) -> str:
        with self.assertRaises(PinnedConfigError) as caught:
            validate(text.encode(), HOSTS)
        return str(caught.exception)

    def test_any_other_key_is_named(self) -> None:
        for extra, key in (
            ("[credential]\n\thelper = store\n", "credential.helper"),
            ('[filter "lfs"]\n\tclean = git-lfs clean\n', "filter.lfs.clean"),
            ("[core]\n\tfsmonitor = /bin/true\n", "core.fsmonitor"),
            ("[core]\n\thooksPath = /tmp/h\n", "core.hookspath"),
            ("[include]\n\tpath = /tmp/x\n", "include.path"),
            ('[diff "x"]\n\ttextconv = cat\n', "diff.x.textconv"),
            ("[url \"https://evil.invalid/\"]\n\tinsteadOf = https://github.com/\n",
             "url.https://evil.invalid/.insteadof"),
        ):
            with self.subTest(key=key):
                self.assertIn(key, self.refused(GOOD + extra).lower())

    def test_a_credential_helper_for_another_host_is_refused(self) -> None:
        text = GOOD.replace("https://github.com", "https://evil.invalid")
        self.assertIn("evil.invalid", self.refused(text))

    def test_the_helper_must_be_the_pinned_gh(self) -> None:
        for helper in ("store", "!sh -c id", "/usr/bin/gh auth git-credential",
                       f"{GH} auth token"):
            with self.subTest(helper=helper):
                text = GOOD.replace(f"{GH} auth git-credential", helper)
                self.assertIn("helper", self.refused(text))

    def test_signing_must_be_ssh_and_on(self) -> None:
        for old, new in (("gpgsign = true", "gpgsign = false"), ("format = ssh", "format = openpgp"),
                         (SSH_KEYGEN, "/usr/bin/ssh-keygen"),
                         ("signingkey = /var", "signingkey = key::ssh-ed25519 AAAA /var")):
            with self.subTest(change=new):
                self.refused(GOOD.replace(old, new))

    def test_each_required_key_must_be_there(self) -> None:
        for line in ("\tname = Landing Queue\n", "\tsigningkey = /var/lib/landing-queue/.ssh/"
                     "signing/id_ed25519\n", "\tgpgsign = true\n"):
            with self.subTest(missing=line.strip()):
                self.assertIn("missing", self.refused(GOOD.replace(line, "")))

    def test_a_key_given_twice_is_refused(self) -> None:
        self.assertIn("twice", self.refused(GOOD + "[user]\n\tname = Other\n"))

    def test_unparseable_bytes_are_refused(self) -> None:
        self.refused("[user\n")


if __name__ == "__main__":
    unittest.main()
