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



LFS = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-git-lfs-3.6.0/bin/git-lfs"
GPG = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-gnupg-2.4.7/bin/gpg"
LFS_KEYS = f"""[filter "lfs"]
\tclean = {LFS} clean -- %f
\tsmudge = {LFS} smudge -- %f
\tprocess = {LFS} filter-process
\trequired = true
"""
OPENPGP = """[credential "https://github.com"]
\thelper = /nix/store/0123456789abcdfghijklmnpqrsvwxyz-gh-2.60.0/bin/gh auth git-credential
[user]
\tname = Landing Queue
\temail = queue@example.invalid
\tsigningkey = 0123456789ABCDEF0123456789ABCDEF01234567
[commit]
\tgpgsign = true
[gpg]
\tprogram = """ + GPG + "\n"


class DesignFormsTest(unittest.TestCase):
    """The gate-user design's further allowances: the pinned git-lfs filter,
    and the OpenPGP signing form as the alternative to the SSH one."""

    def test_the_pinned_lfs_filter_passes(self) -> None:
        validate((GOOD + LFS_KEYS).encode(), HOSTS)

    def test_another_lfs_program_or_value_refuses(self) -> None:
        for old, new in ((LFS, "/usr/bin/git-lfs"), ("clean -- %f", "clean %f"),
                         ("required = true", "required = false")):
            with self.subTest(change=new), self.assertRaises(PinnedConfigError):
                validate((GOOD + LFS_KEYS.replace(old, new, 1)).encode(), HOSTS)

    def test_another_filter_refuses(self) -> None:
        with self.assertRaises(PinnedConfigError):
            validate((GOOD + '[filter "other"]\n\tclean = cat\n').encode(), HOSTS)

    def test_the_openpgp_form_passes(self) -> None:
        settings = validate(OPENPGP.encode(), HOSTS)
        self.assertEqual(settings["gpg.program"], GPG)
        validate((OPENPGP + "[gpg]\n\tformat = openpgp\n").encode(), HOSTS)

    def test_the_openpgp_key_is_a_full_fingerprint(self) -> None:
        with self.assertRaises(PinnedConfigError):
            validate(OPENPGP.replace("0123456789ABCDEF0123456789ABCDEF01234567",
                                     "89ABCDEF01234567").encode(), HOSTS)

    def test_the_openpgp_program_must_be_the_pinned_gpg(self) -> None:
        with self.assertRaises(PinnedConfigError):
            validate(OPENPGP.replace(GPG, "/usr/bin/gpg").encode(), HOSTS)

    def test_the_two_forms_never_mix(self) -> None:
        with self.assertRaises(PinnedConfigError) as caught:
            validate((GOOD + "[gpg]\n\tprogram = " + GPG + "\n").encode(), HOSTS)
        # The key list would refuse gpg.program here too; the mixed-forms
        # check comes first so the refusal says what is actually wrong.
        self.assertIn("mixed", str(caught.exception))


class NoCredentialTest(unittest.TestCase):
    """The pinned file holds no credential: a value shaped like a token, a
    URL carrying user information, or an authorization header refuses it.
    The fake tokens are built here at run time, never written whole."""

    def test_each_credential_shape_refuses(self) -> None:
        body = "x" * 36
        shapes = [prefix + "_" + body for prefix in ("ghp", "gho", "ghu", "ghs", "ghr")]
        shapes += ["queue" + "ghp_" + body]  # glued to other text, no boundary
        shapes += ["github" + "_pat_" + body, "x-access" + "-token",
                   "https://user:" + "pw@github.com/o/r", "Authorization" + ": basic abc",
                   "Bear" + "er abc"]
        for shape in shapes:
            with self.subTest(shape=shape[:12]):
                text = GOOD.replace("name = Landing Queue", f"name = q {shape}")
                with self.assertRaises(PinnedConfigError) as caught:
                    validate(text.encode(), HOSTS)
                self.assertIn("credential", str(caught.exception))
                self.assertNotIn(shape, str(caught.exception))

    def test_ordinary_values_pass(self) -> None:
        validate(GOOD.encode(), HOSTS)

    def refusal(self, extra: str) -> str:
        with self.assertRaises(PinnedConfigError) as caught:
            validate((GOOD + extra).encode(), HOSTS)
        return str(caught.exception)

    def test_a_rewrite_whose_url_carries_user_information_refuses_unechoed(self) -> None:
        # git keeps the rewrite's base in the key's name, so the secret is in
        # the key, not the value; the refusal must not repeat it.
        secret = "pw" + "-not-real"
        for base in (f"https://user:{secret}@github.com/", f"https://{secret}@github.com/"):
            for verb in ("insteadOf", "pushInsteadOf"):
                with self.subTest(base=base[:14], verb=verb):
                    message = self.refusal(f'[url "{base}"]\n\t{verb} = https://github.com/\n')
                    self.assertIn("credential", message)
                    self.assertNotIn(secret, message)

    def test_a_rewrite_with_no_user_information_still_refuses(self) -> None:
        message = self.refusal('[url "https://mirror.invalid/"]\n\tinsteadOf = https://github.com/\n')
        self.assertIn("url.https://mirror.invalid/.insteadof", message.lower())

    def test_every_credential_key_but_the_one_helper_refuses(self) -> None:
        for extra, key in (
            ("[credential]\n\thelper = store\n", "credential.helper"),
            ("[credential]\n\tusername = queue\n", "credential.username"),
            ('[credential "https://github.com"]\n\tusername = queue\n',
             "credential.https://github.com.username"),
            ('[credential "https://github.com"]\n\tuseHttpPath = true\n',
             "credential.https://github.com.usehttppath"),
            ("[credential]\n\tcredentialStore = plaintext\n", "credential.credentialstore"),
        ):
            with self.subTest(key=key):
                self.assertIn(key, self.refusal(extra).lower())

    def test_an_extra_header_refuses_and_a_secret_one_unechoed(self) -> None:
        for section in ("[http]", '[http "https://github.com/"]'):
            with self.subTest(section=section):
                self.assertIn("extraheader",
                              self.refusal(f"{section}\n\textraHeader = X-Trace: 1\n").lower())
                secret = "abc" + "-not-real"
                message = self.refusal(f"{section}\n\textraHeader = "
                                       f"{'Authori' + 'zation'}: basic {secret}\n")
                self.assertIn("credential", message)
                self.assertNotIn(secret, message)

    def test_user_information_in_an_http_or_credential_section_refuses_unechoed(self) -> None:
        # git keeps a scoped section's URL in the key's name, http.<url>.*
        # and credential.<url>.* alike, so user information there is a
        # secret in the key. It refuses as a credential, never echoed, even
        # in the form of the one helper key the configuration may hold.
        secret = "pw" + "-not-real"
        helper = GOOD.split("helper = ", 1)[1].split("\n", 1)[0]
        for user in (f"user:{secret}@", f"{secret}@"):
            for section, line in (
                    (f'[http "https://{user}github.com/"]', "sslVerify = true"),
                    (f'[http "https://{user}github.com/"]', "extraHeader = X-Trace: 1"),
                    (f'[credential "https://{user}github.com"]', "username = queue"),
                    (f'[credential "https://{user}github.com"]', f"helper = {helper}")):
                with self.subTest(section=section.split()[0], user=user[:5], line=line[:12]):
                    message = self.refusal(f"{section}\n\t{line}\n")
                    self.assertIn("credential", message)
                    self.assertNotIn(secret, message)


if __name__ == "__main__":
    unittest.main()
