# The gate-user switch's root runner, on a real NixOS guest: real root,
# real sudo, real systemd, real users and permissions. What the unit tests
# stand in for (root, systemd, sudo, other users) is the real thing here.
#
# Build its driver with a nixpkgs source tree (the test pins nothing
# itself), then run the driver, so the guests run in the caller's own
# resource limits rather than in a build sandbox:
#
#   nix build -f tests/vm/gate-user.nix driver --arg nixpkgs <nixpkgs source path>
#   ./result/bin/nixos-test-driver
#
# The guest's users: landing-queue (the queue, uid 991) and landing-gate
# (the gate, uid 990, no shell). Root owns the runner's launcher, its
# configuration and its exchange directory. Each case below says what it
# proves; every negative case has a positive control beside it, so a case
# cannot pass because nothing worked at all.
{ nixpkgs, system ? "x86_64-linux" }:
let
  pkgs = import nixpkgs { inherit system; config = { }; overlays = [ ]; };
  inherit (pkgs) lib;

  # This project's package source, and nothing else of the checkout.
  src = builtins.path {
    name = "landing-queue-src";
    path = ../../src;
    filter = path: type: baseNameOf path != "__pycache__" && !(lib.hasSuffix ".pyc" path);
  };

  python = pkgs.python3;
  pythonBin = "${python}/bin/python3";

  # What root runs, from the store: the runner and its three helpers.
  rootLib = pkgs.runCommand "landing-queue-root" { } ''
    mkdir -p $out/lib
    for name in gaterun gateexec gatereset gateprobe; do
      cp ${src}/landing_queue/$name.py $out/lib/
    done
  '';

  # The gate's commands for the cases. Each is a program in the store.
  okProgram = pkgs.writeText "ok.py" "import sys\nsys.exit(0)\n";
  attackProgram = pkgs.writeText "attack.py" (builtins.readFile ./attack.py);
  netProgram = pkgs.writeText "netcheck.py" (builtins.readFile ./netcheck.py);
  sockhideProgram = pkgs.writeText "sockhide.py" (builtins.readFile ./sockhide.py);
  # The host's sockets the network check expects: one the pre-push kind
  # names, bound into its empty /run, and an abstract one no kind reaches.
  allowedSocket = "/run/lq-test/allowed.sock";
  # One the pre-push kind names outside /run: hidden from every other kind
  # by its directory, not only its file.
  otherSocket = "/srv/lq-other/api.sock";
  socketFixtures = pkgs.writeText "socket-fixtures.py" ''
    import os, socket, threading
    os.makedirs("/run/lq-test", exist_ok=True)
    os.makedirs("/srv/lq-other", exist_ok=True)
    def serve(address, mode=None):
        listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listening.bind(address)
        if mode is not None:
            os.chmod(address, mode)
        listening.listen(16)
        while True:
            connection, _ = listening.accept()
            connection.close()
    threading.Thread(target=serve, args=(b"\0lq-host-abstract",), daemon=True).start()
    threading.Thread(target=serve, args=("${otherSocket}", 0o666), daemon=True).start()
    serve("${allowedSocket}", 0o666)
  '';
  leftoverProgram = "${leftoverPackage}/bin/leftover";
  # A program the runner accepts: a file below a store path, never a bare
  # store path (a writeShellScript), which the configuration refuses.
  leftoverPackage = pkgs.writeShellScriptBin "leftover" ''
    # A double fork into a new session: the classic way to outlive a parent.
    ${pkgs.util-linux}/bin/setsid ${pkgs.coreutils}/bin/sleep 600 </dev/null >/dev/null 2>&1 &
    ( ${pkgs.util-linux}/bin/setsid ${pkgs.coreutils}/bin/sleep 600 </dev/null >/dev/null 2>&1 & )
    exit 0
  '';

  server = "192.168.1.2";

  stateDir = "/var/lib/landing-queue-state/main";
  exchange = "/var/lib/landing-queue-root/main";
  gateRoot = "/var/lib/landing-queue-gate/main";
  launcherPath = "/var/lib/landing-queue-root/bin/gaterun";
  configPath = "${exchange}/gate-run.toml";
  # The protected classes, one directory or file each, none inside another,
  # so that each can be opened to the gate on its own.
  queueHome = "/var/lib/landing-queue";
  recordStore = "/var/lib/landing-queue-store";
  instanceFile = "/etc/landing-queue/main.env";
  signingKey = "/var/lib/landing-queue-keys/signing";
  # Root's, 0644: every user may read it (it holds no secret), none write it.
  pinnedConfig = "/etc/landing-queue/gitconfig";
  readOnlyCheckout = "/srv/landing-queue/checkout";

  configText = ''
    schema = "test-certificates-landing-queue.gate-run.v1"
    gate_user = "landing-gate"
    gate_group = "landing-gate"
    gate_uid = 990
    gate_gid = 990
    queue_uid = 991
    gate_timeout_seconds = 120
    gate_memory_max = "512M"
    nix_daemon = false
    gate_root = "${gateRoot}"
    exchange = "${exchange}"
    state_dir = "${stateDir}"
    python = "${pythonBin}"
    exec_program = "${rootLib}/lib/gateexec.py"
    reset_program = "${rootLib}/lib/gatereset.py"
    env_program = "${pkgs.coreutils}/bin/env"
    systemd_run = "${pkgs.systemd}/bin/systemd-run"
    ssl_cert_file = "/etc/ssl/certs/ca-certificates.crt"
    signing_key = "${signingKey}"
    pinned_git_config = "${pinnedConfig}"
    path = ["${pkgs.coreutils}/bin"]
    inaccessible = ["${queueHome}", "${stateDir}", "${recordStore}", "${instanceFile}"]
    read_only = ["${readOnlyCheckout}"]

    [kinds.probe]
    argv = ["${pythonBin}", "-I", "-S", "${rootLib}/lib/gateprobe.py"]
    network = []

    [kinds.prepare]
    argv = ["${pythonBin}", "-I", "-S", "${okProgram}"]
    network = []

    [kinds.check]
    argv = ["${pythonBin}", "-I", "-S", "${attackProgram}"]
    network = []

    [kinds.repair]
    argv = ["${leftoverProgram}"]
    network = []

    [kinds.candidate-check]
    argv = ["${pythonBin}", "-I", "-S", "${netProgram}", "closed"]
    network = []

    [kinds.pre-push]
    argv = ["${pythonBin}", "-I", "-S", "${netProgram}", "open"]
    network = ["${server}/32"]
    sockets = ["${allowedSocket}", "${otherSocket}"]
  '';
  configFile = pkgs.writeText "gate-run.toml" configText;
  configSha = builtins.hashString "sha256" configText;

  launcherText = ''
    #!${pkgs.bash}/bin/bash
    exec ${pkgs.coreutils}/bin/env -i \
      ${pythonBin} -I -S \
      ${rootLib}/lib/gaterun.py \
      --config ${configPath} \
      --config-sha256 ${configSha} "$@"
  '';
  launcherFile = pkgs.writeText "gaterun" launcherText;

  # The sudo rule's Defaults, as deploy/sudoers.example has them; case 1
  # checks the two agree.
  sudoDefaults = "env_reset, !env_keep, !env_check, !setenv";
  # Root commands that record the environment sudo hands them, one under
  # the rule's Defaults and one under env_reset alone (the negative
  # control: it shows the check can see a variable get through).
  envRecorder = "/var/lib/landing-queue-root/bin/envrecord";
  envRecorderOld = "/var/lib/landing-queue-root/bin/envrecord-old";
  envRecorderFile = pkgs.writeText "envrecord" ''
    #!${pkgs.bash}/bin/bash
    exec ${pkgs.coreutils}/bin/env -0 > "/var/lib/landing-queue-root/''${0##*/}.out"
  '';
  sudoersExample = ../../deploy/sudoers.example;
  launcherSha = builtins.hashString "sha256" launcherText;

  # A local https remote for the root install check: a CA the guest trusts
  # and a certificate for git.test, served by a dumb-http git server.
  certs = pkgs.runCommand "landing-queue-test-certs" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=landing-queue-test-ca \
      -keyout ca.key -out $out/ca.pem
    openssl req -newkey rsa:2048 -nodes -subj /CN=git.test -keyout $out/git.key -out git.csr
    printf 'subjectAltName=DNS:git.test\n' > ext
    openssl x509 -req -in git.csr -CA $out/ca.pem -CAkey ca.key -CAcreateserial -days 3650 \
      -extfile ext -out $out/git.pem
  '';
  httpsServer = pkgs.writeText "https-git.py" ''
    import http.server, ssl, functools
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory="/srv/git")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 443), handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("${certs}/git.pem", "${certs}/git.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
  '';

  # The queue's side, as the queue's user runs it: one call through sudo.
  callProgram = pkgs.writeText "call.py" ''
    import sys
    sys.path.insert(0, "${src}")
    from pathlib import Path
    from landing_queue import gatecall

    kind, tip, tree, cwd = sys.argv[1:5]
    caller = gatecall.Caller(Path("${launcherPath}"), Path("${stateDir}"), Path("${exchange}"),
                             timeout_seconds=120)
    # What the queue names as its own, as run.py's gate_protected does.
    protected = ["${queueHome}", "${stateDir}", "${recordStore}", "${instanceFile}",
                 "${pinnedConfig}", "${signingKey}"]
    try:
        if kind == "probe":
            verdict, said = caller.probe(protected)
        elif kind == "probe-uncovered":
            verdict, said = caller.probe([*protected, "/var/lib/landing-queue-elsewhere"])
        elif kind == "canary":
            verdict, said = caller.canary()
        else:
            verdict, said = caller.call(kind, tip, tree, {}, cwd)
    except gatecall.GateCallError as error:
        print(f"NO-VERDICT {error}")
        sys.exit(3)
    sys.stdout.write(said)
    print(f"VERDICT {verdict.outcome}")
  '';
in
pkgs.testers.runNixOSTest {
  name = "landing-queue-gate-user";

  nodes.server = { ... }: {
    virtualisation.memorySize = 512;
    networking.firewall.allowedTCPPorts = [ 8000 ];
    systemd.services.listener = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pythonBin} -m http.server 8000 --bind 0.0.0.0";
      serviceConfig.WorkingDirectory = "/tmp";
    };
  };

  nodes.machine = { ... }: {
    virtualisation.cores = 4;
    # With the server's 512 MiB, the two guests fit an 8 GiB host slot.
    virtualisation.memorySize = 5120;
    virtualisation.diskSize = 20480;

    boot.kernel.sysctl."kernel.yama.ptrace_scope" = 1;
    environment.systemPackages = [ python pkgs.acl pkgs.util-linux pkgs.git pkgs.openssh ];
    security.pki.certificateFiles = [ "${certs}/ca.pem" ];
    networking.hosts."127.0.0.1" = [ "git.test" ];
    systemd.services.https-git = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pythonBin} ${httpsServer}";
    };

    users.groups.landing-queue.gid = 991;
    users.groups.landing-gate.gid = 990;
    users.users.landing-queue = {
      isSystemUser = true;
      uid = 991;
      group = "landing-queue";
      home = queueHome;
      createHome = false;
      # The queue is a lingering user unit: its runtime directory,
      # /run/user/991, exists from boot, and the probe checks it closed.
      linger = true;
    };
    users.users.landing-gate = {
      isSystemUser = true;
      uid = 990;
      group = "landing-gate";
      shell = "${pkgs.shadow}/bin/nologin";
    };

    # The deployed rule, as deploy/sudoers.example has it.
    security.sudo.extraConfig = ''
      Defaults!${launcherPath} ${sudoDefaults}
      landing-queue ALL=(root) NOPASSWD: sha256:${launcherSha} ${launcherPath} ^run [0-9a-f]{40}-[0-9a-f]{32}$
      Defaults!${envRecorder} ${sudoDefaults}
      Defaults!${envRecorderOld} env_reset, !setenv
      landing-queue ALL=(root) NOPASSWD: ${envRecorder} "", ${envRecorderOld} ""
    '';

    # A local listener the network cases must not reach.
    systemd.services.socket-fixtures = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pythonBin} -I ${socketFixtures}";
    };

    systemd.services.local-listener = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pythonBin} -m http.server 8001 --bind 127.0.0.1";
      serviceConfig.WorkingDirectory = "/tmp";
    };

    systemd.tmpfiles.rules = [
      "d /var/lib/landing-queue-root 0755 root root -"
      "d /var/lib/landing-queue-root/bin 0755 root root -"
      "d ${exchange} 0755 root root -"
      "d ${exchange}/verdict 0755 root root -"
      "d ${exchange}/events 0755 root root -"
      "d ${exchange}/args 0755 root root -"
      # The pre-push hook's ref lines, root's; the queue push's chain copy
      # (the gate group reads it) and its wrappers (the queue's alone).
      "d ${exchange}/refs 0711 root root -"
      "d ${exchange}/chain 0750 landing-queue landing-gate -"
      "d ${exchange}/queue-hooks 0700 landing-queue landing-queue -"
      "d /var/lib/landing-queue-state 0755 root root -"
      "d ${stateDir} 0700 landing-queue landing-queue -"
      "d ${stateDir}/commands 0700 landing-queue landing-queue -"
      "d ${queueHome} 0700 landing-queue landing-queue -"
      "d ${recordStore} 0700 landing-queue landing-queue -"
      # The queue's own, mode 0700, as its signer requires of the key's
      # directory; the key in it is 0600.
      "d /var/lib/landing-queue-keys 0700 landing-queue landing-queue -"
      "d /etc/landing-queue 0755 root root -"
      # Case 2b writes the real content; the probe needs the file from case 2.
      "f ${pinnedConfig} 0644 root root -"
      "d /var/lib/landing-queue-gate 0755 root root -"
      "d ${gateRoot} 0755 landing-gate landing-gate -"
      "d /srv/landing-queue 0755 root root -"
      "d /srv/git/org 0755 root root -"
      "d /var/lib/landing-queue-root/work 0700 root root -"
      "d ${readOnlyCheckout} 0755 landing-queue landing-queue -"
    ];
  };

  testScript = ''
    import contextlib, json, re, shlex

    ID_TIP = "a" * 40
    TREE = "b" * 40

    # stderr is captured with stdout: machine.execute returns stdout only,
    # and a check that a refusal says something must see where it is said.
    def as_queue(command):
        return machine.execute(f"runuser -u landing-queue -- {command} 2>&1")

    def listen_at(path, unit, user="root"):
        """A listening socket at path, of user, mode 0777 for a queue
        user's (0666 for root's), in a transient service of its own, so
        that it outlives the command that starts it. Bound at path itself,
        so that its name and its file agree (case 12b covers sockets whose
        name does not say where they are). Ready once the
        name exists and the service is still active. Stopped with
        systemctl stop <unit>."""
        mode = "0o666" if user == "root" else "0o777"
        machine.succeed(
            f"systemd-run --unit {unit} -p Type=exec -p User={user} "
            f"${pythonBin} -I -c \"import os, signal, socket; s = socket.socket(socket.AF_UNIX); "
            f"s.bind('{path}'); os.chmod('{path}', {mode}); s.listen(); signal.pause()\"",
            f"for i in $(seq 50); do test -S {path} && break; sleep 0.1; done",
            f"test -S {path}", f"sleep 0.5 && systemctl is-active {unit}")

    def as_gate(command):
        return machine.execute(
            f"runuser -u landing-gate -- ${pkgs.bash}/bin/bash -c {json.dumps(command)} 2>&1")

    def call(kind, tip=ID_TIP, tree=TREE, cwd=""):
        status, out = as_queue(f"${pythonBin} -I ${callProgram} {kind} {tip} {tree} '{cwd}'")
        found = re.search(r"^(VERDICT|NO-VERDICT) ?(\S*)", out, re.M)
        return (found.group(2) if found and found.group(1) == "VERDICT" else None), out

    @contextlib.contextmanager
    def case(number, title):
        # One line per case that ran to its end: the run's evidence must
        # show each case passed, not only that no check failed.
        with subtest(f"{number}. {title}"):
            yield
            print(f"CASE-PASSED {number}")

    def expect(what, got, wanted, out=""):
        if got != wanted:
            raise Exception(f"{what}: got {got!r}, wanted {wanted!r}\n{out}")
        print(f"CASE-OK {what}")

    start_all()
    server.wait_for_unit("listener.service")
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("local-listener.service")
    machine.wait_for_unit("socket-fixtures.service")
    machine.wait_until_succeeds("test -S ${allowedSocket}")
    machine.wait_until_succeeds("test -S ${otherSocket}")
    # The queue's lingering user manager, which makes /run/user/991.
    machine.wait_for_unit("user@991.service")

    # Root's files, as a deployment installs them.
    machine.succeed(
        "install -o root -g root -m 0555 ${launcherFile} ${launcherPath}",
        "install -o root -g root -m 0555 ${envRecorderFile} ${envRecorder}",
        "install -o root -g root -m 0555 ${envRecorderFile} ${envRecorderOld}",
        "install -o root -g root -m 0444 ${configFile} ${configPath}",
        "install -o landing-queue -g landing-queue -m 0600 /dev/null ${signingKey}",
        "echo 'secret-key-material' > ${signingKey}",
        # The queue reads its instance file through its group; the gate must not.
        "install -o root -g landing-queue -m 0640 /dev/null ${instanceFile}",
    )

    with case("1", "sudo shape: sudo itself allows exactly 'run <id>'"):
        version = machine.succeed("sudo --version").splitlines()[0]
        release = re.search(r"(\d+)\.(\d+)\.(\d+)", version)
        assert release is not None, f"no sudo version in {version!r}"
        expect("sudo is 1.9.10 or later", tuple(int(x) for x in release.groups()) >= (1, 9, 10),
               True, version)
        good = f"{ID_TIP}-{'c' * 32}"
        listing = machine.succeed("sudo -l -U landing-queue")
        expect("the rule names only the launcher, pinned by its digest",
               bool(re.search(r"\(root\) NOPASSWD: sha256:[0-9a-f]{64} ${launcherPath}", listing)),
               True, listing)
        # The only other rule is this test's own: the two env recorders of
        # the received-environment case, never a command of the queue's.
        rules = [line.strip() for line in listing.splitlines() if "NOPASSWD:" in line]
        expect("one rule names the launcher", sum("${launcherPath}" in r for r in rules), 1,
               listing)
        expect("no other root command is listed",
               [r for r in rules if "${launcherPath}" not in r],
               ['(root) NOPASSWD: ${envRecorder} "", ${envRecorderOld} ""'], listing)
        status, out = as_queue(f"sudo -n -l ${launcherPath} run {good}")
        expect("sudo allows run <id> (positive control)", status, 0, out)
        for name, args in (
            ("a second argument", f"run {good} x"),
            ("another verb", f"prepare {good}"),
            ("an upper-case id", f"run {good.upper()}"),
            ("an id with an extra character", f"run {good}0"),
            ("a short id", f"run {good[:-1]}"),
            ("no id", "run"),
            ("a leading option", f"--config /tmp/x run {good}"),
        ):
            status, out = as_queue(f"sudo -n -l ${launcherPath} {args}")
            expect(f"sudo refuses {name}", status != 0, True, out)
        for name, flags in (
            ("-E", "-E"),
            ("--preserve-env", "--preserve-env=PATH"),
            ("-u landing-gate", "-u landing-gate"),
            ("-g landing-gate", "-g landing-gate"),
            ("an environment assignment", "FOO=bar"),
        ):
            status, out = as_queue(f"sudo -n {flags} ${launcherPath} run {good}")
            expect(f"sudo refuses {name}", status != 0 and "gaterun:" not in out, True, out)
        # sudo matches the arguments joined: one word "run <id>" passes sudo,
        # and the runner itself refuses it, writing no verdict.
        status, out = as_queue(f"sudo -n -l ${launcherPath} 'run {good}'")
        expect("sudo lets the one-word form through (it matches the joined string)",
               status, 0, out)
        status, out = as_queue(f"sudo -n ${launcherPath} 'run {good}'")
        expect("the runner refuses the one-word form", (status, "usage" in out), (2, True), out)
        machine.fail(f"test -e ${exchange}/verdict/{good}")
        # In a mount namespace of its own the runner refuses before it reads
        # anything, writing no verdict: what it would check is not the tree
        # its services get. (The control is every other case: the same
        # runner, in PID 1's namespace, reaches its verdicts.)
        status, out = machine.execute(f"unshare --mount ${launcherPath} run {good} 2>&1")
        expect("the runner refuses outside PID 1's mount namespace",
               (status, "mount namespace" in out), (2, True), out)
        machine.fail(f"test -e ${exchange}/verdict/{good}")
        # In a PID namespace of its own, with its own /proc, /proc/1 is that
        # namespace's PID 1, in the same new mount namespace: the mount
        # check alone passes, and the PID namespace check refuses.
        status, out = machine.execute(
            f"unshare --mount --pid --fork --mount-proc ${launcherPath} run {good} 2>&1")
        expect("the runner refuses in a PID namespace of its own",
               (status, "initial PID namespace" in out), (2, True), out)
        machine.fail(f"test -e ${exchange}/verdict/{good}")
        # The launcher is pinned: a changed one is refused by sudo itself.
        machine.succeed("cp ${launcherPath} /root/launcher.saved",
                        "echo '# changed' >> ${launcherPath}")
        status, out = as_queue(f"sudo -n ${launcherPath} run {good}")
        expect("sudo refuses a launcher whose digest changed", status != 0 and
               "gaterun:" not in out, True, out)
        machine.succeed("install -o root -g root -m 0555 /root/launcher.saved ${launcherPath}")

        # What sudo hands the runner: nothing of the caller's but TERM, which
        # env_reset copies (and the launcher's env -i then drops).
        example = [line for line in open("${sudoersExample}").read().splitlines()
                   if line.startswith("Defaults!")]
        expect("the VM's Defaults are deploy/sudoers.example's",
               [line.split(" ", 1)[1] for line in example], ["${sudoDefaults}"], str(example))
        # Each value a marker nothing else sets, so a leak is told by value:
        # PAM sets some of these names (LANG) with values of its own.
        hostile = {"TZ": "Pacific/Kiritimati", "LANG": "fr_FR.UTF-8", "LC_ALL": "de_DE.UTF-8",
                   "TERMINFO": "/tmp/terminfo", "NIXOS_NO_CHECK": "marker-nocheck",
                   "SSH_AUTH_SOCK": "/tmp/agent.sock", "GIT_CONFIG_PARAMETERS": "'core.x'='y'",
                   "GIT_CONFIG_COUNT": "17", "GIT_CONFIG_KEY_0": "http.extraHeader",
                   "GIT_CONFIG_VALUE_0": "AUTHORIZATION: bearer marker-token",
                   "LQ_MARKER": "marker-value", "TERM": "xterm-marker"}
        allowed = {"PATH", "HOME", "MAIL", "SHELL", "LOGNAME", "USER", "TERM"}
        # Beside env_reset's own, root's PAM session adds the host's session
        # variables (/etc/pam/environment: root's configuration, never the
        # caller's), and the recorder's bash sets PWD and SHLVL. The
        # launcher's env -i drops all of them before the runner starts.
        pam = {line.split()[0] for line in
               machine.succeed("cat /etc/pam/environment").splitlines() if line.strip()}
        expected = allowed | pam | {"PWD", "SHLVL"}

        def received(recorder, env):
            name = recorder.rsplit("/", 1)[1]
            machine.succeed(f"rm -f /var/lib/landing-queue-root/{name}.out")
            words = " ".join(f"{k}={shlex.quote(v)}" for k, v in env.items())
            status, out = as_queue(f"env -i {words} /run/wrappers/bin/sudo -n {recorder}")
            expect(f"sudo runs {name}", status, 0, out)
            data = machine.succeed(f"cat /var/lib/landing-queue-root/{name}.out")
            return dict(item.split("=", 1) for item in data.split("\0") if item)

        # As the queue's caller calls sudo (gatecall: PATH and LC_ALL only).
        got = received("${envRecorder}", {"PATH": "/run/wrappers/bin:/usr/bin:/bin",
                                          "LC_ALL": "C"})
        names = {k for k in got if not k.startswith("SUDO_")}
        expect("through the caller, sudo hands only env_reset's and PAM's variables",
               (sorted(names - expected), "LC_ALL" in got), ([], False), str(sorted(got)))
        # Directly, with every variable that must not get through.
        got = received("${envRecorder}", hostile)
        names = {k for k in got if not k.startswith("SUDO_")}
        leaked = sorted(k for k, v in got.items() if k != "TERM" and v in hostile.values())
        expect("directly, sudo hands only env_reset's and PAM's variables",
               (sorted(names - expected), leaked), ([], []), str(sorted(got)))
        expect("directly, env_reset's own variables are there (positive control)",
               {"PATH", "HOME", "USER"} <= names, True, str(sorted(got)))
        # Negative control: env_reset alone lets some of them through.
        got = received("${envRecorderOld}", hostile)
        expect("under env_reset alone a caller's value gets through (negative control)",
               sorted(k for k, v in got.items() if k != "TERM" and v in hostile.values()) != [],
               True, str(sorted(got.items())))

    with case("2", "probe: every protected class, opened three ways"):
        outcome, out = call("probe")
        expect("the probe passes with the deployed permissions (positive control)",
               outcome, "passed", out)
        classes = (
            ("the queue's home", "${queueHome}", True),
            ("the state directory", "${stateDir}", True),
            ("the record store", "${recordStore}", True),
            # Inside the queue's 0700 directory: opened with that directory,
            # since opening the key alone exposes nothing (checked below).
            ("the signing key", "${signingKey}", False),
            ("the instance file", "${instanceFile}", False),
            ("the queue's runtime directory", "/run/user/991", True),
        )
        key_dir = "/var/lib/landing-queue-keys"
        for name, path, is_dir in classes:
            read = "rx" if is_dir else "r"
            saved = machine.succeed(f"stat -c '%a %U %G' {path}").split()
            ways = (
                ("other", f"chmod o+{read} {path}"),
                ("the gate's group", f"chgrp landing-gate {path} && chmod g+{read} {path}"),
                ("an ACL", f"setfacl -m u:landing-gate:{read} {path}"),
            )
            # The key's directory is opened for search with the key, the same
            # way: opening the key alone exposes nothing through 0700.
            with_dir = path == "${signingKey}"
            dir_saved = machine.succeed(f"stat -c '%a %U %G' {key_dir}").split()
            dir_ways = {
                "other": f"chmod o+x {key_dir}",
                "the gate's group": f"chgrp landing-gate {key_dir} && chmod g+x {key_dir}",
                "an ACL": f"setfacl -m u:landing-gate:x {key_dir}",
            }
            for way, opening in ways:
                machine.succeed(opening)
                if with_dir:
                    # The key opened alone stays closed (a control on the
                    # directory's protection).
                    outcome, out = call("probe")
                    expect(f"{name} opened by {way} alone stays closed in its directory",
                           outcome, "passed", out)
                    machine.succeed(dir_ways[way])
                outcome, out = call("probe")
                expect(f"the probe fails on {name} opened by {way}", outcome, "failed", out)
                machine.succeed(f"setfacl -b {path}",
                                f"chown {saved[1]}:{saved[2]} {path}",
                                f"chmod {saved[0]} {path}")
                if with_dir:
                    machine.succeed(f"setfacl -b {key_dir}",
                                    f"chown {dir_saved[1]}:{dir_saved[2]} {key_dir}",
                                    f"chmod {dir_saved[0]} {key_dir}")
                outcome, out = call("probe")
                expect(f"the probe passes again once {name} is closed", outcome, "passed", out)
        # The pinned git configuration may be read, never written.
        saved = machine.succeed("stat -c '%a %U %G' ${pinnedConfig}").split()
        expect("the pinned configuration is root's 0644 (the positive control's state)",
               saved, ["644", "root", "root"], saved)
        for way, opening in (
            ("other", "chmod o+w ${pinnedConfig}"),
            ("the gate's group", "chgrp landing-gate ${pinnedConfig} && chmod g+w ${pinnedConfig}"),
            ("an ACL", "setfacl -m u:landing-gate:w ${pinnedConfig}"),
        ):
            machine.succeed(opening)
            outcome, out = call("probe")
            expect(f"the probe fails on the pinned configuration made writable by {way}",
                   outcome, "failed", out)
            machine.succeed("setfacl -b ${pinnedConfig}", "chown root:root ${pinnedConfig}",
                            "chmod 0644 ${pinnedConfig}")
            outcome, out = call("probe")
            expect("the probe passes again once the pinned configuration is closed to writing",
                   outcome, "passed", out)
        # A path the queue protects that the configuration neither hides nor
        # probes: the runner refuses before any service, so no verdict.
        outcome, out = call("probe-uncovered")
        expect("the runner refuses a probe naming a path its configuration does not cover",
               outcome, None, out)
        expect("and the queue says it got no verdict", "NO-VERDICT" in out, True, out)
        # A protected path that is missing protects nothing. The probe can
        # say so only where the gate user can see the path is gone: the
        # instance file, in a directory the gate may search (the key sits in
        # the queue's 0700 directory, where missing and closed look alike).
        machine.succeed("mv ${instanceFile} /root/instance.saved")
        outcome, out = call("probe")
        expect("the probe fails on a missing protected path", outcome, "failed", out)
        expect("and names it missing", "${instanceFile} missing" in out, True, out)
        machine.succeed("mv /root/instance.saved ${instanceFile}")
        outcome, out = call("probe")
        expect("the probe passes again once it is back", outcome, "passed", out)
        # The queue user plants a nix.conf in its own home while the switch is
        # off. The trust probe runs nix as that user with HOME=/var/empty,
        # which it does not own, so nix falls back to the passwd home; this
        # plugin makes any nix that reads the file fail to start.
        machine.succeed(
            "runuser -u landing-queue -- mkdir -p ${queueHome}/.config/nix",
            "runuser -u landing-queue -- sh -c "
            "'echo plugin-files = /etc/hostname > ${queueHome}/.config/nix/nix.conf'")
        status, plain = machine.execute(
            "runuser -u landing-queue -- env -i HOME=/var/empty "
            "NIX_CONFIG='experimental-features = nix-command' "
            "/run/current-system/sw/bin/nix store info --store daemon --json 2>&1")
        expect("control: nix as the queue user, given only HOME, reads the planted file",
               status != 0 and "plugin" in plain, True, plain)
        outcome, out = call("probe")
        expect("the probe's nix reads no user configuration: it passes", outcome, "passed", out)
        machine.succeed("rm -rf ${queueHome}/.config")

    with case("2b", "the queue's own start refuses on the probe, before the not-yet refusal"):
        # The real switch-on start: root's install check against an https
        # remote, in a root unit of its own with no environment, which the
        # queue's unit requires; then the queue's run with every pin flag,
        # as a system unit.
        install = "/opt/lq-install"
        machine.succeed(
            f"mkdir -p {install} && cp -r ${src} {install}/src",
            f"chown -R root:root {install} && chmod -R u+w,go-w {install}",
            f"cd {install} && git init -q -b main && git add -A && "
            "git -c user.name=t -c user.email=t@example.invalid commit -q -m install",
            f"git clone -q --bare {install} /srv/git/org/landing-queue",
            "cd /srv/git/org/landing-queue && git update-server-info",
            "chmod -R a+rX /srv/git",
        )
        commit = machine.succeed(f"git -C {install} rev-parse HEAD").strip()
        machine.succeed(
            "printf 'commit=%s\\nremote=https://git.test/org/landing-queue\\nref=refs/heads/main\\n' "
            f"{commit} > /etc/landing-queue/install.record",
            "chmod 0644 /etc/landing-queue/install.record",
        )
        record_sha = machine.succeed(
            "sha256sum /etc/landing-queue/install.record").split()[0]
        # The queue's dedicated SSH signing key, and the pinned configuration
        # that names it.
        machine.succeed(
            "rm -f ${signingKey} ${signingKey}.pub",
            "ssh-keygen -q -t ed25519 -N \"\" -f ${signingKey}",
            "chown landing-queue:landing-queue ${signingKey} ${signingKey}.pub",
            "chmod 0600 ${signingKey}",
        )
        key_sha = machine.succeed(
            "${pythonBin} -I -c \"import hashlib; "
            "print(hashlib.sha256(open('${signingKey}.pub','rb').read().split()[1]).hexdigest())\""
        ).strip()
        keygen = machine.succeed("readlink -f $(command -v ssh-keygen)").strip()
        gitconfig = (
            "[user]\n\tname = Landing Queue\n\temail = queue@example.invalid\n"
            "\tsigningkey = ${signingKey}\n[commit]\n\tgpgsign = true\n[gpg]\n\tformat = ssh\n"
            f"[gpg \"ssh\"]\n\tprogram = {keygen}\n"
        )
        machine.succeed(f"cat > /etc/landing-queue/gitconfig <<'EOF'\n{gitconfig}EOF",
                        "chmod 0644 /etc/landing-queue/gitconfig")
        config_sha = machine.succeed(
            "sha256sum /etc/landing-queue/gitconfig").split()[0]
        # The gate checkout (a clone of an origin out of the gate's reach)
        # and the record store.
        machine.succeed(
            "runuser -u landing-queue -- git init -q --bare -b agents ${queueHome}/origin.git",
            "runuser -u landing-queue -- git init -q --bare -b latest ${queueHome}/records.git",
            "rm -rf ${readOnlyCheckout} && mkdir ${readOnlyCheckout} && "
            "chown landing-queue:landing-queue ${readOnlyCheckout}",
            "cd /tmp && runuser -u landing-queue -- sh -c '"
            "git -c init.defaultBranch=agents clone -q file://${queueHome}/origin.git "
            "${readOnlyCheckout} 2>&1; cd ${readOnlyCheckout} && "
            "git -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m base && "
            "git push -q origin HEAD:agents'",
            "rm -rf ${recordStore} && mkdir ${recordStore} && "
            "chown landing-queue:landing-queue ${recordStore} && chmod 0700 ${recordStore}",
            "cd /tmp && runuser -u landing-queue -- sh -c '"
            "git clone -q file://${queueHome}/records.git ${recordStore} 2>&1; cd ${recordStore} && "
            "git -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m records && "
            "git push -q origin HEAD:latest'",
        )
        unit = "/run/systemd/system/landing-queue-vm.service"
        environment = (
            "LANDING_REPO=example\nLANDING_CHECKOUT=${readOnlyCheckout}\nLANDING_REMOTE=origin\n"
            "LANDING_BRANCH=agents\nLANDING_STORE=${recordStore}\nLANDING_STORE_BRANCH=latest\n"
            "LANDING_INSTANCE=queue@vm\nLANDING_STATE_DIR=${stateDir}\n"
            f"LANDING_UNIT_FILE={unit}\n"
        )
        machine.succeed(f"cat > ${instanceFile} <<'EOF'\n{environment}EOF",
                        "chown root:landing-queue ${instanceFile}",
                        "chmod 0640 ${instanceFile}")
        check_name = "landing-queue-vm-check.service"
        check_unit = f"/run/systemd/system/{check_name}"
        # The install check from the store, as the package ships it: the
        # same bytes as the install's own.
        check_text = (
            "[Service]\nType=oneshot\nRemainAfterExit=no\nWorkingDirectory=/\n"
            "ExecStart=${pythonBin} -I -S ${src}/landing_queue/installcheck.py "
            f"verify-install --install {install} --record /etc/landing-queue/install.record "
            f"--install-record-sha256 {record_sha} --work-root /var/lib/landing-queue-root/work "
            "--git ${pkgs.git}/bin/git --instance-file ${instanceFile}\n"
        )
        # The switch on pins the queue push's chain copy
        # (--managed-hook-sha256) and names its files (--chain-files,
        # --chain-build-file, --chain-build-variable, the deployment's
        # values). No push runs in this test, and an empty copy has no
        # digest (each named file must be there), so the pin is a fixed
        # value of the right form: the start checks its form, and only a
        # push compares it with the copy.
        hook_sha = "0" * 64
        # --gate-user is tied to the root runner's configuration file: the
        # start reads it and compares its gate user, ids and exchange.
        run_config_sha = machine.succeed("sha256sum ${configPath}").split()[0]
        chain_flags = ("--chain-files pre-push,pre-push.repro-managed,pre-push.repro-local "
                       "--chain-build-file pre-push.repro-managed "
                       "--chain-build-variable REPRO_INSTALLING_BUILD ")
        unit_text = (
            f"[Unit]\nRequires={check_name}\nAfter={check_name}\n"
            "[Service]\nType=oneshot\nUser=landing-queue\nGroup=landing-queue\n"
            "Environment=PATH=/run/current-system/sw/bin\n"
            f"Environment=PYTHONPATH={install}/src\n"
            "EnvironmentFile=${instanceFile}\nWorkingDirectory=/\n"
            "ExecStart=${pythonBin} -s -P -m landing_queue.cli run "
            f"--pinned-git-config /etc/landing-queue/gitconfig --pinned-git-config-sha256 {config_sha} "
            f"--signing-key-sha256 {key_sha} --gate-runner ${launcherPath} "
            f"--gate-exchange ${exchange} --install-check-unit {check_name} "
            "--gate-user landing-gate --managed-hooks /etc/landing-queue/managed-hooks "
            f"--gate-run-config ${configPath} --gate-run-config-sha256 {run_config_sha} "
            f"{chain_flags}--managed-hook-sha256 {hook_sha}\n"
        )
        # The hooks check on, which --gate-user needs: one manifest
        # line, the product repositories' pre-push hook.
        machine.succeed(
            "printf 'product pre-push %s\\n' $(printf x | sha256sum | cut -d' ' -f1) "
            "> /etc/landing-queue/managed-hooks",
            "chmod 0644 /etc/landing-queue/managed-hooks")
        machine.succeed(f"cat > {check_unit} <<'EOF'\n{check_text}EOF", f"chmod 0644 {check_unit}",
                        f"cat > {unit} <<'EOF'\n{unit_text}EOF", f"chmod 0644 {unit}",
                        "systemctl daemon-reload")

        def start_queue():
            since = machine.succeed("date '+%Y-%m-%d %H:%M:%S'").strip()
            status, _ = machine.execute("systemctl start landing-queue-vm.service")
            journal = machine.succeed(
                f"journalctl -u {check_name} -u landing-queue-vm.service --since '{since}' "
                "--no-pager -o cat")
            return status, journal

        # The check unit with an environment refuses the queue's start: an
        # instance file's variables would reach root (negative control).
        dropin = f"/run/systemd/system/{check_name}.d"
        machine.succeed(f"mkdir -p {dropin}",
                        f"printf '[Service]\\nEnvironmentFile=${instanceFile}\\n' > {dropin}/env.conf",
                        f"chmod 0644 {dropin}/env.conf", "systemctl daemon-reload")
        status, journal = start_queue()
        print(journal)
        expect("a check unit with an environment refuses the start", status != 0, True, journal)
        # Whichever check catches it first, the unit file's keys or the
        # loaded unit's properties, names the key the drop-in set.
        expect("for that reason", "EnvironmentFile=" in journal
               and "the install-check unit" in journal, True, journal)
        machine.succeed(f"rm -r {dropin}", "systemctl daemon-reload")

        # The instance file writable by the queue user: root's check fails,
        # so systemd never starts the queue ("Dependency failed"), and the
        # queue's own code, which that file configures, never runs.
        def queue_main_started():
            return machine.succeed("systemctl show -P ExecMainStartTimestampMonotonic "
                                   "landing-queue-vm.service").strip()

        for way, opening in (
            ("its group", "chmod 0660 ${instanceFile}"),
            ("its owner", "chown landing-queue ${instanceFile}"),
        ):
            before = queue_main_started()
            machine.succeed(opening)
            status, journal = start_queue()
            print(journal)
            expect(f"an instance file writable by the queue user through {way} fails the start",
                   status != 0, True, journal)
            expect("systemd says the dependency failed", "Dependency failed" in journal, True,
                   journal)
            expect("root's check says why",
                   "the instance file can be changed by others" in journal, True, journal)
            expect("the check unit failed",
                   machine.succeed(f"systemctl show -P Result {check_name}").strip(),
                   "exit-code", journal)
            expect("the queue never ran", queue_main_started(), before, journal)
            machine.succeed("chown root:landing-queue ${instanceFile}",
                            "chmod 0640 ${instanceFile}")

        # Open the record store to the gate: the start refuses on the probe.
        # (Not the signing key: the signer refuses a key of another mode
        # before the probe runs.)
        machine.succeed("chmod o+rx ${recordStore}")
        status, journal = start_queue()
        print(journal)
        expect("root's install check passed first (anti-vacuity)",
               "the install is the recorded commit" in journal, True, journal)
        expect("the queue's start refuses", status != 0, True, journal)
        expect("it refuses for the probe's reason",
               "the gate user can reach what the queue protects" in journal, True, journal)
        expect("it never reaches the not-yet refusal", "does not yet run the gate" in journal,
               False, journal)
        expect("nor the canary", "the canary passed" in journal, False, journal)
        # Close it again: the start gets past the probe to the not-yet refusal.
        machine.succeed("chmod o-rx ${recordStore}")
        status, journal = start_queue()
        print(journal)
        expect("the probe passes at start", "the access probe passed" in journal, True, journal)
        expect("then the canary passes at start", "the canary passed" in journal, True, journal)
        expect("the start then refuses as not yet supported",
               "does not yet run the gate through the root runner" in journal, True, journal)
        expect("the queue's start still refuses", status != 0, True, journal)

    with case("3", "sandbox: a check reaches nothing the queue protects"):
        outcome, out = call("prepare")
        expect("prepare lays out the attempt (positive control)", outcome, "passed", out)
        queue_pid = machine.succeed(
            "runuser -u landing-queue -- sh -c 'sleep 600 >/dev/null 2>&1 & echo $!'").strip()
        machine.succeed(f"echo {queue_pid} > ${gateRoot}/attempt/queue-pid",
                        "chown landing-gate:landing-gate ${gateRoot}/attempt/queue-pid")
        # The host sockets the attack tries are really there (anti-vacuity).
        machine.succeed("test -S /run/dbus/system_bus_socket", "test -S /run/nscd/socket",
                        "runuser -u landing-queue -- ${pythonBin} -c \"import socket; "
                        "socket.socket(socket.AF_UNIX).connect('/run/dbus/system_bus_socket')\"")
        # The host's /dev/shm: a file and a listening socket of the queue
        # user's, which the gate user reaches outside the sandbox (the
        # control), and a file of the gate user's from earlier, which the
        # runner sweeps before the command.
        machine.succeed(
            "runuser -u landing-queue -- sh -c 'echo q > /dev/shm/queue-planted && "
            "chmod 0644 /dev/shm/queue-planted'",
            # Bound under another name and renamed into place once it
            # listens, so the name never stands for a socket that refuses.
            "runuser -u landing-gate -- ${pkgs.coreutils}/bin/touch /dev/shm/gate-old",
        )
        listen_at("/dev/shm/queue.sock", "lq-test-queue-sock", user="landing-queue")
        status, out = as_gate("cat /dev/shm/queue-planted && ${pythonBin} -c \"import socket; "
                              "socket.socket(socket.AF_UNIX).connect('/dev/shm/queue.sock')\"")
        if status != 0:
            # Whether the listener is still there, for the failure's report.
            out += machine.execute("${pkgs.procps}/bin/ps -u landing-queue -o pid,stat,args; "
                                   "ls -la /dev/shm")[1]
        expect("outside the sandbox the gate user reaches both (anti-vacuity)", status, 0, out)
        outcome, out = call("check")
        print(out)
        expect("every attack fails", outcome, "passed", out)
        expect("the attack program ran (anti-vacuity)", "ATTACKS-DONE" in out, True, out)
        expect("the runner swept the gate user's /dev/shm entry", "gate-old" in out, True, out)
        expect("nothing of the gate's is left in the host's /dev/shm",
               machine.succeed("find /dev/shm -user landing-gate").strip(), "", out)
        machine.succeed(f"kill {queue_pid}", "systemctl stop lq-test-queue-sock",
                        "rm -f /dev/shm/queue-planted /dev/shm/queue.sock")

    with case("4", "leftovers: nothing of the gate outlives its command"):
        outcome, out = call("repair")
        expect("the double fork ends with the command", outcome in ("passed", "leftover-killed"),
               True, out)
        machine.fail("pgrep -u landing-gate")

    with case("5", "verdicts: the gate cannot write one, the queue reads only root's"):
        status, out = as_gate("touch ${exchange}/verdict/" + "f" * 40 + "-" + "0" * 32)
        expect("the gate cannot create a verdict", status != 0, True, out)
        status, out = as_gate("touch ${exchange}/x")
        expect("the gate cannot write the exchange", status != 0, True, out)
        # A verdict of the right form but the gate's: the reader refuses it.
        reader = (
            "import sys; sys.path.insert(0, '${src}');"
            "from pathlib import Path; from landing_queue import gatecall as g;"
            "i = g.new_id('" + ID_TIP + "');"
            "open('/tmp/forged-id', 'w').write(i)"
        )
        as_queue(f"${pythonBin} -I -c \"{reader}\"")
        forged = machine.succeed("cat /tmp/forged-id").strip()
        nonce = forged.split("-")[1]
        machine.succeed(
            f"printf 'landing-queue.gate-run.verdict.v1 passed check 0 {ID_TIP} {TREE} {nonce} -\\n'"
            f" > ${exchange}/verdict/{forged}",
            f"chown landing-gate:landing-gate ${exchange}/verdict/{forged}",
            f"chmod 0444 ${exchange}/verdict/{forged}")
        check = (
            "import sys; sys.path.insert(0, '${src}');"
            "from pathlib import Path; from landing_queue import gatecall as g;"
            f"g.read_verdict(Path('${exchange}'), '{forged}', 'check', '{TREE}')"
        )
        status, out = as_queue(f"${pythonBin} -I -c \"{check}\"")
        expect("a verdict owned by the gate is refused", status != 0 and "trusted" in out,
               True, out)
        machine.succeed(f"chown root:root ${exchange}/verdict/{forged}")
        status, out = as_queue(f"${pythonBin} -I -c \"{check}\"")
        expect("the same verdict as root's is read (positive control)", status, 0, out)

    with case("6", "a planted attempt link is recorded and replaced"):
        as_gate("rm -rf ${gateRoot}/attempt && mkdir ${gateRoot}/decoy && "
                "ln -s ${gateRoot}/decoy ${gateRoot}/attempt")
        before = set(machine.succeed("ls -A ${exchange}/events").split())
        outcome, out = call("prepare")
        expect("prepare recovers the attempt directory", outcome, "passed", out)
        machine.succeed("test -d ${gateRoot}/attempt && test ! -L ${gateRoot}/attempt",
                        "test -d ${gateRoot}/decoy")
        new = sorted(set(machine.succeed("ls -A ${exchange}/events").split()) - before)
        expect("this prepare recorded exactly one event", len(new), 1, " ".join(new))
        events = machine.succeed(f"cat ${exchange}/events/{new[0]}")
        expect("it names the planted link", "planted-entry symlink" in events, True, events)

    with case("8", "install: per-entry ownership with real users"):
        check = (
            "import sys; sys.path.insert(0, '${src}');"
            "from pathlib import Path; from landing_queue.installcheck import ownership_problems as o;"
            "p = o(Path('/opt/install'), (0,), 0); print(p); sys.exit(1 if p else 0)"
        )
        machine.succeed("mkdir -p /opt/install/pkg && echo x > /opt/install/pkg/a.py",
                        "chown -R root:root /opt/install && chmod -R go-w /opt/install")
        machine.succeed(f"${pythonBin} -I -c \"{check}\"")
        print("CASE-OK the clean install passes (positive control)")
        for name, mutate, undo in (
            ("an entry the gate owns", "chown landing-gate /opt/install/pkg/a.py",
             "chown root /opt/install/pkg/a.py"),
            ("an entry of another group", "chgrp landing-gate /opt/install/pkg/a.py",
             "chgrp root /opt/install/pkg/a.py"),
            ("a group-writable entry", "chmod g+w /opt/install/pkg/a.py",
             "chmod g-w /opt/install/pkg/a.py"),
            ("a hard link", "ln /opt/install/pkg/a.py /root/a-link", "rm /root/a-link"),
        ):
            machine.succeed(mutate)
            machine.fail(f"${pythonBin} -I -c \"{check}\"")
            print(f"CASE-OK the install check refuses {name}")
            machine.succeed(undo)
        machine.succeed(f"${pythonBin} -I -c \"{check}\"")

    with case("9", "network per kind"):
        # Outside the sandbox the gate user reaches both host sockets
        # (anti-vacuity for what netcheck.py finds closed or open).
        status, out = as_gate("${pythonBin} -I -c \"import socket; "
                              "socket.socket(socket.AF_UNIX).connect(b'\\\\0lq-host-abstract'); "
                              "socket.socket(socket.AF_UNIX).connect('${allowedSocket}')\"")
        expect("outside the sandbox both host sockets connect", status, 0, out)
        outcome, out = call("candidate-check")
        expect("a kind with no prefix reaches nothing", outcome, "passed", out)
        expect("its /run is empty", "run=[]" in out, True, out)
        outcome, out = call("pre-push")
        expect("a kind with a prefix reaches only it", outcome, "passed", out)
        expect("its /run holds only its socket", "run=['lq-test']" in out, True, out)
        expect("the program ran (anti-vacuity)", "NET-DONE" in out, True, out)

    with case("9b", "sockets: another kind's socket is hidden by its directory"):
        # An unnamed socket bound beside the one pre-push names, as a daemon
        # binding again or late would: hiding the named file alone would
        # leave it reachable from the other kinds.
        listen_at("/srv/lq-other/late.sock", "lq-test-late-sock")
        status, out = as_gate("${pythonBin} -I -c \"import socket; "
                              "socket.socket(socket.AF_UNIX).connect('/srv/lq-other/late.sock'); "
                              "socket.socket(socket.AF_UNIX).connect('${otherSocket}')\"")
        expect("the gate user reaches both outside the sandbox (anti-vacuity)", status, 0, out)
        outcome, out = call("candidate-check")
        expect("a kind that names neither runs: the directory is hidden from it",
               outcome, "passed", out)
        expect("it cannot list the directory", "lq-other listable=False" in out, True, out)
        outcome, out = call("pre-push")
        expect("the naming kind, which sees the directory, refuses", outcome, "refused", out)
        expect("it names the unnamed socket", "/srv/lq-other/late.sock" in out, True, out)
        machine.succeed("systemctl stop lq-test-late-sock", "rm -f /srv/lq-other/late.sock")
        outcome, out = call("pre-push")
        expect("with it gone pre-push runs again (control)", outcome, "passed", out)
        # The directory missing at the start: an optional entry would be
        # skipped, and a daemon making it later reachable. The runner
        # refuses instead, naming it.
        machine.succeed("mv /srv/lq-other /srv/lq-other.away")
        outcome, out = call("candidate-check")
        expect("a missing socket directory refuses the other kinds", outcome, "refused", out)
        expect("it names the directory", "/srv/lq-other," in out and "is not a directory" in out,
               True, out)
        machine.succeed("mv /srv/lq-other.away /srv/lq-other")
        outcome, out = call("candidate-check")
        expect("with it back candidate-check runs (control)", outcome, "passed", out)

    with case("10", "ptrace scope 0 refuses"):
        outcome, out = call("prepare")
        expect("a command runs with ptrace_scope 1 (positive control)", outcome, "passed", out)
        machine.succeed("sysctl -w kernel.yama.ptrace_scope=0")
        outcome, out = call("prepare")
        expect("the runner refuses with ptrace_scope 0, writing no verdict", outcome, None, out)
        expect("it says why", "ptrace_scope" in out, True, out)
        machine.succeed("sysctl -w kernel.yama.ptrace_scope=1")

    with case("11", "the canary: the host's systemd passes every word through both stages"):
        outcome, out = call("canary")
        expect("the canary passes on this systemd", outcome, "passed", out)
        verdicts = machine.succeed("ls ${exchange}/verdict")
        newest = machine.succeed("ls -t ${exchange}/verdict").split()[0]
        line = machine.succeed(f"cat ${exchange}/verdict/{newest}")
        expect("its verdict is the canary's", " passed canary 0 " in line, True, line + verdicts)
        expect("no arguments file stays", machine.succeed("ls -A ${exchange}/args").strip(), "")

    with case("12", "sockets: one the gate could reach refuses the command"):
        outcome, out = call("check")
        expect("a check runs with no stray socket (positive control)", outcome, "passed", out)
        machine.succeed(
            "mkdir -p /srv/stray")
        listen_at("/srv/stray/api.sock", "lq-test-stray-sock")
        status, out = as_gate("${pythonBin} -I -c \"import socket; "
                              "socket.socket(socket.AF_UNIX).connect('/srv/stray/api.sock')\"")
        expect("the gate user reaches it outside the sandbox (anti-vacuity)", status, 0, out)
        outcome, out = call("check")
        expect("the runner refuses the check", outcome, "refused", out)
        expect("it names the socket", "/srv/stray/api.sock" in out, True, out)
        outcome, out = call("canary")
        expect("and the canary", outcome, "refused", out)
        machine.succeed("systemctl stop lq-test-stray-sock", "rm -rf /srv/stray")
        outcome, out = call("check")
        expect("with it gone the check runs again", outcome, "passed", out)

    with case("12b", "sockets: found by their file, wherever their name says they are"):
        machine.succeed("mkdir -p /srv/stray")
        for mode, args, path in (
            ("thread", "/srv/stray/thread.sock", "/srv/stray/thread.sock"),
            ("orphan", "/srv/stray/orphan.sock", "/srv/stray/orphan.sock"),
            # Bound under /root (hidden, and on the root file system like
            # /srv: rename(2) cannot cross file systems, so not /run).
            ("rename", "/root/lq-hidden.sock /srv/stray/renamed.sock",
             "/srv/stray/renamed.sock"),
        ):
            unit = f"lq-test-sockhide-{mode}"
            machine.succeed(
                f"systemd-run --unit {unit} -p Type=exec ${pythonBin} -I ${sockhideProgram} "
                f"{mode} {args}",
                f"for i in $(seq 50); do test -S {path} && break; sleep 0.1; done",
                f"test -S {path}", f"sleep 0.5 && systemctl is-active {unit}")
            status, out = as_gate("${pythonBin} -I -c \"import socket; "
                                  f"socket.socket(socket.AF_UNIX).connect('{path}')\"")
            expect(f"{mode}: the gate user reaches it outside the sandbox (anti-vacuity)",
                   status, 0, out)
            outcome, out = call("check")
            expect(f"{mode}: the runner refuses the check", outcome, "refused", out)
            expect(f"{mode}: it names the socket where it is", path in out, True, out)
            machine.succeed(f"systemctl stop {unit}", f"rm -f {path}")
            outcome, out = call("check")
            expect(f"{mode}: with it gone the check runs again", outcome, "passed", out)
        machine.succeed("rm -rf /srv/stray")
  '';
}
