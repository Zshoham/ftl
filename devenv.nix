{ pkgs, lib, config, inputs, ... }:

{
  # Native tools the managed network lab runs (see README "Requirements").
  packages = [
    pkgs.openssh # ssh, scp (-O legacy wire protocol), ssh-keygen
    pkgs.rsync # rsync over --rsh ssh
    pkgs.kermit # native C-Kermit sender and receiver
    pkgs.tcpdump
    pkgs.iproute2 # ip, tc
    pkgs.util-linux # unshare
    pkgs.ethtool
  ];

  languages.python = {
    enable = true;
    package = pkgs.python312; # pyproject requires-python = ">=3.11"
    venv = {
      enable = true;
      # ftlbench itself, editable, with its `lab` extra (receivers for FTP and
      # rsync/SCP). Installing it registers the default protocol set's
      # `ftlbench.protocols` entry point, which discovery needs.
      requirements = ''
        -e ${config.devenv.root}[lab]
      '';
    };
  };

  # `devenv test` checks the lab tooling; run the suite with
  # python -m unittest discover -s tests -t .
  enterTest = ''
    python -c 'import paramiko, pyftpdlib'
    python -m ftlbench protocols
    python -c 'import sys; assert sys.version_info >= (3, 11), sys.version'
    ssh -V
    rsync --version
    tcpdump --version
  '';
}
