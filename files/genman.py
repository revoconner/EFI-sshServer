"""Writes sshd.man from config.h. The UEFI Shell turns "sshd -?" into "help sshd" and prints this file, sshd.efi never sees -?. Keep the wording the same as Usage() in SshShellServer.c."""

import re
import sys

TEXT = """.TH sshd 0 "ssh server for the UEFI shell"
.SH NAME
sshd version-{SSH_APP_VERSION}
ssh server for the UEFI shell by www.revoconner.com
.SH SYNOPSIS
Usage: sshd.efi [-p port] [-u user] [-w password] [-s \\path\\Shell.efi] [-o "shell options"] [-d] [-v]
.SH OPTIONS
  Defaults: port {SSH_DEFAULT_PORT}, user {SSH_DEFAULT_USER}, pass {SSH_DEFAULT_PASS}, shell options "{SSH_DEFAULT_SHELL_OPTS}"
.SH EXAMPLES
  Example: sshd.efi -u user -w 1234 -s \\EFI\\Tools\\Shell.efi -p 22
"""


def main():
    with open(sys.argv[1], encoding="ascii") as f:
        cfg = dict(re.findall(r'^#define[ \t]+(SSH_\w+)[ \t]+"?(.*?)"?[ \t]*$', f.read(), re.M))
    with open(sys.argv[2], "w", encoding="ascii", newline="\n") as f:
        f.write(TEXT.format(**cfg))
    print("wrote", sys.argv[2])


if __name__ == "__main__":
    main()
