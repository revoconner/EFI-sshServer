# sshd for UEFI shell
## This is developer oriented document. 

`sshd [-p port] [-u user] [-w password] [-s \path\Shell.efi] [-o "shell options"] [-d] [-v]`

**Defaults**:
- port: 22
- user: admin
- password: 1234
- path: unmapped
- debug (d): off

## Files

| File | Purpose |
| --- | --- |
| `SshShellServer.c` | entry point, argument parsing, accept loop, nested Shell launch |
| `ssh.c` / `ssh.h` | SSH 2.0 transport, key exchange, password auth, session channel |
| `net.c` / `net.h` | TCP4 listener and connection on top of `EFI_TCP4_PROTOCOL` |
| `ConsoleShim.c` / `.h` | SimpleTextIn, SimpleTextInEx and SimpleTextOut backed by the SSH channel |
| `uefi.h` | minimal UEFI type and protocol definitions, just what this project needs |
| `uefirt.c` / `.h` | globals, tiny `Print`, allocation, entropy, the C library subset wolfCrypt wants |
| `include/` | freestanding `string.h`, `stdlib.h`, `ctype.h` and friends for the UEFI build |
| `ssl/` | the 36 wolfCrypt files this project compiles, copied unmodified from wolfSSL 5.9.2 with its folder layout, plus its `COPYING` and `LICENSING` |
| `user_settings.h` | wolfCrypt configuration for the freestanding build |
| `config.h` | defaults: port, user, password, nested Shell options, version |
| `hostkey.h` | generated ed25519 host key seed, created by `genkey.py` on first build |
| `build.cmd` | builds `build\sshd.efi`, `build\sshd.man` and the symbol map `build\sshd.map` |
| `genman.py` | writes `sshd.man`, the text the Shell prints for `sshd -?`, from `config.h` |
| `test/` | native Windows harness that runs `ssh.c` against real SSH clients |
| `SshShell.inf` | leftover from the EDK2 sketch, not used by this build |

## Build

Requirements: clang and lld-link (LLVM 18 or newer, the UEFI target must exist) and python 3 on PATH. Nothing else has to be downloaded: the wolfCrypt files the build needs are in `ssl\`.

```
build.cmd
```

The first run writes `hostkey.h` with a random seed. Keep that file so clients see a stable host key, and keep it private. The server prints the SHA256 fingerprint on start so you can compare it with what the client shows.

Change the defaults in `config.h` (user, password, port) and rebuild, or override them on the command line. The version lives there too, as `SSH_APP_VERSION`; it feeds `sshd -v`, the help text and the SSH banner.

### Help text

The help text exists in two places that must say the same thing: `Usage()` in `SshShellServer.c`, printed for `-h` and `--help`, and the template in `genman.py`, which becomes `sshd.man`. The second one is needed because the UEFI Shell never passes `-?` to a program. It rewrites `sshd -?` into `help sshd` and prints `sshd.man`, which it looks for in the current directory and in the Shell `path`. Release `sshd.man` together with `sshd.efi`.

### wolfCrypt files

`ssl\` holds only what the build reads: 14 sources in `ssl\wolfcrypt\src` and 22 headers in `ssl\wolfssl\wolfcrypt`. Do not edit them, all configuration goes through `user_settings.h`. If a change in `user_settings.h` makes the compiler ask for a wolfSSL file that is not there, copy it unchanged from a wolfSSL 5.9.2 source tree into the same relative path. To move to a newer wolfSSL, replace the same set of files and rebuild.

### Host test harness

`test\build_hosttest.cmd` builds `build\host\hosttest.exe`, a Windows program that links the same `ssh.c` and wolfCrypt files with winsock, so the protocol code can be tried against real SSH clients without a UEFI machine. It does not catch problems that only exist on the UEFI target, so test the real `sshd.efi` as well.


