# UEFI x64 SSH Shell server - sshd
First working implementation of SSH server inside UEFI pre boot shell environment for x64. Tested on Hypervisor type 1 and type 2 on x64 host, and arm64 hosts on type 2.

`sshd [-p port] [-u username] [-w password] [-s \path\Shell.efi] [-o "shell options"] [-d] [-v]`

<img width="500px" height="auto" alt="banner" src="https://raw.githubusercontent.com/revoconner/EFI-sshServer/refs/heads/v1.1.0/LongBanner.jpg" />

**This README.md user centric.** 
Please refer to [DEVELOPMENT.md](DEVELOPMENT.md) if you want to build yourself

## How to Run
**Download the binaries (sshd.efi and sshd.man) from the release section**

```
sshd.efi [-p port] [-u user] [-w password] [-s \path\Shell.efi] [-o "shell options"] [-d] [-v]

sshd.efi -p 22 -u username -w pasword
```

Defaults are:
- port `22`
- user `admin` 
- password `1234`,
- nested Shell gets `-nostartup`
- if the shell is in PATH (usually is), setting shell is not needed, unless you want some different shell.
- debug off
- shell unmapped (more info below)

### Client connection
Connect from a ssh client with `ssh username@ipv4 -p port` as usual.
Example: `C:\ssh admin@192.168.50.18 -p 22`


### Other options
- **For help**: type `sshd.efi -h` or `sshd.efi --help` or `sshd -?`
    - Note: that for the `sshd -?` help to work, both the sshd.man and sshd.efi needs to be in the same folder. It's really just for conforming to inbuilt binaries, other help options works fine.
- **For version** type `sshd -v`
- **For debugging** use the flag `-d`
- **To stop** use `ESC` or `q` key from the UEFI shell while waiting for a connection, or if the connection isn't successful. 
    - Once a connection has been made, use the client to `exit`. you cannot exit from the EFI shell once a client has initiated connection.
    - To make reconnection easy, the server runs continously, when you exit from the client. Press q in the efi shell to close it once no client is connected. 
- **To read startup.nsh** use the option
- It is a good idea to keep the two .efi files somewhere that's already in path, so you dont have to type .efi after sshd every time you want it to run. `fs0:\EFI\Boot\` is usally in path.
- **Load order** If you do not specify a shell they are loaded in this order (whatever is found first)
    1.  Embedded shell in firmware volume (standard ShellPkg file GUID, works on OVMF and most EDK2 firmwares)
    2. `Shell.efi` next to `sshd.efi` 
    3. `shellx64.efi` next to `sshd.efi` 
    4.`\Shell.efi`, 
    5. `\shellx64.efi`,
    6. `\EFI\Shell.efi`, 
    7.`\EFI\shellx64.efi`,
    8. `\EFI\Boot\Shell.efi`,
    9. `\EFI\Boot\shellx64.efi`,
    10. `\EFI\Tools\Shell.efi`
- Algorithms offered: `curve25519-sha256` (plus the `@libssh.org` alias), `ssh-ed25519`, `aes128-ctr` / `aes192-ctr` / `aes256-ctr`, `hmac-sha2-256` / `hmac-sha2-512`, no compression.

### Networking must be set
NOTE: ipv4 Networking must be up before the listener can bind. 
From the Shell on the target:
`ifconfig -l` will show your ip, if it works

```
FS0:\> ifconfig -s eth0 dhcp
FS0:\> ifconfig -r
FS0:\> ifconfig -l
```

you can also run `ifconfig -?` to show help on more settings. 

## Limitations
- Password auth only, one user.
- One session per connection, one connection at a time. Other clients wait in the TCP backlog.
- Rekeying initiated by the client is handled. The server never initiates one.
- Colors are mapped to the 16 ANSI colors, nothing fancier. 
- Non BMP characters are dropped on input.
- The host key seed lives in the binary. Anyone with the .efi can extract it.
- Not hardened against a hostile network. For hobby local network use only.


## AI Use
Co-Authored by Anthropic Claude Fable 5.1 <claude@anthropic.com>

## License
wolfssl is a dependency in this project. You must comply to it's license as well, if you use this project.
