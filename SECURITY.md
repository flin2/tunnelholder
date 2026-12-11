# Security

Use TunnelHolder only on networks and accounts you are authorized to use. An institution's rule against secondary tunnels also applies to TunnelHolder.

## Safety rules

- Keep passwords, MFA secrets, and login cookies out of configuration, documentation and command arguments. Sign in on the client. The short-lived result is passed through standard input and a private FIFO on the holder. TunnelHolder never logs it, and parses helper output as data without evaluating it as shell code. On the client, TunnelHolder passes the result through pipes and writes neither it nor a password to disk: it gives the AnyConnect helper a keyring that stores nothing and a settings directory, `~/.local/state/tunnelholder/helper-config/`, opens the Mac GlobalProtect window without stored web data, and runs `gp-saml-gui` with `--no-cookies`; what a helper keeps elsewhere on its own is outside TunnelHolder's control.
- VPN tunnels install routes for named IPv4 hosts only. A tunnel cannot become the default route. TunnelHolder rejects unresolved hosts before sign-in and tears down a start with unsafe routing. Its Lima tailnet enrollment accepts no DNS or subnet routes and advertises no routes or exit node.
- Destination SSH private keys stay on the client. `ProxyJump` and the namespace relay forward TCP, and generated aliases disable agent forwarding. The Lima management port binds to loopback, the guest host key is pinned, and the guest firewall restricts inbound SSH to the management path.
- The client edits its SSH configuration only through `th ssh install` and `th ssh remove`. Route and service changes take place on the holder, including on the client itself when explicitly configured as a Linux `local` holder. Firewall provisioning applies to TunnelHolder's Lima guests.
- In namespace mode, OpenConnect runs as your ordinary account. Its helper creates the tunnel interface and host routes inside private Linux user and network namespaces. The holder's own routes, network interfaces, firewall and listening sockets stay as they are. The SSH relay joins the tunnel's namespaces and connects only to listed hosts at the IPv4 addresses recorded at startup. Use a holder whose administrators you trust with your VPN session, since they can inspect its processes. Check the holder's and VPN provider's rules of use before connecting.
- State directories used for writes must be user-owned, have mode `700`, and be real directories rather than symlinks. The package checks a tunnel's recorded process identity before stopping it.
- `legacy_tls` is a narrow provider compatibility setting. Keep certificate and host-name verification enabled, and investigate a verification failure before retrying the connection.

## Report a vulnerability

Use the repository's private vulnerability reporting feature. Include the TunnelHolder version (`th --version`), the affected platform, and enough steps to reproduce the problem. Remove credentials, cookies, private keys, and identifying configuration details before attaching logs or examples.
