# host.docker.internal

Containers often need a service that runs on Windows: a database, an IDE debugger, a mock server
started by a test. Docker Desktop offers it as `host.docker.internal`. Compose files and test
libraries rely on that name, or on `--add-host=<name>:host-gateway`.

## Why a name is not enough

Measured on Windows 11 (WSL 3.0.5) with one listener on `0.0.0.0` and one on `127.0.0.1`:

| Networking | engine distro to Windows | container to Windows |
|---|---|---|
| NAT | times out: Windows Firewall drops it | no route that works |
| mirrored | `127.0.0.1` works for both listeners | no: the bridge address is the distro, not Windows |

A firewall rule needs an administrator, and even with one a service bound to `127.0.0.1` stays
unreachable under NAT. So the connection travels over the channel Skrog already has: AF_HYPERV
between the Windows process and the agent in the engine distro.

## Path of a connection

```
container --TCP--> 10.255.255.253:<port>          an address on lo in the engine distro
   iptables nat PREROUTING, DNAT to the agent     only traffic arriving from containers
      agent                                       reads the original port (SO_ORIGINAL_DST)
         vsock                                    asks the host for a connection to <port>
            skrog supervisor on Windows --TCP--> 127.0.0.1:<port>, then [::1]:<port>
```

`host-gateway` and `host.docker.internal` both resolve to that address: dockerd is started with it as
`host-gateway-ips`, and the bridge adds `host.docker.internal:host-gateway` to a container create that
does not set the name itself.

## The reverse channel

Windows cannot listen on AF_HYPERV without a registry entry that needs an administrator, so the host
keeps dialling and the agent asks over a connection the host opened.

- The agent listens on a second vsock port. The host opens a control connection there, with the same
  mutually authenticated handshake as the engine port.
- For each container connection the agent sends `DIAL <id> <port>` on the control connection.
- The host connects to Windows. On success it opens a new vsock connection, authenticates, sends
  `CONN <id>` and relays bytes. On failure it answers `FAIL <id>` on the control connection and the
  agent resets the container's connection, so a closed port looks like a closed port.
- Ids are random and valid once, and only for a few seconds.

One control connection is active at a time. A new one replaces the old one, which covers a supervisor
restart. Without a control connection the agent refuses container connections immediately.

## Boundaries

- TCP only.
- The rule is DNAT to the same address with the agent's port, not REDIRECT: REDIRECT would rewrite the
  address to the one of the incoming bridge, where the agent does not listen.
- Only connections that arrive through that rule are served. Other WSL distros share the network
  namespace, but their connections to the address do not pass PREROUTING, and a direct connection to
  the agent's port is refused because its original destination is that port.
- Containers can reach every service on the Windows loopback interface, as with Docker Desktop. The
  setting `network.host-access` turns it off; a machine policy can lock it.
- Containers with `--network host` or `none` do not get the name.
- `RUN` steps of a BuildKit build do not get the name.
- An older root filesystem without this agent keeps working; the name then does not resolve, and
  `skrog doctor` says so.
- All WSL distros share one network namespace, so the loopback address, DNAT rule, and agent
  listener on `10.255.255.253:48321` are shared across engines; with several engines, keep
  `network.host-access` set the same in all of them.
