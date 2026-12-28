# pcap

A packet capture tool similar to tcpdump, in C with libpcap.

**Created:** 7 July 2026 or earlier  
**Last changed:** 8 July 2026

> **Status:** Unfinished. Capturing and filtering work, but some options do nothing yet.

## About

pcap captures the packets that pass through a network interface and prints one line for each, with its time, length, protocol, MAC addresses, IP addresses and ports. Tools like this are useful for finding out what is happening on a network. It understands TCP, UDP and ICMP over IPv4.

It uses libpcap to reach the packet capture features of the Linux kernel. The name is short for "packet capture".

## Tools and libraries

- GCC and Make
- [libpcap](https://www.tcpdump.org)
- Linux

On Debian or Ubuntu:

```
sudo apt install libpcap-dev
```

On Arch Linux:

```
sudo pacman -S libpcap
```

## Building

```
git clone https://github.com/sewmo/pcap.git
cd pcap
make
```

## Usage

Capturing needs root. This prints 10 DNS packets from the interface `eth0`:

```
$ sudo ./pcap -i eth0 -c 10 -f "udp port 53"
```

| Option | Meaning |
|---|---|
| `-l` | List the network interfaces |
| `-i <name>` | Capture on this interface |
| `-f <expression>` | Only show packets that match a filter |
| `-c <number>` | Stop after this many packets |
| `-t <ms>` | How long to collect packets before printing them |
| `-b <size>` | Size of the capture buffer, in bytes |
| `-d` | Run in the background |
| `-k` | Print the configuration |
| `-v` | Print the libpcap version |
| `-h` | List all options |

Only capture traffic on networks where you're allowed to.

## To do

- Saving to a file. `-s` is accepted, but does nothing.
- IPv6 and ARP.
- An option to show the contents of packets. The code for it is there.

## Known bugs

- The program exits when it meets a packet that isn't TCP, UDP or ICMP over IPv4. A filter such as `"ip and (tcp or udp or icmp)"` avoids this.
- The payload size of UDP packets is wrong.
- `--immediate` crashes, because it shares the letter `i` with `--interface`.
- Promiscuous mode is always on, even without `-p`.
- The help text says `-b` is in KiB, but it's in bytes.

## License

MIT, see [LICENSE](LICENSE).
