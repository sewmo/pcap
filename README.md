# Overview
pcap is a packet capture engine akin to tcpdump. It uses the libpcap API to access the underlying Linux packet capture facilities.

A packet capture engine has the role of capturing packets that arrive on the host's Ethernet interface, and displaying characteristics about the captured packets to the user. Packet capture engines prove to be a valuable utility in the debugging or troubleshooting of networks, or network-related problems.

The name pcap is a portmanteau of the words "packet" and "capture".

# Dependencies
Building the pcap binary necessites the installation of the libpcap library, as well as the C standard library. The build process will not work for non UNIX-based operating systems.

# Installation
Installation requires two steps:
### 1. Installing Build Dependencies
Install the dependencies listed in the previous section, with your preferred package manager. For Debian-based distributions (apt):
```
sudo apt update
sudo apt install libpcap-dev
```
For Arch Linux (pacman):
```
sudo pacman -Syu
sudo pacman -S libpcap
```
### 2. Installing pcap
Clone the repository, move into the newly created repository, and run the **make build** command:
```
git clone https://github.com/sewmo/pcap.git
cd pcap
make build
./pcap
```
Executable options can be listed by running the following:
```
./pcap -h
```
# Technical Overview
The executable can be provided with options that are listed via the **./pcap -h** command. The pcap engine will run with the user provided options, and start listing packets that arrive on the specified interface.  

# Notes
The project is not yet finished.
