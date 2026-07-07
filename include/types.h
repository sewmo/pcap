#ifndef TYPES_H
#define TYPES_H

#include <arpa/inet.h>
#include <sys/types.h>

#define SIZE_ETHERNET 14
#define ETHER_ADDR_LEN 6
#define ETHERTYPE_ARP 0x0806
#define ETHERTYPE_IP 0x0800
#define IP_RF 0x8000
#define IP_DF 0x4000
#define IP_MF 0x2000
#define IP_OFFMASK 0x1fff
#define IP_P_TCP 6
#define IP_P_UDP 17
#define IP_P_ICMP 1
#define IP_HL(ip) (((ip)->ip_vhl) & 0x0f)
#define IP_V(ip)  (((ip)->ip_vhl) >> 4)
#define TH_OFF(th)  (((th)->th_offx2 & 0xf0) >> 4) /* th_offx2 byte has 4 upper bits resreved for TCP header length and 4 lower bits reserved. This masks the byte with 11110000, keeping only the top 4 bits. */
#define TH_FIN 0x01
#define TH_SYN 0x02
#define TH_RST 0x04
#define TH_PUSH 0x08
#define TH_ACK 0x10
#define TH_URG 0x20
#define TH_ECE 0x40
#define TH_CWR 0x80
#define TH_FLAGS (TH_FIN|TH_SYN|TH_RST|TH_ACK|TH_URG|TH_ECE|TH_CWR)

struct ethernet_header {
  u_char ether_dhost[ETHER_ADDR_LEN]; /* Destination MAC Address (6 Bytes)   */
  u_char ether_shost[ETHER_ADDR_LEN]; /* Source MAC Address      (6 Bytes)  */
  u_short ether_type;                 /* IP? ARP? RARP?          (2 Bytes) */
};

struct ip_header {
  u_char ip_vhl;
  u_char ip_tos;
  u_short ip_len;
  u_short ip_id;
  u_short ip_off;
  u_char ip_ttl;
  u_char ip_p;
  u_short ip_sum;
  struct in_addr ip_src, ip_dst;
};

typedef u_int tcp_seq;

struct tcp_header {
  u_short th_sport; /* Source Port */ 
  u_short th_dport; /* Destination Port */
  tcp_seq th_seq;   /* Sequence number */
  tcp_seq th_ack;   /* Acknowledgement number */
  u_char th_offx2;  /* Data offset, rvsd */
  u_char th_flags;
  u_short th_win;
  u_short th_sum;
  u_short th_urp;
};

struct udp_header {
  u_short th_sport;
  u_short th_dport;
  u_short th_len;
  u_short th_sum;
};

struct icmp_header {
  u_char th_type;
  u_char th_code;
  u_short th_sum;
  u_int th_oth;
};

typedef enum {
  TCP, UDP, ICMP
} transport_protocol;


#endif
