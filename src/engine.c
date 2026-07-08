#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>
#include "../include/types.h"
#include "../include/engine.h"

static void engine_callback(u_char *args, const struct pcap_pkthdr *header, const u_char *packet);

/* INFO: Prints the network devices/interfaces. */
void print_devices() {
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_if_t *alldevs;
  if (pcap_findalldevs(&alldevs, errbuf) != 0) {
    fprintf(stderr, "pcap_findalldevs(): %s\n", errbuf);
    exit(1);
  }

  int i = 1;
  for (pcap_if_t *dev = alldevs; dev != NULL; dev = dev->next) {
    printf("%d. %s: %s\n", i, dev->name, dev->description); i++;
  }
}

/* INFO: Populates the engine_config struct with the default configuration. */
void default_config(struct engine_t *engine, struct config_t *config) {
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_if_t *alldevs;
  if (pcap_findalldevs(&alldevs, errbuf) != 0) {
    fprintf(stderr, "pcap_findalldevs(): %s\n", errbuf);
    exit(1);
  } 
  strcpy(config->dev, alldevs->name);
  memset(config->filter, 0, sizeof(config->filter));
  memset(config->save_path, 0, sizeof(config->save_path));

  config->display_payload = false;
  config->use_filter = false;
  config->immediate_mode = false;
  config->promiscuous_mode = false;
  config->save_output = false;
  config->daemonize = false;
  config->buffer_size = 1024 * 4096;
  config->pkt_count = -1;
  config->timeout_ms = 1000;
}

/* INFO: Initializes the packet capture engine. */
void engine_init(struct engine_t *engine, struct config_t *config) {
  char errbuf[PCAP_ERRBUF_SIZE];
  if (pcap_init(PCAP_CHAR_ENC_LOCAL, errbuf) != 0) {
    fprintf(stderr, "pcap_init(): %s\n", errbuf);
    exit(1);
  }
}

/* INFO: Starts the packet capture engine, with the provided configuration. */
void engine_start(struct engine_t *engine, struct config_t *config) {
  char errbuf[PCAP_ERRBUF_SIZE];
  int err;

  /* Retrieve the IP and subnet mask of the device; */
  if (pcap_lookupnet(config->dev, &engine->net, &engine->mask, errbuf) != 0) {
    fprintf(stderr, "pcap_lookupnet(): %s\n", errbuf);
    exit(1);
  }

  /* Convert the IP and subnet mask of the device into strings; */
  engine->addr.s_addr = engine->net;
  engine->str_net = inet_ntoa(engine->addr);
  if (engine->str_net == NULL) {
    perror("inet_ntoa");
    exit(1);
  }
  engine->addr.s_addr = engine->mask;
  engine->str_mask = inet_ntoa(engine->addr);
  if (engine->str_mask == NULL) {
    perror("inet_ntoa");
    exit(1);
  }

  /* Retrieve a packet capture handle; */
  engine->handle = pcap_create(config->dev, errbuf);
  if (engine->handle == NULL) {
    fprintf(stderr, "pcap_create(): %s\n", errbuf);
    exit(1);
  }

  /* Set the maximum number of bytes captured from each packet; */
  if (pcap_set_snaplen(engine->handle, BUFSIZ) != 0) {
    fprintf(stderr, "pcap_set_snaplen(): %s\n", pcap_geterr(engine->handle));
    exit(1);
  }

  /* Sets immediate mode if applicable, otherwise sets a timeout; */
  if (config->immediate_mode) {
    if (pcap_set_immediate_mode(engine->handle, 1) != 0) {
      fprintf(stderr, "pcap_set_immediate_mode(): %s\n", pcap_geterr(engine->handle));
      exit(1);
    }
  } else {
    if (pcap_set_timeout(engine->handle, config->timeout_ms) != 0) {
      fprintf(stderr, "pcap_set_timeout(): %s\n", pcap_geterr(engine->handle));
      exit(1);
    }
  }

  /* Sets buffer size; */
  if (pcap_set_buffer_size(engine->handle, config->buffer_size) != 0) {
    fprintf(stderr, "pcap_set_buffer_size(): %s\n", pcap_geterr(engine->handle));
    exit(1);
  }

  /* Sets promiscuous mode; */
  if (pcap_set_promisc(engine->handle, 1) != 0) {
    fprintf(stderr, "pcap_set_promisc(): %s\n", pcap_geterr(engine->handle));
    exit(1);
  }

  /* Activate the packet capture handle; */
  if ((err = pcap_activate(engine->handle)) != 0) { 
    if (err == PCAP_ERROR_NO_SUCH_DEVICE) {
      fprintf(stderr, "pcap: %s: The specified device doesn't exist!\n", config->dev);
    } else if (err == PCAP_ERROR_PROMISC_PERM_DENIED) {
      fprintf(stderr, "pcap: %s: The process lacks permission to set device to promiscuous mode!\n", config->dev);
    } else if (err == PCAP_ERROR_CAPTURE_NOTSUP) {
      fprintf(stderr, "pcap: %s: Packet capture is not supported on the provided device!\n", config->dev);
    } else {
      fprintf(stderr, "pcap: %s: You lack permission to perform capture on that device!\n", config->dev);
    } 
    fprintf(stderr, "(pcap_activate(): %s)\n", pcap_geterr(engine->handle));
    exit(1);
  }

  /* Check network interface supported headers; */
  if (pcap_datalink(engine->handle) != DLT_EN10MB) {
    fprintf(stderr, "pcap: Device %s does not provide Ethernet headers - not supported!\n", config->dev);
    exit(1);
  }

  /* Compile the filter program for the packet capture handle; */
  if (pcap_compile(engine->handle, &engine->filter_program, config->filter, 0, engine->net) != 0) {
    fprintf(stderr, "pcap: Couldn't parse filter %s: %s\n", config->filter, pcap_geterr(engine->handle));
    exit(1);
  }

  /* Install the filter program for the packet capture handle; */
  if (pcap_setfilter(engine->handle, &engine->filter_program) != 0) {
    fprintf(stderr, "pcap: Couldn't install filter %s: %s\n", config->filter, pcap_geterr(engine->handle));
    exit(1);
  }

  u_char args[1];
  args[0] = config->display_payload;

  /* Runs the callback function whenever the timeout duration elapses, or when the kernel buffer is full; */
  pcap_loop(engine->handle, config->pkt_count, engine_callback, args);

  struct pcap_stat stats;
  pcap_stats(engine->handle, &stats);

  printf("received %u; dropped %u by kernel; dropped %u by interface;\n", stats.ps_recv, stats.ps_drop, stats.ps_ifdrop);
}

/* INFO: Stops the packet capture engine. */
void engine_stop(struct engine_t *engine, struct config_t *config) {
  pcap_close(engine->handle);
}

/* INFO: Callback function for pcap_loop() */
static void engine_callback(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
  struct tm *ts = localtime((const time_t*)&header->ts.tv_sec);
  printf("%d:%d:%d:%lld Length %d  ",ts->tm_hour, ts->tm_min, ts->tm_sec, (long long)header->ts.tv_usec, header->len);

  bool displayPayload = args[0];
  u_int protocol;
  u_int size_ip;
  u_int size_th;
  u_int size_pl;

  struct eth_header_t *ethernet; /* The packet's ethernet header           */
  struct ip_header_t *ip;             /* The packet's IP header                 */
  struct tcp_header_t *tcp;           /* The packet's TCP header if applicable  */
  struct udp_header_t *udp;           /* The packet's UDP header if applicable  */
  struct icmp_header_t *icmp;         /* The packet's ICMP header if applicable */
  const u_char *payload;            /* The packet's payload                   */

  ethernet = (struct eth_header_t*)packet;
  ip = (struct ip_header_t*)(packet + SIZE_ETHERNET);
  size_ip = IP_HL(ip)*4;
  if (ip->ip_p == IP_P_TCP) {
    protocol = TCP;
    printf("Protocol TCP  ");
    tcp = (struct tcp_header_t*)(packet + SIZE_ETHERNET + size_ip);
    size_th = TH_OFF(tcp)*4;
    if (size_th < 20) {
      fprintf(stderr, "Unexpected TCP header length: %d", size_th);
      exit(1);
    }    
  } else if (ip->ip_p == IP_P_UDP) {
    protocol = UDP;
    printf("Protocol UDP  ");
    udp = (struct udp_header_t*)(packet + SIZE_ETHERNET + size_ip);
    size_th = udp->th_len;
    if (size_th < 8) {
      fprintf(stderr, "Unexpected UDP header length: %d", size_th);
      exit(1);
    }
  } else if (ip->ip_p == IP_P_ICMP) {
    protocol = ICMP;
    printf("Protocol ICMP  ");
    icmp = (struct icmp_header_t*)(packet + SIZE_ETHERNET + size_ip);
    size_th = 8;
  } else {
    fprintf(stderr, "Could not determine transport layer protocol!\n");
    exit(1);
  }

  payload = (u_char*)(packet + SIZE_ETHERNET + size_ip + size_th);
  size_pl = header->len - (SIZE_ETHERNET + size_ip + size_th);
  printf("Payload %d  ", size_pl);

  if (ntohs(ethernet->ether_type) == ETHERTYPE_IP) {
    printf("EtherType: hex%x dec:%d IP packet  ", ntohs(ethernet->ether_type), ntohs(ethernet->ether_type));
  } else if (ntohs(ethernet->ether_type) == ETHERTYPE_ARP) {
    printf("EtherType: hex:%x dec:%d ARP packet  ", ntohs(ethernet->ether_type), ntohs(ethernet->ether_type));
  } else {
    printf("EtherType: hex:%x dec:%d not IP nor ARP packet  ", ntohs(ethernet->ether_type), ntohs(ethernet->ether_type));
  }

  u_char *ptr;
  int i;

  ptr = ethernet->ether_shost;
  i = ETHER_ADDR_LEN;
  printf("MAC:");
  do {
    printf("%s%x", (i == ETHER_ADDR_LEN) ? " " : ":", *ptr++);
  } while (--i>0);

  printf(" ->");

  ptr = ethernet->ether_dhost;
  i = ETHER_ADDR_LEN;
  do {
    printf("%s%x", (i == ETHER_ADDR_LEN) ? " " : ":", *ptr++);
  } while (--i>0);

  if (protocol == TCP)
    printf("  IP: %s -> %s  PORT: %d -> %d  FLAG: %d", inet_ntoa(ip->ip_src), inet_ntoa(ip->ip_dst), ntohs(tcp->th_sport), ntohs(tcp->th_dport), tcp->th_flags);
  else if (protocol == UDP)
    printf("  IP: %s -> %s  PORT: %d -> %d", inet_ntoa(ip->ip_src), inet_ntoa(ip->ip_dst), ntohs(udp->th_sport), ntohs(udp->th_dport));
  else if (protocol == ICMP)
    printf("  IP: %s -> %s  TYPE: %d  CODE: %d", inet_ntoa(ip->ip_src), inet_ntoa(ip->ip_dst), icmp->th_type, icmp->th_code);

  if (displayPayload && size_pl > 0) {
    printf("  Payload: ");
    const u_char *p = payload;
    u_int byte_cnt = 0;
    do {
      printf("%c", *p);
      p++;
    } while (++byte_cnt < size_pl);
  } 
  printf("\n");
}

