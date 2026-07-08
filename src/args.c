#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <getopt.h>
#include "../include/engine.h"
#include "../include/args.h"

void print_usage() 
{
  printf("Usage:\n");
  printf("  pcap [OPTION]...\n");
  printf("Synopsis:\n");
  printf("  Minimalistic Linux packet capture engine.\n");
  printf("Description:\n");
  printf("  p(acket)cap(ture) is a minimalistic engine designed for capturing packets destined for the host.\n");
  printf("  It utilizes the underlying packet capture facilities provided by the kernel through the libpcap API.\n");
  printf("  Details surrounding possible options can be found in the section below:\n");
  printf("Options:\n");
  printf("  -h, --help                Lists the avaliable options.\n");
  printf("  -i, --interface <name>    Supplies the engine with a specific network interface to capture packets on.\n");
  printf("                            If this option is not specified, the engine will utilize the default ethernet interface.\n");
  printf("  -s, --save <path>         Saves the output to a specified file, whose path must be specified after the option.\n");
  printf("  -t, --timeout <time>      The kernel buffer will flush whatever packets have been captured once the specified time has elapsed.\n");
  printf("  -f, --filter <expression> Provides a filter expression for the packet capture engine.\n");
  printf("  -c, --count <number>      Specifies how many packets should be captured before exiting. A value of '-1' means the capturing happens indefinitely.\n");
  printf("                            If this option is not specified, the default is -1.\n");
  printf("  -b, --buffersize <size>   Packets that arrive for a capture are stored inside a buffer. This option sets the size of that buffer in KiBs.\n");
  printf("                            If this option is not specified, the default size is 4096 KiBs.\n");
  printf("  -l, --list                Lists all the avaliable network interfaces and exit prematurely.\n");
  printf("  -p, --promiscuous         Use promiscuous mode.\n");
  printf("                            Promiscuous mode enables the engine to capture packets that are not destined for the host's IP address.\n");
  printf("  -v, --version             Lists the version of libpcap and exits prematurely.\n");
  printf("  -k, --config              Prints the engine's configuration, prior to starting the packet capture loop.\n");
  printf("  -i, --immediate           Enables immediate mode. In immediate mode, packets are delivered as soon as they arrive, with no buffering.\n");
  printf("  -d, --daemonize           Detachs the process from the controlling terminal and turns it into a background process (daemon). No output will be given, this is to be used if outputting the results to a file.\n");
}

void print_configuration(struct config_t *config)
{
  printf("Configuration:\n");
  printf("  Device: %s\n", config->dev);
  printf("  Filter: %s\n", config->filter);
  printf("  Save Path: %s\n", config->save_path);
  printf("  Buffer Size: %d\n", config->buffer_size);
  printf("  Packet Count: %d\n", config->pkt_count);
  printf("  Timeout (ms): %d\n", config->timeout_ms);
  printf("  Promiscuous Mode: %d\n", config->promiscuous_mode);
  printf("  Immediate Mode: %d\n", config->immediate_mode);
  printf("  Display Payload: %d\n", config->display_payload);
  printf("  Save Output: %d\n", config->save_output);
  printf("  Use Filter: %d\n", config->use_filter);
  printf("  Daemonize: %d\n,", config->daemonize);
}

void parse_args(int argc, char **argv, struct config_t *config) {
  int opt;

  struct option long_options[] = {
    {"help",        no_argument,       0, 'h'},
    {"interface",   required_argument, 0, 'i'},
    {"save",        required_argument, 0, 's'},
    {"timeout",     required_argument, 0, 't'},
    {"filter",      required_argument, 0, 'f'},
    {"count",       required_argument, 0, 'c'},
    {"buffersize",  required_argument, 0, 'b'},
    {"list",        no_argument,       0, 'l'},
    {"promiscuous", no_argument,       0, 'p'},
    {"version",     no_argument,       0, 'v'},
    {"config",      no_argument,       0, 'k'},
    {"immediate",   no_argument,       0, 'i'},
    {"daemonize",   no_argument,       0, 'd'},
    {0,             0,                 0,  0 }
  };

  while (1) {
    opt = getopt_long(argc, argv, "hi:s:t:f:c:b:lpvkid", long_options, NULL);
    switch (opt) {
    case 'h':
      print_usage();
      exit(0); break;
    case 'i':
      memset(config->dev, 0, sizeof(config->dev));
      strcpy(config->dev, optarg);
      break;
    case 's': 
      config->save_output = true;
      strcpy(config->save_path, optarg);
      break;
    case 't':
      config->timeout_ms = strtol(optarg, NULL, 10);
      break;
    case 'f':
      memset(config->filter, 0, sizeof(config->filter));
      strcpy(config->filter, optarg);
      break;
    case 'c':
      config->pkt_count = strtol(optarg, NULL, 10); break;
    case 'b':
      config->buffer_size = strtol(optarg, NULL, 10); break;
    case 'l':
      print_devices();
      exit(0); break;
    case 'p':
      config->promiscuous_mode = true; break;
    case 'v':
      printf("libpcap: %s", pcap_lib_version());
      exit(0); break;
    case 'k':
      print_configuration(config); break;
    case 'd':
      config->daemonize = true; break;
    case '?':
      fprintf(stderr, "pcap: Invalid option passed!\n");
      print_usage(); 
      exit(1); break;
    case ':':
      fprintf(stderr, "pcap: Invalid argument '%s' for option '%c'", optarg, opt);
      print_usage(); 
      exit(1); break;
    case -1:
      return; break;
    }
  }
}


