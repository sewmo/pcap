#ifndef engine_t_H
#define engine_t_H

#include <pcap/pcap.h>
#include <sys/types.h>

struct engine_t {
  char *str_mask;
  char *str_net;
  bpf_u_int32 net;
  bpf_u_int32 mask;
  pcap_t *handle;
  struct bpf_program filter_program;
  struct in_addr addr;
};

struct config_t {
  char dev[64];
  char save_path[64];
  char filter[64];
  bool default_device;
  bool promiscuous_mode;
  bool immediate_mode;
  bool save_output;
  bool display_payload;
  bool use_filter;
  bool daemonize;
  int timeout_ms;
  int buffer_size;
  int pkt_count;
};

void print_devices();
void default_config(struct engine_t *engine, struct config_t *config);
void engine_init(struct engine_t *engine, struct config_t *config);
void engine_start(struct engine_t *engine, struct config_t *config);
void engine_stop(struct engine_t *engine, struct config_t *config);

#endif
