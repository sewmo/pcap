#ifndef ENGINE_H
#define ENGINE_H

#include <pcap/pcap.h>
#include <sys/types.h>

struct engine {
  char *str_mask;
  char *str_net;
  bpf_u_int32 net;
  bpf_u_int32 mask;
  pcap_t *handle;
  struct bpf_program filter_program;
  struct in_addr addr;
};

struct engine_config {
  char dev[64];
  char save_path[64];
  char filter[64];
  bool default_device;
  bool promiscuous_mode;
  bool immediate_mode;
  bool save_output;
  bool display_payload;
  bool use_filter;
  int timeout_ms;
  int buffer_size;
  int pkt_count;
};

void print_devices();
void default_config(struct engine *engine, struct engine_config *config);
void engine_init(struct engine *engine, struct engine_config *config);
void engine_start(struct engine *engine, struct engine_config *config);
void engine_stop(struct engine *engine, struct engine_config *config);

#endif
