#include <pcap/pcap.h>
#include <stdbool.h>
#include <unistd.h>
#include <getopt.h>
#include "../include/daemonize.h"
#include "../include/engine.h"
#include "../include/args.h"

int main(int argc, char **argv) 
{
  struct config_t config;
  struct engine_t engine;

  default_config(&engine, &config);

  parse_args(argc, argv, &config);

  if (config.daemonize) {
    if (daemonize(0) == -1)
      return 2;
    printf("Process daemonized.\n");
  }

  engine_init(&engine, &config);
  engine_start(&engine, &config);
  engine_stop(&engine, &config);

  return 0;
}
