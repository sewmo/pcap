#include <pcap/pcap.h>
#include <stdbool.h>
#include <unistd.h>
#include <getopt.h>
#include "../include/engine.h"
#include "../include/args.h"

int main(int argc, char **argv) 
{
  struct engine_config config;
  struct engine engine;

  default_config(&engine, &config);

  parse_args(argc, argv, &config);

  engine_init(&engine, &config);
  engine_start(&engine, &config);
  engine_stop(&engine, &config);

  return 0;
}
