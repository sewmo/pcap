#ifndef ARGS_H
#define ARGS_H

#include "engine.h"

void print_usage();
void print_configuration(struct config_t *config);
void parse_args(int argc, char **argv, struct config_t *config);

#endif
