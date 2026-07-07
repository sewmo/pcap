#ifndef ARGS_H
#define ARGS_H

#include "engine.h"

void print_usage();
void print_configuration(struct engine_config *config);
void parse_args(int argc, char **argv, struct engine_config *config);

#endif
