#ifndef NC_CPS_INTERNAL_H
#define NC_CPS_INTERNAL_H

#include "nc/cps.h"

/* Private, immutable owned AST. Literal bytes follow nodes in the same allocation.
 * Zero-size random fragments are omitted, so count <= output length. */
typedef enum { NC_CPS_BYTES, NC_CPS_TIMESTAMP, NC_CPS_RANDOM,
               NC_CPS_CHARS, NC_CPS_DIGITS } nc_cps_kind;
typedef struct { nc_cps_kind kind; uint32_t length, offset; } nc_cps_node;
struct nc_cps { size_t length, count, literals; nc_cps_node nodes[]; };

#endif
