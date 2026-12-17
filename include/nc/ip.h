#ifndef NC_IP_H
#define NC_IP_H

#include "nc/config.h"

/* Pure, read-only validation. Settings are parser-validated. NC_DROP means
 * malformed, oversize or unrouted IP; invalid API arguments give NC_INVALID.
 * Failure sets ip_len=0. Uses explicit IP lengths, never trims payload zeroes
 * or rewrites checksums. Outbound dst/inbound src must match AllowedIPs;
 * outbound src/inbound dst must match routed Address CIDRs (not server policy).
 * Inbound spans MUST be authenticated, private borrowed WG ticket plaintext.
 * Copy validated IP before accept wipes it; only after successful accept may
 * the engine publish endpoint/window or deliver the owned copy to TUN. */
nc_status nc_ip_validate(nc_span packet, const nc_settings *s, bool outbound, size_t *ip_len);
/* Empty/all-zero plaintext is keepalive, not a TUN packet. Arbitrary non-IP
 * bytes are dropped. Failure sets ip_len=0 and keepalive=false. No side effects. */
nc_status nc_ip_unpad(nc_span padded, const nc_settings *s, size_t *ip_len, bool *keepalive);
/* Same checks for an already validated, immutable engine nc_settings snapshot
 * (skips repeating per-packet CIDR table schema validation). */
nc_status nc_ip_validate_trusted(nc_span packet, const nc_settings *s, bool outbound, size_t *ip_len);
nc_status nc_ip_unpad_trusted(nc_span padded, const nc_settings *s, size_t *ip_len, bool *keepalive);

/* Routing policy for an already authenticated, validated and trimmed span.
 * This is not an IP validator. Every IPv4 protocol17 packet, including all
 * fragments and option-bearing headers, uses the same writer FIFO. Other
 * protocols and IPv6 retain synchronous TUN delivery in udp-thread mode. */
bool nc_ip_is_ipv4_udp(nc_span validated_ip);

/* Classify authenticated, validated IP without inspecting TCP bytes. IPv6
 * extension lengths are bounded by the span; non-first fragments with an
 * opaque extension chain and ESP cannot identify an upper-layer protocol. */
bool nc_ip_is_tcp(nc_span validated_ip);

/* True only for a complete TCP header followed by payload in a validated,
 * trimmed IPv4/IPv6 packet. Fragmented, truncated or inconsistent lengths and
 * invalid TCP data offsets return false; IPv6 atomic fragments are complete. */
bool nc_ip_tcp_has_payload(nc_span validated_ip);

#endif
