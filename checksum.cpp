#include "checksum.h"
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

bool validateAndFillChecksum(uint8_t *packet, size_t len) {
  struct ip6_hdr *ip6 = (struct ip6_hdr *)packet;

  // check next header
  uint8_t nxt_header = ip6->ip6_nxt;
  in6_addr src_addr = ip6->ip6_src;
  in6_addr dst_addr = ip6->ip6_dst;
  if (nxt_header == IPPROTO_UDP) {
    // UDP
    struct udphdr *udp = (struct udphdr *)&packet[sizeof(struct ip6_hdr)];
    // length: udp->uh_ulen
    uint16_t udp_len = ntohs(udp->uh_ulen);
    // checksum: udp->uh_sum
    uint16_t udp_sum = udp->uh_sum;

    /* ========== 检验校验和 ========== */
    uint32_t sum = 0;
    // src and dst addresses
    for (int i = 0; i < 8; i++) {
      sum += ntohs(src_addr.s6_addr16[i]);
    }
    for (int i = 0; i < 8; i++) {
      sum += ntohs(dst_addr.s6_addr16[i]);
    }
    // length
    sum += udp_len;
    // protocol
    sum += nxt_header;
    // udp packet
    uint8_t *udp_bytes = (uint8_t*)udp;
    for (int i = 0; i < udp_len; i += 2) {
      uint16_t v;
      if (i + 1 < udp_len)
        v = (udp_bytes[i] << 8) | udp_bytes[i+1];
      else
        v = (udp_bytes[i] << 8);
      sum += v;
    }

    while (sum >> 16) {
      sum = (sum & 0xffff) + (sum >> 16);
    }

    bool valid;
    if (udp_sum == 0) {
      valid = false;
    } else {
      valid = (sum == 0xffff);
    }
    
    /* ========== 计算校验和 ========== */
    udp->uh_sum = 0;
    sum = 0;
    // src and dst addresses
    for (int i = 0; i < 8; i++) {
      sum += ntohs(src_addr.s6_addr16[i]);
    }
    for (int i = 0; i < 8; i++) {
      sum += ntohs(dst_addr.s6_addr16[i]);
    }
    // length
    sum += udp_len;
    // protocol
    sum += nxt_header;
    // udp packet
    udp_bytes = (uint8_t*)udp;
    for (int i = 0; i < udp_len; i += 2) {
      uint16_t v;
      if (i + 1 < udp_len)
        v = (udp_bytes[i] << 8) | udp_bytes[i+1];
      else
        v = (udp_bytes[i] << 8);
      sum += v;
    }

    while (sum >> 16) {
      sum = (sum & 0xffff) + (sum >> 16);
    }

    uint16_t checksum = ~sum & 0xffff;
    if (checksum == 0) {
      checksum = 0xffff;
    }

    udp->uh_sum = htons(checksum);
    return valid;
  } else if (nxt_header == IPPROTO_ICMPV6) {
    // ICMPv6
    struct icmp6_hdr *icmp =
        (struct icmp6_hdr *)&packet[sizeof(struct ip6_hdr)];
    // length: len-sizeof(struct ip6_hdr)
    uint16_t icmp_len = len - sizeof(struct ip6_hdr);
    // checksum: icmp->icmp6_cksum
    uint16_t icmp_sum = icmp->icmp6_cksum;

    /* ========== 检验校验和 ========== */
    uint32_t sum = 0;
    // src and dst addresses
    for (int i = 0; i < 8; i++) {
      sum += ntohs(src_addr.s6_addr16[i]);
    } 
    for (int i = 0; i < 8; i++) {
      sum += ntohs(dst_addr.s6_addr16[i]);
    }
    // length
    sum += icmp_len;
    // protocol
    sum += nxt_header;
    // icmp packet
    uint8_t *icmp_bytes = (uint8_t*)icmp;
    for (int i = 0; i < icmp_len; i += 2) {
      uint16_t v;
      if (i + 1 < icmp_len)
        v = (icmp_bytes[i] << 8) | icmp_bytes[i+1];
      else
        v = (icmp_bytes[i] << 8);
      sum += v;
    }

    while (sum >> 16) {
      sum = (sum & 0xffff) + (sum >> 16);
    }

    bool valid = (sum == 0xffff);

    /* ========== 计算校验和 ========== */
    icmp->icmp6_cksum = 0;
    sum = 0;
    // src and dst addresses
    for (int i = 0; i < 8; i++) {
      sum += ntohs(src_addr.s6_addr16[i]);
    }
    for (int i = 0; i < 8; i++) {
      sum += ntohs(dst_addr.s6_addr16[i]);
    }
    // length
    sum += icmp_len;
    // protocol
    sum += nxt_header;
    // icmp packet
    icmp_bytes = (uint8_t*)icmp;
    for (int i = 0; i < icmp_len; i += 2) {
      uint16_t v;
      if (i + 1 < icmp_len)
        v = (icmp_bytes[i] << 8) | icmp_bytes[i+1];
      else
        v = (icmp_bytes[i] << 8);
      sum += v;
    }

    while (sum >> 16) {
      sum = (sum & 0xffff) + (sum >> 16);
    }

    uint16_t checksum = ~sum & 0xffff;
    if (checksum == 0xffff) {
      checksum = 0;
      valid = true;
    }

    icmp->icmp6_cksum = htons(checksum);
    return valid;
  } else {
    assert(false);
  }
  return true;
}
