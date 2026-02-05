#include "protocol.h"
#include "common.h"
#include "lookup.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

RipngErrorCode disassemble(const uint8_t *packet, uint32_t len,
                         RipngPacket *output) {
  // 1. len 是否不小于一个 IPv6 header 的长度。
  if (len < sizeof(ip6_hdr)) {
    return RipngErrorCode::ERR_LENGTH;
  }

  // 2. IPv6 Header 中的 Payload Length 加上 Header 长度是否等于 len。
  struct ip6_hdr *ip6 = (struct ip6_hdr *)packet;
  uint16_t plen = ntohs(ip6->ip6_plen);
  if (plen + sizeof(ip6_hdr) != len) {
    return RipngErrorCode::ERR_LENGTH;
  }

  // 3. IPv6 Header 中的 Next header 字段是否为 UDP 协议。
  if (ip6->ip6_nxt != IPPROTO_UDP) {
    return RipngErrorCode::ERR_IPV6_NEXT_HEADER_NOT_UDP;
  }

  // 4. IPv6 Header 中的 Payload Length 是否包括一个 UDP header 的长度。
  if (plen < sizeof(udphdr)) {
    return RipngErrorCode::ERR_LENGTH;
  }

  // 5. 检查 UDP 源端口和目的端口是否都为 521。
  struct udphdr *udp = (struct udphdr *)(packet + sizeof(ip6_hdr));
  if (ntohs(udp->uh_sport) != 521 || ntohs(udp->uh_dport) != 521) {
    return RipngErrorCode::ERR_UDP_PORT_NOT_RIPNG;
  }

  // 6. 检查 UDP header 中 Length 是否等于 UDP header 长度加上 RIPng header
  // 长度加上 RIPng entry 长度的整数倍。
  uint16_t udp_len = ntohs(udp->uh_ulen);
  if ((udp_len - sizeof(udphdr) - sizeof(ripng_hdr)) % sizeof(ripng_rte) != 0) {
    return RipngErrorCode::ERR_LENGTH;
  }

  // 7. 检查 RIPng header 中的 Command 是否为 1 或 2，
  // Version 是否为 1，Zero（Reserved） 是否为 0。
  struct ripng_hdr *ripng = (struct ripng_hdr *)(packet + sizeof(ip6_hdr) + sizeof(udphdr));
  if (ripng->command != 1 && ripng->command != 2) {
    return RipngErrorCode::ERR_RIPNG_BAD_COMMAND;
  }
  if (ripng->version != 1) {
    return RipngErrorCode::ERR_RIPNG_BAD_VERSION;
  }
  if (ripng->zero != 0) {
    return RipngErrorCode::ERR_RIPNG_BAD_ZERO;
  }

  // 8. 对每个 RIPng entry，当 Metric=0xFF 时，检查 Prefix Len
  // 和 Route Tag 是否为 0。
  // 9. 对每个 RIPng entry，当 Metric!=0xFF 时，检查 Metric 是否属于
  // [1,16]，并检查 Prefix Len 是否属于 [0,128]，Prefix Len 是否与 IPv6 prefix
  // 字段组成合法的 IPv6 前缀。
  ripng_rte *rte = (ripng_rte *)(packet + sizeof(ip6_hdr) + sizeof(udphdr) + sizeof(ripng_hdr));
  for (int i = 0; i < (udp_len - sizeof(udphdr) - sizeof(ripng_hdr)) / sizeof(ripng_rte); i++) {
    if (rte[i].metric == 0xFF) {
      if (rte[i].prefix_len != 0) {
        return RipngErrorCode::ERR_RIPNG_BAD_PREFIX_LEN;
      }
      if (rte[i].route_tag != 0) {
        return RipngErrorCode::ERR_RIPNG_BAD_ROUTE_TAG;
      }
    } else {
      if (rte[i].metric < 1 || rte[i].metric > 16) {
        return RipngErrorCode::ERR_RIPNG_BAD_METRIC;
      }
      if (rte[i].prefix_len < 0 || rte[i].prefix_len > 128) {
        return RipngErrorCode::ERR_RIPNG_BAD_PREFIX_LEN;
      }
      in6_addr mask = len_to_mask(rte[i].prefix_len);
      in6_addr masked_prefix = {0};
      for (int j = 0; j < 16; j++) {
        masked_prefix.s6_addr[j] = rte[i].prefix_or_nh.s6_addr[j] & mask.s6_addr[j];
      }
      if (memcmp(&masked_prefix, &rte[i].prefix_or_nh, 16) != 0) {
        return RipngErrorCode::ERR_RIPNG_INCONSISTENT_PREFIX_LENGTH;
      }
    }
  }

  // 10. 把 RIPng 协议的数据写入 RipngPacket 并且返回 RipngErrorCode::SUCCESS。
  output->numEntries = (udp_len - sizeof(udphdr) - sizeof(ripng_hdr)) / sizeof(ripng_rte);
  output->command = ripng->command;
  memcpy(output->entries, rte, output->numEntries * sizeof(ripng_rte));
  return RipngErrorCode::SUCCESS;
}

uint32_t assemble(const RipngPacket *ripng, uint8_t *buffer) {
  // 1. 填充 RIPng 头部。
  struct ripng_hdr *hdr = (struct ripng_hdr *)buffer;
  hdr->command = ripng->command;
  hdr->version = 1;
  hdr->zero = 0;

  // 2. 填充 RIPng 表项。
  ripng_rte *rte = (ripng_rte *)(buffer + sizeof(ripng_hdr));
  for (int i = 0; i < ripng->numEntries; i++) {
    rte[i] = ripng->entries[i];
  }
  
  // 3. 返回写入 buffer 的数据长度。
  return sizeof(ripng_hdr) + ripng->numEntries * sizeof(ripng_rte);
}