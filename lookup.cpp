#include "lookup.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <vector>

std::vector<RoutingTableEntry> routing_table;

void update(bool insert, const RoutingTableEntry entry) {
  if (insert) {
    for (auto it = routing_table.begin(); it!= routing_table.end(); it++) {
      if (memcmp(it->addr.s6_addr, entry.addr.s6_addr, sizeof(entry.addr)) == 0 &&
          it->len == entry.len) {
            it->if_index = entry.if_index;
            it->nexthop = entry.nexthop;
            return;
      }
    }
    routing_table.push_back(entry);
  }
  else {
    for (auto it = routing_table.begin(); it!= routing_table.end(); it++) {
      if (memcmp(it->addr.s6_addr, entry.addr.s6_addr, sizeof(entry.addr)) == 0 &&
          it->len == entry.len) {
            routing_table.erase(it);
            break;
      }
    }
  }
}

bool prefix_query(const in6_addr addr, in6_addr *nexthop, uint32_t *if_index) {
  RoutingTableEntry entry;
  entry.len = 0;
  bool found = false;
  for (auto it = routing_table.begin(); it != routing_table.end(); it++) {
    in6_addr mask = len_to_mask(it->len);
    if (it->len < entry.len)
      continue;
    if (
      it->addr.s6_addr32[0] == (addr.s6_addr32[0] & mask.s6_addr32[0]) &&
      it->addr.s6_addr32[1] == (addr.s6_addr32[1] & mask.s6_addr32[1]) &&
      it->addr.s6_addr32[2] == (addr.s6_addr32[2] & mask.s6_addr32[2]) &&
      it->addr.s6_addr32[3] == (addr.s6_addr32[3] & mask.s6_addr32[3])
    ) {
      entry = *it;
      found = true;
    }
  }
  if (found) {
    *nexthop = entry.nexthop;
    *if_index = entry.if_index;
    return true;
  } else {
    return false;
  }
}

int mask_to_len(const in6_addr mask) {
  int len = 0;
  bool seen_zero = false;

  for (int i = 0; i < 4; i++) {
    uint32_t x = ntohl(mask.s6_addr32[i]);
    if (x == 0xffffffff) {
      if (seen_zero)
        return -1;
      len += 32;
    } else if (x == 0) {
      seen_zero = true;
    } else {
      if (seen_zero)
        return -1;
      int ones = __builtin_clz(~x);
      if ((x << ones) != 0) {
        return -1;
      }
      len += ones;
      seen_zero = true;
    }
  }

  return len;
}

in6_addr len_to_mask(int len) {
  in6_addr mask = {0};
  if (len < 0 || len > 128) {
    return mask;
  }
  for (int i = 0; i < len / 32; i++) {
    mask.s6_addr32[i] = 0xffffffff;
  }
  if (len % 32 != 0) {
    mask.s6_addr32[len / 32] = htonl(0xffffffff << (32 - len % 32));
  }
  return mask;
}
