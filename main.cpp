#include "checksum.h"
#include "common.h"
#include "eui64.h"
#include "lookup.h"
#include "protocol.h"
#include "router_hal.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

uint8_t packet[2048] __attribute__((aligned(4)));
uint8_t output[2048] __attribute__((aligned(4)));
extern std::vector<RoutingTableEntry> routing_table;

// for online experiment, don't change
#ifdef ROUTER_R1
// 0: fd00::1:1/112
// 1: fd00::3:1/112
// 2: fd00::6:1/112
// 3: fd00::7:1/112
in6_addr addrs[N_IFACE_ON_BOARD] = {
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x01, 0x00, 0x01},
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x03, 0x00, 0x01},
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x06, 0x00, 0x01},
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x07, 0x00, 0x01},
};
#elif defined(ROUTER_R2)
// 0: fd00::3:2/112
// 1: fd00::4:1/112
// 2: fd00::8:1/112
// 3: fd00::9:1/112
in6_addr addrs[N_IFACE_ON_BOARD] = {
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x03, 0x00, 0x02},
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x04, 0x00, 0x01},
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x08, 0x00, 0x01},
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x09, 0x00, 0x01},
};
#elif defined(ROUTER_R3)
// 0: fd00::4:2/112
// 1: fd00::5:2/112
// 2: fd00::a:1/112
// 3: fd00::b:1/112
in6_addr addrs[N_IFACE_ON_BOARD] = {
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x04, 0x00, 0x02},
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x05, 0x00, 0x02},
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x0a, 0x00, 0x01},
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x0b, 0x00, 0x01},
};
#else

// 自己调试用，你可以按需进行修改
// 0: fd00::0:1
// 1: fd00::1:1
// 2: fd00::2:1
// 3: fd00::3:1
in6_addr addrs[N_IFACE_ON_BOARD] = {
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x01},
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x01, 0x00, 0x01},
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x02, 0x00, 0x01},
    {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x03, 0x00, 0x01},
};
#endif

void initIp6hdr(ip6_hdr *ip6, uint32_t flow, uint8_t vfc, uint16_t plen, uint8_t nxt, uint8_t hlim, in6_addr src, in6_addr dst) {
  ip6->ip6_flow = flow;
  ip6->ip6_vfc = vfc;
  ip6->ip6_plen = plen;
  ip6->ip6_nxt = nxt;
  ip6->ip6_hlim = hlim;
  ip6->ip6_src = src;
  ip6->ip6_dst = dst;
  return;
}

void sendRoutingTable(int if_index, in6_addr src, in6_addr dst, ether_addr dst_mac) {
  RipngPacket ripng;
  ripng.command = 2;
  ripng.numEntries = 0;

  int cnt = 0;
  for (const auto &rt : routing_table) {
    ripng_rte &e = ripng.entries[cnt++];
    e.prefix_or_nh = rt.addr;
    e.route_tag = rt.route_tag;
    e.prefix_len = rt.len;
    if (if_index == rt.if_index)
      e.metric = 16;
    else
      e.metric = rt.metric;
    ripng.numEntries = cnt;

    if (cnt == RIPNG_MAX_RTE) {
      int header_len = sizeof(udphdr) + sizeof(ripng_hdr);
      int data_len = sizeof(ripng_rte) * cnt;
      ip6_hdr *reply_ip6 = (ip6_hdr *)&output[0];
      initIp6hdr(reply_ip6, 0, 6 << 4, htons(data_len + header_len), IPPROTO_UDP, 255, src, dst);

      udphdr *udp = (udphdr *)&output[sizeof(ip6_hdr)];
      udp->uh_dport = htons(521);
      udp->uh_sport = htons(521);
      udp->uh_ulen = reply_ip6->ip6_plen;

      assemble(&ripng, (uint8_t *)&output[sizeof(ip6_hdr) + sizeof(udphdr)]);

      validateAndFillChecksum(output, header_len + data_len + sizeof(ip6_hdr));
      HAL_SendIPPacket(if_index, output, header_len + data_len + sizeof(ip6_hdr), dst_mac);

      cnt = 0;
      ripng.numEntries = 0;
    }
  }

  if (cnt > 0) {
    int header_len = sizeof(udphdr) + sizeof(ripng_hdr);
    int data_len = sizeof(ripng_rte) * cnt;
    ip6_hdr *reply_ip6 = (ip6_hdr *)&output[0];
    initIp6hdr(reply_ip6, 0, 6 << 4, htons(data_len + header_len), IPPROTO_UDP, 255, src, dst);

    udphdr *udp = (udphdr *)&output[sizeof(ip6_hdr)];
    udp->uh_dport = htons(521);
    udp->uh_sport = htons(521);
    udp->uh_ulen = reply_ip6->ip6_plen;

    assemble(&ripng, (uint8_t *)&output[sizeof(ip6_hdr) + sizeof(udphdr)]);

    validateAndFillChecksum(output, header_len + data_len + sizeof(ip6_hdr));
    HAL_SendIPPacket(if_index, output, header_len + data_len + sizeof(ip6_hdr), dst_mac);
  }
}

int main(int argc, char *argv[]) {
  // 初始化 HAL
  int res = HAL_Init(1, addrs);
  if (res < 0) {
    return res;
  }

  // 插入直连路由
  // 例如 R2：
  // fd00::3:0/112 if 0
  // fd00::4:0/112 if 1
  // fd00::8:0/112 if 2
  // fd00::9:0/112 if 3
  for (uint32_t i = 0; i < N_IFACE_ON_BOARD; i++) {
    in6_addr mask = len_to_mask(112);
    // TODO（1 行）
    // 这里需要添加额外的字段来初始化 metric
    RoutingTableEntry entry = {
        .addr = addrs[i] & mask,
        .len = 112,
        .if_index = i,
        .nexthop = in6_addr{0}, // 全 0 表示直连路由
        .metric = 1
    };
    update(true, entry);
  }

#ifdef ROUTER_INTERCONNECT
  // 互联测试
  // 添加路由：
  // fd00::1:0/112 via fd00::3:1 if 0
  // TODO（1 行）
  // 这里需要添加额外的字段来初始化 metric
  RoutingTableEntry entry = {
      .addr = {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
               0x00, 0x00, 0x01, 0x00, 0x00},
      .len = 112,
      .if_index = 0,
      .nexthop = {0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                  0x00, 0x00, 0x00, 0x03, 0x00, 0x01},
      .metric = 1};
  update(true, entry);
#endif

  uint64_t last_time = 0;
  while (1) {
    uint64_t time = HAL_GetTicks();
    // RFC 要求每 30s 发送一次
    // 为了提高收敛速度，设为 5s
    if (time > last_time + 5 * 1000) {
      // 提示：你可以打印完整的路由表到 stdout/stderr 来帮助调试。
      // printf("5s Timer\n");

      for (int i = 0; i < N_IFACE_ON_BOARD; i++) {
        ether_addr mac;
        HAL_GetInterfaceMacAddress(i, &mac);

        // TODO（40 行）
        // 这一步需要向所有 interface 发送当前的完整路由表，设置 Command 为
        // Response，并且注意当路由表表项较多时，需要拆分为多个 IPv6
        // packet。此时 IPv6 packet 的源地址应为使用 eui64 计算得到的 Link Local
        // 地址，目的地址为 ff02::9，以太网帧的源 MAC 地址为当前 interface 的
        // MAC 地址，目的 MAC 地址为 33:33:00:00:00:09，详见 RFC 2080
        // Section 2.5.2 Generating Response Messages。
        //
        // 注意需要实现水平分割以及毒性反转（Split Horizon with Poisoned
        // Reverse）即，如果某一条路由表项是从 interface A 学习到的，那么发送给
        // interface A 的 RIPng 表项中，该项的 metric 设为 16。详见 RFC 2080
        // Section 2.6 Split Horizon。因此，发往各个 interface 的 RIPng
        // 表项是不同的。
        ether_addr dst_mac = {0x33, 0x33, 0x00, 0x00, 0x00, 0x09};
        sendRoutingTable(i, eui64(mac), inet6_pton("ff02::9"), dst_mac);
      }
      last_time = time;
    }

    int mask = (1 << N_IFACE_ON_BOARD) - 1;
    ether_addr src_mac;
    ether_addr dst_mac;
    int if_index;
    res = HAL_ReceiveIPPacket(mask, packet, sizeof(packet), &src_mac, &dst_mac,
                              1000, &if_index);
    if (res == HAL_ERR_EOF) {
      break;
    } else if (res < 0) {
      return res;
    } else if (res == 0) {
      // Timeout
      continue;
    } else if (res > sizeof(packet)) {
      // packet is truncated, ignore it
      continue;
    }

    // 检查 IPv6 头部长度
    ip6_hdr *ip6 = (ip6_hdr *)packet;
    if (res < sizeof(ip6_hdr)) {
      // printf("Received invalid ipv6 packet (%d < %d)\n", res, sizeof(ip6_hdr));
      continue;
    }
    uint16_t plen = ntohs(ip6->ip6_plen);
    if (res < plen + sizeof(ip6_hdr)) {
      // printf("Received invalid ipv6 packet (%d < %d + %d)\n", res, plen,
      //        sizeof(ip6_hdr));
      continue;
    }

    // 检查 IPv6 头部目的地址是否为我自己
    bool dst_is_me = false;
    for (int i = 0; i < N_IFACE_ON_BOARD; i++) {
      if (memcmp(&ip6->ip6_dst, &addrs[i], sizeof(in6_addr)) == 0) {
        dst_is_me = true;
        break;
      }
    }

    // TODO（1 行）
    // 修改这个检查，当目的地址为 RIPng 的组播目的地址（ff02::9）时也设置
    // dst_is_me 为 true。
    if (ip6->ip6_dst == inet6_pton("ff02::9")) {
      dst_is_me = true;
    }

    if (dst_is_me) {
      // 目的地址是我，按照类型进行处理

      // 检查 checksum 是否正确
      if (ip6->ip6_nxt == IPPROTO_UDP || ip6->ip6_nxt == IPPROTO_ICMPV6) {
        if (!validateAndFillChecksum(packet, res)) {
          // printf("Received packet with bad checksum\n");
          continue;
        }
      }

      if (ip6->ip6_nxt == IPPROTO_UDP) {
        // 检查是否为 RIPng packet
        RipngPacket ripng;
        RipngErrorCode err = disassemble(packet, res, &ripng);
        if (err == SUCCESS) {
          if (ripng.command == 1) {
            // 可选功能，实现了可以加快路由表收敛速度
            // Command 为 Request
            // 参考 RFC 2080 Section 2.4.1 Request Messages 实现
            // 本次实验中，可以简化为只考虑输出完整路由表的情况

            RipngPacket resp;
            // 与 5s Timer 时的处理类似，也需要实现水平分割和毒性反转
            // 可以把两部分代码写到单独的函数中
            // 不同的是，在 5s Timer
            // 中要组播发给所有的路由器；这里则是某一个路由器 Request
            // 本路由器，因此回复 Response 的时候，目的 IPv6 地址和 MAC
            // 地址都应该指向发出请求的路由器
            ether_addr mac;
            HAL_GetInterfaceMacAddress(if_index, &mac);
            // 最后把 RIPng 报文发送出去
            sendRoutingTable(if_index, eui64(mac), ip6->ip6_src, src_mac);
          } else {
            // TODO（40 行）
            // Command 为 Response
            // 参考 RFC 2080 Section 2.4.2 Request Messages 实现
            // 按照接受到的 RIPng 表项更新自己的路由表
            // 在本实验中，可以忽略 metric=0xFF 的表项，它表示的是 Nexthop
            // 的设置，可以忽略

            // 接下来的处理中，都首先对输入的 RIPng 表项做如下处理：
            // metric = MIN(metric + cost, infinity)
            // 其中 cost 取 1，表示经过了一跳路由器；infinity 用 16 表示

            // 如果出现了一条新的路由表项，并且 metric 不等于 16：
            // 插入到自己的路由表中，设置 nexthop
            // 地址为发送这个 Response 的路由器。

            // 如果收到的路由表项和已知的重复（注意，是精确匹配），
            // 进行以下的判断：如果路由表中的表项是之前从该路由器从学习而来，那么直接更新
            // metric
            // 为新的值；如果路由表中表现是从其他路由器那里学来，就比较已有的表项和
            // RIPng 表项中的 metric 大小，如果 RIPng 表项中的 metric
            // 更小，说明找到了一条更新的路径，那就用新的表项替换原有的，同时更新
            // nexthop 地址。

            // 可选功能：实现 Triggered
            // Updates，即在路由表出现更新的时候，向所有 interface
            // 发送出现变化的路由表项，注意此时依然要实现水平分割和毒性反转。详见
            // RFC 2080 Section 2.5.1。

            for (int i = 0; i < ripng.numEntries; i++) {
              const ripng_rte &rte = ripng.entries[i];
              if (rte.metric == 0xFF)
                continue;

              uint8_t metric = rte.metric + 1;
              metric = (metric > 16) ? 16 : metric;

              RoutingTableEntry new_entry = {
                .addr = rte.prefix_or_nh,
                .len = rte.prefix_len,
                .if_index = if_index,
                .nexthop = ip6->ip6_src,
                .metric = metric,
                .route_tag = rte.route_tag
              };

              bool found = false;

              for (auto &entry : routing_table) {
                if (entry.addr == new_entry.addr && entry.len == new_entry.len) {
                  found = true;
                  if (entry.nexthop == new_entry.nexthop) {
                    entry.metric = new_entry.metric;
                    entry.if_index = new_entry.if_index;
                  } else {
                    if (new_entry.metric < entry.metric)
                      entry = new_entry;
                  }
                  break;
                }
              }

              if (!found && new_entry.metric != 16) {
                update(true, new_entry);
              }
            }
          }
        } else {
          // 接受到一个错误的 RIPng packet >_<
          // printf("Got bad RIPng packet from IP %s with error: %s\n",
          //        inet6_ntoa(ip6->ip6_src), ripng_error_to_string(err));
        }
      } else if (ip6->ip6_nxt == IPPROTO_ICMPV6) {
        // TODO（20 行）
        // 如果是 ICMPv6 packet
        // 检查是否是 Echo Request

        if (false) {
          // 如果是 Echo Request，生成一个对应的 Echo Reply：交换源和目的 IPv6
          // 地址，设置 type 为 Echo Reply，设置 TTL（Hop Limit）为
          // 64，重新计算 Checksum 并发送出去。详见 RFC 4443 Section 4.2 Echo
          // Reply Message
        }

        icmp6_hdr *icmp6 = (icmp6_hdr *)(packet + sizeof(ip6_hdr));

        if (icmp6->icmp6_type == ICMP6_ECHO_REQUEST) {
          memcpy(output, packet, res);

          ip6_hdr *reply_ip6 = (ip6_hdr *)output;
          icmp6_hdr *reply_icmp6 = (icmp6_hdr *)(output + sizeof(ip6_hdr));
          
          reply_ip6->ip6_src = ip6->ip6_dst;
          reply_ip6->ip6_dst = ip6->ip6_src;
          reply_ip6->ip6_hlim = 64;

          reply_icmp6->icmp6_type = ICMP6_ECHO_REPLY;
          reply_icmp6->icmp6_code = 0;
          reply_icmp6->icmp6_cksum = 0;
          
          validateAndFillChecksum(output, res);
          HAL_SendIPPacket(if_index, output, res, src_mac);
        }
      }
      continue;
    } else {
      // 目标地址不是我，考虑转发给下一跳
      // 检查是否是组播地址（ff00::/8），不需要转发组播分组
      if (ip6->ip6_dst.s6_addr[0] == 0xff) {
        // printf("Don't forward multicast packet to %s\n",
        //        inet6_ntoa(ip6->ip6_dst));
        continue;
      }

      // 检查 TTL（Hop Limit）是否小于或等于 1
      uint8_t ttl = ip6->ip6_hops;
      if (ttl <= 1) {
        // TODO（40 行）
        // 发送 ICMP Time Exceeded 消息
        // 将接受到的 IPv6 packet 附在 ICMPv6 头部之后。
        // 如果长度大于 1232 字节，则取前 1232 字节：
        // 1232 = IPv6 Minimum MTU(1280) - IPv6 Header(40) - ICMPv6 Header(8)
        // 意味着发送的 ICMP Time Exceeded packet 大小不大于 IPv6 Minimum MTU
        // 不会因为 MTU 问题被丢弃。
        // 详见 RFC 4443 Section 3.3 Time Exceeded Message
        // 计算 Checksum 后由自己的 IPv6 地址（不能使用 Link Local 地址）
        // 发送给原始分组的源 IPv6 地址。
        int packet_len = (res > 1232) ? 1232 : res;
        ip6_hdr *reply_ip6 = (ip6_hdr *)output;
        icmp6_hdr *reply_icmp6 = (icmp6_hdr *)(output + sizeof(ip6_hdr));

        initIp6hdr(reply_ip6, 0, 6 << 4, htons(packet_len + sizeof(icmp6_hdr)), IPPROTO_ICMPV6, 255, addrs[if_index], ip6->ip6_src);

        reply_icmp6->icmp6_type = ICMP6_TIME_EXCEEDED;
        reply_icmp6->icmp6_code = 0;
        reply_icmp6->icmp6_cksum = 0;

        memcpy(output + sizeof(ip6_hdr) + sizeof(icmp6_hdr), packet, packet_len);

        validateAndFillChecksum(output, sizeof(ip6_hdr) + sizeof(icmp6_hdr) + packet_len);
        HAL_SendIPPacket(if_index, output, sizeof(ip6_hdr) + sizeof(icmp6_hdr) + packet_len, src_mac);
      } else {
        // 转发给下一跳
        // 按最长前缀匹配查询路由表
        in6_addr nexthop;
        uint32_t dest_if;
        if (prefix_query(ip6->ip6_dst, &nexthop, &dest_if)) {
          // 找到路由
          ether_addr dest_mac;
          // 如果下一跳为全 0，表示的是直连路由，目的机器和本路由器可以直接访问
          if (nexthop == in6_addr{0}) {
            nexthop = ip6->ip6_dst;
          }
          if (HAL_GetNeighborMacAddress(dest_if, nexthop, &dest_mac) == 0) {
            // 在 NDP 表中找到了下一跳的 MAC 地址
            // TTL-1
            ip6->ip6_hops--;

            // 转发出去
            memcpy(output, packet, res);
            HAL_SendIPPacket(dest_if, output, res, dest_mac);
          } else {
            // 没有找到下一跳的 MAC 地址
            // 本实验中可以直接丢掉，等对方回复 NDP 之后，再恢复正常转发。
            // printf("Nexthop ip %s is not found in NDP table\n",
            //        inet6_ntoa(nexthop));
          }
        } else {
          // TODO（40 行）
          // 没有找到路由
          // 发送 ICMPv6 Destination Unreachable 消息
          // 要求与上面发送 ICMPv6 Time Exceeded 消息一致
          // Code 取 0，表示 No route to destination
          // 详见 RFC 4443 Section 3.1 Destination Unreachable Message
          // 计算 Checksum 后由自己的 IPv6 地址（不能使用 Link Local 地址）
          // 发送给原始分组的源 IPv6 地址。
          int packet_len = (res > 1232) ? 1232 : res;
          ip6_hdr *reply_ip6 = (ip6_hdr *)output;
          icmp6_hdr *reply_icmp6 = (icmp6_hdr *)(output + sizeof(ip6_hdr));

          initIp6hdr(reply_ip6, 0, 6 << 4, htons(packet_len + sizeof(icmp6_hdr)), IPPROTO_ICMPV6, 255, addrs[if_index], ip6->ip6_src);

          reply_icmp6->icmp6_type = ICMP6_DST_UNREACH;
          reply_icmp6->icmp6_code = 0;
          reply_icmp6->icmp6_cksum = 0;

          memcpy(output + sizeof(ip6_hdr) + sizeof(icmp6_hdr), packet, packet_len);

          validateAndFillChecksum(output, sizeof(ip6_hdr) + sizeof(icmp6_hdr) + packet_len);
          HAL_SendIPPacket(if_index, output, sizeof(ip6_hdr) + sizeof(icmp6_hdr) + packet_len, src_mac);

          // printf("Destination IP %s not found in routing table",
          //        inet6_ntoa(ip6->ip6_dst));
          // printf(" and source IP is %s\n", inet6_ntoa(ip6->ip6_src));
        }
      }
    }
  }
  return 0;
}
